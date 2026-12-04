import os
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path


IMAGES = {
    "dynamic": "ssh-honeypotd-hostkeys-test:dynamic",
    "static": "ssh-honeypotd-hostkeys-test:static",
}


@unittest.skipUnless(os.environ.get("TEST_CONTAINER_IMAGES"), "container image tests are opt-in")
class ContainerHostKeyTests(unittest.TestCase):
    def host_key(self, image, key_path=None):
        name = f"honeypot-hostkey-test-{uuid.uuid4().hex}"
        self.addCleanup(subprocess.run, ["docker", "rm", "-f", name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        command = ["docker", "run", "-d", "--name", name, "-p", "127.0.0.1::22", "--read-only"]
        if key_path:
            command += ["--group-add", str(os.getgid()), "--mount", f"type=bind,src={key_path},dst=/host_key,readonly"]
        command.append(image)
        if key_path:
            if image == IMAGES["dynamic"]:
                command += ["-f", "-x"]
            command += ["-k", "/host_key"]
        subprocess.run(command, check=True, stdout=subprocess.DEVNULL)
        mapping = subprocess.check_output(["docker", "port", name, "22/tcp"], text=True).strip()
        port = int(mapping.rsplit(":", 1)[1])

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            result = subprocess.run(
                ["ssh-keyscan", "-T", "1", "-t", "rsa", "-p", str(port), "127.0.0.1"],
                capture_output=True,
                text=True,
            )
            if result.returncode == 0:
                return result.stdout.strip().split()[2]
            time.sleep(0.1)
        self.fail(f"could not obtain host key from {image}")

    def test_ephemeral_keys_differ_between_containers(self):
        for variant, image in IMAGES.items():
            with self.subTest(variant=variant):
                self.assertNotEqual(self.host_key(image), self.host_key(image))

    def test_mounted_key_provides_stable_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "host_key"
            subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(key)], check=True)
            key.chmod(0o640)
            expected = key.with_suffix(".pub").read_text().split()[1]
            for variant, image in IMAGES.items():
                with self.subTest(variant=variant):
                    self.assertEqual(self.host_key(image, key), expected)
                    self.assertEqual(self.host_key(image, key), expected)


if __name__ == "__main__":
    unittest.main()
