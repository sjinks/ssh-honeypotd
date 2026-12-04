import os
import signal
import socket
import subprocess
import time
import unittest
from pathlib import Path


BINARY = Path(__file__).resolve().parent.parent / "ssh-honeypotd"


class ShutdownTests(unittest.TestCase):
    def start_server(self):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]

        process = subprocess.Popen(
            [str(BINARY), "-f", "-x", "-b", "127.0.0.1", "-p", str(port)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.addCleanup(self.stop_server, process)
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                self.fail(f"server exited during startup: {process.returncode}")
            try:
                connection = socket.create_connection(("127.0.0.1", port), timeout=0.2)
                connection.close()
                return process, port
            except ConnectionRefusedError:
                time.sleep(0.02)
        self.fail("server did not start")

    @staticmethod
    def stop_server(process):
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)

    def test_idle_server_stops_on_sigterm(self):
        process, _ = self.start_server()
        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=5), 0)

    def test_completed_connections_do_not_exhaust_worker_limit(self):
        process, port = self.start_server()
        for _ in range(150):
            with socket.create_connection(("127.0.0.1", port), timeout=2) as connection:
                connection.settimeout(2)
                self.assertTrue(connection.recv(256).startswith(b"SSH-"))

        process.send_signal(signal.SIGTERM)
        self.assertEqual(process.wait(timeout=5), 0)

    def test_shutdown_with_incomplete_handshakes(self):
        process, port = self.start_server()
        connections = []
        try:
            for _ in range(20):
                connection = socket.create_connection(("127.0.0.1", port), timeout=2)
                connection.settimeout(2)
                self.assertTrue(connection.recv(256).startswith(b"SSH-"))
                connections.append(connection)
            process.send_signal(signal.SIGTERM)
            self.assertEqual(process.wait(timeout=5), 0)
        finally:
            for connection in connections:
                connection.close()


if __name__ == "__main__":
    unittest.main()
