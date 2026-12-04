#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <errno.h>
#include <libssh/server.h>
#include <unistd.h>
#include <poll.h>
#include <signal.h>
#include "globals.h"
#include "log.h"
#include "daemon.h"
#include "cmdline.h"
#include "worker.h"
#include "pidfile.h"

#define MAX_THREADS      100
#define SESSION_TIMEOUT  120

struct globals_t globals;

#ifndef MINIMALISTIC_BUILD
static void report_privs_error(int res)
{
	switch (res) {
		case DP_NO_UNPRIV_ACCOUNT:
			fprintf(stderr, "ERROR: Failed to find an unprivileged account\n");
			break;

		case DP_GENERAL_FAILURE:
		default:
			fprintf(stderr, "ERROR: Failed to drop privileges\n");
			break;
	}
}

static void check_pid_file(struct globals_t* g)
{
	if (g->pid_file) {
		/* Resolve the eventual runtime uid before creating a root-owned PID file. */
		int res = prepare_privs(g);
		if (res != 0) {
			report_privs_error(res);
			exit(EXIT_FAILURE);
		}

		uid_t pid_owner = geteuid();
		if (pid_owner == 0 && g->uid_set) {
			/*
			 * Prefer the runtime uid as PID-file owner for post-drop updates;
			 * PID-file removal still depends on parent directory permissions.
			 */
			pid_owner = g->uid;
		}

		g->pid_fd = create_pid_file(g->pid_file, pid_owner);
		if (g->pid_fd == -1) {
			fprintf(stderr, "Error creating PID file %s: %s\n", g->pid_file, strerror(errno));
			exit(EXIT_FAILURE);
		}

		if (g->pid_fd == -2) {
			fprintf(stderr, "ssh-honeypotd is already running\n");
			exit(EXIT_SUCCESS);
		}
	}
}

static void daemonize(struct globals_t* g)
{
	int res;

	set_signals();
	res = drop_privs(g);
	if (res != 0) {
		report_privs_error(res);
		exit(EXIT_FAILURE);
	}

	if (!g->foreground) {
		if (daemon(0, 0)) {
			perror("daemon");
			exit(EXIT_FAILURE);
		}
	}
}
#endif

static void set_options(struct globals_t* g)
{
	ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_BINDADDR, g->bind_address);
	ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_BINDPORT_STR, g->bind_port);

	if (g->dsa_key) {
		ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_HOSTKEY, g->dsa_key);
	}

	if (g->rsa_key) {
		ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_HOSTKEY, g->rsa_key);
	}

	if (g->ecdsa_key) {
		ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_HOSTKEY, g->ecdsa_key);
	}

	if (g->ed25519_key) {
		ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_HOSTKEY, g->ed25519_key);
	}

	ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_BANNER, "OpenSSH");

#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 7, 90)
	if (!g->rsa_key && !g->dsa_key && !g->ecdsa_key && !g->ed25519_key) {
		ssh_key key;
		int res;

#if LIBSSH_VERSION_INT >= SSH_VERSION_INT(0, 12, 0)
		res = ssh_pki_generate_key(SSH_KEYTYPE_RSA, NULL, &key);
#else
		res = ssh_pki_generate(SSH_KEYTYPE_RSA, 0, &key);
#endif

		if (res == SSH_OK) {
			ssh_bind_options_set(g->sshbind, SSH_BIND_OPTIONS_IMPORT_KEY, key);
		}
		else {
			fprintf(stderr, "FATAL: failed to generate a new server key, and no -k option was specified\n");
			exit(EXIT_FAILURE);
		}
	}
#endif
}

static void spawn_thread(struct globals_t* g, pthread_attr_t* attr, ssh_session session)
{
	size_t num_threads;
	struct connection_info_t* conn = calloc(1, sizeof(struct connection_info_t));
	if (!conn) {
		my_log(LOG_ALERT, "malloc() failed, out of memory");
		ssh_disconnect(session);
		ssh_free(session);
		return;
	}

	conn->next        = NULL;
	conn->event       = NULL;
	conn->session     = session;
	conn->socket      = dup(ssh_get_fd(session));
	if (conn->socket < 0) {
		my_log(LOG_ALERT, "Failed to duplicate connection socket: %s", strerror(errno));
		ssh_disconnect(session);
		ssh_free(session);
		free(conn);
		return;
	}

	conn->port        = -1;
	conn->ipstr[0]    = '?';
	conn->ipstr[1]    = 0;

	conn->my_port     = -1;
	conn->my_ipstr[0] = '?';
	conn->my_ipstr[1] = 0;

	pthread_mutex_lock(&g->mutex);
	{
		if (!g->head) {
			g->head = conn;
		}

		if (g->tail) {
			g->tail->next = conn;
		}

		conn->prev  = g->tail;
		g->tail     = conn;
		num_threads = g->n_threads;
		++g->n_threads;
	}
	pthread_mutex_unlock(&g->mutex);

	if (num_threads >= MAX_THREADS) {
		my_log(LOG_ERR, "Too many connections");
		finalize_connection(conn);
	}
	else {
		sigset_t signals;
		sigset_t previous;
		sigemptyset(&signals);
		sigaddset(&signals, SIGTERM);
		sigaddset(&signals, SIGQUIT);
		sigaddset(&signals, SIGINT);
		int result = pthread_sigmask(SIG_BLOCK, &signals, &previous);
		if (result != 0) {
			my_log(LOG_CRIT, "Failed to block termination signals: %s", strerror(result));
			finalize_connection(conn);
			return;
		}

		conn->started = 1;
		result = pthread_create(&conn->thread, attr, worker, conn);
		int mask_result = pthread_sigmask(SIG_SETMASK, &previous, NULL);
		if (result != 0) {
			conn->started = 0;
			my_log(LOG_CRIT, "pthread_create() failed: %s", strerror(result));
			finalize_connection(conn);
		}
		if (mask_result != 0) {
			my_log(LOG_CRIT, "Failed to restore signal mask: %s", strerror(mask_result));
			reap_threads(g, 1);
			exit(EXIT_FAILURE);
		}
	}
}

static void main_loop(struct globals_t* g)
{
	pthread_attr_t attr;
	pthread_attr_init(&attr);
	pthread_attr_setstacksize(&attr, 65536);

	struct pollfd listener = { .fd = ssh_bind_get_fd(g->sshbind), .events = POLLIN };
	ssh_bind_set_blocking(g->sshbind, 0);

	while (!g->terminate) {
		reap_threads(g, 0);
		int ready = poll(&listener, 1, 100);
		if (ready < 0 && errno != EINTR) {
			my_log(LOG_ERR, "Error polling listener: %s", strerror(errno));
			break;
		}
		if (ready <= 0 || g->terminate) {
			continue;
		}

		const long int timeout = SESSION_TIMEOUT;
		ssh_session session    = ssh_new();
		if (!session) {
			my_log(LOG_ALERT, "Failed to allocate an SSH session");
			break;
		}

		ssh_options_set(session, SSH_OPTIONS_TIMEOUT, &timeout);
		int r = ssh_bind_accept(g->sshbind, session);
		if (r != SSH_OK) {
			ssh_free(session);
			if (r == SSH_AGAIN) {
				continue;
			}
			if (g->terminate) {
				break;
			}

			my_log(LOG_WARNING, "Error accepting the connection: %s\n", ssh_get_error(g->sshbind));
			continue;
		}

		spawn_thread(g, &attr, session);
	}

	pthread_attr_destroy(&attr);
	my_log(LOG_DAEMON | LOG_INFO, "Shutting down...");
	reap_threads(g, 1);
}

static void goodbye(void)
{
	free_globals(&globals);
}

int main(int argc, char** argv)
{
	init_globals(&globals);
	atexit(goodbye);
	parse_options(argc, argv, &globals);
#ifndef MINIMALISTIC_BUILD
	check_pid_file(&globals);
#endif
	set_options(&globals);

	if (ssh_bind_listen(globals.sshbind) < 0) {
		fprintf(stderr, "Error listening to socket: %s\n", ssh_get_error(globals.sshbind));
		return EXIT_FAILURE;
	}

#ifndef MINIMALISTIC_BUILD
	if (!globals.no_syslog) {
		openlog(globals.daemon_name, LOG_PID | LOG_CONS | (globals.foreground ? LOG_PERROR : 0), LOG_AUTH);
	}

	daemonize(&globals);
	if (globals.pid_file && write_pid(globals.pid_fd)) {
		my_log(LOG_CRIT, "Failed to write to the PID file: %s", strerror(errno));
		return EXIT_FAILURE;
	}
#else
	set_signals();
#endif

	main_loop(&globals);
	return 0;
}
