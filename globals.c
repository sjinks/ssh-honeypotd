#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/socket.h>
#include <libssh/callbacks.h>
#include "globals.h"
#include "log.h"

void init_globals(struct globals_t* g)
{
	memset(g, 0, sizeof(struct globals_t));

	pthread_mutex_init(&g->mutex, NULL);
	ssh_threads_set_callbacks(ssh_threads_get_pthread());
	if (ssh_init() == -1) {
		fprintf(stderr, "ssh_init() failed\n");
		exit(EXIT_FAILURE);
	}

	g->sshbind = ssh_bind_new();
#ifndef MINIMALISTIC_BUILD
	g->pid_fd  = -1;
#endif
}

void reap_threads(struct globals_t* g, int wait)
{
	pthread_mutex_lock(&g->mutex);
	if (wait) {
		for (struct connection_info_t* conn = g->head; conn; conn = conn->next) {
			if (conn->socket >= 0) {
				shutdown(conn->socket, SHUT_RDWR);
			}
		}
	}

	struct connection_info_t* conn = g->head;
	while (conn) {
		struct connection_info_t* next = conn->next;
		if (wait || conn->finished) {
			if (conn->prev) {
				conn->prev->next = conn->next;
			}
			else {
				g->head = conn->next;
			}
			if (conn->next) {
				conn->next->prev = conn->prev;
			}
			else {
				g->tail = conn->prev;
			}
			pthread_mutex_unlock(&g->mutex);
			pthread_join(conn->thread, NULL);
			free(conn);
			pthread_mutex_lock(&g->mutex);
		}
		conn = next;
	}
	pthread_mutex_unlock(&g->mutex);
}

void free_globals(struct globals_t* g)
{
	reap_threads(g, 1);

#ifndef MINIMALISTIC_BUILD
	if (g->pid_fd >= 0) {
		if (-1 == unlink(g->pid_file)) {
			my_log(LOG_DAEMON | LOG_WARNING, "WARNING: Failed to delete the PID file %s: %s", g->pid_file, strerror(errno));
		}

		if (-1 == close(g->pid_fd)) {
			my_log(LOG_DAEMON | LOG_WARNING, "WARNING: Failed to delete the PID file %s: %s", g->pid_file, strerror(errno));
		}
	}

	free(g->pid_file);
	free(g->daemon_name);

	if (!g->no_syslog) {
		closelog();
	}
#endif

	free(g->rsa_key);
	free(g->dsa_key);
	free(g->ecdsa_key);
	free(g->ed25519_key);
	free(g->bind_address);
	free(g->bind_port);

	pthread_mutex_destroy(&g->mutex);

	ssh_bind_free(g->sshbind);
	ssh_finalize();
}
