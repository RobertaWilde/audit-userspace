/* audisp-filter.c --
 * Copyright 2024 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 *
 * Authors:
 *   Attila Lakatos <alakatos@redhat.com>
 *
 */

#include "config.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <syslog.h>

#ifdef HAVE_LIBCAP_NG
#include <cap-ng.h>
#endif
#include "auparse.h"
#include "common.h"
#include "libaudit.h"
#include "auplugin.h"

enum {
	ALLOWLIST,
	BLOCKLIST
};

struct filter_conf {
	int mode; /* allowlist or blocklist */
	const char* binary; /* external program that will receive filter audit events */
	char** binary_args; /* arguments for external program */
	const char* config_file; /* file containing audit expressions */
	int only_check; /* just verify the syntax of the config_file and exit */
};

/* Global Data */
static volatile sig_atomic_t stop = 0;
static volatile sig_atomic_t hup = 0;
static volatile sig_atomic_t stats_requested = 0;
static int pipefd[2];
static int errors = 0;
static audit_rule_index_t *rule_index;
static unsigned int rule_limit = AUDIT_RULE_INDEX_DEFAULT_MAX_RULES;
pid_t cpid = -1;

static struct filter_conf config = {
	.mode = -1,
	.binary = NULL,
	.binary_args = NULL,
	.config_file = NULL,
	.only_check = 0
};

static void reload_config(void);

/*
 * write_all - write a complete buffer to the filtered child pipe
 * @fd: destination pipe descriptor
 * @buffer: data to write
 * @length: number of bytes
 *
 * Returns: 0 on success, -1 on error.
 */
static int write_all(int fd, const char *buffer, size_t length)
{
	size_t offset = 0;

	while (offset < length) {
		ssize_t written = write(fd, buffer + offset, length - offset);

		if (written < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (written == 0) {
			errno = EIO;
			return -1;
		}
		offset += (size_t)written;
	}
	return 0;
}

/*
 * log_rule_stats - report bounded matcher counters through syslog
 * @reason: text describing why statistics were reported
 *
 * Returns: none.
 */
static void log_rule_stats(const char *reason)
{
	struct audit_rule_index_stats stats;

	if (rule_index == NULL)
		return;
	audit_rule_index_get_stats(rule_index, &stats);
	syslog(LOG_INFO,
	       "audisp-filter: %s events=%" PRIu64 " matched=%" PRIu64
	       " candidates=%" PRIu64 " evaluated=%" PRIu64
	       " max_candidates=%" PRIu64 " rules=%u indexed=%u wildcard=%u"
	       " predicates=%u table_bytes=%zu queue_depth=%u queue_max=%u"
	       " queue_overflow=%d",
	       reason, stats.events, stats.matched_events,
	       stats.candidate_visits, stats.evaluated_rules,
	       stats.max_candidates, stats.rules, stats.indexed_rules,
	       stats.wildcard_rules, stats.index_entries, stats.table_bytes,
	       auplugin_queue_depth(), auplugin_queue_max_depth(),
	       auplugin_queue_overflow());
}

static void handle_event(auparse_state_t* au, auparse_cb_event_t cb_event_type,
			 void* user_data)
{
	int rc, forward_event;
	struct audit_rule_match match;

	if (hup) {
		reload_config();
		hup = 0;
	}
	if (stats_requested) {
		stats_requested = 0;
		log_rule_stats("SIGUSR1 statistics");
	}
	if (rule_index == NULL)
		return;

	rc = audit_rule_index_match(rule_index, au, &match);
	if (rc < 0) {
		syslog(LOG_ERR, "audit_rule_index_match failed: %m");
		return;
	}

	/* Determine whether to forward or drop the event. */
	if (match.matched) {
		forward_event = (config.mode == ALLOWLIST) ? 0 : 1;
	} else {
		forward_event = (config.mode == ALLOWLIST) ? 1 : 0;
	}

	if (forward_event) {
		// Filtering is event based. Keep all records together so
		// multi-record events remain complete after a match.
		const int records = auparse_get_num_records(au);
		for (int i = 0; i < records; i++) {
			auparse_goto_record_num(au, i);
			const char* txt = auparse_get_record_text(au);

			/* The newline marks the end of one audit record. */
			if (write_all(pipefd[1], txt, strlen(txt)) < 0 ||
			    write_all(pipefd[1], "\n", 1) < 0) {
				syslog(LOG_ERR,
				       "Failed to write record to pipe: %m");
				return;
			}
		}
	}
}

static void free_args()
{
	if (config.binary_args) {
		for (int i = 0; config.binary_args[i] != NULL; i++) {
			free(config.binary_args[i]);
		}
		free(config.binary_args);
	}
}

static int parse_args(int argc, const char* argv[])
{
	if (argc == 3 && (strcmp("--check", argv[1]) == 0)) {
		config.config_file = argv[2];
		config.only_check = 1;
		return 0;
	}

	if (argc <= 3) {
		syslog(LOG_ERR, "Not enough command line arguments");
		return 1;
	}

	if (strcasecmp(argv[1], "allowlist") == 0)
		config.mode = ALLOWLIST;
	else if (strcasecmp(argv[1], "blocklist") == 0)
		config.mode = BLOCKLIST;
	else {
		syslog(LOG_ERR,
			"Invalid mode '%s' specified, possible values are: allowlist, "
			"blocklist.",
			argv[1]);
		return 1;
	}

	config.config_file = argv[2];
	config.binary = argv[3];

	argc -= 3;
	argv += 3;

	config.binary_args = malloc(sizeof(char*) * (argc + 1)); /* +1 is for the last NULL */
	if (!config.binary_args)
		return 1;

	for (int i = 0; i < argc; i++) {
		config.binary_args[i] = strdup(argv[i]);
		if (!config.binary_args[i]) {
			while (i > 0) {
				free(config.binary_args[--i]);
			}
			free(config.binary_args);
			return 1;
		}
	}
	config.binary_args[argc] = NULL;

	return 0;
}

static char* get_line(FILE* f, char* buf, unsigned size, int* lineno,
	const char* file)
{
	int too_long = 0;

	while (fgets_unlocked(buf, size, f)) {
		/* remove newline */
		char* ptr = strchr(buf, 0x0a);
		if (ptr) {
			if (!too_long) {
				*ptr = 0;
				return buf;
			}
			// Reset and start with the next line
			too_long = 0;
			*lineno = *lineno + 1;
		} else {
			// If a line is too long skip it.
			// Only output 1 warning
			if (!too_long)
				syslog(LOG_WARNING,
				       "Skipping line %d in %s: too long",
				       *lineno, file);
			too_long = 1;
		}
	}
	return NULL;
}

/*
 * load_rule_index - read and validate the rule file into a new index generation
 *
 * Returns: a built index on success, NULL if the file cannot be used or
 * contains an invalid expression. The caller publishes the returned
 * generation and destroys the previous one.
 */
static audit_rule_index_t *load_rule_index(void)
{
	int fd, lineno = 0;
	struct stat st;
	char buf[1024];
	FILE *f;
	audit_rule_builder_t *builder;
	audit_rule_index_t *index;
	int load_errors = 0;

	errors = 0;
	if (config.config_file == NULL || config.config_file[0] == '\0') {
		syslog(LOG_ERR, "Config file not set, skipping filter rules");
		return NULL;
	}
	if ((fd = open(config.config_file, O_RDONLY)) < 0) {
		if (errno != ENOENT) {
			syslog(LOG_ERR, "Error opening config file (%s)",
			       strerror(errno));
			return NULL;
		}
		syslog(LOG_ERR, "Config file %s doesn't exist, skipping",
		       config.config_file);
		return NULL;
	}
	if (fstat(fd, &st) < 0) {
		syslog(LOG_ERR, "Error fstat'ing config file (%s)",
		       strerror(errno));
		close(fd);
		return NULL;
	}
	if (st.st_uid != 0) {
		syslog(LOG_ERR, "Error - %s isn't owned by root",
		       config.config_file);
		close(fd);
		return NULL;
	}
	if ((st.st_mode & S_IWOTH) == S_IWOTH) {
		syslog(LOG_ERR, "Error - %s is world writable",
		       config.config_file);
		close(fd);
		return NULL;
	}
	if (!S_ISREG(st.st_mode)) {
		syslog(LOG_ERR, "Error - %s is not a regular file",
		       config.config_file);
		close(fd);
		return NULL;
	}
	f = fdopen(fd, "rm");
	if (f == NULL) {
		syslog(LOG_ERR, "Error - fdopen failed (%s)",
		       strerror(errno));
		close(fd);
		return NULL;
	}

	builder = audit_rule_builder_new(rule_limit);
	if (builder == NULL) {
		syslog(LOG_ERR, "Failed to allocate rule builder: %m");
		fclose(f);
		return NULL;
	}
	while (get_line(f, buf, sizeof(buf), &lineno, config.config_file)) {
		char *line = buf;
		char *error = NULL;

		lineno++;
		while (*line == ' ' || *line == '\t')
			line++;
		if (*line == '\0' || *line == '#')
			continue;
		if (audit_rule_builder_add(builder, line, &error) < 0) {
			load_errors++;
			errors++;
			syslog(LOG_ERR, "Invalid expression at line %d: %s (%s)",
			       lineno, line, error ? error : "unknown error");
			free(error);
		}
	}
	fclose(f);
	if (load_errors != 0) {
		audit_rule_builder_free(builder);
		return NULL;
	}
	index = audit_rule_builder_finish(builder);
	if (index == NULL)
		syslog(LOG_ERR, "Failed to build rule index: %m");
	return index;
}

/*
 * SIGCHLD handler: reap exiting processes
 */
static void child_handler(int sig)
{
	while (waitpid(-1, NULL, WNOHANG) > 0)
		; /* empty */
	stop = 1;
	auplugin_stop();
}

/*
 * SIGTERM handler
 *
 * Only honor the signal if it comes from the parent process so that other
 * tasks (cough, systemctl, cough) can't make the plugin exit without
 * the dispatcher in agreement. Otherwise it will restart the plugin.
 */
static void term_handler(int sig, siginfo_t *info, void *ucontext)
{
	if (info && info->si_pid != getppid())
		return;
	// Non-positive PIDs give kill() process-group or broadcast semantics.
	if (cpid > 0)
		kill(cpid, sig);
	stop = 1;
	auplugin_stop();
}

/*
 * SIGHUP handler: re-read config
 */
static void hup_handler(int sig)
{
	if (cpid > 0)
		kill(cpid, sig);
	hup = 1;
}

/*
 * SIGUSR1 handler: request one statistics report from the event worker
 */
static void usr1_handler(int sig)
{
	(void)sig;
	stats_requested = 1;
}

static void reload_config(void)
{
	hup = 0;
	audit_rule_index_t *new_index;
	audit_rule_index_t *old_index;

	new_index = load_rule_index();
	if (new_index == NULL) {
		syslog(LOG_INFO,
		       "The rules were not reloaded because the new ruleset is invalid");
		return;
	}

	/*
	 * handle_event() is the only reader and runs on the auplugin worker
	 * thread. Reload also runs there, so publishing the new generation and
	 * freeing the old one cannot race with matching.
	 */
	old_index = rule_index;
	rule_index = new_index;
	audit_rule_index_destroy(old_index);
	syslog(LOG_INFO, "Successfully reloaded rules");
}

int main(int argc, const char* argv[])
{
	struct sigaction sa;

	/* validate args */
	if (parse_args(argc, argv))
		return 1;

	if (config.config_file != NULL) {
		const char *limit_env = getenv("AUDISP_FILTER_MAX_RULES");

		if (limit_env != NULL && *limit_env != '\0') {
			char *end;
			unsigned long requested = strtoul(limit_env, &end, 10);

			if (end != NULL && *end == '\0' && requested > 0 &&
			    requested <= AUDIT_RULE_INDEX_HARD_MAX_RULES)
				rule_limit = (unsigned int)requested;
			else
				syslog(LOG_WARNING,
				       "Ignoring invalid AUDISP_FILTER_MAX_RULES=%s",
				       limit_env);
		}
	}

	/* Build the initial immutable rule generation. */
	rule_index = load_rule_index();
	if (rule_index == NULL) {
		free_args();
		return 1;
	}

	/* validate the ruleset and exit */
	if (config.only_check) {
		audit_rule_index_destroy(rule_index);
		free_args();
		return 0;
	}

	/* Register sighandlers */
	sa.sa_flags = 0;
	sigemptyset(&sa.sa_mask);
	/* Set handler for the ones we care about */
	sa.sa_handler = hup_handler;
	sigaction(SIGHUP, &sa, NULL);
	sa.sa_handler = usr1_handler;
	sigaction(SIGUSR1, &sa, NULL);
	sa.sa_handler = child_handler;
	sigaction(SIGCHLD, &sa, NULL);
	sa.sa_sigaction = term_handler;
	sa.sa_flags = SA_SIGINFO;
	sigaction(SIGTERM, &sa, NULL);
	signal(SIGPIPE, SIG_IGN);

#ifdef HAVE_LIBCAP_NG
	// Drop capabilities
	capng_clear(CAPNG_SELECT_BOTH);
	if (capng_apply(CAPNG_SELECT_BOTH))
		syslog(LOG_WARNING,
			"audisp-filter: unable to drop capabilities, continuing with "
			"elevated privileges");
#endif

	if (pipe(pipefd) == -1) {
		syslog(LOG_ERR, "audisp-filter: unable to open a pipe (%s)",
			strerror(errno));
		return -1;
	}

	cpid = fork();
	if (cpid == -1) {
		syslog(LOG_ERR, "audisp-filter: unable to create fork (%s)", strerror(errno));
		return -1;
	}

	if (cpid == 0) {
		/* Child reads filtered input*/

		close(pipefd[1]);
		dup2(pipefd[0], STDIN_FILENO);
		close(pipefd[0]);

		if (config.binary == NULL || config.binary[0] == '\0' ||
		    config.binary_args == NULL ||
		    config.binary_args[0] == NULL) {
			syslog(LOG_ERR,
			       "audisp-filter: missing child command");
			_exit(EXIT_FAILURE); // Avoid running the atexit handlers.
		}

		execve(config.binary, config.binary_args, NULL);
		syslog(LOG_ERR, "audisp-filter: execve failed (%s)",
		       strerror(errno));
		_exit(EXIT_FAILURE); // Avoid running the atexit handlers.
	} else {
		/* Parent reads input and forwards data after filters have been applied
		 */
		close(pipefd[0]);

		if (auplugin_init(0, 128, AUPLUGIN_Q_IN_MEMORY, NULL)) {
			syslog(LOG_ERR,
			       "audisp-filter: failed to init auplugin");
			kill(cpid, SIGTERM);
			return -1;
		}
		if (auplugin_event_feed(handle_event, 1, NULL) != 0)
			syslog(LOG_ERR, "audisp-filter: event feed failed");
		log_rule_stats("shutdown");
	}

	audit_rule_index_destroy(rule_index);
	rule_index = NULL;
	free_args();
	return 0;
}
