/*
 * auditchain-cli.c - command line interface for the audit hash chain.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include "auditchain.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

struct string_list {
	char **items;
	size_t count;
	size_t capacity;
};

struct generated_event {
	uint8_t *payload;
	size_t payload_length;
	char *event_id;
	uint64_t time_seconds;
	uint32_t time_milliseconds;
};

static volatile sig_atomic_t watch_stop;

static void string_list_init(struct string_list *list)
{
	memset(list, 0, sizeof(*list));
}

static int string_list_add(struct string_list *list, const char *value)
{
	char *copy;

	if (list->count == list->capacity) {
		size_t new_capacity = list->capacity == 0 ? 8 :
			list->capacity * 2;
		char **grown = realloc(list->items,
			new_capacity * sizeof(*grown));

		if (grown == NULL)
			return AC_ERR_NOMEM;
		list->items = grown;
		list->capacity = new_capacity;
	}
	copy = strdup(value);
	if (copy == NULL)
		return AC_ERR_NOMEM;
	list->items[list->count++] = copy;
	return AC_OK;
}

static void string_list_free(struct string_list *list)
{
	size_t i;

	for (i = 0; i < list->count; i++)
		free(list->items[i]);
	free(list->items);
	memset(list, 0, sizeof(*list));
}

static int lock_chain_shared(const char *path)
{
	char *lock_path;
	int lock_fd;

	lock_path = malloc(strlen(path) + strlen(".lock") + 1);
	if (lock_path == NULL)
		return -1;
	snprintf(lock_path, strlen(path) + strlen(".lock") + 1,
		"%s.lock", path);
	lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	free(lock_path);
	if (lock_fd < 0)
		return -1;
	if (flock(lock_fd, LOCK_SH) != 0) {
		close(lock_fd);
		return -1;
	}
	return lock_fd;
}

static void unlock_chain(int lock_fd)
{
	if (lock_fd >= 0) {
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
	}
}

static double monotonic_seconds(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static void wall_clock(uint64_t *seconds, uint32_t *milliseconds)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	*seconds = (uint64_t)ts.tv_sec;
	*milliseconds = (uint32_t)(ts.tv_nsec / 1000000L);
}

static int cli_exit_code(int status)
{
	switch (status) {
	case AC_OK:
		return 0;
	case AC_ERR_USAGE:
		return 2;
	case AC_ERR_HASH:
	case AC_ERR_FORMAT:
	case AC_ERR_SEQUENCE:
		return 3;
	case AC_ERR_COVERAGE:
		return 4;
	default:
		return 1;
	}
}

static void print_json_string(FILE *out, const char *value)
{
	const unsigned char *p = (const unsigned char *)(value != NULL ?
		value : "");

	fputc('"', out);
	while (*p != '\0') {
		unsigned char c = *p++;

		switch (c) {
		case '"':
			fputs("\\\"", out);
			break;
		case '\\':
			fputs("\\\\", out);
			break;
		case '\b':
			fputs("\\b", out);
			break;
		case '\f':
			fputs("\\f", out);
			break;
		case '\n':
			fputs("\\n", out);
			break;
		case '\r':
			fputs("\\r", out);
			break;
		case '\t':
			fputs("\\t", out);
			break;
		default:
			if (c < 0x20)
				fprintf(out, "\\u%04x", c);
			else
				fputc(c, out);
			break;
		}
	}
	fputc('"', out);
}

static void print_report_text(const char *label,
	const struct ac_chain_report *report)
{
	char head[AC_SHA256_HEX_SIZE];

	ac_sha256_hex(report->head_hash, head);
	printf("%s count=%llu first_seq=%llu last_seq=%llu "
		"flags=0x%x head_sha256=%s\n", label,
		(unsigned long long)report->record_count,
		(unsigned long long)report->first_sequence,
		(unsigned long long)report->last_sequence,
		report->flags, head);
}

static void generated_event_clear(struct generated_event *event)
{
	free(event->payload);
	free(event->event_id);
	memset(event, 0, sizeof(*event));
}

static int make_synthetic_event(struct generated_event *event,
	uint64_t index, const char *node_id, size_t payload_size,
	long time_offset_seconds)
{
	char prefix[512];
	char event_id[128];
	int prefix_length;
	uint64_t seconds;
	uint32_t milliseconds;
	size_t i;

	memset(event, 0, sizeof(*event));
	wall_clock(&seconds, &milliseconds);
	if (time_offset_seconds < 0) {
		long shifted = (long)seconds + time_offset_seconds;

		seconds = shifted > 0 ? (uint64_t)shifted : 0;
	} else {
		seconds += (uint64_t)time_offset_seconds;
	}
	milliseconds = (uint32_t)(index % 1000U);
	prefix_length = snprintf(prefix, sizeof(prefix),
		"type=SYSCALL msg=audit(%llu.%03u:%llu) "
		"node=%s synthetic=1 index=%llu ",
		(unsigned long long)seconds, milliseconds,
		(unsigned long long)(100000000ULL + index +
			(uint64_t)getpid() * 100000ULL),
		node_id != NULL ? node_id : "node",
		(unsigned long long)index);
	if (prefix_length < 0 || (size_t)prefix_length >= payload_size)
		payload_size = (size_t)prefix_length + 64;
	event->payload = malloc(payload_size);
	if (event->payload == NULL)
		return AC_ERR_NOMEM;
	memcpy(event->payload, prefix, (size_t)prefix_length);
	for (i = (size_t)prefix_length; i < payload_size; i++)
		event->payload[i] = (uint8_t)('a' + (index + i) % 26U);
	event->payload_length = payload_size;
	snprintf(event_id, sizeof(event_id), "%llu.%03u:%llu",
		(unsigned long long)seconds, milliseconds,
		(unsigned long long)(100000000ULL + index +
			(uint64_t)getpid() * 100000ULL));
	event->event_id = strdup(event_id);
	if (event->event_id == NULL) {
		free(event->payload);
		memset(event, 0, sizeof(*event));
		return AC_ERR_NOMEM;
	}
	event->time_seconds = seconds;
	event->time_milliseconds = milliseconds;
	return AC_OK;
}

static int collect_line_events(const char *input_path,
	struct generated_event **events_out, size_t *count_out)
{
	FILE *file;
	char *line = NULL;
	size_t line_capacity = 0;
	ssize_t line_length;
	struct generated_event *events = NULL;
	size_t count = 0;
	size_t capacity = 0;
	int rc = AC_OK;

	*events_out = NULL;
	*count_out = 0;
	if (strcmp(input_path, "-") == 0)
		file = stdin;
	else
		file = fopen(input_path, "r");
	if (file == NULL)
		return AC_ERR_IO;

	while ((line_length = getline(&line, &line_capacity, file)) >= 0) {
		struct generated_event *event;
		uint64_t seconds;
		uint32_t milliseconds;
		char event_id[256];

		while (line_length > 0 &&
		       (line[line_length - 1] == '\n' ||
			line[line_length - 1] == '\r')) {
			line[--line_length] = '\0';
		}
		if (line_length == 0)
			continue;
		if (count == capacity) {
			size_t new_capacity = capacity == 0 ? 64 :
				capacity * 2;
			struct generated_event *grown = realloc(events,
				new_capacity * sizeof(*events));

			if (grown == NULL) {
				rc = AC_ERR_NOMEM;
				break;
			}
			events = grown;
			capacity = new_capacity;
		}
		event = &events[count++];
		memset(event, 0, sizeof(*event));
		event->payload_length = (size_t)line_length;
		event->payload = malloc((size_t)line_length + 1);
		if (event->payload == NULL) {
			rc = AC_ERR_NOMEM;
			break;
		}
		memcpy(event->payload, line, (size_t)line_length);
		event->payload[line_length] = '\0';
		if (ac_parse_audit_timestamp(line, (size_t)line_length,
		    &seconds, &milliseconds, event_id,
		    sizeof(event_id)) == AC_OK) {
			event->time_seconds = seconds;
			event->time_milliseconds = milliseconds;
			event->event_id = strdup(event_id);
		} else {
			wall_clock(&event->time_seconds,
				&event->time_milliseconds);
			snprintf(event_id, sizeof(event_id), "line-%zu",
				count);
			event->event_id = strdup(event_id);
		}
		if (event->event_id == NULL) {
			generated_event_clear(event);
			rc = AC_ERR_NOMEM;
			break;
		}
	}
	if (ferror(file))
		rc = AC_ERR_IO;
	if (file != stdin)
		fclose(file);
	free(line);
	if (rc != AC_OK) {
		size_t i;

		for (i = 0; i < count; i++)
			generated_event_clear(&events[i]);
		free(events);
		return rc;
	}
	*events_out = events;
	*count_out = count;
	return AC_OK;
}

static void usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain <command> [options]\n"
		"\n"
		"Commands:\n"
		"  append      Append audit records or synthetic events to a node chain\n"
		"  catchup     Append a recovered offline spool with backfill marking\n"
		"  verify      Verify a chain, optionally against its source chains\n"
		"  merge       Merge node chains into one deterministic hash chain\n"
		"  bench       Generate chains and measure merge throughput\n"
		"  soak        Repeatedly append, merge, and verify for stability\n"
		"  watch       Continuously merge *.chain files from a directory\n"
		"  version     Print the auditchain version\n"
		"\n"
		"Run 'auditchain <command> --help' for command-specific options.\n");
}

static void append_usage(FILE *out, int catchup)
{
	fprintf(out,
		"Usage: auditchain %s --chain FILE --node NODE "
		"(--input FILE | --count N) [options]\n",
		catchup ? "catchup" : "append");
	fprintf(out,
		"Options:\n"
		"  -c, --chain FILE           Node chain file to append\n"
		"  -n, --node NAME            Stable node identifier (default: hostname)\n"
		"  -i, --input FILE           One audit record per line; '-' reads stdin\n"
		"      --spool FILE           Alias for --input in catchup\n"
		"  -N, --count N              Generate N synthetic records\n"
		"  -p, --payload-size BYTES  Synthetic payload size (default: 256)\n"
		"      --time-offset-seconds N Add N seconds to synthetic timestamps\n"
		"  -b, --backfill             Mark records as offline recovery\n"
		"  -j, --json                 Print a JSON summary\n"
		"  -h, --help                 Show this help\n");
}

static int cmd_append(int argc, char **argv, int catchup)
{
	static const struct option options[] = {
		{ "chain", required_argument, NULL, 'c' },
		{ "node", required_argument, NULL, 'n' },
		{ "input", required_argument, NULL, 'i' },
		{ "spool", required_argument, NULL, 's' },
		{ "count", required_argument, NULL, 'N' },
		{ "payload-size", required_argument, NULL, 'p' },
		{ "time-offset-seconds", required_argument, NULL, 't' },
		{ "backfill", no_argument, NULL, 'b' },
		{ "json", no_argument, NULL, 'j' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	char *chain_path = NULL;
	char *node_name = NULL;
	char *input_path = NULL;
	char hostname[256];
	long count = 0;
	long payload_size = 256;
	long time_offset = 0;
	int json_output = 0;
	int backfill = catchup;
	int option;
	struct generated_event *events = NULL;
	size_t event_count = 0;
	struct ac_event_input *inputs = NULL;
	struct ac_chain_report report;
	int rc;
	size_t i;

	while ((option = getopt_long(argc, argv, "c:n:i:s:N:p:t:bjh",
	    options, NULL)) != -1) {
		switch (option) {
		case 'c':
			chain_path = optarg;
			break;
		case 'n':
			node_name = optarg;
			break;
		case 'i':
		case 's':
			input_path = optarg;
			break;
		case 'N':
			count = strtol(optarg, NULL, 10);
			break;
		case 'p':
			payload_size = strtol(optarg, NULL, 10);
			break;
		case 't':
			time_offset = strtol(optarg, NULL, 10);
			break;
		case 'b':
			backfill = 1;
			break;
		case 'j':
			json_output = 1;
			break;
		case 'h':
			append_usage(stdout, catchup);
			return 0;
		default:
			append_usage(stderr, catchup);
			return 2;
		}
	}
	if (chain_path == NULL) {
		fprintf(stderr, "auditchain: --chain is required\n");
		append_usage(stderr, catchup);
		return 2;
	}
	if (node_name == NULL) {
		if (gethostname(hostname, sizeof(hostname) - 1) != 0)
			strcpy(hostname, "unknown-node");
		hostname[sizeof(hostname) - 1] = '\0';
		node_name = hostname;
	}
	if ((input_path == NULL && count <= 0) ||
	    (input_path != NULL && count > 0)) {
		fprintf(stderr,
			"auditchain: specify exactly one of --input or --count\n");
		return 2;
	}
	if (count > 100000000L || payload_size < 64 ||
	    payload_size > 16777216L) {
		fprintf(stderr, "auditchain: invalid count or payload size\n");
		return 2;
	}

	if (input_path != NULL) {
		rc = collect_line_events(input_path, &events, &event_count);
		if (rc != AC_OK) {
			fprintf(stderr, "auditchain: cannot read %s: %s\n",
				input_path, ac_strerror(rc));
			return cli_exit_code(rc);
		}
	} else {
		event_count = (size_t)count;
		events = calloc(event_count, sizeof(*events));
		if (events == NULL)
			return cli_exit_code(AC_ERR_NOMEM);
		for (i = 0; i < event_count; i++) {
			rc = make_synthetic_event(&events[i], (uint64_t)i,
				node_name, (size_t)payload_size,
				time_offset);
			if (rc != AC_OK) {
				size_t j;

				for (j = 0; j < i; j++)
					generated_event_clear(&events[j]);
				free(events);
				return cli_exit_code(rc);
			}
		}
	}

	inputs = calloc(event_count, sizeof(*inputs));
	if (inputs == NULL) {
		rc = AC_ERR_NOMEM;
		goto cleanup_events;
	}
	for (i = 0; i < event_count; i++) {
		inputs[i].payload = events[i].payload;
		inputs[i].payload_length = events[i].payload_length;
		inputs[i].time_seconds = events[i].time_seconds;
		inputs[i].time_milliseconds = events[i].time_milliseconds;
		inputs[i].event_id = events[i].event_id;
	}
	rc = ac_chain_append_events(chain_path, node_name, inputs,
		event_count, backfill ? AC_RECORD_BACKFILL : 0, &report);
	free(inputs);
	if (rc != AC_OK) {
		fprintf(stderr, "auditchain: append failed for %s: %s\n",
			chain_path, ac_strerror(rc));
		goto cleanup_events;
	}
	if (json_output) {
		char head[AC_SHA256_HEX_SIZE];

		ac_sha256_hex(report.head_hash, head);
		printf("{\"command\":\"%s\",\"chain\":", catchup ?
			"catchup" : "append");
		print_json_string(stdout, chain_path);
		printf(",\"node\":");
		print_json_string(stdout, node_name);
		printf(",\"appended\":%llu,\"records\":%llu,"
			"\"last_sequence\":%llu,\"backfill\":%s,"
			"\"head_sha256\":\"%s\"}\n",
			(unsigned long long)event_count,
			(unsigned long long)report.record_count,
			(unsigned long long)report.last_sequence,
			backfill ? "true" : "false", head);
	} else {
		printf("%s ok chain=%s node=%s appended=%zu ",
			catchup ? "catchup" : "append", chain_path,
			node_name, event_count);
		print_report_text("report", &report);
	}

cleanup_events:
	for (i = 0; i < event_count; i++)
		generated_event_clear(&events[i]);
	free(events);
	return cli_exit_code(rc);
}

static void verify_usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain verify CHAIN [--source FILE]... [--json]\n"
		"       auditchain verify --chain FILE [--source FILE]...\n");
	fprintf(out,
		"Options:\n"
		"  -c, --chain FILE   Chain to verify\n"
		"  -s, --source FILE  Source node chain for coverage reconciliation\n"
		"  -j, --json         Print a JSON summary\n"
		"  -h, --help         Show this help\n");
}

static int cmd_verify(int argc, char **argv)
{
	static const struct option options[] = {
		{ "chain", required_argument, NULL, 'c' },
		{ "source", required_argument, NULL, 's' },
		{ "json", no_argument, NULL, 'j' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct string_list sources;
	char *chain_path = NULL;
	int json_output = 0;
	int option;
	int rc;

	string_list_init(&sources);
	while ((option = getopt_long(argc, argv, "c:s:jh", options,
	    NULL)) != -1) {
		switch (option) {
		case 'c':
			chain_path = optarg;
			break;
		case 's':
			rc = string_list_add(&sources, optarg);
			if (rc != AC_OK) {
				string_list_free(&sources);
				return cli_exit_code(rc);
			}
			break;
		case 'j':
			json_output = 1;
			break;
		case 'h':
			verify_usage(stdout);
			string_list_free(&sources);
			return 0;
		default:
			verify_usage(stderr);
			string_list_free(&sources);
			return 2;
		}
	}
	if (chain_path == NULL && optind < argc)
		chain_path = argv[optind];
	if (chain_path == NULL) {
		fprintf(stderr, "auditchain: chain path is required\n");
		verify_usage(stderr);
		string_list_free(&sources);
		return 2;
	}
	int chain_lock = lock_chain_shared(chain_path);
	if (chain_lock < 0) {
		fprintf(stderr, "auditchain: cannot lock %s: %s\n",
			chain_path, strerror(errno));
		string_list_free(&sources);
		return cli_exit_code(AC_ERR_LOCK);
	}

	if (sources.count == 0) {
		struct ac_chain_report report;
		char head[AC_SHA256_HEX_SIZE];

		rc = ac_chain_verify_path(chain_path, &report);
		if (rc != AC_OK) {
			fprintf(stderr, "auditchain: verify failed for %s: %s\n",
				chain_path, ac_strerror(rc));
			unlock_chain(chain_lock);
			string_list_free(&sources);
			return cli_exit_code(rc);
		}
		if (json_output) {
			ac_sha256_hex(report.head_hash, head);
			printf("{\"command\":\"verify\",\"chain\":");
			print_json_string(stdout, chain_path);
			printf(",\"ok\":true,\"records\":%llu,"
				"\"first_sequence\":%llu,\"last_sequence\":%llu,"
				"\"head_sha256\":\"%s\"}\n",
				(unsigned long long)report.record_count,
				(unsigned long long)report.first_sequence,
				(unsigned long long)report.last_sequence, head);
		} else {
			printf("verify ok chain=%s ", chain_path);
			print_report_text("report", &report);
		}
	} else {
		struct ac_coverage_report coverage;
		char head[AC_SHA256_HEX_SIZE];

		rc = ac_verify_coverage(chain_path,
			(const char *const *)sources.items, sources.count,
			&coverage);
		if (rc != AC_OK) {
			fprintf(stderr,
				"auditchain: coverage verification failed for %s: %s\n",
				chain_path, ac_strerror(rc));
			unlock_chain(chain_lock);
			string_list_free(&sources);
			return cli_exit_code(rc);
		}
		ac_sha256_hex(coverage.chain.head_hash, head);
		if (json_output) {
			printf("{\"command\":\"verify\",\"chain\":");
			print_json_string(stdout, chain_path);
			printf(",\"ok\":true,\"records\":%llu,"
				"\"sources\":%zu,\"source_records\":%llu,"
				"\"matched_records\":%llu,\"head_sha256\":\"%s\"}\n",
				(unsigned long long)coverage.chain.record_count,
				coverage.source_count,
				(unsigned long long)coverage.source_records,
				(unsigned long long)coverage.matched_records,
				head);
		} else {
			printf("verify ok chain=%s records=%llu sources=%zu "
				"source_records=%llu matched=%llu head=%s\n",
				chain_path,
				(unsigned long long)coverage.chain.record_count,
				coverage.source_count,
				(unsigned long long)coverage.source_records,
				(unsigned long long)coverage.matched_records,
				head);
		}
	}
	string_list_free(&sources);
	unlock_chain(chain_lock);
	return 0;
}

static void merge_usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain merge --input FILE [--input FILE]... "
		"--output FILE [--json]\n");
	fprintf(out,
		"Merge source chains in deterministic timestamp/node/sequence "
		"order and write one authenticated chain.\n");
}

static int cmd_merge(int argc, char **argv)
{
	static const struct option options[] = {
		{ "input", required_argument, NULL, 'i' },
		{ "source", required_argument, NULL, 's' },
		{ "output", required_argument, NULL, 'o' },
		{ "json", no_argument, NULL, 'j' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	struct string_list inputs;
	char *output_path = NULL;
	int json_output = 0;
	int option;
	double start;
	double elapsed;
	struct ac_merge_report report;
	int rc;

	string_list_init(&inputs);
	while ((option = getopt_long(argc, argv, "i:s:o:jh", options,
	    NULL)) != -1) {
		switch (option) {
		case 'i':
		case 's':
			rc = string_list_add(&inputs, optarg);
			if (rc != AC_OK) {
				string_list_free(&inputs);
				return cli_exit_code(rc);
			}
			break;
		case 'o':
			output_path = optarg;
			break;
		case 'j':
			json_output = 1;
			break;
		case 'h':
			merge_usage(stdout);
			string_list_free(&inputs);
			return 0;
		default:
			merge_usage(stderr);
			string_list_free(&inputs);
			return 2;
		}
	}
	if (inputs.count == 0 || output_path == NULL) {
		fprintf(stderr,
			"auditchain: at least one --input and --output are required\n");
		merge_usage(stderr);
		string_list_free(&inputs);
		return 2;
	}
	start = monotonic_seconds();
	rc = ac_merge_paths((const char *const *)inputs.items,
		inputs.count, output_path, &report);
	elapsed = monotonic_seconds() - start;
	if (rc != AC_OK) {
		fprintf(stderr, "auditchain: merge failed: %s\n",
			ac_strerror(rc));
		string_list_free(&inputs);
		return cli_exit_code(rc);
	}
	if (json_output) {
		char head[AC_SHA256_HEX_SIZE];

		ac_sha256_hex(report.output.head_hash, head);
		printf("{\"command\":\"merge\",\"output\":");
		print_json_string(stdout, output_path);
		printf(",\"sources\":%zu,\"records\":%llu,"
			"\"elapsed_seconds\":%.6f,\"records_per_second\":%.2f,"
			"\"head_sha256\":\"%s\"}\n", report.source_count,
			(unsigned long long)report.record_count, elapsed,
			elapsed > 0 ? (double)report.record_count / elapsed : 0.0,
			head);
	} else {
		printf("merge ok output=%s sources=%zu records=%llu "
			"elapsed=%.6fs rate=%.2f events/s ", output_path,
			report.source_count,
			(unsigned long long)report.record_count, elapsed,
			elapsed > 0 ? (double)report.record_count / elapsed : 0.0);
		print_report_text("head", &report.output);
	}
	string_list_free(&inputs);
	return 0;
}

static int remove_tree_callback(const char *path, const struct stat *st,
	int typeflag, struct FTW *ftw)
{
	(void)typeflag;
	(void)ftw;
	if (S_ISDIR(st->st_mode))
		return rmdir(path);
	return unlink(path);
}

static int remove_tree(const char *path)
{
	return nftw(path, remove_tree_callback, 16,
		FTW_DEPTH | FTW_PHYS);
}

static int generate_node_chains(const char *directory, size_t node_count,
	uint64_t total_events, size_t payload_size,
	char ***paths_out, uint64_t *records_out)
{
	char **paths = calloc(node_count, sizeof(*paths));
	uint64_t base = total_events / node_count;
	uint64_t remainder = total_events % node_count;
	uint64_t generated = 0;
	size_t node;
	int rc = AC_OK;

	if (paths == NULL)
		return AC_ERR_NOMEM;
	for (node = 0; node < node_count; node++) {
		char node_name[64];
		struct generated_event *events = NULL;
		struct ac_event_input *inputs = NULL;
		struct ac_chain_report report;
		uint64_t count = base + (node < remainder ? 1U : 0U);
		uint64_t i;
		size_t j;

		snprintf(node_name, sizeof(node_name), "node-%02zu", node);
		if (asprintf(&paths[node], "%s/%s.chain", directory,
		    node_name) < 0) {
			paths[node] = NULL;
			rc = AC_ERR_NOMEM;
			break;
		}
		events = calloc((size_t)count, sizeof(*events));
		inputs = calloc((size_t)count, sizeof(*inputs));
		if (events == NULL || inputs == NULL) {
			free(events);
			free(inputs);
			rc = AC_ERR_NOMEM;
			break;
		}
		for (i = 0; i < count; i++) {
			rc = make_synthetic_event(&events[i], i, node_name,
				payload_size, 0);
			if (rc != AC_OK)
				break;
			inputs[i].payload = events[i].payload;
			inputs[i].payload_length = events[i].payload_length;
			inputs[i].time_seconds = events[i].time_seconds;
			inputs[i].time_milliseconds =
				events[i].time_milliseconds;
			inputs[i].event_id = events[i].event_id;
		}
		if (rc == AC_OK)
			rc = ac_chain_append_events(paths[node], node_name,
				inputs, (size_t)count, 0, &report);
		for (j = 0; j < (size_t)count; j++)
			generated_event_clear(&events[j]);
		free(events);
		free(inputs);
		if (rc != AC_OK)
			break;
		generated += count;
	}
	if (rc != AC_OK) {
		size_t i;

		for (i = 0; i < node_count; i++)
			free(paths[i]);
		free(paths);
		return rc;
	}
	*paths_out = paths;
	*records_out = generated;
	return AC_OK;
}

static void bench_usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain bench [--events N] [--nodes N] "
		"[--dir DIR] [--payload-size BYTES] [--min-rate N] [--keep] [--json]\n");
}

static int cmd_bench(int argc, char **argv)
{
	static const struct option options[] = {
		{ "events", required_argument, NULL, 'e' },
		{ "nodes", required_argument, NULL, 'n' },
		{ "dir", required_argument, NULL, 'd' },
		{ "payload-size", required_argument, NULL, 'p' },
		{ "min-rate", required_argument, NULL, 'm' },
		{ "keep", no_argument, NULL, 'k' },
		{ "json", no_argument, NULL, 'j' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	uint64_t events = 100000;
	size_t node_count = 4;
	size_t payload_size = 256;
	double min_rate = 0.0;
	char *dir = NULL;
	char *dir_owned = NULL;
	char *merged_path = NULL;
	char **paths = NULL;
	int keep = 0;
	int json_output = 0;
	int option;
	int rc;
	int result = 0;
	double start;
	double elapsed;
	double rate;
	struct ac_merge_report merge_report;
	struct ac_coverage_report coverage;

	while ((option = getopt_long(argc, argv, "e:n:d:p:m:kjh", options,
	    NULL)) != -1) {
		switch (option) {
		case 'e':
			events = strtoull(optarg, NULL, 10);
			break;
		case 'n':
			node_count = (size_t)strtoul(optarg, NULL, 10);
			break;
		case 'd':
			dir = optarg;
			break;
		case 'p':
			payload_size = (size_t)strtoul(optarg, NULL, 10);
			break;
		case 'm':
			min_rate = strtod(optarg, NULL);
			break;
		case 'k':
			keep = 1;
			break;
		case 'j':
			json_output = 1;
			break;
		case 'h':
			bench_usage(stdout);
			return 0;
		default:
			bench_usage(stderr);
			return 2;
		}
	}
	if (events == 0 || events > 100000000ULL || node_count == 0 ||
	    node_count > 64 || payload_size < 64 ||
	    payload_size > 16777216U) {
		fprintf(stderr, "auditchain: invalid bench parameters\n");
		return 2;
	}
	if (dir == NULL) {
		char template[] = "/tmp/auditchain-bench-XXXXXX";

		if (mkdtemp(template) == NULL)
			return cli_exit_code(AC_ERR_IO);
		dir_owned = strdup(template);
		if (dir_owned == NULL)
			return cli_exit_code(AC_ERR_NOMEM);
		dir = dir_owned;
	} else if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		fprintf(stderr, "auditchain: cannot create %s: %s\n",
			dir, strerror(errno));
		return cli_exit_code(AC_ERR_IO);
	}

	rc = generate_node_chains(dir, node_count, events, payload_size,
		&paths, &events);
	if (rc != AC_OK) {
		fprintf(stderr, "auditchain: benchmark generation failed: %s\n",
			ac_strerror(rc));
		result = cli_exit_code(rc);
		goto cleanup;
	}
	if (asprintf(&merged_path, "%s/merged.chain", dir) < 0) {
		merged_path = NULL;
		result = cli_exit_code(AC_ERR_NOMEM);
		goto cleanup;
	}
	start = monotonic_seconds();
	rc = ac_merge_paths((const char *const *)paths, node_count,
		merged_path, &merge_report);
	elapsed = monotonic_seconds() - start;
	if (rc != AC_OK) {
		fprintf(stderr, "auditchain: benchmark merge failed: %s\n",
			ac_strerror(rc));
		result = cli_exit_code(rc);
		goto cleanup;
	}
	rc = ac_verify_coverage(merged_path,
		(const char *const *)paths, node_count, &coverage);
	if (rc != AC_OK) {
		fprintf(stderr, "auditchain: benchmark verification failed: %s\n",
			ac_strerror(rc));
		result = cli_exit_code(rc);
		goto cleanup;
	}
	rate = elapsed > 0 ? (double)merge_report.record_count / elapsed : 0.0;
	if (json_output) {
		printf("{\"command\":\"bench\",\"directory\":");
		print_json_string(stdout, dir);
		printf(",\"events\":%llu,\"nodes\":%zu,"
			"\"elapsed_seconds\":%.6f,\"records_per_second\":%.2f,"
			"\"coverage\":\"ok\"}\n",
			(unsigned long long)merge_report.record_count,
			node_count, elapsed, rate);
	} else {
		printf("bench ok events=%llu nodes=%zu elapsed=%.6fs "
			"merge_rate=%.2f events/s coverage=ok dir=%s\n",
			(unsigned long long)merge_report.record_count,
			node_count, elapsed, rate, dir);
	}
	if (min_rate > 0.0 && rate < min_rate) {
		fprintf(stderr,
			"auditchain: merge rate %.2f events/s below required %.2f\n",
			rate, min_rate);
		result = 5;
		keep = 1;
	}

cleanup:
	if (paths != NULL) {
		size_t i;

		for (i = 0; i < node_count; i++)
			free(paths[i]);
		free(paths);
	}
	free(merged_path);
	if (dir_owned != NULL && !keep)
		remove_tree(dir_owned);
	free(dir_owned);
	return result;
}

static void soak_usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain soak [--cycles N] [--records-per-cycle N] "
		"[--nodes N] [--dir DIR] [--keep] [--json]\n");
}

static int cmd_soak(int argc, char **argv)
{
	static const struct option options[] = {
		{ "cycles", required_argument, NULL, 'c' },
		{ "records-per-cycle", required_argument, NULL, 'r' },
		{ "nodes", required_argument, NULL, 'n' },
		{ "dir", required_argument, NULL, 'd' },
		{ "keep", no_argument, NULL, 'k' },
		{ "json", no_argument, NULL, 'j' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	size_t cycles = 20;
	size_t records_per_cycle = 200;
	size_t node_count = 4;
	char *dir = NULL;
	char *dir_owned = NULL;
	char *merged_path = NULL;
	char **paths = NULL;
	int keep = 0;
	int json_output = 0;
	int option;
	int rc;
	int result = 0;
	double start;
	double elapsed;
	uint64_t total_records = 0;
	struct ac_coverage_report coverage;

	while ((option = getopt_long(argc, argv, "c:r:n:d:kjh", options,
	    NULL)) != -1) {
		switch (option) {
		case 'c':
			cycles = (size_t)strtoul(optarg, NULL, 10);
			break;
		case 'r':
			records_per_cycle = (size_t)strtoul(optarg, NULL, 10);
			break;
		case 'n':
			node_count = (size_t)strtoul(optarg, NULL, 10);
			break;
		case 'd':
			dir = optarg;
			break;
		case 'k':
			keep = 1;
			break;
		case 'j':
			json_output = 1;
			break;
		case 'h':
			soak_usage(stdout);
			return 0;
		default:
			soak_usage(stderr);
			return 2;
		}
	}
	if (cycles == 0 || records_per_cycle == 0 || node_count == 0 ||
	    cycles > 10000 || records_per_cycle > 100000 ||
	    node_count > 64) {
		fprintf(stderr, "auditchain: invalid soak parameters\n");
		return 2;
	}
	if (dir == NULL) {
		char template[] = "/tmp/auditchain-soak-XXXXXX";

		if (mkdtemp(template) == NULL)
			return cli_exit_code(AC_ERR_IO);
		dir_owned = strdup(template);
		if (dir_owned == NULL)
			return cli_exit_code(AC_ERR_NOMEM);
		dir = dir_owned;
	} else if (mkdir(dir, 0755) != 0 && errno != EEXIST) {
		return cli_exit_code(AC_ERR_IO);
	}
	paths = calloc(node_count, sizeof(*paths));
	if (paths == NULL)
		return cli_exit_code(AC_ERR_NOMEM);
	for (size_t node = 0; node < node_count; node++) {
		char node_name[64];

		snprintf(node_name, sizeof(node_name), "node-%02zu", node);
		if (asprintf(&paths[node], "%s/%s.chain", dir,
		    node_name) < 0) {
			paths[node] = NULL;
			result = cli_exit_code(AC_ERR_NOMEM);
			goto cleanup;
		}
	}
	if (asprintf(&merged_path, "%s/merged.chain", dir) < 0) {
		merged_path = NULL;
		result = cli_exit_code(AC_ERR_NOMEM);
		goto cleanup;
	}
	start = monotonic_seconds();
	for (size_t cycle = 1; cycle <= cycles; cycle++) {
		for (size_t node = 0; node < node_count; node++) {
			char node_name[64];
			struct generated_event *events;
			struct ac_event_input *inputs;
			struct ac_chain_report report;

			snprintf(node_name, sizeof(node_name), "node-%02zu",
				node);
			events = calloc(records_per_cycle, sizeof(*events));
			inputs = calloc(records_per_cycle, sizeof(*inputs));
			if (events == NULL || inputs == NULL) {
				free(events);
				free(inputs);
				result = cli_exit_code(AC_ERR_NOMEM);
				goto cleanup;
			}
			for (size_t i = 0; i < records_per_cycle; i++) {
				rc = make_synthetic_event(&events[i],
					(uint64_t)(cycle * 1000000U + i),
					node_name, 128, 0);
				if (rc != AC_OK) {
					size_t k;

					for (k = 0; k < i; k++)
						generated_event_clear(&events[k]);
					free(events);
					free(inputs);
					result = cli_exit_code(rc);
					goto cleanup;
				}
				inputs[i].payload = events[i].payload;
				inputs[i].payload_length =
					events[i].payload_length;
				inputs[i].time_seconds =
					events[i].time_seconds;
				inputs[i].time_milliseconds =
					events[i].time_milliseconds;
				inputs[i].event_id = events[i].event_id;
			}
			rc = ac_chain_append_events(paths[node], node_name,
				inputs, records_per_cycle, 0, &report);
			for (size_t i = 0; i < records_per_cycle; i++)
				generated_event_clear(&events[i]);
			free(events);
			free(inputs);
			if (rc != AC_OK) {
				fprintf(stderr,
					"auditchain: soak append failed cycle=%zu node=%zu: %s\n",
					cycle, node, ac_strerror(rc));
				result = cli_exit_code(rc);
				goto cleanup;
			}
		}
		rc = ac_merge_paths((const char *const *)paths, node_count,
			merged_path, NULL);
		if (rc != AC_OK) {
			fprintf(stderr,
				"auditchain: soak merge failed cycle=%zu: %s\n",
				cycle, ac_strerror(rc));
			result = cli_exit_code(rc);
			goto cleanup;
		}
		rc = ac_verify_coverage(merged_path,
			(const char *const *)paths, node_count, &coverage);
		if (rc != AC_OK) {
			fprintf(stderr,
				"auditchain: soak verification failed cycle=%zu: %s\n",
				cycle, ac_strerror(rc));
			result = cli_exit_code(rc);
			goto cleanup;
		}
		total_records = coverage.matched_records;
		if (!json_output)
			printf("soak cycle=%zu/%zu records=%llu verify=ok\n",
				cycle, cycles,
				(unsigned long long)total_records);
	}
	elapsed = monotonic_seconds() - start;
	if (json_output) {
		printf("{\"command\":\"soak\",\"cycles\":%zu,"
			"\"nodes\":%zu,\"records\":%llu,"
			"\"elapsed_seconds\":%.6f,\"verify\":\"ok\"}\n",
			cycles, node_count,
			(unsigned long long)total_records, elapsed);
	} else {
		printf("soak ok cycles=%zu nodes=%zu records=%llu "
			"elapsed=%.6fs verify=ok dir=%s\n", cycles, node_count,
			(unsigned long long)total_records, elapsed, dir);
	}

cleanup:
	if (paths != NULL) {
		size_t i;

		for (i = 0; i < node_count; i++)
			free(paths[i]);
		free(paths);
	}
	free(merged_path);
	if (dir_owned != NULL && !keep && result == 0)
		remove_tree(dir_owned);
	if (keep || result != 0)
		fprintf(stderr, "auditchain: soak data retained in %s\n", dir);
	free(dir_owned);
	return result;
}

static void watch_signal_handler(int signal_number)
{
	(void)signal_number;
	watch_stop = 1;
}

static int collect_chain_files(const char *directory,
	const char *exclude_name, char ***paths_out, size_t *count_out)
{
	DIR *dir;
	struct dirent *entry;
	char **paths = NULL;
	size_t count = 0;
	size_t capacity = 0;
	int rc = AC_OK;

	*paths_out = NULL;
	*count_out = 0;
	dir = opendir(directory);
	if (dir == NULL)
		return AC_ERR_IO;
	while ((entry = readdir(dir)) != NULL) {
		char *full_path;
		struct stat st;
		size_t name_length = strlen(entry->d_name);

		if (exclude_name != NULL &&
		    strcmp(entry->d_name, exclude_name) == 0)
			continue;
		if (name_length < 7 ||
		    strcmp(entry->d_name + name_length - 6, ".chain") != 0)
			continue;
		if (asprintf(&full_path, "%s/%s", directory,
		    entry->d_name) < 0) {
			rc = AC_ERR_NOMEM;
			break;
		}
		if (stat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) {
			free(full_path);
			continue;
		}
		if (count == capacity) {
			size_t new_capacity = capacity == 0 ? 16 :
				capacity * 2;
			char **grown = realloc(paths,
				new_capacity * sizeof(*grown));

			if (grown == NULL) {
				free(full_path);
				rc = AC_ERR_NOMEM;
				break;
			}
			paths = grown;
			capacity = new_capacity;
		}
		paths[count++] = full_path;
	}
	closedir(dir);
	if (rc != AC_OK) {
		size_t i;

		for (i = 0; i < count; i++)
			free(paths[i]);
		free(paths);
		return rc;
	}
	qsort(paths, count, sizeof(*paths),
		(int (*)(const void *, const void *))strcmp);
	*paths_out = paths;
	*count_out = count;
	return AC_OK;
}

static void watch_usage(FILE *out)
{
	fprintf(out,
		"Usage: auditchain watch --source-dir DIR [--output FILE] "
		"[--interval SECONDS] [--no-verify]\n");
}

static int cmd_watch(int argc, char **argv)
{
	static const struct option options[] = {
		{ "source-dir", required_argument, NULL, 'd' },
		{ "output", required_argument, NULL, 'o' },
		{ "interval", required_argument, NULL, 'i' },
		{ "no-verify", no_argument, NULL, 'V' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 }
	};
	char *source_dir = NULL;
	char *output_path = NULL;
	char *default_output = NULL;
	long interval_seconds = 1;
	int verify_sources = 1;
	int option;
	int rc;

	while ((option = getopt_long(argc, argv, "d:o:i:Vh", options,
	    NULL)) != -1) {
		switch (option) {
		case 'd':
			source_dir = optarg;
			break;
		case 'o':
			output_path = optarg;
			break;
		case 'i':
			interval_seconds = strtol(optarg, NULL, 10);
			break;
		case 'V':
			verify_sources = 0;
			break;
		case 'h':
			watch_usage(stdout);
			return 0;
		default:
			watch_usage(stderr);
			return 2;
		}
	}
	if (source_dir == NULL || interval_seconds < 1 ||
	    interval_seconds > 3600) {
		fprintf(stderr,
			"auditchain: --source-dir and valid --interval "
			"are required\n");
		watch_usage(stderr);
		return 2;
	}
	if (output_path == NULL) {
		char merged_directory[4096];

		snprintf(merged_directory, sizeof(merged_directory),
			"%s/merged", source_dir);
		if (mkdir(merged_directory, 0755) != 0 && errno != EEXIST) {
			fprintf(stderr,
				"auditchain: cannot create %s: %s\n",
				merged_directory, strerror(errno));
			return cli_exit_code(AC_ERR_IO);
		}
		if (asprintf(&default_output, "%s/merged.chain",
		    merged_directory) < 0)
			return cli_exit_code(AC_ERR_NOMEM);
		output_path = default_output;
	}
	const char *output_base = strrchr(output_path, '/');

	output_base = output_base != NULL ? output_base + 1 : output_path;
	signal(SIGINT, watch_signal_handler);
	signal(SIGTERM, watch_signal_handler);
	printf("auditchain watch started source=%s output=%s interval=%ld\n",
		source_dir, output_path, interval_seconds);

	while (!watch_stop) {
		char **paths = NULL;
		size_t count = 0;
		struct ac_merge_report report;

		rc = collect_chain_files(source_dir, output_base,
			&paths, &count);
		if (rc != AC_OK) {
			fprintf(stderr, "auditchain: cannot scan %s: %s\n",
				source_dir, ac_strerror(rc));
		} else if (count > 0) {
			rc = ac_merge_paths((const char *const *)paths, count,
				output_path, &report);
			if (rc == AC_OK && verify_sources) {
				struct ac_coverage_report coverage;

				rc = ac_verify_coverage(output_path,
					(const char *const *)paths, count,
					&coverage);
				if (rc == AC_OK)
					printf("watch ok sources=%zu records=%llu\n",
						count,
						(unsigned long long)coverage.matched_records);
			}
			if (rc != AC_OK)
				fprintf(stderr,
					"auditchain: watch cycle failed: %s\n",
					ac_strerror(rc));
		} else {
			printf("watch waiting for %s/*.chain\n", source_dir);
		}
		for (size_t i = 0; i < count; i++)
			free(paths[i]);
		free(paths);
		if (watch_stop)
			break;
		struct timespec delay = {
			.tv_sec = (time_t)interval_seconds,
			.tv_nsec = 0
		};

		nanosleep(&delay, NULL);
	}
	free(default_output);
	printf("auditchain watch stopped\n");
	return 0;
}

int main(int argc, char **argv)
{
	const char *command;

	if (argc < 2) {
		usage(stderr);
		return 2;
	}
	command = argv[1];
	if (strcmp(command, "-h") == 0 || strcmp(command, "--help") == 0 ||
	    strcmp(command, "help") == 0) {
		usage(stdout);
		return 0;
	}
	if (strcmp(command, "version") == 0 ||
	    strcmp(command, "--version") == 0 ||
	    strcmp(command, "-V") == 0) {
		printf("auditchain 1.0\n");
		return 0;
	}
	if (strcmp(command, "append") == 0)
		return cmd_append(argc - 1, argv + 1, 0);
	if (strcmp(command, "catchup") == 0)
		return cmd_append(argc - 1, argv + 1, 1);
	if (strcmp(command, "verify") == 0)
		return cmd_verify(argc - 1, argv + 1);
	if (strcmp(command, "merge") == 0)
		return cmd_merge(argc - 1, argv + 1);
	if (strcmp(command, "bench") == 0)
		return cmd_bench(argc - 1, argv + 1);
	if (strcmp(command, "soak") == 0)
		return cmd_soak(argc - 1, argv + 1);
	if (strcmp(command, "watch") == 0)
		return cmd_watch(argc - 1, argv + 1);
	fprintf(stderr, "auditchain: unknown command: %s\n", command);
	usage(stderr);
	return 2;
}
