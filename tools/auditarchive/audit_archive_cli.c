/* audit_archive_cli.c -- command line interface for the audit archive store */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "audit_archive.h"

#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static void general_usage(FILE *out)
{
	fprintf(out,
		"Usage: audit-archive COMMAND [OPTIONS]\n"
		"Commands:\n"
		"  append     Import audit lines or generate synthetic events\n"
		"  rotate     Seal the active log into an indexed segment\n"
		"  search     Retrieve complete matching events\n"
		"  verify     Prove segment presence, hashes, and continuity\n"
		"  compact    Compress cold segments to enforce storage limits\n"
		"  bench      Measure archive throughput\n"
		"  soak       Exercise consecutive-day rotation and continuity\n"
		"\nRun 'audit-archive COMMAND --help' for command options.\n");
}

static void command_usage(const char *command, FILE *out)
{
	if (strcmp(command, "append") == 0) {
		fprintf(out,
			"Usage: audit-archive append --dir DIR [options]\n"
			"  -b, --base NAME            Base log name (default audit.log)\n"
			"  -i, --input FILE           Audit log, .gz file, or - for stdin\n"
			"  -n, --count N             Generate N synthetic events\n"
			"      --segment-size BYTES   Rotate at this active size\n"
			"      --max-bytes BYTES      Archive storage hard limit\n"
			"      --compress-level N     gzip level for over-limit data\n"
			"      --batch-events N       Events per locked batch\n"
			"      --start-time SEC       Synthetic first timestamp\n"
			"      --serial-start N       Synthetic first serial\n"
			"      --payload-size BYTES   Synthetic padding per event\n"
			"      --rotate                Seal active data after import\n"
			"      --sync                  fsync writes before returning\n"
			"      --json                  Emit machine-readable result\n");
	} else if (strcmp(command, "search") == 0) {
		fprintf(out,
			"Usage: audit-archive search --dir DIR [filters]\n"
			"  -b, --base NAME            Base log name (default audit.log)\n"
			"  -k, --key NAME              Match key=\"NAME\"\n"
			"  -m, --type TYPE            Match a record type\n"
			"  -u, --uid UID              Match uid field\n"
			"  -c, --comm NAME            Match comm field\n"
			"  -s, --serial N            Match event serial\n"
			"  -S, --start SEC            Include events at/after time\n"
			"  -E, --end SEC              Include events at/before time\n"
			"  -g, --grep TEXT            Match any event text\n"
			"      --show-gaps            Run continuity verification\n");
	} else if (strcmp(command, "verify") == 0) {
		fprintf(out,
			"Usage: audit-archive verify --dir DIR [options]\n"
			"  -b, --base NAME            Base log name (default audit.log)\n"
			"      --strict-sequence      Require adjacent event serials\n"
			"      --max-gap-seconds N    Reject longer timestamp gaps\n"
			"      --json                 Emit JSON result\n");
	} else if (strcmp(command, "compact") == 0) {
		fprintf(out,
			"Usage: audit-archive compact --dir DIR --max-bytes N "
			"[--compress-level N]\n");
	} else if (strcmp(command, "bench") == 0) {
		fprintf(out,
			"Usage: audit-archive bench --dir DIR [options]\n"
			"      --events N             Events to append (default 300000)\n"
			"      --batch-events N       Events per locked batch\n"
			"      --min-rate N           Minimum events per second\n"
			"      --payload-size N       Padding bytes per event\n"
			"      --segment-size BYTES   Active segment rotation size\n"
			"      --json                 Emit JSON result\n");
	} else if (strcmp(command, "soak") == 0) {
		fprintf(out,
			"Usage: audit-archive soak --dir DIR [options]\n"
			"      --days N               Consecutive days (default 7)\n"
			"      --records-per-day N    Events per day (default 24)\n"
			"      --payload-size N       Padding bytes per event\n"
			"      --json                 Emit JSON result\n");
	} else if (strcmp(command, "rotate") == 0) {
		fprintf(out,
			"Usage: audit-archive rotate --dir DIR [--base NAME] "
			"[--json]\n");
	} else {
		general_usage(out);
	}
}

static uint64_t parse_number(const char *value)
{
	return value == NULL ? 0 : strtoull(value, NULL, 10);
}

static uint64_t parse_size(const char *value)
{
	char *end = NULL;
	uint64_t number;

	if (value == NULL)
		return 0;
	number = strtoull(value, &end, 10);
	if (end == NULL || *end == '\0')
		return number;
	switch (*end) {
	case 'k': case 'K':
		return number * 1024ULL;
	case 'm': case 'M':
		return number * 1024ULL * 1024ULL;
	case 'g': case 'G':
		return number * 1024ULL * 1024ULL * 1024ULL;
	default:
		return number;
	}
}

static int emit_event(const struct aa_event *event, void *cookie)
{
	FILE *output = cookie;

	if (fwrite(event->text, 1, event->length, output) != event->length)
		return 1;
	if (event->length == 0 ||
	    ((const char *)event->text)[event->length - 1] != '\n')
		fputc('\n', output);
	fputc('\n', output);
	return ferror(output) ? 1 : 0;
}

enum option_code {
	OPT_SEGMENT_SIZE = 256,
	OPT_MAX_BYTES,
	OPT_COMPRESS_LEVEL,
	OPT_BATCH_EVENTS,
	OPT_START_TIME,
	OPT_SERIAL_START,
	OPT_PAYLOAD_SIZE,
	OPT_ROTATE,
	OPT_SYNC,
	OPT_JSON,
	OPT_SHOW_GAPS,
	OPT_STRICT_SEQUENCE,
	OPT_MAX_GAP_SECONDS,
	OPT_EVENTS,
	OPT_MIN_RATE,
	OPT_DAYS,
	OPT_RECORDS_PER_DAY
};

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "dir", required_argument, NULL, 'd' },
		{ "base", required_argument, NULL, 'b' },
		{ "input", required_argument, NULL, 'i' },
		{ "count", required_argument, NULL, 'n' },
		{ "key", required_argument, NULL, 'k' },
		{ "type", required_argument, NULL, 'm' },
		{ "uid", required_argument, NULL, 'u' },
		{ "comm", required_argument, NULL, 'c' },
		{ "serial", required_argument, NULL, 's' },
		{ "start", required_argument, NULL, 'S' },
		{ "end", required_argument, NULL, 'E' },
		{ "grep", required_argument, NULL, 'g' },
		{ "help", no_argument, NULL, 'h' },
		{ "segment-size", required_argument, NULL, OPT_SEGMENT_SIZE },
		{ "max-bytes", required_argument, NULL, OPT_MAX_BYTES },
		{ "compress-level", required_argument, NULL,
		  OPT_COMPRESS_LEVEL },
		{ "batch-events", required_argument, NULL,
		  OPT_BATCH_EVENTS },
		{ "start-time", required_argument, NULL, OPT_START_TIME },
		{ "serial-start", required_argument, NULL, OPT_SERIAL_START },
		{ "payload-size", required_argument, NULL,
		  OPT_PAYLOAD_SIZE },
		{ "rotate", no_argument, NULL, OPT_ROTATE },
		{ "sync", no_argument, NULL, OPT_SYNC },
		{ "json", no_argument, NULL, OPT_JSON },
		{ "show-gaps", no_argument, NULL, OPT_SHOW_GAPS },
		{ "strict-sequence", no_argument, NULL,
		  OPT_STRICT_SEQUENCE },
		{ "max-gap-seconds", required_argument, NULL,
		  OPT_MAX_GAP_SECONDS },
		{ "events", required_argument, NULL, OPT_EVENTS },
		{ "min-rate", required_argument, NULL, OPT_MIN_RATE },
		{ "days", required_argument, NULL, OPT_DAYS },
		{ "records-per-day", required_argument, NULL,
		  OPT_RECORDS_PER_DAY },
		{ NULL, 0, NULL, 0 }
	};
	const char *command;
	const char *dir = NULL;
	const char *base = NULL;
	const char *input = NULL;
	const char *key = NULL, *type = NULL, *uid = NULL;
	const char *comm = NULL, *grep = NULL;
	const char *serial_text = NULL, *start_text = NULL,
		   *end_text = NULL;
	const char *segment_text = NULL, *max_bytes_text = NULL;
	const char *compress_text = NULL, *batch_text = NULL;
	const char *start_time_text = NULL, *serial_start_text = NULL;
	const char *payload_text = NULL, *max_gap_text = NULL;
	const char *events_text = NULL, *min_rate_text = NULL;
	const char *days_text = NULL, *records_text = NULL;
	uint64_t count = 0;
	int have_count = 0;
	int rotate_after = 0, sync_writes = 0, json_output = 0;
	int show_gaps = 0, strict_sequence = 0;
	int option;
	struct aa_config config;
	struct aa_store store;
	int rc = 0;

	if (argc < 2) {
		general_usage(stderr);
		return 2;
	}
	command = argv[1];
	if (strcmp(command, "-h") == 0 || strcmp(command, "--help") == 0) {
		general_usage(stdout);
		return 0;
	}
	if (command[0] == '-') {
		fprintf(stderr, "audit-archive: unknown command '%s'\n",
			command);
		general_usage(stderr);
		return 2;
	}

	aa_config_init(&config);
	optind = 2;
	opterr = 1;
	while ((option = getopt_long(argc, argv,
				     "d:b:i:n:k:m:u:c:s:S:E:g:h",
				     options, NULL)) != -1) {
		switch (option) {
		case 'd':
			dir = optarg;
			break;
		case 'b':
			base = optarg;
			break;
		case 'i':
			input = optarg;
			break;
		case 'n':
			count = parse_number(optarg);
			have_count = 1;
			break;
		case 'k':
			key = optarg;
			break;
		case 'm':
			type = optarg;
			break;
		case 'u':
			uid = optarg;
			break;
		case 'c':
			comm = optarg;
			break;
		case 's':
			serial_text = optarg;
			break;
		case 'S':
			start_text = optarg;
			break;
		case 'E':
			end_text = optarg;
			break;
		case 'g':
			grep = optarg;
			break;
		case 'h':
			command_usage(command, stdout);
			aa_config_free(&config);
			return 0;
		case OPT_SEGMENT_SIZE:
			segment_text = optarg;
			break;
		case OPT_MAX_BYTES:
			max_bytes_text = optarg;
			break;
		case OPT_COMPRESS_LEVEL:
			compress_text = optarg;
			break;
		case OPT_BATCH_EVENTS:
			batch_text = optarg;
			break;
		case OPT_START_TIME:
			start_time_text = optarg;
			break;
		case OPT_SERIAL_START:
			serial_start_text = optarg;
			break;
		case OPT_PAYLOAD_SIZE:
			payload_text = optarg;
			break;
		case OPT_ROTATE:
			rotate_after = 1;
			break;
		case OPT_SYNC:
			sync_writes = 1;
			break;
		case OPT_JSON:
			json_output = 1;
			break;
		case OPT_SHOW_GAPS:
			show_gaps = 1;
			break;
		case OPT_STRICT_SEQUENCE:
			strict_sequence = 1;
			break;
		case OPT_MAX_GAP_SECONDS:
			max_gap_text = optarg;
			break;
		case OPT_EVENTS:
			events_text = optarg;
			break;
		case OPT_MIN_RATE:
			min_rate_text = optarg;
			break;
		case OPT_DAYS:
			days_text = optarg;
			break;
		case OPT_RECORDS_PER_DAY:
			records_text = optarg;
			break;
		default:
			command_usage(command, stderr);
			aa_config_free(&config);
			return 2;
		}
	}
	if (dir == NULL) {
		fprintf(stderr, "audit-archive: --dir DIR is required\n");
		command_usage(command, stderr);
		aa_config_free(&config);
		return 2;
	}
	config.directory = strdup(dir);
	if (base != NULL) {
		free((char *)config.base_name);
		config.base_name = strdup(base);
	}
	if (segment_text != NULL)
		config.segment_bytes = parse_size(segment_text);
	if (max_bytes_text != NULL)
		config.max_bytes = parse_size(max_bytes_text);
	if (compress_text != NULL)
		config.compress_level = (unsigned int)parse_number(compress_text);
	if (batch_text != NULL)
		config.batch_events = (size_t)parse_number(batch_text);
	if (max_gap_text != NULL)
		config.max_gap_seconds = parse_number(max_gap_text);
	config.sync_writes = sync_writes;
	config.strict_sequence = strict_sequence;

	rc = aa_store_open(&store, &config);
	if (rc != AA_OK) {
		fprintf(stderr, "audit-archive: cannot open archive %s: %s\n",
			dir, aa_strerror(rc));
		aa_config_free(&config);
		return 1;
	}

	if (strcmp(command, "append") == 0) {
		struct aa_append_stats stats;
		uint64_t start_sec = start_time_text ?
			parse_number(start_time_text) : (uint64_t)time(NULL);
		uint64_t serial_start = serial_start_text ?
			parse_number(serial_start_text) : 1;
		uint32_t payload_size = (uint32_t)parse_size(payload_text);

		memset(&stats, 0, sizeof(stats));
		if (input != NULL)
			rc = aa_append_file(&store, input, &stats);
		else if (have_count)
			rc = aa_append_synthetic(&store, count, serial_start,
						 start_sec, payload_size,
						 &stats);
		else if (!isatty(STDIN_FILENO))
			rc = aa_append_file(&store, "-", &stats);
		else {
			fprintf(stderr,
				"audit-archive: append requires --input, --count, "
				"or piped stdin\n");
			rc = AA_ERR_RANGE;
		}
		if (rc == AA_OK && rotate_after)
			rc = aa_rotate(&store, &stats);
		if (rc == AA_OK && config.max_bytes > 0)
			rc = aa_enforce_limit(&store, &stats);
		if (rc == AA_OK) {
			if (json_output)
				printf("{\"command\":\"append\",\"lines\":"
				       "%llu,\"events\":%llu,\"bytes\":"
				       "%llu,\"segments\":%llu,"
				       "\"compressed\":%llu,\"evicted\":"
				       "%llu,\"degraded\":%s}\n",
				       (unsigned long long)stats.lines,
				       (unsigned long long)stats.events,
				       (unsigned long long)stats.bytes,
				       (unsigned long long)stats.segments_sealed,
				       (unsigned long long)stats.compressed,
				       (unsigned long long)stats.evicted,
				       stats.degraded ? "true" : "false");
			else
				printf("append ok lines=%llu events=%llu "
				       "bytes=%llu segments=%llu compressed="
				       "%llu evicted=%llu degraded=%s\n",
				       (unsigned long long)stats.lines,
				       (unsigned long long)stats.events,
				       (unsigned long long)stats.bytes,
				       (unsigned long long)stats.segments_sealed,
				       (unsigned long long)stats.compressed,
				       (unsigned long long)stats.evicted,
				       stats.degraded ? "yes" : "no");
		}
	} else if (strcmp(command, "rotate") == 0) {
		struct aa_append_stats stats;

		memset(&stats, 0, sizeof(stats));
		rc = aa_rotate(&store, &stats);
		if (rc == AA_OK) {
			if (json_output)
				printf("{\"command\":\"rotate\",\"segments\":"
				       "%llu}\n",
				       (unsigned long long)
					       stats.segments_sealed);
			else
				printf("rotate ok segments=%llu\n",
				       (unsigned long long)
					       stats.segments_sealed);
		}
	} else if (strcmp(command, "search") == 0) {
		struct aa_match_filter filter;
		struct aa_search_result result;

		memset(&filter, 0, sizeof(filter));
		filter.key = key;
		filter.type = type;
		filter.uid = uid;
		filter.comm = comm;
		filter.grep = grep;
		if (serial_text != NULL) {
			filter.has_serial = 1;
			filter.serial = parse_number(serial_text);
		}
		if (start_text != NULL) {
			filter.has_start = 1;
			filter.start_sec = parse_number(start_text);
		}
		if (end_text != NULL) {
			filter.has_end = 1;
			filter.end_sec = parse_number(end_text);
		}
		rc = aa_search(&store, &filter, &result, emit_event, stdout);
		fflush(stdout);
		fprintf(stderr,
			"search files=%llu records=%llu events=%llu "
			"matched=%llu gaps=%llu malformed=%llu\n",
			(unsigned long long)result.files,
			(unsigned long long)result.records,
			(unsigned long long)result.events,
			(unsigned long long)result.matched,
			(unsigned long long)result.gaps,
			(unsigned long long)result.malformed);
		if (show_gaps && rc == AA_OK) {
			struct aa_verify_result verify_result;

			config.strict_sequence = 1;
			rc = aa_verify(&store, &config, &verify_result);
			fprintf(stderr,
				"continuity segments=%llu events=%llu gaps="
				"%llu corrupt=%llu active=%d\n",
				(unsigned long long)verify_result.segments,
				(unsigned long long)verify_result.events,
				(unsigned long long)verify_result.gaps,
				(unsigned long long)verify_result.corrupt,
				verify_result.active_present);
		}
	} else if (strcmp(command, "verify") == 0) {
		struct aa_verify_result result;

		config.strict_sequence = strict_sequence;
		if (max_gap_text != NULL)
			config.max_gap_seconds = parse_number(max_gap_text);
		rc = aa_verify(&store, &config, &result);
		if (json_output) {
			printf("{\"command\":\"verify\",\"segments\":%llu,"
			       "\"records\":%llu,\"events\":%llu,"
			       "\"gaps\":%llu,\"corrupt\":%llu,"
			       "\"active\":%s}\n",
			       (unsigned long long)result.segments,
			       (unsigned long long)result.records,
			       (unsigned long long)result.events,
			       (unsigned long long)result.gaps,
			       (unsigned long long)result.corrupt,
			       result.active_present ? "true" : "false");
		} else {
			printf("verify %s segments=%llu records=%llu "
			       "events=%llu gaps=%llu corrupt=%llu "
			       "active=%s\n", rc == AA_OK ? "ok" : "FAILED",
			       (unsigned long long)result.segments,
			       (unsigned long long)result.records,
			       (unsigned long long)result.events,
			       (unsigned long long)result.gaps,
			       (unsigned long long)result.corrupt,
			       result.active_present ? "yes" : "no");
		}
	} else if (strcmp(command, "compact") == 0) {
		struct aa_append_stats stats;
		uint64_t max_bytes = max_bytes_text ?
			parse_size(max_bytes_text) : 0;
		unsigned int level = compress_text ?
			(unsigned int)parse_number(compress_text) : 6;

		if (max_bytes == 0) {
			fprintf(stderr,
				"audit-archive: compact requires --max-bytes N\n");
			rc = 2;
		} else {
			memset(&stats, 0, sizeof(stats));
			rc = aa_compact(&store, max_bytes, level, &stats);
			if (rc == AA_OK)
				printf("compact ok before_bytes=%llu "
				       "after_bytes=%llu compressed=%llu "
				       "degraded=%s\n",
				       (unsigned long long)stats.before_bytes,
				       (unsigned long long)stats.after_bytes,
				       (unsigned long long)stats.compressed,
				       stats.degraded ? "yes" : "no");
		}
	} else if (strcmp(command, "bench") == 0) {
		uint64_t events = events_text ? parse_number(events_text) :
						  300000ULL;
		size_t batch_events = batch_text ?
			(size_t)parse_number(batch_text) : 10000;
		uint64_t min_rate = min_rate_text ? parse_number(min_rate_text) :
						    100000ULL;
		uint32_t payload_size = (uint32_t)parse_size(payload_text);
		double elapsed = 0.0;
		uint64_t rate = 0;
		int benchmark_rc;

		benchmark_rc = aa_benchmark(&store, events, batch_events,
					   payload_size, &elapsed, &rate);
		if (benchmark_rc == AA_OK) {
			int passed = rate >= min_rate;

			if (json_output || !isatty(STDOUT_FILENO))
				printf("{\"command\":\"bench\",\"events\":"
				       "%llu,\"elapsed\":%.6f,\"rate\":"
				       "%llu,\"min_rate\":%llu,\"status\":"
				       "\"%s\"}\n",
				       (unsigned long long)events, elapsed,
				       (unsigned long long)rate,
				       (unsigned long long)min_rate,
				       passed ? "ok" : "below-threshold");
			else
				printf("bench events=%llu elapsed=%.6fs "
				       "rate=%llu/s min_rate=%llu/s status="
				       "%s\n",
				       (unsigned long long)events, elapsed,
				       (unsigned long long)rate,
				       (unsigned long long)min_rate,
				       passed ? "ok" : "below-threshold");
			if (!passed)
				rc = 1;
		} else {
			rc = benchmark_rc;
		}
	} else if (strcmp(command, "soak") == 0) {
		unsigned int days = days_text ?
			(unsigned int)parse_number(days_text) : 7;
		unsigned int records_per_day = records_text ?
			(unsigned int)parse_number(records_text) : 24;
		uint32_t payload_size = (uint32_t)parse_size(payload_text);
		struct aa_append_stats stats;
		struct aa_verify_result verify_result;
		struct timespec start, finish;
		double elapsed;

		memset(&stats, 0, sizeof(stats));
		if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
			rc = AA_ERR_IO;
		else
			rc = aa_soak(&store, days, records_per_day,
				     payload_size, &stats);
		if (rc == AA_OK &&
		    clock_gettime(CLOCK_MONOTONIC, &finish) != 0)
			rc = AA_ERR_IO;
		elapsed = (double)(finish.tv_sec - start.tv_sec) +
			  (double)(finish.tv_nsec - start.tv_nsec) /
				  1000000000.0;
		if (rc == AA_OK) {
			config.strict_sequence = 1;
			config.max_gap_seconds = 86400;
			rc = aa_verify(&store, &config, &verify_result);
		} else {
			memset(&verify_result, 0, sizeof(verify_result));
		}
		if (json_output || !isatty(STDOUT_FILENO)) {
			printf("{\"command\":\"soak\",\"days\":%u,"
			       "\"records\":%llu,\"segments\":%llu,"
			       "\"elapsed\":%.6f,\"gaps\":%llu,"
			       "\"corrupt\":%llu,\"status\":\"%s\"}\n",
			       days,
			       (unsigned long long)(days * records_per_day),
			       (unsigned long long)stats.segments_sealed,
			       elapsed,
			       (unsigned long long)verify_result.gaps,
			       (unsigned long long)verify_result.corrupt,
			       rc == AA_OK ? "ok" : "failed");
		} else {
			printf("soak days=%u records=%u segments=%llu "
			       "gaps=%llu corrupt=%llu status=%s\n", days,
			       records_per_day,
			       (unsigned long long)stats.segments_sealed,
			       (unsigned long long)verify_result.gaps,
			       (unsigned long long)verify_result.corrupt,
			       rc == AA_OK ? "ok" : "failed");
		}
		if (rc == AA_OK &&
		    (verify_result.gaps != 0 || verify_result.corrupt != 0))
			rc = AA_ERR_GAP;
	} else {
		fprintf(stderr, "audit-archive: unknown command '%s'\n",
			command);
		command_usage(command, stderr);
		rc = 2;
	}

	aa_store_close(&store);
	aa_config_free(&config);
	if (rc != AA_OK && rc != 2)
		fprintf(stderr, "audit-archive: %s failed: %s\n", command,
			aa_strerror(rc));
	return rc == AA_OK ? 0 : 1;
}
