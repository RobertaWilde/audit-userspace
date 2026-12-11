/* rule_index_bench.c - scale, comparison and soak benchmarks for rule index
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "config.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <time.h>

#include "auparse.h"

#define DEFAULT_RULES 5000U
#define DEFAULT_EVENTS 100000U
#define DEFAULT_SOAK_ROUNDS 64U
#define DEFAULT_SOAK_EVENTS 1000U
#define MEMORY_LIMIT_KB (256U * 1024U)
#define THROUGHPUT_RATIO_LIMIT 0.80
#define TIME_RATIO_LIMIT 1.25
#define SOAK_TREND_LIMIT 1.10

/*
 * now_ns - monotonic clock in nanoseconds
 *
 * Returns: current monotonic time.
 */
static uint64_t now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
}

/*
 * make_event_log - build a buffer of complete synthetic audit events
 * @events: number of events
 * @uid: uid used by every SYSCALL record
 * @length: destination for buffer length
 *
 * Returns: malloc'd NUL-terminated log, or NULL on allocation failure.
 */
static char *make_event_log(unsigned int events, unsigned int uid,
			   size_t *length)
{
	char line[256];
	size_t capacity = (size_t)events * sizeof(line) + 1;
	char *log = malloc(capacity);
	size_t used = 0;
	unsigned int i;
	int written;

	if (log == NULL)
		return NULL;
	for (i = 0; i < events; i++) {
		written = snprintf(line, sizeof(line),
			"type=SYSCALL msg=audit(%u.000:%u): arch=c000003e "
			"syscall=0 success=yes exit=0 pid=1000 uid=%u "
			"auid=%u comm=\"bench\"\n"
			"type=EOE msg=audit(%u.000:%u):\n",
			1700000000U + i, i + 1U, uid, uid,
			1700000000U + i, i + 1U);
		if (written <= 0 || (size_t)written >= sizeof(line) ||
		    used + (size_t)written >= capacity) {
			free(log);
			errno = ENOMEM;
			return NULL;
		}
		memcpy(log + used, line, (size_t)written);
		used += (size_t)written;
	}
	log[used] = '\0';
	if (length != NULL)
		*length = used;
	return log;
}

/*
 * build_exclusive_index - build N rules each selecting one numeric uid
 * @rules: rule count
 *
 * Returns: finished index.
 */
static audit_rule_index_t *build_exclusive_index(unsigned int rules)
{
	audit_rule_builder_t *builder = audit_rule_builder_new(rules);
	char rule[64];
	unsigned int i;

	if (builder == NULL)
		return NULL;
	for (i = 0; i < rules; i++) {
		char *error = NULL;

		snprintf(rule, sizeof(rule), "uid == %u", i);
		if (audit_rule_builder_add(builder, rule, &error) < 0) {
			fprintf(stderr, "add rule %u failed: %s\n", i,
				error ? error : strerror(errno));
			free(error);
			audit_rule_builder_free(builder);
			return NULL;
		}
		free(error);
	}
	return audit_rule_builder_finish(builder);
}

/*
 * add_legacy_rules - add the same exclusive rule set to one auparse state
 * @au: parser state
 * @rules: rule count
 *
 * Returns: 0 on success, -1 on parser error.
 */
static int add_legacy_rules(auparse_state_t *au, unsigned int rules)
{
	char rule[64];
	char *error = NULL;
	unsigned int i;
	int rc = 0;

	for (i = 0; i < rules; i++) {
		snprintf(rule, sizeof(rule), "uid == %u", i);
		if (ausearch_add_expression(au, rule, &error,
					     AUSEARCH_RULE_OR) != 0) {
			fprintf(stderr, "legacy rule %u failed: %s\n", i,
				error ? error : "unknown");
			free(error);
			rc = -1;
			break;
		}
		free(error);
		error = NULL;
	}
	return rc;
}

/*
 * run_legacy_once - time the old combined OR matcher over an event log
 * @log: event log
 * @rules: rule count
 * @events: expected event count
 * @match_ns: cumulative matcher time
 *
 * Returns: matched event count, or -1 on failure.
 */
static int run_legacy_once(const char *log, unsigned int rules,
			   unsigned int events, uint64_t *match_ns)
{
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, log);
	uint64_t elapsed = 0;
	unsigned int matched = 0;

	if (au == NULL || add_legacy_rules(au, rules) != 0) {
		auparse_destroy(au);
		return -1;
	}
	while (auparse_next_event(au) > 0) {
		uint64_t start = now_ns();
		int rc = ausearch_cur_event(au);

		elapsed += now_ns() - start;
		if (rc < 0) {
			auparse_destroy(au);
			return -1;
		}
		if (rc > 0)
			matched++;
	}
	auparse_destroy(au);
	*match_ns = elapsed;
	if (getenv("RULE_BENCH_DEBUG") != NULL)
		fprintf(stderr, "legacy_once events=%u matched=%u match_ns=%llu\n",
			events, matched, (unsigned long long)elapsed);
	return matched == events ? (int)matched : -1;
}

/*
 * run_index_once - time the indexed matcher over an event log
 * @index: rule index
 * @log: event log
 * @events: expected event count
 * @match_ns: cumulative matcher time
 *
 * Returns: matched event count, or -1 on failure.
 */
static int run_index_once(const audit_rule_index_t *index, const char *log,
			  unsigned int events, uint64_t *match_ns)
{
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, log);
	uint64_t elapsed = 0;
	unsigned int matched = 0;

	if (au == NULL)
		return -1;
	while (auparse_next_event(au) > 0) {
		struct audit_rule_match result;
		uint64_t start = now_ns();
		int rc = audit_rule_index_match(index, au, &result);

		elapsed += now_ns() - start;
		if (rc < 0) {
			auparse_destroy(au);
			return -1;
		}
		if (result.matched)
			matched++;
	}
	auparse_destroy(au);
	*match_ns = elapsed;
	if (getenv("RULE_BENCH_DEBUG") != NULL)
		fprintf(stderr, "index_once events=%u matched=%u match_ns=%llu\n",
			events, matched, (unsigned long long)elapsed);
	return matched == events ? (int)matched : -1;
}

/*
 * best_of_three - run a timed scenario and retain the fastest total
 * @kind: legacy or index scenario selector
 * @rules: rule count
 * @log: event log
 * @events: event count
 * @best_ns: best cumulative matcher time
 *
 * Returns: 0 on success, -1 on failure.
 */
static int best_of_three(int kind, unsigned int rules, const char *log,
			 unsigned int events, uint64_t *best_ns)
{
	audit_rule_index_t *index = kind == 1 ? build_exclusive_index(rules) : NULL;
	uint64_t best = UINT64_MAX;
	unsigned int round;

	if (kind == 1 && index == NULL)
		return -1;
	for (round = 0; round < 3; round++) {
		uint64_t elapsed = 0;
		int matched;

		if (kind == 0)
			matched = run_legacy_once(log, rules, events, &elapsed);
		else
			matched = run_index_once(index, log, events, &elapsed);
		if (matched < 0) {
			audit_rule_index_destroy(index);
			return -1;
		}
		if (elapsed < best)
			best = elapsed;
	}
	audit_rule_index_destroy(index);
	*best_ns = best;
	return 0;
}

/*
 * read_vm_hwm_kb - read peak resident set size from /proc
 *
 * Returns: VmHWM in KiB, or 0 when unavailable.
 */
static unsigned long read_vm_hwm_kb(void)
{
	FILE *proc = fopen("/proc/self/status", "r");
	char line[256];
	unsigned long value = 0;

	if (proc == NULL)
		return 0;
	while (fgets(line, sizeof(line), proc) != NULL) {
		if (strncmp(line, "VmHWM:", 6) == 0) {
			if (sscanf(line + 6, "%lu kB", &value) == 1)
				break;
		}
	}
	fclose(proc);
	return value;
}

/*
 * run_soak_window - build one generation and process one event window
 * @rules: rules per generation
 * @events: events in the window
 * @average_ns: average matcher nanoseconds per event
 *
 * Returns: 0 on success, -1 on failure.
 */
static int run_soak_window(unsigned int rules, unsigned int events,
			   double *average_ns)
{
	char *log;
	size_t length;
	audit_rule_index_t *index;
	uint64_t elapsed = 0;
	int matched;

	log = make_event_log(events, rules - 1U, &length);
	if (log == NULL)
		return -1;
	index = build_exclusive_index(rules);
	if (index == NULL) {
		free(log);
		return -1;
	}
	matched = run_index_once(index, log, events, &elapsed);
	audit_rule_index_destroy(index);
	free(log);
	if (matched < 0)
		return -1;
	*average_ns = (double)elapsed / (double)events;
	return 0;
}

/*
 * parse_u32_arg - parse a non-negative unsigned integer option
 * @text: option value
 * @value: destination
 *
 * Returns: 1 on success, 0 on failure.
 */
static int parse_u32_arg(const char *text, unsigned int *value)
{
	char *end;
	unsigned long parsed;

	if (text == NULL || *text == '\0')
		return 0;
	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno != 0 || *end != '\0' || parsed > UINT32_MAX)
		return 0;
	*value = (unsigned int)parsed;
	return 1;
}

int main(int argc, char **argv)
{
	unsigned int rules = DEFAULT_RULES;
	unsigned int events = DEFAULT_EVENTS;
	unsigned int soak_rounds = DEFAULT_SOAK_ROUNDS;
	unsigned int soak_events = DEFAULT_SOAK_EVENTS;
	unsigned int soak_seconds = 0;
	int run_scale = 1;
	int run_soak = 1;
	unsigned int i;

	for (i = 1; i < (unsigned int)argc; i++) {
		if (!strcmp(argv[i], "--rules") && i + 1 < (unsigned int)argc)
			run_scale = parse_u32_arg(argv[++i], &rules);
		else if (!strcmp(argv[i], "--events") &&
			 i + 1 < (unsigned int)argc)
			run_scale = parse_u32_arg(argv[++i], &events);
		else if (!strcmp(argv[i], "--soak-rounds") &&
			 i + 1 < (unsigned int)argc)
			run_soak = parse_u32_arg(argv[++i], &soak_rounds);
		else if (!strcmp(argv[i], "--soak-events") &&
			 i + 1 < (unsigned int)argc)
			run_soak = parse_u32_arg(argv[++i], &soak_events);
		else if (!strcmp(argv[i], "--soak-seconds") &&
			 i + 1 < (unsigned int)argc)
			run_soak = parse_u32_arg(argv[++i], &soak_seconds);
		else if (!strcmp(argv[i], "--quick")) {
			rules = 1000;
			events = 10000;
			soak_rounds = 8;
			soak_events = 500;
		} else if (!strcmp(argv[i], "--no-scale")) {
			run_scale = 0;
		} else if (!strcmp(argv[i], "--no-soak")) {
			run_soak = 0;
		} else {
			fprintf(stderr,
				"usage: %s [--rules N] [--events M] "
				"[--soak-rounds R] [--soak-events E] "
				"[--soak-seconds S] [--quick]\n", argv[0]);
			return 2;
		}
	}
	if (rules == 0 || events == 0 || soak_events == 0) {
		fprintf(stderr, "rule and event counts must be non-zero\n");
		return 2;
	}

	if (run_scale) {
		char *scale_log = make_event_log(events, rules - 1U, NULL);
		char *single_log = make_event_log(events, 0, NULL);
		uint64_t legacy_scaled_ns = 0;
		uint64_t index_scaled_ns = 0;
		uint64_t legacy_single_ns = 0;
		uint64_t index_small_ns = 0;
		double legacy_scaled_tps, index_scaled_tps, single_tps;
		double index_small_tps;
		double retention_ratio, same_scale_ratio, time_ratio;
		int pass;

		if (scale_log == NULL || single_log == NULL) {
			fprintf(stderr, "failed to allocate benchmark logs\n");
			return 1;
		}
		if (best_of_three(0, rules, scale_log, events,
				   &legacy_scaled_ns) != 0 ||
		    best_of_three(1, rules, scale_log, events,
				   &index_scaled_ns) != 0 ||
		    best_of_three(0, 1, single_log, events,
					   &legacy_single_ns) != 0 ||
			    best_of_three(1, 1, single_log, events,
					   &index_small_ns) != 0) {
			fprintf(stderr, "scale benchmark failed\n");
			return 1;
		}
		legacy_scaled_tps = (double)events /
			((double)legacy_scaled_ns / 1.0e9);
		index_scaled_tps = (double)events /
			((double)index_scaled_ns / 1.0e9);
		single_tps = (double)events /
			((double)legacy_single_ns / 1.0e9);
		index_small_tps = (double)events /
			((double)index_small_ns / 1.0e9);
		retention_ratio = index_scaled_tps / index_small_tps;
		same_scale_ratio = index_scaled_tps / legacy_scaled_tps;
		time_ratio = (double)index_scaled_ns /
			(double)legacy_scaled_ns;
		pass = retention_ratio >= THROUGHPUT_RATIO_LIMIT &&
		       same_scale_ratio >= THROUGHPUT_RATIO_LIMIT &&
		       time_ratio <= TIME_RATIO_LIMIT;
		printf("scale rules=%u events=%u rounds=3\n", rules, events);
		printf("legacy_single best_ns=%llu throughput=%.3f/s\n",
		       (unsigned long long)legacy_single_ns, single_tps);
		printf("legacy_scaled best_ns=%llu throughput=%.3f/s\n",
		       (unsigned long long)legacy_scaled_ns,
		       legacy_scaled_tps);
		printf("index_scaled best_ns=%llu throughput=%.3f/s\n",
		       (unsigned long long)index_scaled_ns,
		       index_scaled_tps);
		printf("index_small best_ns=%llu throughput=%.3f/s\n",
		       (unsigned long long)index_small_ns,
		       index_small_tps);
		printf("GATE rule_scale_retention scaled/small ratio=%.4f limit=%.2f pass=%d\n",
		       retention_ratio, THROUGHPUT_RATIO_LIMIT,
		       retention_ratio >= THROUGHPUT_RATIO_LIMIT);
		printf("GATE index_vs_legacy_same_scale throughput_ratio=%.4f limit=%.2f pass=%d\n",
		       same_scale_ratio, THROUGHPUT_RATIO_LIMIT,
		       same_scale_ratio >= THROUGHPUT_RATIO_LIMIT);
		printf("GATE index_vs_legacy_scaled time_ratio=%.4f limit=%.2f pass=%d\n",
		       time_ratio, TIME_RATIO_LIMIT,
		       time_ratio <= TIME_RATIO_LIMIT);
		free(scale_log);
		free(single_log);
		if (!pass) {
			printf("RULE_INDEX_BENCH: RESULT: FAIL\n");
			return 1;
		}
	}

	if (run_soak) {
		double first_avg = 0.0;
		double last_avg = 0.0;
		double trend_ratio;
		unsigned long hwm_kb;
		unsigned int rounds_done = 0;
		uint64_t deadline = 0;
		int pass;

		if (soak_seconds > 0)
			deadline = now_ns() + (uint64_t)soak_seconds *
				UINT64_C(1000000000);
		do {
			double window_avg;

			if (run_soak_window(rules < 1000 ? rules : 1000,
					    soak_events, &window_avg) != 0) {
				fprintf(stderr, "soak window failed\n");
				return 1;
			}
			if (rounds_done == 0)
				first_avg = window_avg;
			last_avg = window_avg;
			rounds_done++;
			if (soak_seconds > 0 && now_ns() >= deadline)
				break;
		} while (soak_seconds == 0 && rounds_done < soak_rounds);
		trend_ratio = last_avg / first_avg;
		hwm_kb = read_vm_hwm_kb();
		pass = trend_ratio <= SOAK_TREND_LIMIT &&
		       (hwm_kb == 0 || hwm_kb <= MEMORY_LIMIT_KB);
		printf("soak rounds=%u events_per_round=%u seconds=%u\n",
		       rounds_done, soak_events, soak_seconds);
		printf("soak first_avg_ns=%.3f last_avg_ns=%.3f trend_ratio=%.4f limit=%.2f\n",
		       first_avg, last_avg, trend_ratio, SOAK_TREND_LIMIT);
		printf("soak vm_hwm_kb=%lu memory_limit_kb=%u\n", hwm_kb,
		       MEMORY_LIMIT_KB);
		printf("GATE soak_trend ratio=%.4f limit=%.2f pass=%d\n",
		       trend_ratio, SOAK_TREND_LIMIT,
		       trend_ratio <= SOAK_TREND_LIMIT);
		printf("GATE memory_hwm kb=%lu limit=%u pass=%d\n", hwm_kb,
		       MEMORY_LIMIT_KB,
		       hwm_kb == 0 || hwm_kb <= MEMORY_LIMIT_KB);
		if (!pass) {
			printf("RULE_INDEX_BENCH: RESULT: FAIL\n");
			return 1;
		}
	}

	printf("RULE_INDEX_BENCH: RESULT: PASS\n");
	return 0;
}
