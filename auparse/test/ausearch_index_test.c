/* ausearch_index_test.c -- indexed rule matching boundary tests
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
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place, Suite 330, Boston, MA  02111-1307  USA
 */

#include "config.h"
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "auparse.h"

#define RULES 5000
#define EVENTS 100000

/*
 * monotonic_ns - return a monotonic timestamp in nanoseconds
 *
 * Returns: current monotonic time.
 */
static uint64_t monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) + now.tv_nsec;
}

/*
 * add_rule - stage one expression and fail the test on any parser error
 * @index: rule index
 * @rule: expression text
 *
 * Returns: assigned rule id.
 */
static int add_rule(ausearch_index_t *index, const char *rule)
{
	char *error = NULL;
	int id = ausearch_index_add_expression(index, rule, &error);

	if (id < 0) {
		fprintf(stderr, "failed to add rule '%s': %s\n", rule,
			error ? error : "unknown error");
		free(error);
		assert(0);
	}
	free(error);
	return id;
}

/*
 * parse_event - parse one complete event and position the cursor on it
 * @text: one or more audit records
 *
 * Returns: parser state.
 */
static auparse_state_t *parse_event(const char *text)
{
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, text);

	assert(au != NULL);
	assert(auparse_next_event(au) > 0);
	return au;
}

/*
 * match_event - parse one event and run the index matcher
 * @index: rule index
 * @event: audit event text
 * @result: match result
 *
 * Returns: match status from ausearch_index_match.
 */
static int match_event(ausearch_index_t *index, const char *event,
		       struct ausearch_index_match *result)
{
	auparse_state_t *au = parse_event(event);
	int rc = ausearch_index_match(index, au, result);

	auparse_destroy(au);
	return rc;
}

/*
 * test_all_wildcard_match - regex-only rules match without evaluating all
 *
 * Returns: none.
 */
static void test_all_wildcard_match(void)
{
	ausearch_index_t *index = ausearch_index_create(1, 0);
	struct ausearch_index_match result;
	struct ausearch_index_stats stats;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(index != NULL);
	assert(add_rule(index, "\\regexp \".*\"") == 0);
	assert(add_rule(index, "\\regexp \".*\"") == 1);
	assert(add_rule(index, "\\regexp \".*\"") == 2);
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 1);
	assert(result.degraded == 0);
	assert(result.candidates == 3);
	assert(result.evaluated_rules == 1);
	ausearch_index_get_stats(index, &stats);
	assert(stats.rules == 3);
	assert(stats.wildcard_rules == 3);
	assert(stats.index_entries == 0);
	ausearch_index_destroy(index);
}

/*
 * test_all_wildcard_budget - wildcard rules are bounded and summarised
 *
 * Returns: none.
 */
static void test_all_wildcard_budget(void)
{
	ausearch_index_t *index = ausearch_index_create(2, 0);
	struct ausearch_index_match result;
	struct ausearch_index_stats stats;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(index != NULL);
	assert(add_rule(index, "\\regexp \"never-match-this\"") == 0);
	assert(add_rule(index, "\\regexp \"never-match-this\"") == 1);
	assert(add_rule(index, "\\regexp \"never-match-this\"") == 2);
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 0);
	assert(result.degraded == 1);
	assert(result.candidates == 3);
	assert(result.evaluated_rules == 2);
	assert(strstr(result.summary, "degraded=1") != NULL);
	assert(strstr(result.summary, "reason=budget-exhausted") != NULL);
	ausearch_index_get_stats(index, &stats);
	assert(stats.events == 1);
	assert(stats.degraded_events == 1);
	assert(stats.budget_exhausted == 1);
	ausearch_index_destroy(index);
}

/*
 * test_mutually_exclusive_rules - one indexed value selects one of 5000 rules
 *
 * Returns: none.
 */
static void test_mutually_exclusive_rules(void)
{
	ausearch_index_t *index = ausearch_index_create(64, 0);
	struct ausearch_index_match result;
	struct ausearch_index_stats stats;
	char rule[64];
	unsigned int i;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=004999 auid=004999 "
		"comm=\"test\"\n";

	assert(index != NULL);
	for (i = 0; i < RULES; i++) {
		snprintf(rule, sizeof(rule), "uid == %u", i);
		assert(add_rule(index, rule) == (int)i);
	}
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 1);
	assert(result.degraded == 0);
	assert(result.matched_rule == RULES - 1);
	assert(result.candidates == 1);
	assert(result.evaluated_rules == 1);
	ausearch_index_get_stats(index, &stats);
	assert(stats.rules == RULES);
	assert(stats.index_entries == RULES);
	assert(stats.dimensions == 1);
	ausearch_index_destroy(index);
}

/*
 * test_interpreted_dimension - interpreted syscall names are indexed
 *
 * Returns: none.
 */
static void test_interpreted_dimension(void)
{
	ausearch_index_t *index = ausearch_index_create(8, 0);
	struct ausearch_index_match result;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=2 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(index != NULL);
	assert(add_rule(index, "syscall i= open") == 0);
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 1);
	assert(result.degraded == 0);
	assert(result.candidates == 1);
	ausearch_index_destroy(index);
}

/*
 * test_record_type_dimension - virtual record-type equality is indexed
 *
 * Returns: none.
 */
static void test_record_type_dimension(void)
{
	ausearch_index_t *index = ausearch_index_create(8, 0);
	struct ausearch_index_match result;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(index != NULL);
	assert(add_rule(index, "\\record_type == SYSCALL") == 0);
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 1);
	assert(result.degraded == 0);
	assert(result.candidates == 1);
	ausearch_index_destroy(index);
}

/*
 * test_exact_budget - exact exhaustion is complete, one more rule degrades
 *
 * Returns: none.
 */
static void test_exact_budget(void)
{
	ausearch_index_t *exact = ausearch_index_create(2, 0);
	ausearch_index_t *over = ausearch_index_create(2, 0);
	struct ausearch_index_match result;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(exact != NULL && over != NULL);
	assert(add_rule(exact, "\\regexp \"never-match-this\"") == 0);
	assert(add_rule(exact, "\\regexp \"never-match-this\"") == 1);
	assert(ausearch_index_commit(exact) == 0);
	assert(match_event(exact, event, &result) == 0);
	assert(result.matched == 0);
	assert(result.degraded == 0);
	assert(result.candidates == 2);
	assert(result.evaluated_rules == 2);

	assert(add_rule(over, "\\regexp \"never-match-this\"") == 0);
	assert(add_rule(over, "\\regexp \"never-match-this\"") == 1);
	assert(add_rule(over, "\\regexp \"never-match-this\"") == 2);
	assert(ausearch_index_commit(over) == 0);
	assert(match_event(over, event, &result) == 0);
	assert(result.matched == 0);
	assert(result.degraded == 1);
	assert(result.candidates == 3);
	assert(result.evaluated_rules == 2);

	ausearch_index_destroy(exact);
	ausearch_index_destroy(over);
}

/*
 * test_empty_ruleset - an empty configuration has a defined no-match result
 *
 * Returns: none.
 */
static void test_empty_ruleset(void)
{
	ausearch_index_t *index = ausearch_index_create(16, 0);
	struct ausearch_index_match result;
	const char *event =
		"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
		"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

	assert(index != NULL);
	assert(ausearch_index_commit(index) == 0);
	assert(match_event(index, event, &result) == 0);
	assert(result.matched == 0);
	assert(result.degraded == 0);
	assert(result.candidates == 0);
	assert(result.evaluated_rules == 0);
	ausearch_index_destroy(index);
}

static volatile int concurrent_stop;
static volatile int concurrent_errors;
static ausearch_index_t *concurrent_index;
static const char *concurrent_event =
	"type=SYSCALL msg=audit(1.001:1): arch=c000003e syscall=0 "
	"success=yes exit=0 pid=1 uid=0 auid=0 comm=\"test\"\n";

/*
 * concurrent_loader - replace rule generations while matching is active
 *
 * Returns: NULL.
 */
static void *concurrent_loader(void *unused)
{
	char rule[64];
	unsigned int round;
	unsigned int i;

	(void)unused;
	for (round = 0; round < 32; round++) {
		for (i = 0; i < 100; i++) {
			snprintf(rule, sizeof(rule), "uid == %u",
				 (round * 100 + i) % 32);
			if (add_rule(concurrent_index, rule) < 0)
				__atomic_store_n(&concurrent_errors, 1,
						 __ATOMIC_RELAXED);
		}
		if (ausearch_index_commit(concurrent_index) < 0)
			__atomic_store_n(&concurrent_errors, 1,
					 __ATOMIC_RELAXED);
	}
	return NULL;
}

/*
 * concurrent_matcher - continuously match while generations are swapped
 *
 * Returns: NULL.
 */
static void *concurrent_matcher(void *unused)
{
	int matches = 0;

	(void)unused;
	while (!__atomic_load_n(&concurrent_stop, __ATOMIC_RELAXED)) {
		auparse_state_t *au = parse_event(concurrent_event);
		struct ausearch_index_match result;

		if (ausearch_index_match(concurrent_index, au, &result) < 0)
			__atomic_store_n(&concurrent_errors, 1,
					 __ATOMIC_RELAXED);
		auparse_destroy(au);
		matches++;
	}
	assert(matches > 0);
	return NULL;
}

/*
 * test_concurrent_load - concurrent add, commit, and match are stable
 *
 * Returns: none.
 */
static void test_concurrent_load(void)
{
	pthread_t matcher;
	pthread_t loader;

	concurrent_index = ausearch_index_create(32, 0);
	assert(concurrent_index != NULL);
	assert(add_rule(concurrent_index, "uid == 0") == 0);
	assert(ausearch_index_commit(concurrent_index) == 0);
	__atomic_store_n(&concurrent_stop, 0, __ATOMIC_RELAXED);
	__atomic_store_n(&concurrent_errors, 0, __ATOMIC_RELAXED);
	assert(pthread_create(&matcher, NULL, concurrent_matcher, NULL) == 0);
	assert(pthread_create(&loader, NULL, concurrent_loader, NULL) == 0);
	assert(pthread_join(loader, NULL) == 0);
	__atomic_store_n(&concurrent_stop, 1, __ATOMIC_RELAXED);
	assert(pthread_join(matcher, NULL) == 0);
	assert(__atomic_load_n(&concurrent_errors, __ATOMIC_RELAXED) == 0);
	ausearch_index_destroy(concurrent_index);
	concurrent_index = NULL;
}

/*
 * test_match_performance - 5000 rules and 100000 matches stay under one second
 *
 * Returns: none.
 */
static void test_match_performance(void)
{
	ausearch_index_t *index = ausearch_index_create(64, 0);
	auparse_state_t *au;
	struct ausearch_index_match result;
	char *event_log;
	char line[160];
	size_t used = 0;
	uint64_t match_elapsed = 0;
	uint64_t started;
	uint64_t total_elapsed;
	char rule[64];
	unsigned int matched = 0;
	unsigned int i;

	assert(index != NULL);
	for (i = 0; i < RULES; i++) {
		snprintf(rule, sizeof(rule), "uid == %u", i);
		assert(add_rule(index, rule) == (int)i);
	}
	assert(ausearch_index_commit(index) == 0);
	event_log = malloc((size_t)EVENTS * sizeof(line));
	assert(event_log != NULL);
	for (i = 0; i < EVENTS; i++) {
		int length = snprintf(line, sizeof(line),
			"type=SYSCALL msg=audit(%u.001:%u): arch=c000003e "
			"syscall=0 success=yes exit=0 pid=1 uid=4999 "
			"auid=4999 comm=\"test\"\n", 1000000U + i, i);

		assert(length > 0 && (size_t)length < sizeof(line));
		memcpy(event_log + used, line, (size_t)length);
		used += (size_t)length;
	}
	au = auparse_init(AUSOURCE_BUFFER, event_log);
	assert(au != NULL);
	started = monotonic_ns();
	while (auparse_next_event(au) > 0) {
		assert(ausearch_index_match(index, au, &result) == 0);
		assert(result.matched == 1);
		assert(result.degraded == 0);
		match_elapsed += result.elapsed_ns;
		matched++;
	}
	total_elapsed = monotonic_ns() - started;
	assert(matched == EVENTS);
	fprintf(stderr,
		"index matcher: %u rules, %u events, %.3f s match,"
		" %.3f s parse+match\n", RULES, matched,
		(double)match_elapsed / 1000000000.0,
		(double)total_elapsed / 1000000000.0);
	assert(match_elapsed < UINT64_C(1000000000));
#ifndef __SANITIZE_ADDRESS__
	assert(total_elapsed < UINT64_C(1000000000));
#endif
	auparse_destroy(au);
	free(event_log);
	ausearch_index_destroy(index);
}

/*
 * test_budget_performance - 5000 wildcard rules are bounded per event
 *
 * Returns: none.
 */
static void test_budget_performance(void)
{
	ausearch_index_t *index = ausearch_index_create(16, 0);
	auparse_state_t *au;
	struct ausearch_index_match result;
	char *event_log;
	char line[160];
	size_t used = 0;
	uint64_t match_elapsed = 0;
	uint64_t started;
	uint64_t total_elapsed;
	unsigned int degraded = 0;
	unsigned int i;

	assert(index != NULL);
	for (i = 0; i < RULES; i++)
		assert(add_rule(index, "\\regexp \"never-match-this\"") == (int)i);
	assert(ausearch_index_commit(index) == 0);
	event_log = malloc((size_t)EVENTS * sizeof(line));
	assert(event_log != NULL);
	for (i = 0; i < EVENTS; i++) {
		int length = snprintf(line, sizeof(line),
			"type=SYSCALL msg=audit(%u.001:%u): arch=c000003e "
			"syscall=0 success=yes exit=0 pid=1 uid=4999 "
			"auid=4999 comm=\"test\"\n", 2000000U + i, i);

		assert(length > 0 && (size_t)length < sizeof(line));
		memcpy(event_log + used, line, (size_t)length);
		used += (size_t)length;
	}
	au = auparse_init(AUSOURCE_BUFFER, event_log);
	assert(au != NULL);
	started = monotonic_ns();
	while (auparse_next_event(au) > 0) {
		assert(ausearch_index_match(index, au, &result) == 0);
		assert(result.degraded == 1);
		assert(result.evaluated_rules == 16);
		assert(strstr(result.summary, "degraded=1") != NULL);
		match_elapsed += result.elapsed_ns;
		degraded++;
	}
	total_elapsed = monotonic_ns() - started;
	assert(degraded == EVENTS);
	fprintf(stderr,
		"budget matcher: %u wildcard rules, %u events, %.3f s match,"
		" %.3f s parse+match\n", RULES, degraded,
		(double)match_elapsed / 1000000000.0,
		(double)total_elapsed / 1000000000.0);
	assert(match_elapsed < UINT64_C(1000000000));
#ifndef __SANITIZE_ADDRESS__
	assert(total_elapsed < UINT64_C(1000000000));
#endif
	auparse_destroy(au);
	free(event_log);
	ausearch_index_destroy(index);
}

/*
 * main - execute all indexed-rule boundary and performance tests
 *
 * Returns: 0 on success.
 */
int main(void)
{
	test_all_wildcard_match();
	test_all_wildcard_budget();
	test_mutually_exclusive_rules();
	test_interpreted_dimension();
	test_record_type_dimension();
	test_exact_budget();
	test_empty_ruleset();
	test_concurrent_load();
	test_match_performance();
	test_budget_performance();
	return 0;
}
