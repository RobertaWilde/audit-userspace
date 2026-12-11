/* rule_index_test.c -- functional and concurrency tests for rule indexes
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

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "auparse.h"

#define SCALE_RULES 5000U
#define CONCURRENT_THREADS 8U
#define CONCURRENT_ITERATIONS 500U

static const char single_event[] =
	"type=SYSCALL msg=audit(1700000000.123:42): arch=c000003e "
	"syscall=2 success=yes exit=3 pid=1234 ppid=1000 auid=1000 "
	"uid=1000 gid=1000 euid=1000 comm=\"cat\" exe=\"/usr/bin/cat\" "
	"key=\"test-key\"\n";

static const char eoe_event[] =
	"type=SYSCALL msg=audit(1700000001.000:43): arch=c000003e "
	"syscall=2 success=yes exit=0 pid=1235 uid=1000 auid=1000 "
	"comm=\"cat\" key=\"secret\"\n"
	"type=EOE msg=audit(1700000001.000:43):\n";

/*
 * build_index - build an index from a NULL-terminated rule array
 * @rules: expression strings
 * @max_rules: builder capacity
 *
 * Returns: finished index.
 */
static audit_rule_index_t *build_index(const char *const *rules,
				       unsigned int max_rules)
{
	audit_rule_builder_t *builder = audit_rule_builder_new(max_rules);
	unsigned int i;

	assert(builder != NULL);
	for (i = 0; rules[i] != NULL; i++) {
		char *error = NULL;

		assert(audit_rule_builder_add(builder, rules[i], &error) >= 0);
		free(error);
	}
	return audit_rule_builder_finish(builder);
}

/*
 * match_text - parse one event text and match it against an index
 * @index: rule index
 * @text: complete audit event text
 * @result: match result
 *
 * Returns: matcher return code.
 */
static int match_text(audit_rule_index_t *index, const char *text,
		      struct audit_rule_match *result)
{
	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, text);
	int rc;

	assert(au != NULL);
	assert(auparse_next_event(au) > 0);
	rc = audit_rule_index_match(index, au, result);
	auparse_destroy(au);
	return rc;
}

/*
 * test_conjunctive_index - indexed conjunction preserves exact decision
 *
 * Returns: none.
 */
static void test_conjunctive_index(void)
{
	const char *rules[] = {
		"(type r= SYSCALL && syscall i= open && success r= yes)",
		"uid == 1000",
		NULL
	};
	audit_rule_index_t *index = build_index(rules, 16);
	struct audit_rule_match result;
	struct audit_rule_index_stats stats;

	assert(match_text(index, single_event, &result) == 0);
	assert(result.matched == 1);
	assert(result.rule_id == 0);
	assert(result.candidates >= 1);

	audit_rule_index_get_stats(index, &stats);
	assert(stats.rules == 2);
	assert(stats.indexed_rules == 2);
	assert(stats.wildcard_rules == 0);
	assert(stats.index_entries > 0);
	audit_rule_index_destroy(index);
}

/*
 * test_nonmatching_conjunction - one false conjunct rejects an indexed rule
 *
 * Returns: none.
 */
static void test_nonmatching_conjunction(void)
{
	const char *rules[] = {
		"syscall i= open && success r= no",
		NULL
	};
	const char *event =
		"type=SYSCALL msg=audit(1700000002.000:44): arch=c000003e "
		"syscall=2 success=yes exit=3 uid=1000 comm=\"cat\"\n";
	audit_rule_index_t *index = build_index(rules, 4);
	struct audit_rule_match result;

	assert(match_text(index, event, &result) == 0);
	assert(result.matched == 0);
	audit_rule_index_destroy(index);
}

/*
 * test_scale_exclusive_rules - 5000 value rules select one candidate
 *
 * Returns: none.
 */
static void test_scale_exclusive_rules(void)
{
	audit_rule_builder_t *builder = audit_rule_builder_new(SCALE_RULES);
	audit_rule_index_t *index;
	struct audit_rule_match result;
	struct audit_rule_index_stats stats;
	char rule[64];
	unsigned int i;

	assert(builder != NULL);
	for (i = 0; i < SCALE_RULES; i++) {
		char *error = NULL;

		snprintf(rule, sizeof(rule), "uid == %u", i);
		assert(audit_rule_builder_add(builder, rule, &error) ==
		       (int)i);
		free(error);
	}
	index = audit_rule_builder_finish(builder);
	assert(index != NULL);
	assert(match_text(index, single_event, &result) == 0);
	assert(result.matched == 1);
	assert(result.rule_id == 1000U);
	assert(result.candidates == 1);
	assert(result.evaluated == 1);
	audit_rule_index_get_stats(index, &stats);
	assert(stats.rules == SCALE_RULES);
	assert(stats.indexed_rules == SCALE_RULES);
	assert(stats.wildcard_rules == 0);
	assert(stats.index_entries == SCALE_RULES);
	audit_rule_index_destroy(index);
}

/*
 * test_complex_expressions_fallback - OR and NOT retain full evaluation
 *
 * Returns: none.
 */
static void test_complex_expressions_fallback(void)
{
	const char *matching_rules[] = {
		"(uid == 1 || comm i= root)",
		"!(uid == 0)",
		NULL
	};
	const char *matching_event =
		"type=SYSCALL msg=audit(1700000003.000:45): arch=c000003e "
		"syscall=0 uid=2 comm=\"root\"\n";
	const char *nonmatching_event =
		"type=SYSCALL msg=audit(1700000004.000:46): arch=c000003e "
		"syscall=0 uid=0 comm=\"nobody\"\n";
	const char *negation_event =
		"type=SYSCALL msg=audit(1700000005.000:47): arch=c000003e "
		"syscall=0 uid=777 comm=\"nobody\"\n";
	audit_rule_index_t *index = build_index(matching_rules, 8);
	struct audit_rule_match result;

	assert(match_text(index, matching_event, &result) == 0);
	assert(result.matched == 1);
	assert(result.rule_id == 0);
	assert(match_text(index, negation_event, &result) == 0);
	assert(result.matched == 1);
	assert(result.rule_id == 1);
	assert(match_text(index, nonmatching_event, &result) == 0);
	assert(result.matched == 0);
	audit_rule_index_destroy(index);

	const char *or_only_rules[] = {
		"(uid == 1 || comm i= root)",
		NULL
	};
	index = build_index(or_only_rules, 4);
	assert(match_text(index, nonmatching_event, &result) == 0);
	assert(result.matched == 0);
	audit_rule_index_destroy(index);
}

/*
 * test_multi_record_event - all records in one event are searched
 *
 * Returns: none.
 */
static void test_multi_record_event(void)
{
	const char *rules[] = { "comm i= cat", NULL };
	audit_rule_index_t *index = build_index(rules, 4);
	struct audit_rule_match result;

	assert(match_text(index, eoe_event, &result) == 0);
	assert(result.matched == 1);
	assert(result.rule_id == 0);
	audit_rule_index_destroy(index);
}

/*
 * test_rule_limit - the builder enforces a hard generation cap
 *
 * Returns: none.
 */
static void test_rule_limit(void)
{
	audit_rule_builder_t *builder = audit_rule_builder_new(2);
	char *error = NULL;

	assert(builder != NULL);
	assert(audit_rule_builder_add(builder, "uid == 1", &error) == 0);
	free(error);
	error = NULL;
	assert(audit_rule_builder_add(builder, "uid == 2", &error) == 1);
	free(error);
	error = NULL;
	assert(audit_rule_builder_add(builder, "uid == 3", &error) < 0);
	free(error);
	audit_rule_index_t *limited_index = audit_rule_builder_finish(builder);
	assert(limited_index != NULL);
	audit_rule_index_destroy(limited_index);

	assert(audit_rule_builder_new(0) == NULL);
	assert(audit_rule_builder_new(AUDIT_RULE_INDEX_HARD_MAX_RULES + 1)
	       == NULL);
}

static atomic_uint concurrent_errors;
static atomic_uint concurrent_matches;
static audit_rule_index_t *concurrent_index;

/*
 * concurrent_matcher - repeatedly match the same immutable index
 * @arg: thread-owned auparse state with one complete event
 *
 * Returns: NULL.
 */
static void *concurrent_matcher(void *arg)
{
	auparse_state_t *au = arg;
	unsigned int i;

	for (i = 0; i < CONCURRENT_ITERATIONS; i++) {
		struct audit_rule_match result = {0};
		int match_rc = audit_rule_index_match(concurrent_index, au,
						      &result);

		if (match_rc < 0 ||
		    !result.matched || result.rule_id != 0U) {
			atomic_fetch_add_explicit(&concurrent_errors, 1,
						  memory_order_relaxed);
		}
		atomic_fetch_add_explicit(&concurrent_matches, 1,
					  memory_order_relaxed);
	}
	return NULL;
}

/*
 * test_concurrent_matches - many threads share one immutable index safely
 *
 * Returns: none.
 */
static void test_concurrent_matches(void)
{
	pthread_t threads[CONCURRENT_THREADS];
	auparse_state_t *parsers[CONCURRENT_THREADS];
	unsigned int i;

	concurrent_index = build_index((const char *[]){ "uid == 1000", NULL },
				       4);
	atomic_store_explicit(&concurrent_errors, 0, memory_order_relaxed);
	atomic_store_explicit(&concurrent_matches, 0, memory_order_relaxed);
	for (i = 0; i < CONCURRENT_THREADS; i++)
	{
		parsers[i] = auparse_init(AUSOURCE_BUFFER, eoe_event);
		assert(parsers[i] != NULL);
		assert(auparse_next_event(parsers[i]) > 0);
		assert(pthread_create(&threads[i], NULL, concurrent_matcher,
				     parsers[i]) == 0);
	}
	for (i = 0; i < CONCURRENT_THREADS; i++)
		assert(pthread_join(threads[i], NULL) == 0);
	for (i = 0; i < CONCURRENT_THREADS; i++)
		auparse_destroy(parsers[i]);
	assert(atomic_load_explicit(&concurrent_errors,
				    memory_order_relaxed) == 0);
	assert(atomic_load_explicit(&concurrent_matches,
				    memory_order_relaxed) ==
	       CONCURRENT_THREADS * CONCURRENT_ITERATIONS);
	audit_rule_index_destroy(concurrent_index);
	concurrent_index = NULL;
}

/*
 * test_differential_reference - compare index decisions with the old OR tree
 *
 * Returns: none.
 */
static void test_differential_reference(void)
{
	const char *rules[] = {
		"uid == 1000",
		"uid r= 1000",
		"comm i= cat",
		"syscall i= open",
		"success r= yes",
		"type r= SYSCALL",
		"(uid == 2000 || comm i= root)",
		"!(uid == 0)",
		"syscall i= write && success r= no",
		NULL
	};
	const char *events[] = {
		"type=SYSCALL msg=audit(1700000100.000:100): arch=c000003e "
		"syscall=2 success=yes exit=0 uid=1000 auid=1000 comm=\"cat\"\n",
		"type=SYSCALL msg=audit(1700000101.000:101): arch=c000003e "
		"syscall=1 success=no exit=-1 uid=2000 auid=2000 comm=\"cat\"\n",
		"type=SYSCALL msg=audit(1700000102.000:102): arch=c000003e "
		"syscall=59 success=yes exit=0 uid=0 auid=0 comm=\"root\"\n",
		"type=SYSCALL msg=audit(1700000103.000:103): arch=c000003e "
		"syscall=0 success=yes exit=0 uid=3000 auid=3000 comm=\"ls\"\n",
		NULL
	};
	audit_rule_index_t *index = build_index(rules, 32);
	struct audit_rule_match result;
	unsigned int event_index;

	for (event_index = 0; events[event_index] != NULL; event_index++) {
		auparse_state_t *index_au = auparse_init(AUSOURCE_BUFFER,
							 events[event_index]);
		auparse_state_t *reference_au = auparse_init(AUSOURCE_BUFFER,
							     events[event_index]);
		char *error = NULL;
		const char *const *rule;
		int reference_rc;

		assert(index_au != NULL && reference_au != NULL);
		assert(auparse_next_event(index_au) > 0);
		assert(auparse_next_event(reference_au) > 0);
		for (rule = rules; *rule != NULL; rule++) {
			assert(ausearch_add_expression(reference_au, *rule,
							&error,
							AUSEARCH_RULE_OR) == 0);
			free(error);
			error = NULL;
		}
		assert(audit_rule_index_match(index, index_au, &result) == 0);
		reference_rc = ausearch_cur_event(reference_au);
		assert(reference_rc >= 0);
		assert(result.matched == (reference_rc > 0));
		auparse_destroy(index_au);
		auparse_destroy(reference_au);
	}
	audit_rule_index_destroy(index);
}

int main(void)
{
	test_conjunctive_index();
	test_nonmatching_conjunction();
	test_scale_exclusive_rules();
	test_complex_expressions_fallback();
	test_multi_record_event();
	test_rule_limit();
	test_concurrent_matches();
	test_differential_reference();
	printf("rule_index_test: all tests passed\n");
	return 0;
}
