/* rule-index.c -- bounded inverted index for ausearch expressions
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
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "auparse.h"
#include "ellist.h"
#include "expression.h"
#include "internal.h"
#include "nvlist.h"
#include "rnode.h"

#define RULE_INDEX_MAX_PREDICATES 500000U
#define RULE_INDEX_MIN_BUCKETS 16U

enum rule_key_kind {
	RULE_KEY_RAW = 1,
	RULE_KEY_INTERPRETED = 2,
	RULE_KEY_VALUE = 3,
	RULE_KEY_RECORD_TYPE = 4
};

struct rule_entry {
	struct expr *expr;
	char *text;
	unsigned int predicate_count;
};

struct rule_predicate {
	uint64_t key;
	unsigned int rule;
	unsigned char kind;
	const char *field;
};

struct rule_posting {
	unsigned int *rules;
	unsigned int count;
	unsigned int capacity;
};

struct rule_hash_entry {
	uint64_t key;
	struct rule_posting posting;
};

struct rule_dimension {
	unsigned char kind;
	const char *field;
};

struct audit_rule_index {
	unsigned int max_rules;
	unsigned int rule_count;
	unsigned int indexed_rule_count;
	unsigned int predicate_count;
	unsigned int dimension_count;
	struct rule_dimension *dimensions;
	struct rule_entry *rules;
	unsigned int bucket_count;
	struct rule_hash_entry *buckets;
	unsigned int *wildcards;
	unsigned int wildcard_count;
	size_t table_bytes;
	_Atomic uint64_t events;
	_Atomic uint64_t matched_events;
	_Atomic uint64_t candidate_visits;
	_Atomic uint64_t evaluated_rules;
	_Atomic uint64_t max_candidates;
};

struct audit_rule_builder {
	unsigned int max_rules;
	struct rule_entry *rules;
	unsigned int rule_count;
	unsigned int rule_capacity;
	struct rule_predicate *predicates;
	unsigned int predicate_count;
	unsigned int predicate_capacity;
};

struct rule_match_scratch {
	uint64_t *seen;
	unsigned int *candidates;
	size_t capacity;
	uint64_t token;
};

static pthread_key_t rule_scratch_key;
static pthread_once_t rule_scratch_once = PTHREAD_ONCE_INIT;

/*
 * rule_monotonic_ns - read a monotonic clock for matcher timing
 *
 * Returns: monotonic time in nanoseconds.
 */
static uint64_t rule_monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) +
		(uint64_t)now.tv_nsec;
}

/*
 * rule_hash_bytes - append bytes to an FNV-1a hash
 * @data: bytes to hash
 * @length: number of bytes
 * @hash: current hash value
 *
 * Returns: updated hash.
 */
static uint64_t rule_hash_bytes(const unsigned char *data, size_t length,
				uint64_t hash)
{
	size_t i;

	for (i = 0; i < length; i++) {
		hash ^= data[i];
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

/*
 * rule_hash_string - hash a NUL-terminated string
 * @value: string to hash
 *
 * Returns: FNV-1a hash.
 */
static uint64_t rule_hash_string(const char *value)
{
	uint64_t hash = UINT64_C(1469598103934665603);

	if (value != NULL)
		hash = rule_hash_bytes((const unsigned char *)value,
				       strlen(value), hash);
	return hash;
}

/*
 * rule_make_key - build the lookup key for one equality dimension
 * @kind: dimension kind
 * @field: field name, or an empty string for record type
 * @value: canonical comparison value
 *
 * Returns: combined 64-bit lookup key.
 */
static uint64_t rule_make_key(unsigned char kind, const char *field,
			      const char *value)
{
	uint64_t hash = UINT64_C(1469598103934665603);
	unsigned char key_kind = kind;

	hash = rule_hash_bytes(&key_kind, sizeof(key_kind), hash);
	hash = rule_hash_bytes((const unsigned char *)(field ? field : ""),
			       strlen(field ? field : ""), hash);
	hash = rule_hash_bytes((const unsigned char *)"\0", 1, hash);
	hash = rule_hash_bytes((const unsigned char *)(value ? value : ""),
			       strlen(value ? value : ""), hash);
	return hash;
}

/*
 * rule_parse_u32 - parse a canonical unsigned 32-bit decimal value
 * @text: input text
 * @value: destination for parsed value
 *
 * Returns: 1 on success, 0 if the text is not a valid u32 decimal.
 */
static int rule_parse_u32(const char *text, uint32_t *value)
{
	unsigned long parsed;
	char *end;

	if (text == NULL || *text == '\0' || *text < '0' || *text > '9')
		return 0;
	errno = 0;
	parsed = strtoul(text, &end, 10);
	if (errno != 0 || *end != '\0' || parsed > UINT32_MAX)
		return 0;
	*value = (uint32_t)parsed;
	return 1;
}

/*
 * rule_builder_reserve_rules - ensure room for one more rule
 * @builder: rule builder
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int rule_builder_reserve_rules(struct audit_rule_builder *builder)
{
	struct rule_entry *rules;
	unsigned int capacity;

	if (builder->rule_count < builder->rule_capacity)
		return 0;
	capacity = builder->rule_capacity ? builder->rule_capacity * 2 : 16;
	if (capacity > builder->max_rules)
		capacity = builder->max_rules;
	rules = realloc(builder->rules, capacity * sizeof(*rules));
	if (rules == NULL)
		return -1;
	builder->rules = rules;
	builder->rule_capacity = capacity;
	return 0;
}

/*
 * rule_builder_add_predicate - append one indexed equality constraint
 * @builder: rule builder
 * @rule_id: owning rule id
 * @kind: dimension kind
 * @field: expression field name
 * @value: canonical rule value
 * @predicate_count: number of predicates collected for the rule
 *
 * Returns: 0 on success, -1 when the bounded predicate table is full or
 * memory allocation fails.
 */
static int rule_builder_add_predicate(struct audit_rule_builder *builder,
				      unsigned int rule_id,
				      unsigned char kind, const char *field,
				      const char *value,
				      unsigned int *predicate_count)
{
	struct rule_predicate *predicates;
	unsigned int capacity;
	uint64_t key;

	if (builder->predicate_count >= RULE_INDEX_MAX_PREDICATES) {
		errno = ENOSPC;
		return -1;
	}
	if (builder->predicate_count == builder->predicate_capacity) {
		capacity = builder->predicate_capacity ?
			builder->predicate_capacity * 2 : 64;
		if (capacity > RULE_INDEX_MAX_PREDICATES)
			capacity = RULE_INDEX_MAX_PREDICATES;
		predicates = realloc(builder->predicates,
				     capacity * sizeof(*predicates));
		if (predicates == NULL)
			return -1;
		builder->predicates = predicates;
		builder->predicate_capacity = capacity;
	}
	key = rule_make_key(kind, field, value);
	builder->predicates[builder->predicate_count].key = key;
	builder->predicates[builder->predicate_count].rule = rule_id;
	builder->predicates[builder->predicate_count].kind = kind;
	builder->predicates[builder->predicate_count].field = field;
	builder->predicate_count++;
	(*predicate_count)++;
	return 0;
}

/*
 * rule_collect_constraints - collect equality constraints from an AND tree
 * @expression: parsed rule expression
 * @builder: rule builder
 * @rule_id: owning rule id
 * @predicate_count: collected predicate count
 *
 * Only conjunction nodes are traversed. Comparisons inside OR, NOT or other
 * complex subtrees are deliberately left out so the inverted index never
 * claims a candidate that the full expression could not reach.
 *
 * Returns: 0 on success, -1 on resource exhaustion.
 */
static int rule_collect_constraints(const struct expr *expression,
				    struct audit_rule_builder *builder,
				    unsigned int rule_id,
				    unsigned int *predicate_count)
{
	char numeric_value[32];
	int rc = 0;

	switch (expression->op) {
	case EO_AND:
		rc = rule_collect_constraints(expression->v.sub[0], builder,
					     rule_id, predicate_count);
		if (rc == 0)
			rc = rule_collect_constraints(expression->v.sub[1],
						       builder, rule_id,
						       predicate_count);
		break;

	case EO_RAW_EQ:
		if (!expression->virtual_field &&
		    expression->v.p.field.name != NULL &&
		    expression->v.p.value.string != NULL)
			rc = rule_builder_add_predicate(builder, rule_id,
				RULE_KEY_RAW, expression->v.p.field.name,
				expression->v.p.value.string,
				predicate_count);
		break;

	case EO_INTERPRETED_EQ:
		if (!expression->virtual_field &&
		    expression->v.p.field.name != NULL &&
		    expression->v.p.value.string != NULL)
			rc = rule_builder_add_predicate(builder, rule_id,
				RULE_KEY_INTERPRETED,
				expression->v.p.field.name,
				expression->v.p.value.string,
				predicate_count);
		break;

	case EO_VALUE_EQ:
		if (expression->virtual_field &&
		    expression->v.p.field.id == EF_RECORD_TYPE) {
			snprintf(numeric_value, sizeof(numeric_value), "%d",
				 expression->v.p.value.int_value);
			rc = rule_builder_add_predicate(builder, rule_id,
				RULE_KEY_RECORD_TYPE, "", numeric_value,
				predicate_count);
		} else if (!expression->virtual_field &&
			   expression->numeric_field) {
			snprintf(numeric_value, sizeof(numeric_value), "%u",
				 expression->v.p.unsigned_val);
			rc = rule_builder_add_predicate(builder, rule_id,
				RULE_KEY_VALUE, expression->v.p.field.name,
				numeric_value, predicate_count);
		}
		break;

	default:
		break;
	}
	return rc;
}

/*
 * audit_rule_builder_new - allocate a bounded rule builder
 * @max_rules: maximum number of rules accepted by this generation
 *
 * Returns: builder pointer, or NULL on invalid argument/allocation failure.
 */
audit_rule_builder_t *audit_rule_builder_new(unsigned int max_rules)
{
	struct audit_rule_builder *builder;

	if (max_rules == 0 || max_rules > AUDIT_RULE_INDEX_HARD_MAX_RULES) {
		errno = EINVAL;
		return NULL;
	}
	builder = calloc(1, sizeof(*builder));
	if (builder == NULL)
		return NULL;
	builder->max_rules = max_rules;
	return builder;
}

/*
 * audit_rule_builder_add - parse and stage one expression
 * @builder: rule builder
 * @expression: ausearch expression text
 * @error: optional parser error destination; caller frees *error
 *
 * Returns: assigned rule id on success, -1 on failure.
 */
int audit_rule_builder_add(struct audit_rule_builder *builder,
			   const char *expression, char **error)
{
	struct expr *parsed;
	char *text;
	unsigned int rule_id;

	if (builder == NULL || expression == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (builder->rule_count >= builder->max_rules) {
		if (error != NULL)
			*error = strdup("rule count limit reached");
		errno = ENOSPC;
		return -1;
	}
	parsed = expr_parse(expression, error);
	if (parsed == NULL) {
		if (error != NULL && *error == NULL)
			*error = strdup("expression parse failed");
		errno = EINVAL;
		return -1;
	}
	text = strdup(expression);
	if (text == NULL) {
		expr_free(parsed);
		return -1;
	}
	if (rule_builder_reserve_rules(builder) != 0) {
		free(text);
		expr_free(parsed);
		return -1;
	}
	rule_id = builder->rule_count;
	builder->rules[rule_id].expr = parsed;
	builder->rules[rule_id].text = text;
	builder->rules[rule_id].predicate_count = 0;
	if (rule_collect_constraints(parsed, builder, rule_id,
				     &builder->rules[rule_id].predicate_count)
	    != 0) {
		expr_free(parsed);
		free(text);
		memset(&builder->rules[rule_id], 0,
		       sizeof(builder->rules[rule_id]));
		return -1;
	}
	builder->rule_count++;
	return (int)rule_id;
}

/*
 * audit_rule_builder_free - release a builder and all staged expressions
 * @builder: builder to free, or NULL
 *
 * Returns: none.
 */
void audit_rule_builder_free(struct audit_rule_builder *builder)
{
	unsigned int i;

	if (builder == NULL)
		return;
	for (i = 0; i < builder->rule_count; i++) {
		expr_free(builder->rules[i].expr);
		free(builder->rules[i].text);
	}
	free(builder->rules);
	free(builder->predicates);
	free(builder);
}

/*
 * rule_posting_add - append a rule id to a hash-key posting list
 * @posting: destination posting list
 * @rule_id: rule to add
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int rule_posting_add(struct rule_posting *posting,
			    unsigned int rule_id)
{
	unsigned int capacity;
	unsigned int *rules;

	if (posting->count == posting->capacity) {
		capacity = posting->capacity ? posting->capacity * 2 : 4;
		rules = realloc(posting->rules, capacity * sizeof(*rules));
		if (rules == NULL)
			return -1;
		posting->rules = rules;
		posting->capacity = capacity;
	}
	posting->rules[posting->count++] = rule_id;
	return 0;
}

/*
 * rule_hash_lookup - find the posting for a key in an open-addressing table
 * @index: built index
 * @key: lookup key
 *
 * Returns: posting pointer, or NULL when the key is absent.
 */
static struct rule_posting *rule_hash_lookup(const struct audit_rule_index *index,
					    uint64_t key)
{
	size_t mask;
	size_t position;

	if (index->buckets == NULL || index->bucket_count == 0)
		return NULL;
	mask = (size_t)index->bucket_count - 1;
	position = (size_t)key & mask;
	while (index->buckets[position].posting.rules != NULL) {
		if (index->buckets[position].key == key)
			return &index->buckets[position].posting;
		position = (position + 1) & mask;
	}
	return NULL;
}

/*
 * rule_next_power_of_two - return the smallest power of two not below value
 * @value: requested minimum
 *
 * Returns: power-of-two bucket count, capped at the predicate resource limit.
 */
static unsigned int rule_next_power_of_two(unsigned int value)
{
	unsigned int result = RULE_INDEX_MIN_BUCKETS;

	while (result < value && result < (1U << 20))
		result <<= 1;
	return result;
}

/*
 * audit_rule_builder_finish - build an immutable matching generation
 * @builder: populated builder; the builder is consumed on return
 *
 * Returns: index pointer on success, NULL on failure.
 */
audit_rule_index_t *audit_rule_builder_finish(struct audit_rule_builder *builder)
{
	struct audit_rule_index *index;
	unsigned int bucket_request;
	unsigned int i;

	if (builder == NULL) {
		errno = EINVAL;
		return NULL;
	}
	index = calloc(1, sizeof(*index));
	if (index == NULL)
		goto fail;
	index->max_rules = builder->max_rules;
	index->rule_count = builder->rule_count;
	index->predicate_count = builder->predicate_count;
	index->rules = builder->rules;
	builder->rules = NULL;
	index->wildcards = malloc(index->rule_count ?
				  index->rule_count * sizeof(*index->wildcards)
				  : 1);
	if (index->wildcards == NULL)
		goto fail;
	index->dimensions = malloc(builder->predicate_count ?
		builder->predicate_count * sizeof(*index->dimensions) : 1);
	if (index->dimensions == NULL)
		goto fail;

	for (i = 0; i < index->rule_count; i++) {
		if (index->rules[i].predicate_count == 0)
			index->wildcards[index->wildcard_count++] = i;
		else
			index->indexed_rule_count++;
	}
	for (i = 0; i < builder->predicate_count; i++) {
		struct rule_predicate *predicate = &builder->predicates[i];
		unsigned int d;

		for (d = 0; d < index->dimension_count; d++) {
			if (index->dimensions[d].kind == predicate->kind &&
			    strcmp(index->dimensions[d].field,
				   predicate->field) == 0)
				break;
		}
		if (d == index->dimension_count) {
			index->dimensions[index->dimension_count].kind =
				predicate->kind;
			index->dimensions[index->dimension_count].field =
				predicate->field;
			index->dimension_count++;
		}
	}

	bucket_request = RULE_INDEX_MIN_BUCKETS;
	if (builder->predicate_count > 0) {
		bucket_request = rule_next_power_of_two(
			(builder->predicate_count * 10U + 6U) / 7U);
	}
	index->bucket_count = bucket_request;
	index->buckets = calloc(index->bucket_count,
				sizeof(*index->buckets));
	if (index->buckets == NULL)
		goto fail;
	for (i = 0; i < builder->predicate_count; i++) {
		struct rule_predicate *predicate = &builder->predicates[i];
		size_t mask = (size_t)index->bucket_count - 1;
		size_t position = (size_t)predicate->key & mask;
		struct rule_hash_entry *entry;

		while (index->buckets[position].posting.rules != NULL &&
		       index->buckets[position].key != predicate->key)
			position = (position + 1) & mask;
		entry = &index->buckets[position];
		if (entry->posting.rules == NULL)
			entry->key = predicate->key;
		if (rule_posting_add(&entry->posting, predicate->rule) != 0)
			goto fail;
	}
	index->table_bytes = index->bucket_count * sizeof(*index->buckets);
	index->table_bytes += index->wildcard_count * sizeof(*index->wildcards);
	index->table_bytes += index->dimension_count *
		sizeof(*index->dimensions);
	atomic_init(&index->events, 0);
	atomic_init(&index->matched_events, 0);
	atomic_init(&index->candidate_visits, 0);
	atomic_init(&index->evaluated_rules, 0);
	atomic_init(&index->max_candidates, 0);

	free(builder->predicates);
	free(builder);
	return index;

fail:
	audit_rule_index_destroy(index);
	audit_rule_builder_free(builder);
	return NULL;
}

/*
 * audit_rule_index_destroy - free an immutable index generation
 * @index: index to free, or NULL
 *
 * Returns: none.
 */
void audit_rule_index_destroy(struct audit_rule_index *index)
{
	unsigned int i;

	if (index == NULL)
		return;
	for (i = 0; i < index->rule_count; i++) {
		expr_free(index->rules[i].expr);
		free(index->rules[i].text);
	}
	free(index->rules);
	if (index->buckets != NULL) {
		for (i = 0; i < index->bucket_count; i++)
			free(index->buckets[i].posting.rules);
	}
	free(index->buckets);
	free(index->wildcards);
	free(index->dimensions);
	free(index);
}

/*
 * audit_rule_index_get_stats - copy counter and shape statistics
 * @index: built index
 * @stats: caller-provided statistics destination
 *
 * Returns: none.
 */
void audit_rule_index_get_stats(const struct audit_rule_index *index,
			       struct audit_rule_index_stats *stats)
{
	if (index == NULL || stats == NULL)
		return;
	memset(stats, 0, sizeof(*stats));
	stats->events = atomic_load_explicit(&index->events,
					      memory_order_relaxed);
	stats->matched_events = atomic_load_explicit(&index->matched_events,
						    memory_order_relaxed);
	stats->candidate_visits = atomic_load_explicit(&index->candidate_visits,
						       memory_order_relaxed);
	stats->evaluated_rules = atomic_load_explicit(&index->evaluated_rules,
						      memory_order_relaxed);
	stats->max_candidates = atomic_load_explicit(&index->max_candidates,
						     memory_order_relaxed);
	stats->rules = index->rule_count;
	stats->indexed_rules = index->indexed_rule_count;
	stats->wildcard_rules = index->wildcard_count;
	stats->index_entries = index->predicate_count;
	stats->dimensions = index->dimension_count;
	stats->table_bytes = index->table_bytes;
}

/*
 * rule_scratch_destroy - release thread-local matcher scratch
 * @value: scratch pointer supplied by pthread
 *
 * Returns: none.
 */
static void rule_scratch_destroy(void *value)
{
	struct rule_match_scratch *scratch = value;

	free(scratch->seen);
	free(scratch->candidates);
	free(scratch);
}

/*
 * rule_scratch_create_key - initialize the thread-local scratch key
 *
 * Returns: none.
 */
static void rule_scratch_create_key(void)
{
	(void)pthread_key_create(&rule_scratch_key, rule_scratch_destroy);
}

/*
 * rule_scratch_get - get reusable per-thread candidate storage
 * @rule_count: number of rules in the current index
 *
 * Returns: scratch pointer, or NULL on allocation/thread-key failure.
 */
static struct rule_match_scratch *rule_scratch_get(unsigned int rule_count)
{
	struct rule_match_scratch *scratch;
	uint64_t *seen;
	unsigned int *candidates;
	size_t capacity;

	if (pthread_once(&rule_scratch_once, rule_scratch_create_key) != 0)
		return NULL;
	scratch = pthread_getspecific(rule_scratch_key);
	if (scratch == NULL) {
		scratch = calloc(1, sizeof(*scratch));
		if (scratch == NULL)
			return NULL;
		if (pthread_setspecific(rule_scratch_key, scratch) != 0) {
			free(scratch);
			return NULL;
		}
	}
	if (scratch->capacity < rule_count + 1U) {
		capacity = rule_count + 1U;
		seen = realloc(scratch->seen, capacity * sizeof(*seen));
		if (seen == NULL)
			return NULL;
		memset(seen + scratch->capacity, 0,
		       (capacity - scratch->capacity) * sizeof(*seen));
		scratch->seen = seen;
		candidates = realloc(scratch->candidates,
				      capacity * sizeof(*candidates));
		if (candidates == NULL)
			return NULL;
		scratch->candidates = candidates;
		scratch->capacity = capacity;
	}
	return scratch;
}

/*
 * rule_mark_candidate - add a rule id once for the current record token
 * @index: built index
 * @scratch: thread-local candidate storage
 * @token: unique token for this record scan
 * @rule_id: candidate rule
 * @count: current candidate count
 *
 * Returns: none.
 */
static void rule_mark_candidate(const struct audit_rule_index *index,
				struct rule_match_scratch *scratch,
				uint64_t token, unsigned int rule_id,
				unsigned int *count)
{
	if (rule_id >= index->rule_count || scratch->seen[rule_id] == token)
		return;
	scratch->seen[rule_id] = token;
	scratch->candidates[(*count)++] = rule_id;
}

/*
 * rule_add_key_candidates - add every rule posted for a dimension key
 * @index: built index
 * @scratch: thread-local candidate storage
 * @token: unique token for this record scan
 * @key: dimension lookup key
 * @count: current candidate count
 *
 * Returns: none.
 */
static void rule_add_key_candidates(const struct audit_rule_index *index,
				    struct rule_match_scratch *scratch,
				    uint64_t token, uint64_t key,
				    unsigned int *count)
{
	struct rule_posting *posting = rule_hash_lookup(index, key);
	unsigned int i;

	if (posting == NULL)
		return;
	for (i = 0; i < posting->count; i++)
		rule_mark_candidate(index, scratch, token,
				    posting->rules[i], count);
}

/*
 * audit_rule_index_match - evaluate an event against an indexed rule generation
 * @index: immutable rule generation
 * @au: parser state positioned at a complete event
 * @result: match result and counters
 *
 * The index only selects a conservative candidate set. Every selected rule is
 * then evaluated with the original parsed expression, preserving the full
 * ausearch expression semantics.
 *
 * Returns: 0 on success, -1 on invalid state or traversal failure.
 */
int audit_rule_index_match(const struct audit_rule_index *index,
			   auparse_state_t *au,
			   struct audit_rule_match *result)
{
	struct opaque *state = (struct opaque *)au;
	struct rule_match_scratch *scratch;
	uint64_t started;
	unsigned int records;
	unsigned int evaluated = 0;
	unsigned int candidate_total = 0;
	unsigned int max_candidates = 0;
	int rc = 0;

	if (index == NULL || au == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}
	memset(result, 0, sizeof(*result));
	started = rule_monotonic_ns();
	scratch = rule_scratch_get(index->rule_count);
	if (scratch == NULL)
		return -1;
	atomic_fetch_add_explicit((_Atomic uint64_t *)&index->events, 1,
				  memory_order_relaxed);
	records = auparse_get_num_records(au);

	for (unsigned int record_num = 0;
	     record_num < records && !result->matched; record_num++) {
		rnode *record;
		uint64_t token;
		unsigned int candidate_count = 0;
		unsigned int i;

		if (auparse_goto_record_num(au, record_num) != 1) {
			rc = -1;
			errno = EINVAL;
			break;
		}
		record = state->le != NULL ? aup_list_get_cur(state->le) : NULL;
		if (record == NULL)
			continue;
		token = ++scratch->token;
		for (i = 0; i < index->wildcard_count; i++)
			rule_mark_candidate(index, scratch, token,
					     index->wildcards[i],
					     &candidate_count);

		for (i = 0; i < index->dimension_count; i++) {
			const struct rule_dimension *dimension =
				&index->dimensions[i];

			switch (dimension->kind) {
			case RULE_KEY_RECORD_TYPE: {
				char type_value[32];

				snprintf(type_value, sizeof(type_value), "%d",
					 record->type);
				rule_add_key_candidates(index, scratch, token,
					rule_make_key(RULE_KEY_RECORD_TYPE, "",
						      type_value),
					&candidate_count);
				break;
			}
			case RULE_KEY_RAW:
			case RULE_KEY_VALUE:
				nvlist_first(&record->nv);
				if (nvlist_find_name(&record->nv,
						     dimension->field)) {
					const nvnode *node =
						nvlist_get_cur(&record->nv);

					if (dimension->kind == RULE_KEY_RAW) {
						rule_add_key_candidates(index,
							scratch, token,
							rule_make_key(
								RULE_KEY_RAW,
								dimension->field,
								node->val),
							&candidate_count);
					} else {
						uint32_t numeric_value;
						char numeric_text[32];

						if (rule_parse_u32(node->val,
								   &numeric_value)) {
							snprintf(numeric_text,
							 sizeof(numeric_text),
							 "%u", numeric_value);
							rule_add_key_candidates(
								index, scratch,
								token,
								rule_make_key(
									RULE_KEY_VALUE,
									dimension->field,
									numeric_text),
								&candidate_count);
						}
					}
				}
				break;
			case RULE_KEY_INTERPRETED: {
				const char *interpreted;

				nvlist_first(&record->nv);
				if (!nvlist_find_name(&record->nv,
						      dimension->field))
					break;
				interpreted = nvlist_interp_cur_val(au, record);
				if (interpreted != NULL)
					rule_add_key_candidates(index, scratch,
						token,
						rule_make_key(
							RULE_KEY_INTERPRETED,
							dimension->field,
							interpreted),
						&candidate_count);
				break;
			}
			default:
				break;
			}
		}
		candidate_total += candidate_count;
		if (candidate_count > max_candidates)
			max_candidates = candidate_count;

		for (i = 0; i < candidate_count; i++) {
			unsigned int rule_id = scratch->candidates[i];

			evaluated++;
			atomic_fetch_add_explicit(
				(_Atomic uint64_t *)&index->evaluated_rules,
				1, memory_order_relaxed);
			if (expr_eval(au, record, index->rules[rule_id].expr) > 0) {
				result->matched = 1;
				result->rule_id = rule_id;
				break;
			}
		}
	}

	result->candidates = candidate_total;
	result->evaluated = evaluated;
	result->elapsed_ns = rule_monotonic_ns() - started;
	atomic_fetch_add_explicit((_Atomic uint64_t *)&index->candidate_visits,
				  candidate_total, memory_order_relaxed);
	if (result->matched)
		atomic_fetch_add_explicit((_Atomic uint64_t *)&index->matched_events,
					  1, memory_order_relaxed);
	for (;;) {
		uint64_t previous = atomic_load_explicit(
			(_Atomic uint64_t *)&index->max_candidates,
			memory_order_relaxed);

		if ((uint64_t)max_candidates <= previous ||
		    atomic_compare_exchange_weak_explicit(
			    (_Atomic uint64_t *)&index->max_candidates,
			    &previous, (uint64_t)max_candidates,
			    memory_order_relaxed, memory_order_relaxed))
			break;
	}
	return rc;
}
