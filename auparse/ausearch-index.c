/* ausearch-index.c -- Indexed ausearch rule matching with an event budget.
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
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "auparse.h"
#include "auparse-idata.h"
#include "expression.h"
#include "internal.h"
#include "ellist.h"
#include "interpret.h"
#include "nvlist.h"
#include "libaudit.h"

enum constraint_kind {
	CONSTRAINT_RAW = 1,
	CONSTRAINT_INTERPRETED,
	CONSTRAINT_FIELD_EXISTS,
	CONSTRAINT_RECORD_TYPE
};

struct index_constraint {
	unsigned char kind;
	char *field;
	char *value;
};

struct constraint_vec {
	struct index_constraint *items;
	size_t count;
	size_t capacity;
};

struct pending_rule {
	struct expr *expr;
	char *text;
	unsigned int id;
};

struct index_rule {
	struct expr *expr;
	char *text;
	unsigned int id;
};

struct index_dimension {
	uint64_t hash;
	unsigned char kind;
	const char *field;
};

/*
 * One cell in the rule-match-dimension-index table.  hash is the combined
 * dimension/value hash used by the hot lookup path.
 */
struct index_entry {
	struct index_entry *next;
	uint64_t hash;
	uint64_t dimension_hash;
	uint64_t value_hash;
	unsigned char kind;
	char *value;
	unsigned int *rules;
	unsigned int nrules;
	unsigned int rule_capacity;
};

struct index_snapshot {
	struct index_rule *rules;
	unsigned int nrules;
	struct index_dimension *dimensions;
	unsigned int ndimensions;
	struct index_entry **buckets;
	unsigned int nbuckets;
	struct index_entry **entries;
	unsigned int nentries;
	unsigned int *wildcards;
	unsigned int nwildcards;
	int has_interpreted;
	int has_record_type;
	volatile int refs;
};

struct ausearch_index {
	volatile int state_lock;
	volatile int commit_lock;
	struct index_snapshot *snapshot;
	struct pending_rule *pending;
	size_t pending_count;
	size_t pending_capacity;
	unsigned int next_rule_id;
	unsigned int eval_budget;
	uint64_t time_budget_ns;
	uint64_t events;
	uint64_t matched_events;
	uint64_t degraded_events;
	uint64_t candidates;
	uint64_t indexed_candidates;
	uint64_t wildcard_candidates;
	uint64_t evaluated_rules;
	uint64_t budget_exhausted;
	uint64_t max_candidates;
	uint64_t loads;
	uint64_t load_failures;
};

struct match_scratch {
	uint64_t *seen;
	size_t seen_words;
	unsigned int *candidates;
	size_t candidate_capacity;
	size_t candidate_count;
};

static pthread_key_t match_scratch_key;
static pthread_once_t match_scratch_once = PTHREAD_ONCE_INIT;
static int match_scratch_key_ok;

/*
 * free_match_scratch - release a thread's reusable candidate buffers
 * @value: thread-local match scratch
 *
 * Returns: none.
 */
static void free_match_scratch(void *value)
{
	struct match_scratch *scratch = value;

	if (scratch == NULL)
		return;
	free(scratch->seen);
	free(scratch->candidates);
	free(scratch);
}

/*
 * create_match_scratch_key - initialize the thread-local scratch key
 *
 * Returns: none.
 */
static void create_match_scratch_key(void)
{
	if (pthread_key_create(&match_scratch_key, free_match_scratch) == 0)
		match_scratch_key_ok = 1;
}

/*
 * get_match_scratch - obtain reusable per-thread candidate buffers
 *
 * Returns: thread-local scratch, or NULL on allocation failure.
 */
static struct match_scratch *get_match_scratch(void)
{
	struct match_scratch *scratch;

	if (pthread_once(&match_scratch_once, create_match_scratch_key) != 0)
		return NULL;
	if (!match_scratch_key_ok)
		return NULL;
	scratch = pthread_getspecific(match_scratch_key);
	if (scratch)
		return scratch;
	scratch = calloc(1, sizeof(*scratch));
	if (scratch == NULL)
		return NULL;
	if (pthread_setspecific(match_scratch_key, scratch) != 0) {
		free(scratch);
		return NULL;
	}
	return scratch;
}

/*
 * lock_acquire - acquire a small library-private spin lock
 * @lock: lock word
 *
 * Returns: none.
 */
static void lock_acquire(volatile int *lock)
{
	while (__atomic_exchange_n(lock, 1, __ATOMIC_ACQUIRE)) {
		while (__atomic_load_n(lock, __ATOMIC_RELAXED))
			;
	}
}

/*
 * lock_release - release a small library-private spin lock
 * @lock: lock word
 *
 * Returns: none.
 */
static void lock_release(volatile int *lock)
{
	__atomic_store_n(lock, 0, __ATOMIC_RELEASE);
}

/*
 * hash_string - hash a NUL-terminated string with FNV-1a
 * @value: string to hash
 *
 * Returns: 64-bit hash.
 */
static uint64_t hash_string(const char *value)
{
	uint64_t hash = UINT64_C(1469598103934665603);

	if (value == NULL)
		return hash;
	while (*value) {
		hash ^= (unsigned char)*value++;
		hash *= UINT64_C(1099511628211);
	}
	return hash;
}

/*
 * hash_mix - combine two hashes without losing their independent bits
 * @first: first hash
 * @second: second hash
 *
 * Returns: mixed 64-bit hash.
 */
static uint64_t hash_mix(uint64_t first, uint64_t second)
{
	first ^= second + UINT64_C(0x9e3779b97f4a7c15) +
		(first << 6) + (first >> 2);
	return first;
}

/*
 * dimension_hash - hash a match dimension
 * @kind: dimension kind
 * @field: field name
 *
 * Returns: 64-bit dimension hash.
 */
static uint64_t dimension_hash(unsigned char kind, const char *field)
{
	return hash_mix((uint64_t)kind << 56, hash_string(field));
}

/*
 * snapshot_ref - take a reference on an immutable index generation
 * @snapshot: generation
 *
 * Returns: none.
 */
static void snapshot_ref(struct index_snapshot *snapshot)
{
	__atomic_add_fetch(&snapshot->refs, 1, __ATOMIC_RELAXED);
}

/*
 * snapshot_free - release all storage owned by an index generation
 * @snapshot: generation
 *
 * Returns: none.
 */
static void snapshot_free(struct index_snapshot *snapshot)
{
	unsigned int i;

	if (snapshot == NULL)
		return;
	if (snapshot->rules) {
		for (i = 0; i < snapshot->nrules; i++) {
			if (snapshot->rules[i].expr)
				expr_free(snapshot->rules[i].expr);
			free(snapshot->rules[i].text);
		}
	}
	free(snapshot->rules);
	for (i = 0; i < snapshot->nentries; i++) {
		struct index_entry *entry = snapshot->entries[i];

		free(entry->value);
		free(entry->rules);
		free(entry);
	}
	free(snapshot->entries);
	free(snapshot->buckets);
	free(snapshot->dimensions);
	free(snapshot->wildcards);
	free(snapshot);
}

/*
 * snapshot_put - drop a reference on an immutable index generation
 * @snapshot: generation
 *
 * Returns: none.
 */
static void snapshot_put(struct index_snapshot *snapshot)
{
	if (__atomic_sub_fetch(&snapshot->refs, 1, __ATOMIC_ACQ_REL) == 0)
		snapshot_free(snapshot);
}

/*
 * constraint_vec_free - free a constraint vector
 * @vec: vector
 *
 * Returns: none.
 */
static void constraint_vec_free(struct constraint_vec *vec)
{
	size_t i;

	for (i = 0; i < vec->count; i++) {
		free(vec->items[i].field);
		free(vec->items[i].value);
	}
	free(vec->items);
	memset(vec, 0, sizeof(*vec));
}

/*
 * constraint_vec_append - copy one constraint into a vector
 * @vec: destination
 * @kind: constraint kind
 * @field: field name
 * @value: value text, or NULL for an exists constraint
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int constraint_vec_append(struct constraint_vec *vec, unsigned char kind,
				 const char *field, const char *value)
{
	struct index_constraint *item;
	size_t capacity;

	if (vec->count == vec->capacity) {
		capacity = vec->capacity ? vec->capacity * 2 : 8;
		item = realloc(vec->items, capacity * sizeof(*item));
		if (item == NULL)
			return -1;
		vec->items = item;
		vec->capacity = capacity;
	}
	item = &vec->items[vec->count];
	memset(item, 0, sizeof(*item));
	item->kind = kind;
	item->field = strdup(field);
	if (item->field == NULL)
		return -1;
	if (value) {
		item->value = strdup(value);
		if (item->value == NULL) {
			free(item->field);
			item->field = NULL;
			return -1;
		}
	}
	vec->count++;
	return 0;
}

/*
 * constraint_vec_contains - compare two constraints
 * @first: first constraint
 * @second: second constraint
 *
 * Returns: 1 if equal, 0 otherwise.
 */
static int constraint_equal(const struct index_constraint *first,
			    const struct index_constraint *second)
{
	if (first->kind != second->kind ||
	    strcmp(first->field, second->field) != 0)
		return 0;
	if (first->value == NULL || second->value == NULL)
		return first->value == second->value;
	return strcmp(first->value, second->value) == 0;
}

/*
 * constraint_vec_has - check whether a vector contains a constraint
 * @vec: vector
 * @item: constraint
 *
 * Returns: 1 if present, 0 otherwise.
 */
static int constraint_vec_has(const struct constraint_vec *vec,
			      const struct index_constraint *item)
{
	size_t i;

	for (i = 0; i < vec->count; i++)
		if (constraint_equal(&vec->items[i], item))
			return 1;
	return 0;
}

/*
 * constraint_vec_append_unique - append a copied constraint if absent
 * @vec: destination
 * @item: source constraint
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int constraint_vec_append_unique(struct constraint_vec *vec,
					const struct index_constraint *item)
{
	if (constraint_vec_has(vec, item))
		return 0;
	return constraint_vec_append(vec, item->kind, item->field, item->value);
}

/*
 * collect_constraints - derive dimensions that every matching record must have
 * @expr: parsed ausearch expression
 * @out: destination vector
 *
 * AND adds all requirements from both sides.  OR keeps only requirements
 * common to both sides.  NOT and unindexable terms contribute nothing.
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int collect_constraints(const struct expr *expr,
			       struct constraint_vec *out)
{
	struct constraint_vec left, right;
	unsigned int value;
	char number[16];
	size_t i;
	int rc;

	memset(&left, 0, sizeof(left));
	memset(&right, 0, sizeof(right));

	switch (expr->op) {
	case EO_AND:
		if (collect_constraints(expr->v.sub[0], &left) < 0 ||
		    collect_constraints(expr->v.sub[1], &right) < 0)
			goto err;
		for (i = 0; i < left.count; i++) {
			rc = constraint_vec_append_unique(out, &left.items[i]);
			if (rc < 0)
				goto err;
		}
		for (i = 0; i < right.count; i++) {
			rc = constraint_vec_append_unique(out, &right.items[i]);
			if (rc < 0)
				goto err;
		}
		break;

	case EO_OR:
		if (collect_constraints(expr->v.sub[0], &left) < 0 ||
		    collect_constraints(expr->v.sub[1], &right) < 0)
			goto err;
		for (i = 0; i < left.count; i++) {
			if (!constraint_vec_has(&right, &left.items[i]))
				continue;
			rc = constraint_vec_append_unique(out, &left.items[i]);
			if (rc < 0)
				goto err;
		}
		break;

	case EO_RAW_EQ:
		if (expr->virtual_field)
			break;
		return constraint_vec_append(out, CONSTRAINT_RAW,
					      expr->v.p.field.name,
					      expr->v.p.value.string);

	case EO_INTERPRETED_EQ:
		if (expr->virtual_field)
			break;
		return constraint_vec_append(out, CONSTRAINT_INTERPRETED,
					      expr->v.p.field.name,
					      expr->v.p.value.string);

	case EO_FIELD_EXISTS:
		if (expr->virtual_field)
			break;
		return constraint_vec_append(out, CONSTRAINT_FIELD_EXISTS,
					      expr->v.p.field.name, NULL);

	case EO_VALUE_EQ:
		if (expr->virtual_field) {
			if (expr->v.p.field.id != EF_RECORD_TYPE)
				break;
			value = (unsigned int)expr->v.p.value.int_value;
			snprintf(number, sizeof(number), "%u", value);
			return constraint_vec_append(out,
				CONSTRAINT_RECORD_TYPE, "type", number);
		}
		value = expr->v.p.unsigned_val;
		snprintf(number, sizeof(number), "%u", value);
		return constraint_vec_append(out, CONSTRAINT_RAW,
					      expr->v.p.field.name, number);

	case EO_NOT:
	case EO_REGEXP_MATCHES:
	case EO_RAW_NE:
	case EO_INTERPRETED_NE:
	case EO_VALUE_NE:
	case EO_VALUE_LT:
	case EO_VALUE_LE:
	case EO_VALUE_GT:
	case EO_VALUE_GE:
		break;

	default:
		break;
	}

	constraint_vec_free(&left);
	constraint_vec_free(&right);
	return 0;

err:
	constraint_vec_free(&left);
	constraint_vec_free(&right);
	return -1;
}

/*
 * find_dimension - locate or add a dimension in an index generation
 * @snapshot: generation under construction
 * @kind: dimension kind
 * @field: field name owned by a rule expression
 *
 * Returns: dimension index on success, UINT_MAX on allocation failure.
 */
static unsigned int find_dimension(struct index_snapshot *snapshot,
				   unsigned char kind, const char *field)
{
	struct index_dimension *dimensions;
	uint64_t hash = dimension_hash(kind, field);
	unsigned int i;

	for (i = 0; i < snapshot->ndimensions; i++) {
		if (snapshot->dimensions[i].hash == hash &&
		    snapshot->dimensions[i].kind == kind)
			return i;
	}
	dimensions = realloc(snapshot->dimensions,
		(snapshot->ndimensions + 1) * sizeof(*dimensions));
	if (dimensions == NULL)
		return UINT_MAX;
	snapshot->dimensions = dimensions;
	dimensions = &snapshot->dimensions[snapshot->ndimensions];
	dimensions->hash = hash;
	dimensions->kind = kind;
	dimensions->field = field;
	if (kind == CONSTRAINT_INTERPRETED)
		snapshot->has_interpreted = 1;
	if (kind == CONSTRAINT_RECORD_TYPE)
		snapshot->has_record_type = 1;
	return snapshot->ndimensions++;
}

/*
 * entry_add_rule - add a rule id to one index entry
 * @entry: index entry
 * @rule_id: rule id
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int entry_add_rule(struct index_entry *entry, unsigned int rule_id)
{
	unsigned int *rules;
	unsigned int capacity;

	if (entry->nrules == entry->rule_capacity) {
		capacity = entry->rule_capacity ? entry->rule_capacity * 2 : 2;
		rules = realloc(entry->rules, capacity * sizeof(*rules));
		if (rules == NULL)
			return -1;
		entry->rules = rules;
		entry->rule_capacity = capacity;
	}
	entry->rules[entry->nrules++] = rule_id;
	return 0;
}

/*
 * add_index_entry - insert one rule constraint into the hash table
 * @snapshot: generation under construction
 * @rule_id: rule id
 * @item: constraint
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int add_index_entry(struct index_snapshot *snapshot,
			   unsigned int rule_id,
			   const struct index_constraint *item)
{
	struct index_entry *entry;
	uint64_t dim_hash = dimension_hash(item->kind, item->field);
	uint64_t value_hash = item->value ? hash_string(item->value) : 0;
	uint64_t hash = hash_mix(dim_hash, value_hash);
	unsigned int bucket;

	if (find_dimension(snapshot, item->kind, item->field) == UINT_MAX)
		return -1;
	bucket = (unsigned int)(hash & (snapshot->nbuckets - 1));
	for (entry = snapshot->buckets[bucket]; entry; entry = entry->next) {
		if (entry->hash == hash && entry->dimension_hash == dim_hash &&
		    entry->value_hash == value_hash)
			return entry_add_rule(entry, rule_id);
	}
	entry = calloc(1, sizeof(*entry));
	if (entry == NULL)
		return -1;
	entry->hash = hash;
	entry->dimension_hash = dim_hash;
	entry->value_hash = value_hash;
	entry->kind = item->kind;
	entry->value = strdup(item->value ? item->value : "");
	if (entry->value == NULL) {
		free(entry);
		return -1;
	}
	if (entry_add_rule(entry, rule_id) < 0) {
		free(entry->value);
		free(entry);
		return -1;
	}
	entry->next = snapshot->buckets[bucket];
	snapshot->buckets[bucket] = entry;
	snapshot->entries[snapshot->nentries++] = entry;
	return 0;
}

/*
 * next_power_of_two - round an entry count up for a hash table
 * @value: requested minimum
 *
 * Returns: power of two greater than or equal to value, or 0 on overflow.
 */
static unsigned int next_power_of_two(size_t value)
{
	unsigned int result = 1;

	while (result < value) {
		if (result > (unsigned int)1 << 30)
			return 0;
		result <<= 1;
	}
	return result;
}

/*
 * build_snapshot - build the immutable rule, dimension, and index tables
 * @index: owning index
 * @rules: pending rules whose storage is transferred
 * @nrules: number of pending rules
 *
 * Returns: new generation, or NULL on allocation failure.
 */
static struct index_snapshot *build_snapshot(struct ausearch_index *index,
					     struct pending_rule *rules,
					     size_t nrules)
{
	struct index_snapshot *snapshot;
	struct constraint_vec *constraints = NULL;
	size_t total_constraints = 0;
	unsigned int i, j;
	unsigned int bucket_count;

	snapshot = calloc(1, sizeof(*snapshot));
	if (snapshot == NULL)
		return NULL;
	snapshot->nrules = (unsigned int)nrules;
	snapshot->rules = calloc(nrules ? nrules : 1,
				sizeof(*snapshot->rules));
	if (snapshot->rules == NULL)
		goto err;
	for (i = 0; i < nrules; i++) {
		snapshot->rules[i].expr = rules[i].expr;
		snapshot->rules[i].text = rules[i].text;
		snapshot->rules[i].id = rules[i].id;
	}

	constraints = calloc(nrules ? nrules : 1, sizeof(*constraints));
	if (constraints == NULL)
		goto err;
	for (i = 0; i < nrules; i++) {
		if (collect_constraints(snapshot->rules[i].expr,
					&constraints[i]) < 0)
			goto err;
		total_constraints += constraints[i].count;
	}

	bucket_count = next_power_of_two(total_constraints * 2 + 16);
	if (bucket_count == 0)
		goto err;
	snapshot->nbuckets = bucket_count;
	snapshot->buckets = calloc(snapshot->nbuckets,
				  sizeof(*snapshot->buckets));
	snapshot->entries = calloc(total_constraints ? total_constraints : 1,
				   sizeof(*snapshot->entries));
	if (snapshot->buckets == NULL || snapshot->entries == NULL)
		goto err;

	for (i = 0; i < nrules; i++) {
		if (constraints[i].count == 0) {
			unsigned int *wildcards;

			wildcards = realloc(snapshot->wildcards,
				(snapshot->nwildcards + 1) * sizeof(*wildcards));
			if (wildcards == NULL)
				goto err;
			snapshot->wildcards = wildcards;
			snapshot->wildcards[snapshot->nwildcards++] = i;
			continue;
		}
		for (j = 0; j < constraints[i].count; j++)
			if (add_index_entry(snapshot, i,
					    &constraints[i].items[j]) < 0)
				goto err;
	}
	for (i = 0; i < nrules; i++)
		constraint_vec_free(&constraints[i]);
	free(constraints);
	// The publishing index holds one reference for the current generation.
	__atomic_store_n(&snapshot->refs, 1, __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->loads, 1, __ATOMIC_RELAXED);
	return snapshot;

err:
	if (constraints) {
		for (i = 0; i < nrules; i++)
			constraint_vec_free(&constraints[i]);
		free(constraints);
	}
	__atomic_add_fetch(&index->load_failures, 1, __ATOMIC_RELAXED);
	snapshot_free(snapshot);
	return NULL;
}

/*
 * ensure_scratch - size thread-local match work buffers for a generation
 * @scratch: thread-local work state
 * @nrules: number of rules
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int ensure_scratch(struct match_scratch *scratch, unsigned int nrules)
{
	size_t words = (nrules + 63U) / 64U;

	if (words > scratch->seen_words) {
		uint64_t *seen = realloc(scratch->seen,
					 words * sizeof(*seen));

		if (seen == NULL)
			return -1;
		scratch->seen = seen;
		scratch->seen_words = words;
	}
	if (nrules > scratch->candidate_capacity) {
		unsigned int *candidates = realloc(scratch->candidates,
					 nrules * sizeof(*candidates));

		if (candidates == NULL)
			return -1;
		scratch->candidates = candidates;
		scratch->candidate_capacity = nrules;
	}
	if (words)
		memset(scratch->seen, 0, words * sizeof(*scratch->seen));
	scratch->candidate_count = 0;
	return 0;
}

/*
 * candidate_add - add a rule once to the current candidate set
 * @scratch: thread-local work state
 * @rule_id: rule id
 *
 * Returns: 1 if newly added, 0 if already present.
 */
static int candidate_add(struct match_scratch *scratch, unsigned int rule_id)
{
	uint64_t bit = UINT64_C(1) << (rule_id & 63);
	uint64_t *word = &scratch->seen[rule_id >> 6];

	if (*word & bit)
		return 0;
	*word |= bit;
	scratch->candidates[scratch->candidate_count++] = rule_id;
	return 1;
}

/*
 * lookup_entry_rules - add rules indexed under one dimension/value pair
 * @scratch: thread-local work state
 * @snapshot: current generation
 * @dimension: dimension hash
 * @value: value hash
 * @indexed_count: incremented for candidates reached through the index
 *
 * Returns: none.
 */
static void lookup_entry_rules(struct match_scratch *scratch,
			       const struct index_snapshot *snapshot,
			       uint64_t dimension, uint64_t value,
			       unsigned int *indexed_count)
{
	uint64_t hash = hash_mix(dimension, value);
	struct index_entry *entry;

	if (snapshot->buckets == NULL)
		return;
	for (entry = snapshot->buckets[
			(unsigned int)(hash & (snapshot->nbuckets - 1))];
	     entry; entry = entry->next) {
		unsigned int i;

		if (entry->hash != hash ||
		    entry->dimension_hash != dimension ||
		    entry->value_hash != value)
			continue;
		for (i = 0; i < entry->nrules; i++)
			if (candidate_add(scratch, entry->rules[i]))
				(*indexed_count)++;
	}
}

/*
 * collect_event_candidates - gather rules that can match this parsed event
 * @scratch: thread-local work state
 * @snapshot: current generation
 * @au: parser positioned on the event
 * @indexed_count: receives index-derived candidate count
 * @wildcard_count: receives wildcard candidate count
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
static int collect_event_candidates(struct match_scratch *scratch,
				    const struct index_snapshot *snapshot,
				    auparse_state_t *au,
				    unsigned int *indexed_count,
				    unsigned int *wildcard_count)
{
	rnode *record;
	unsigned int i;

	if (ensure_scratch(scratch, snapshot->nrules) < 0)
		return -1;
	for (i = 0; i < snapshot->nwildcards; i++)
		if (candidate_add(scratch, snapshot->wildcards[i]))
			(*wildcard_count)++;
	if (au->le == NULL)
		return 0;
	for (record = au->le->head; record; record = record->next) {
		nvlist *list = &record->nv;

		if (list->cnt == 0 || list->cnt == NEVER_LOADED)
			continue;
		for (i = 0; i < list->cnt; i++) {
			const char *name = list->array[i].name;
			const char *value = list->array[i].val;
			int type;

			lookup_entry_rules(scratch, snapshot,
				dimension_hash(CONSTRAINT_RAW, name),
				hash_string(value), indexed_count);
			type = lookup_type(name);
			if (type == AUPARSE_TYPE_UID ||
			    type == AUPARSE_TYPE_GID) {
				char number[24];

				// Numeric comparisons use strtoul semantics, so
				// canonicalise UID/GID text for the index too.
				snprintf(number, sizeof(number), "%u",
					 (unsigned int)strtoul(value, NULL, 10));
				lookup_entry_rules(scratch, snapshot,
					dimension_hash(CONSTRAINT_RAW, name),
					hash_string(number), indexed_count);
			}
			lookup_entry_rules(scratch, snapshot,
				dimension_hash(CONSTRAINT_FIELD_EXISTS, name),
				0, indexed_count);
			if (snapshot->has_interpreted) {
				const char *interpreted;

				list->cur = i;
				interpreted = nvlist_interp_cur_val(au, record);
				if (interpreted)
					lookup_entry_rules(scratch, snapshot,
						dimension_hash(
							CONSTRAINT_INTERPRETED,
							name),
						hash_string(interpreted),
						indexed_count);
			}
		}
		if (snapshot->has_record_type) {
			char type_number[24];

			snprintf(type_number, sizeof(type_number), "%d",
				 record->type);
			lookup_entry_rules(scratch, snapshot,
				dimension_hash(CONSTRAINT_RECORD_TYPE, "type"),
				hash_string(type_number), indexed_count);
		}
	}
	return 0;
}

/*
 * rule_matches_event - evaluate one rule against every record in an event
 * @au: parser positioned on the event
 * @rule: indexed rule
 *
 * Returns: 1 on match, 0 otherwise.
 */
static int rule_matches_event(auparse_state_t *au,
			      const struct index_rule *rule)
{
	rnode *record;

	if (au->le == NULL)
		return 0;
	for (record = au->le->head; record; record = record->next)
		if (expr_eval(au, record, rule->expr) > 0)
			return 1;
	return 0;
}

/*
 * monotonic_ns - read the monotonic clock in nanoseconds
 *
 * Returns: current monotonic time in nanoseconds.
 */
static uint64_t monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * UINT64_C(1000000000) + now.tv_nsec;
}

/*
 * summary_append - append one bounded piece to an event summary
 * @summary: summary buffer
 * @size: buffer size
 * @format: printf format
 *
 * Returns: none.
 */
static void summary_append(char *summary, size_t size, const char *format, ...)
	__attribute__((format(printf, 3, 4)));
static void summary_append(char *summary, size_t size, const char *format, ...)
{
	va_list ap;
	size_t used = strlen(summary);

	if (used >= size - 1)
		return;
	va_start(ap, format);
	vsnprintf(summary + used, size - used, format, ap);
	va_end(ap);
}

/*
 * append_first_field - append a selected field from the first record
 * @summary: summary buffer
 * @size: buffer size
 * @record: first event record
 * @name: field name
 *
 * Returns: none.
 */
static void append_first_field(char *summary, size_t size, const rnode *record,
			       const char *name)
{
	unsigned int i;

	if (record->nv.cnt == 0 || record->nv.cnt == NEVER_LOADED)
		return;
	for (i = 0; i < record->nv.cnt; i++) {
		if (strcmp(record->nv.array[i].name, name) == 0) {
			summary_append(summary, size, " %s=%s", name,
				       record->nv.array[i].val);
			return;
		}
	}
}

/*
 * make_summary - build the bounded, annotated summary used on degradation
 * @au: parser positioned on the event
 * @result: match result
 * @candidates: candidate count
 * @evaluated: rules evaluated before the budget expired
 * @eval_budget: configured rule-count budget
 * @time_budget_ns: configured time budget
 *
 * Returns: none.
 */
static void make_summary(auparse_state_t *au,
			 struct ausearch_index_match *result,
			 unsigned int candidates, unsigned int evaluated,
			 unsigned int eval_budget, uint64_t time_budget_ns)
{
	const au_event_t *event = auparse_get_timestamp(au);
	const char *type_name = "unknown";
	unsigned int records = auparse_get_num_records(au);
	const rnode *first = au->le ? au->le->head : NULL;

	if (first)
		type_name = audit_msg_type_to_name(first->type);
	if (type_name == NULL)
		type_name = "unknown";
	result->summary[0] = '\0';
	if (event) {
		summary_append(result->summary, sizeof(result->summary),
			"type=AUDIT_RULE_DEGRADED msg=audit(%ld.%03u:%lu):",
			(long)event->sec, event->milli, event->serial);
	} else
		summary_append(result->summary, sizeof(result->summary),
			"type=AUDIT_RULE_DEGRADED msg=audit(?):");
	summary_append(result->summary, sizeof(result->summary),
		" degraded=1 reason=budget-exhausted candidates=%u"
		" evaluated=%u eval_budget=%u time_budget_ns=%" PRIu64
		" records=%u first_type=%s",
		candidates, evaluated, eval_budget, time_budget_ns, records,
		type_name);
	if (first) {
		append_first_field(result->summary, sizeof(result->summary),
				   first, "syscall");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "pid");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "uid");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "auid");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "success");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "key");
		append_first_field(result->summary, sizeof(result->summary),
				   first, "comm");
	}
}

/*
 * update_max_candidates - atomically track the largest candidate set
 * @index: owning index
 * @value: observed candidate count
 *
 * Returns: none.
 */
static void update_max_candidates(struct ausearch_index *index, uint64_t value)
{
	uint64_t current = __atomic_load_n(&index->max_candidates,
					   __ATOMIC_RELAXED);

	while (current < value) {
		uint64_t next = __atomic_load_n(&index->max_candidates,
						__ATOMIC_RELAXED);

		if (next >= value)
			break;
		if (__atomic_compare_exchange_n(&index->max_candidates, &next,
						value, 0, __ATOMIC_RELAXED,
						__ATOMIC_RELAXED))
			break;
		current = next;
	}
}

/*
 * ausearch_index_create - create an indexed rule set
 * @eval_budget: maximum rules evaluated per event, zero for unlimited
 * @time_budget_ns: soft per-event time budget, zero for unlimited
 *
 * Returns: a new index, or NULL on allocation failure.
 */
ausearch_index_t *ausearch_index_create(unsigned int eval_budget,
					uint64_t time_budget_ns)
{
	struct ausearch_index *index = calloc(1, sizeof(*index));

	if (index == NULL)
		return NULL;
	index->eval_budget = eval_budget;
	index->time_budget_ns = time_budget_ns;
	return index;
}

/*
 * ausearch_index_destroy - free an indexed rule set
 * @index: index to free
 *
 * The caller must guarantee that no match or load is still using the index.
 *
 * Returns: none.
 */
void ausearch_index_destroy(ausearch_index_t *index)
{
	struct index_snapshot *snapshot;
	size_t i;

	if (index == NULL)
		return;
	lock_acquire(&index->state_lock);
	snapshot = index->snapshot;
	index->snapshot = NULL;
	lock_release(&index->state_lock);
	if (snapshot)
		snapshot_put(snapshot);
	for (i = 0; i < index->pending_count; i++) {
		expr_free(index->pending[i].expr);
		free(index->pending[i].text);
	}
	free(index->pending);
	free(index);
}

/*
 * ausearch_index_add_expression - parse and stage one rule expression
 * @index: indexed rule set
 * @expression: ausearch expression text
 * @error: receives a malloced parser error on failure
 *
 * Adding is thread-safe.  Rules become visible only after
 * ausearch_index_commit replaces the current generation with the pending set.
 *
 * Returns: rule id on success, -1 on parse or allocation failure.
 */
int ausearch_index_add_expression(ausearch_index_t *index,
				 const char *expression, char **error)
{
	struct pending_rule *pending;
	struct pending_rule *rules;
	struct expr *expr;
	char *text;
	size_t capacity;
	unsigned int id;

	if (index == NULL || expression == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (error)
		*error = NULL;
	expr = expr_parse(expression, error);
	if (expr == NULL) {
		errno = EINVAL;
		return -1;
	}
	text = strdup(expression);
	if (text == NULL) {
		expr_free(expr);
		errno = ENOMEM;
		return -1;
	}

	lock_acquire(&index->state_lock);
	if (index->pending_count == index->pending_capacity) {
		capacity = index->pending_capacity ?
			index->pending_capacity * 2 : 64;
		rules = realloc(index->pending, capacity * sizeof(*rules));
		if (rules == NULL) {
			lock_release(&index->state_lock);
			expr_free(expr);
			free(text);
			errno = ENOMEM;
			return -1;
		}
		index->pending = rules;
		index->pending_capacity = capacity;
	}
	id = index->next_rule_id++;
	pending = &index->pending[index->pending_count++];
	pending->expr = expr;
	pending->text = text;
	pending->id = id;
	lock_release(&index->state_lock);
	return (int)id;
}

/*
 * ausearch_index_commit - build and publish the pending rule generation
 * @index: indexed rule set
 *
 * The table is built while matches continue to use the previous immutable
 * generation.  All staged rules are consumed by this call.
 *
 * Returns: 0 on success, -1 on allocation failure.
 */
int ausearch_index_commit(ausearch_index_t *index)
{
	struct pending_rule *pending;
	struct index_snapshot *snapshot;
	struct index_snapshot *old;
	size_t count;

	if (index == NULL) {
		errno = EINVAL;
		return -1;
	}
	lock_acquire(&index->commit_lock);
	lock_acquire(&index->state_lock);
	pending = index->pending;
	count = index->pending_count;
	index->pending = NULL;
	index->pending_count = 0;
	index->pending_capacity = 0;
	lock_release(&index->state_lock);
	if (count == 0) {
		int has_snapshot;

		lock_acquire(&index->state_lock);
		has_snapshot = index->snapshot != NULL;
		lock_release(&index->state_lock);
		free(pending);
		if (has_snapshot) {
			lock_release(&index->commit_lock);
			return 0;
		}
		// An empty rule set still gets a generation so match calls have
		// a defined "no rules" result.
		snapshot = build_snapshot(index, NULL, 0);
		if (snapshot == NULL) {
			lock_release(&index->commit_lock);
			errno = ENOMEM;
			return -1;
		}
		lock_acquire(&index->state_lock);
		old = index->snapshot;
		index->snapshot = snapshot;
		lock_release(&index->state_lock);
		if (old)
			snapshot_put(old);
		lock_release(&index->commit_lock);
		return 0;
	}
	snapshot = build_snapshot(index, pending, count);
	free(pending);
	if (snapshot == NULL) {
		lock_release(&index->commit_lock);
		errno = ENOMEM;
		return -1;
	}
	lock_acquire(&index->state_lock);
	old = index->snapshot;
	index->snapshot = snapshot;
	lock_release(&index->state_lock);
	if (old)
		snapshot_put(old);
	lock_release(&index->commit_lock);
	return 0;
}

/*
 * ausearch_index_match - match the currently positioned audit event
 * @index: indexed rule set
 * @au: parser positioned on one event
 * @result: match result
 *
 * Returns: 0 on a successful match decision (including a degraded summary),
 * or -1 if the arguments are invalid.
 */
int ausearch_index_match(ausearch_index_t *index, auparse_state_t *au,
			 struct ausearch_index_match *result)
{
	struct index_snapshot *snapshot;
	struct match_scratch *scratch;
	uint64_t started;
	uint64_t deadline = 0;
	unsigned int indexed_count = 0;
	unsigned int wildcard_count = 0;
	unsigned int i;
	int rc = 0;

	if (index == NULL || au == NULL || result == NULL) {
		errno = EINVAL;
		return -1;
	}
	scratch = get_match_scratch();
	if (scratch == NULL) {
		errno = ENOMEM;
		return -1;
	}
	memset(result, 0, sizeof(*result));
	result->matched_rule = UINT_MAX;
	started = monotonic_ns();
	if (index->time_budget_ns)
		deadline = started + index->time_budget_ns;

	lock_acquire(&index->state_lock);
	snapshot = index->snapshot;
	if (snapshot)
		snapshot_ref(snapshot);
	lock_release(&index->state_lock);
	if (snapshot == NULL) {
		errno = EINVAL;
		return -1;
	}

	if (collect_event_candidates(scratch, snapshot, au, &indexed_count,
				     &wildcard_count) < 0) {
		snapshot_put(snapshot);
		errno = ENOMEM;
		return -1;
	}
	result->candidates = (unsigned int)scratch->candidate_count;
	if (deadline && result->candidates &&
	    monotonic_ns() > deadline)
		result->degraded = 1;
	for (i = 0; i < scratch->candidate_count && !result->degraded; i++) {
		unsigned int rule_id = scratch->candidates[i];
		uint64_t now;

		if (index->eval_budget &&
		    result->evaluated_rules >= index->eval_budget) {
			result->degraded = 1;
			break;
		}
		if (deadline) {
			now = monotonic_ns();
			if (now > deadline) {
				result->degraded = 1;
				break;
			}
		}
		result->evaluated_rules++;
		if (rule_matches_event(au, &snapshot->rules[rule_id])) {
			result->matched = 1;
			result->matched_rule = snapshot->rules[rule_id].id;
			break;
		}
	}
	result->elapsed_ns = monotonic_ns() - started;
	if (result->degraded) {
		make_summary(au, result, result->candidates,
			     result->evaluated_rules, index->eval_budget,
			     index->time_budget_ns);
		__atomic_add_fetch(&index->degraded_events, 1,
				   __ATOMIC_RELAXED);
		__atomic_add_fetch(&index->budget_exhausted, 1,
				   __ATOMIC_RELAXED);
	} else if (result->matched)
		__atomic_add_fetch(&index->matched_events, 1,
				   __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->events, 1, __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->candidates, result->candidates,
			   __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->indexed_candidates, indexed_count,
			   __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->wildcard_candidates, wildcard_count,
			   __ATOMIC_RELAXED);
	__atomic_add_fetch(&index->evaluated_rules, result->evaluated_rules,
			   __ATOMIC_RELAXED);
	update_max_candidates(index, result->candidates);
	snapshot_put(snapshot);
	return rc;
}

/*
 * ausearch_index_get_stats - copy counters and current table shape
 * @index: indexed rule set
 * @stats: destination
 *
 * Returns: none.
 */
void ausearch_index_get_stats(const ausearch_index_t *index,
			      struct ausearch_index_stats *stats)
{
	const struct ausearch_index *source = index;
	struct index_snapshot *snapshot;

	if (index == NULL || stats == NULL)
		return;
	memset(stats, 0, sizeof(*stats));
	stats->events = __atomic_load_n(&source->events, __ATOMIC_RELAXED);
	stats->matched_events = __atomic_load_n(&source->matched_events,
						__ATOMIC_RELAXED);
	stats->degraded_events = __atomic_load_n(&source->degraded_events,
						 __ATOMIC_RELAXED);
	stats->candidates = __atomic_load_n(&source->candidates,
					    __ATOMIC_RELAXED);
	stats->indexed_candidates = __atomic_load_n(
		&source->indexed_candidates, __ATOMIC_RELAXED);
	stats->wildcard_candidates = __atomic_load_n(
		&source->wildcard_candidates, __ATOMIC_RELAXED);
	stats->evaluated_rules = __atomic_load_n(&source->evaluated_rules,
						 __ATOMIC_RELAXED);
	stats->budget_exhausted = __atomic_load_n(&source->budget_exhausted,
						  __ATOMIC_RELAXED);
	stats->max_candidates = __atomic_load_n(&source->max_candidates,
						__ATOMIC_RELAXED);
	stats->loads = __atomic_load_n(&source->loads, __ATOMIC_RELAXED);
	stats->load_failures = __atomic_load_n(&source->load_failures,
					       __ATOMIC_RELAXED);
	lock_acquire((volatile int *)&source->state_lock);
	snapshot = source->snapshot;
	if (snapshot) {
		stats->rules = snapshot->nrules;
		stats->dimensions = snapshot->ndimensions;
		stats->index_entries = snapshot->nentries;
		stats->wildcard_rules = snapshot->nwildcards;
	}
	lock_release((volatile int *)&source->state_lock);
}
