/*
 * auditchain-merge.c - deterministic multi-node chain merge and coverage.
 */

#include "auditchain.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

struct ac_source_chain {
	struct ac_record *records;
	size_t count;
	struct ac_chain_report report;
};

struct ac_origin_index {
	const char *node;
	uint64_t sequence;
	uint8_t source_hash[AC_SHA256_DIGEST_SIZE];
	int matched;
};

struct ac_origin_key {
	const char *node;
	uint64_t sequence;
};

static int ac_compare_u64(uint64_t left, uint64_t right)
{
	if (left < right)
		return -1;
	if (left > right)
		return 1;
	return 0;
}

static int ac_compare_origin(const char *left_node, uint64_t left_sequence,
	const char *right_node, uint64_t right_sequence)
{
	int result;

	result = strcmp(left_node != NULL ? left_node : "",
		right_node != NULL ? right_node : "");
	if (result != 0)
		return result < 0 ? -1 : 1;
	return ac_compare_u64(left_sequence, right_sequence);
}

static int ac_compare_record_pointers(const void *left, const void *right)
{
	const struct ac_record *const *left_record = left;
	const struct ac_record *const *right_record = right;
	const struct ac_record *a = *left_record;
	const struct ac_record *b = *right_record;
	int result;

	result = ac_compare_u64(a->time_seconds, b->time_seconds);
	if (result != 0)
		return result;
	result = ac_compare_u64(a->time_milliseconds, b->time_milliseconds);
	if (result != 0)
		return result;
	result = ac_compare_origin(a->source_node, a->source_sequence,
		b->source_node, b->source_sequence);
	if (result != 0)
		return result;
	return memcmp(a->record_hash, b->record_hash,
		AC_SHA256_DIGEST_SIZE);
}

static int ac_compare_index_origins(const void *left, const void *right)
{
	const struct ac_origin_index *a = left;
	const struct ac_origin_index *b = right;

	return ac_compare_origin(a->node, a->sequence, b->node, b->sequence);
}

static int ac_compare_index_key(const void *key, const void *entry)
{
	const struct ac_origin_key *origin = key;
	const struct ac_origin_index *index = entry;

	return ac_compare_origin(origin->node, origin->sequence,
		index->node, index->sequence);
}

static int ac_write_all_fd(int fd, const void *data, size_t length)
{
	const uint8_t *p = data;
	size_t written = 0;

	while (written < length) {
		ssize_t result = write(fd, p + written, length - written);

		if (result < 0) {
			if (errno == EINTR)
				continue;
			return AC_ERR_IO;
		}
		if (result == 0)
			return AC_ERR_IO;
		written += (size_t)result;
	}
	return AC_OK;
}

static int ac_fsync_parent_directory(const char *path)
{
	char *directory = strdup(path);
	char *slash;
	int fd;
	int rc = AC_OK;

	if (directory == NULL)
		return AC_ERR_NOMEM;
	slash = strrchr(directory, '/');
	if (slash != NULL) {
		if (slash == directory)
			directory[1] = '\0';
		else
			*slash = '\0';
	} else {
		free(directory);
		directory = strdup(".");
		if (directory == NULL)
			return AC_ERR_NOMEM;
	}
	fd = open(directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY);
	if (fd < 0) {
		free(directory);
		return AC_ERR_IO;
	}
	if (fsync(fd) != 0)
		rc = AC_ERR_IO;
	close(fd);
	free(directory);
	return rc;
}

static int ac_lock_source_chain(const char *path, int *lock_fd)
{
	char *lock_path;

	*lock_fd = -1;
	lock_path = malloc(strlen(path) + strlen(".lock") + 1);
	if (lock_path == NULL)
		return AC_ERR_NOMEM;
	snprintf(lock_path, strlen(path) + strlen(".lock") + 1,
		"%s.lock", path);
	*lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	free(lock_path);
	if (*lock_fd < 0)
		return AC_ERR_IO;
	if (flock(*lock_fd, LOCK_SH) != 0) {
		close(*lock_fd);
		*lock_fd = -1;
		return AC_ERR_LOCK;
	}
	return AC_OK;
}

static void ac_unlock_source_chains(int *lock_fds, size_t count)
{
	size_t i;

	if (lock_fds == NULL)
		return;
	for (i = 0; i < count; i++) {
		if (lock_fds[i] >= 0) {
			flock(lock_fds[i], LOCK_UN);
			close(lock_fds[i]);
		}
	}
	free(lock_fds);
}

static void ac_free_sources(struct ac_source_chain *sources,
	size_t source_count)
{
	size_t i;

	if (sources == NULL)
		return;
	for (i = 0; i < source_count; i++) {
		size_t j;

		for (j = 0; j < sources[i].count; j++)
			ac_record_clear(&sources[i].records[j]);
		free(sources[i].records);
	}
	free(sources);
}

int ac_merge_paths(const char *const *source_paths, size_t source_count,
	const char *output_path, struct ac_merge_report *report)
{
	struct ac_source_chain *sources = NULL;
	struct ac_record **ordered = NULL;
	int *source_locks = NULL;
	char *lock_path = NULL;
	char *temp_path = NULL;
	int lock_fd = -1;
	int output_fd = -1;
	uint8_t head[AC_SHA256_DIGEST_SIZE];
	uint64_t output_sequence = 0;
	size_t total_records = 0;
	size_t i;
	int rc = AC_OK;

	if (source_paths == NULL || source_count == 0 || output_path == NULL ||
	    output_path[0] == '\0')
		return AC_ERR_USAGE;
	if (report != NULL)
		memset(report, 0, sizeof(*report));

	lock_path = malloc(strlen(output_path) + strlen(".lock") + 1);
	if (lock_path == NULL)
		return AC_ERR_NOMEM;
	snprintf(lock_path, strlen(output_path) + strlen(".lock") + 1,
		"%s.lock", output_path);
	lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (lock_fd < 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	if (flock(lock_fd, LOCK_EX) != 0) {
		rc = AC_ERR_LOCK;
		goto out;
	}

	sources = calloc(source_count, sizeof(*sources));
	if (sources == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	source_locks = calloc(source_count, sizeof(*source_locks));
	if (source_locks == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	for (i = 0; i < source_count; i++)
		source_locks[i] = -1;
	for (i = 0; i < source_count; i++) {
		rc = ac_lock_source_chain(source_paths[i], &source_locks[i]);
		if (rc != AC_OK)
			goto out;
		rc = ac_chain_load_path(source_paths[i],
			&sources[i].records, &sources[i].count,
			&sources[i].report);
		if (rc != AC_OK)
			goto out;
		if (sources[i].count == 0) {
			fprintf(stderr, "auditchain: source chain is empty: %s\n",
				source_paths[i]);
			rc = AC_ERR_FORMAT;
			goto out;
		}
		total_records += sources[i].count;
	}

	ordered = malloc(total_records * sizeof(*ordered));
	if (ordered == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	size_t ordered_index = 0;
	for (i = 0; i < source_count; i++) {
		size_t j;

		for (j = 0; j < sources[i].count; j++)
			ordered[ordered_index++] = &sources[i].records[j];
	}
	qsort(ordered, total_records, sizeof(*ordered),
		ac_compare_record_pointers);
	for (i = 1; i < total_records; i++) {
		if (ac_compare_origin(ordered[i - 1]->source_node,
		    ordered[i - 1]->source_sequence,
		    ordered[i]->source_node,
		    ordered[i]->source_sequence) == 0) {
			fprintf(stderr,
				"auditchain: duplicate source origin %s:%llu\n",
				ordered[i]->source_node,
				(unsigned long long)ordered[i]->source_sequence);
			rc = AC_ERR_COVERAGE;
			goto out;
		}
	}

	if (asprintf(&temp_path, "%s.tmp.%ld", output_path,
		(long)getpid()) < 0) {
		temp_path = NULL;
		rc = AC_ERR_NOMEM;
		goto out;
	}
	output_fd = open(temp_path, O_WRONLY | O_CREAT | O_EXCL |
		O_CLOEXEC, 0644);
	if (output_fd < 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	rc = ac_chain_write_header(output_fd);
	if (rc != AC_OK)
		goto out;
	memset(head, 0, sizeof(head));

	for (i = 0; i < total_records; i++) {
		const struct ac_record *source = ordered[i];
		struct ac_record output_record;
		uint8_t *frame = NULL;
		size_t frame_length = 0;

		ac_record_init(&output_record);
		output_record.flags = source->flags | AC_RECORD_MERGED;
		output_record.sequence = ++output_sequence;
		output_record.node = strdup(AC_MERGED_NODE);
		output_record.source_node = strdup(source->source_node);
		output_record.source_sequence = source->source_sequence;
		memcpy(output_record.source_hash, source->record_hash,
			AC_SHA256_DIGEST_SIZE);
		output_record.time_seconds = source->time_seconds;
		output_record.time_milliseconds = source->time_milliseconds;
		output_record.event_id = strdup(source->event_id != NULL ?
			source->event_id : "");
		output_record.payload_length = source->payload_length;
		if (source->payload_length > 0) {
			output_record.payload = malloc(source->payload_length);
			if (output_record.payload == NULL) {
				ac_record_clear(&output_record);
				rc = AC_ERR_NOMEM;
				goto out;
			}
			memcpy(output_record.payload, source->payload,
				source->payload_length);
		}
		memcpy(output_record.previous_hash, head, sizeof(head));
		rc = ac_record_encode_frame(&output_record, &frame,
			&frame_length);
		if (rc != AC_OK) {
			ac_record_clear(&output_record);
			goto out;
		}
		rc = ac_write_all_fd(output_fd, frame, frame_length);
		if (rc != AC_OK) {
			free(frame);
			ac_record_clear(&output_record);
			goto out;
		}
		ac_sha256_hash(frame + 4, frame_length - 4U -
			AC_SHA256_DIGEST_SIZE, output_record.record_hash);
		free(frame);
		memcpy(head, output_record.record_hash, sizeof(head));
		ac_record_clear(&output_record);
	}
	if (fsync(output_fd) != 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	if (close(output_fd) != 0) {
		output_fd = -1;
		rc = AC_ERR_IO;
		goto out;
	}
	output_fd = -1;
	if (rename(temp_path, output_path) != 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	rc = ac_fsync_parent_directory(output_path);
	if (rc != AC_OK)
		goto out;

	if (report != NULL) {
		report->source_count = source_count;
		report->record_count = total_records;
		memset(&report->output, 0, sizeof(report->output));
		report->output.record_count = total_records;
		report->output.first_sequence = 1;
		report->output.last_sequence = output_sequence;
		report->output.flags = AC_RECORD_MERGED;
		memcpy(report->output.head_hash, head, sizeof(head));
	}

out:
	if (output_fd >= 0)
		close(output_fd);
	if (rc != AC_OK && temp_path != NULL)
		unlink(temp_path);
	free(temp_path);
	free(ordered);
	ac_free_sources(sources, source_count);
	ac_unlock_source_chains(source_locks, source_count);
	if (lock_fd >= 0) {
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
	}
	free(lock_path);
	return rc;
}

int ac_verify_coverage(const char *merged_path,
	const char *const *source_paths, size_t source_count,
	struct ac_coverage_report *report)
{
	struct ac_record *merged_records = NULL;
	size_t merged_count = 0;
	struct ac_chain_report merged_report;
	struct ac_source_chain *sources = NULL;
	struct ac_origin_index *index = NULL;
	int *source_locks = NULL;
	size_t source_total = 0;
	size_t index_count = 0;
	size_t matched = 0;
	size_t i;
	int rc;

	if (merged_path == NULL || source_paths == NULL || source_count == 0 ||
	    report == NULL)
		return AC_ERR_USAGE;
	memset(report, 0, sizeof(*report));
	rc = ac_chain_load_path(merged_path, &merged_records, &merged_count,
		&merged_report);
	if (rc != AC_OK)
		return rc;

	sources = calloc(source_count, sizeof(*sources));
	if (sources == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	source_locks = calloc(source_count, sizeof(*source_locks));
	if (source_locks == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	for (i = 0; i < source_count; i++)
		source_locks[i] = -1;
	for (i = 0; i < source_count; i++) {
		rc = ac_lock_source_chain(source_paths[i], &source_locks[i]);
		if (rc != AC_OK)
			goto out;
		rc = ac_chain_load_path(source_paths[i],
			&sources[i].records, &sources[i].count,
			&sources[i].report);
		if (rc != AC_OK)
			goto out;
		source_total += sources[i].count;
	}
	index = calloc(source_total, sizeof(*index));
	if (index == NULL) {
		rc = AC_ERR_NOMEM;
		goto out;
	}
	for (i = 0; i < source_count; i++) {
		size_t j;

		for (j = 0; j < sources[i].count; j++) {
			struct ac_record *source = &sources[i].records[j];

			index[index_count].node = source->source_node;
			index[index_count].sequence = source->source_sequence;
			memcpy(index[index_count].source_hash,
				source->record_hash, AC_SHA256_DIGEST_SIZE);
			index_count++;
		}
	}
	qsort(index, index_count, sizeof(*index),
		ac_compare_index_origins);

	for (i = 0; i < merged_count; i++) {
		struct ac_record *merged = &merged_records[i];
		struct ac_origin_key key = {
			.node = merged->source_node,
			.sequence = merged->source_sequence
		};
		struct ac_origin_index *entry;

		if ((merged->flags & AC_RECORD_MERGED) == 0) {
			rc = AC_ERR_COVERAGE;
			fprintf(stderr,
				"auditchain: merged record %llu lacks merge flag\n",
				(unsigned long long)merged->sequence);
			goto out;
		}
		entry = bsearch(&key, index, index_count, sizeof(*index),
			ac_compare_index_key);
		if (entry == NULL) {
			fprintf(stderr,
				"auditchain: merged record %llu references missing source %s:%llu\n",
				(unsigned long long)merged->sequence,
				merged->source_node,
				(unsigned long long)merged->source_sequence);
			rc = AC_ERR_COVERAGE;
			goto out;
		}
		if (entry->matched) {
			fprintf(stderr,
				"auditchain: source %s:%llu is merged more than once\n",
				entry->node,
				(unsigned long long)entry->sequence);
			rc = AC_ERR_COVERAGE;
			goto out;
		}
		if (memcmp(entry->source_hash, merged->source_hash,
		    AC_SHA256_DIGEST_SIZE) != 0) {
			fprintf(stderr,
				"auditchain: source hash mismatch for %s:%llu\n",
				entry->node,
				(unsigned long long)entry->sequence);
			rc = AC_ERR_HASH;
			goto out;
		}
		entry->matched = 1;
		matched++;
	}
	for (i = 0; i < index_count; i++) {
		if (!index[i].matched) {
			fprintf(stderr,
				"auditchain: source record missing from merged chain: %s:%llu\n",
				index[i].node,
				(unsigned long long)index[i].sequence);
			rc = AC_ERR_COVERAGE;
			goto out;
		}
	}
	if (merged_count != source_total || matched != source_total) {
		rc = AC_ERR_COVERAGE;
		goto out;
	}
	report->chain = merged_report;
	report->source_count = source_count;
	report->source_records = source_total;
	report->matched_records = matched;
	rc = AC_OK;

out:
	free(index);
	ac_free_sources(sources, source_count);
	ac_unlock_source_chains(source_locks, source_count);
	if (merged_records != NULL) {
		for (i = 0; i < merged_count; i++)
			ac_record_clear(&merged_records[i]);
		free(merged_records);
	}
	return rc;
}
