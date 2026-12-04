/* audit_chain_test.c - hash-chain boundary and performance tests
 *
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 */

#include "config.h"

#include <assert.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "audit-chain.h"

static char test_directory[PATH_MAX];

/*
 * make_test_directory - create a private temporary directory
 *
 * Returns: None. The test aborts if creation fails.
 */
static void make_test_directory(void)
{
	strcpy(test_directory, "/tmp/audit-chain-test.XXXXXX");
	assert(mkdtemp(test_directory) != NULL);
}

/*
 * test_path - build a path inside the test directory
 * @buffer: output path buffer
 * @size: buffer size
 * @name: file name
 *
 * Returns: None. The test aborts if the path does not fit.
 */
static void test_path(char *buffer, size_t size, const char *name)
{
	int length = snprintf(buffer, size, "%s/%s", test_directory, name);

	assert(length > 0 && (size_t)length < size);
}

/*
 * write_plain_log - create a deterministic legacy-style audit log
 * @path: destination path
 * @count: number of log records
 *
 * Returns: None. The test aborts on I/O failure.
 */
static void write_plain_log(const char *path, unsigned int count)
{
	FILE *stream = fopen(path, "w");
	unsigned int index;

	assert(stream != NULL);
	for (index = 1; index <= count; index++) {
		assert(fprintf(stream,
			"type=SYSCALL msg=audit(%llu.%03u:%u): "
			"arch=c000003e syscall=0 pid=%u "
			"comm=\"chain-test\" index=%u\n",
			(unsigned long long)1700000000ULL + index,
			index % 1000U, index, 1000U + index, index) > 0);
	}
	assert(fclose(stream) == 0);
}

/*
 * read_first_line - read and NUL-terminate the first line of a file
 * @path: file path
 *
 * Returns: a malloced line without its newline, or NULL on failure.
 */
static char *read_first_line(const char *path)
{
	FILE *stream = fopen(path, "r");
	char *line = NULL;
	size_t capacity = 0;
	ssize_t length;

	assert(stream != NULL);
	length = getline(&line, &capacity, stream);
	assert(length > 0);
	if (line[length - 1] == '\n')
		line[length - 1] = '\0';
	assert(fclose(stream) == 0);
	return line;
}

/*
 * rewrite_lines - copy a log while skipping an inclusive line range
 * @source: source path
 * @destination: destination path
 * @first_skip: first 1-based line to remove
 * @last_skip: last 1-based line to remove
 *
 * Returns: None. The test aborts on I/O failure.
 */
static void rewrite_lines(const char *source, const char *destination,
		unsigned int first_skip, unsigned int last_skip)
{
	FILE *input = fopen(source, "r");
	FILE *output = fopen(destination, "w");
	char *line = NULL;
	size_t capacity = 0;
	unsigned int line_number = 0;

	assert(input != NULL && output != NULL);
	while (getline(&line, &capacity, input) >= 0) {
		line_number++;
		if (line_number < first_skip || line_number > last_skip)
			assert(fputs(line, output) != EOF);
	}
	free(line);
	assert(ferror(input) == 0);
	assert(fclose(input) == 0);
	assert(fclose(output) == 0);
}

/*
 * copy_file - copy bytes between paths
 * @source: source path
 * @destination: destination path
 *
 * Returns: None. The test aborts on I/O failure.
 */
static void copy_file(const char *source, const char *destination)
{
	int input = open(source, O_RDONLY | O_CLOEXEC);
	int output = open(destination, O_WRONLY | O_CREAT | O_TRUNC |
		O_CLOEXEC, 0600);
	char buffer[4096];
	ssize_t count;

	assert(input >= 0 && output >= 0);
	while ((count = read(input, buffer, sizeof(buffer))) > 0) {
		ssize_t offset = 0;

		while (offset < count) {
			ssize_t written = write(output, buffer + offset,
				(size_t)(count - offset));
			assert(written > 0);
			offset += written;
		}
	}
	assert(count == 0);
	assert(close(input) == 0);
	assert(close(output) == 0);
}

/*
 * strict_options - options for a complete anchored chain
 *
 * Returns: verification options with an anchor required.
 */
static struct audit_chain_verify_options strict_options(void)
{
	return (struct audit_chain_verify_options){
		.require_anchor = 1,
		.allow_unchained = 0,
		.first_seq_set = 0,
		.first_seq = 1,
		.sidecar_path = NULL,
		.no_default_sidecar = 1
	};
}

/*
 * test_valid_chain_and_compatible_payload - verify a normal sealed log
 *
 * Returns: None. Failures abort through assert().
 */
static void test_valid_chain_and_compatible_payload(void)
{
	char plain[PATH_MAX], chained[PATH_MAX];
	char *original_first, *chained_first;
	struct audit_chain_seal_result seal_result;
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;
	struct audit_chain_record record;
	const char *payload;
	size_t payload_length;

	test_path(plain, sizeof(plain), "valid.log");
	test_path(chained, sizeof(chained), "valid.chain.log");
	write_plain_log(plain, 20);
	assert(audit_chain_seal_file(plain, chained, 1, 1, 0,
			&seal_result) == AUDIT_CHAIN_OK);
	assert(seal_result.records == 20);
	assert(seal_result.first_seq == 1);
	assert(seal_result.last_seq == 20);

	assert(audit_chain_verify_file(chained, &options, &report) ==
		AUDIT_CHAIN_OK);
	assert(report.chained);
	assert(report.records == 20);
	assert(report.anchors == 1);
	assert(report.first_seq == 1);
	assert(report.last_seq == 20);
	assert(report.has_anchor);
	assert(report.elapsed_seconds >= 0.0);

	original_first = read_first_line(plain);
	chained_first = read_first_line(chained);
	assert(audit_chain_parse_line(chained_first, strlen(chained_first),
			&record, &payload, &payload_length) ==
		AUDIT_CHAIN_OK);
	assert(record.seq == 1);
	assert(record.prev_empty);
	assert(payload_length == strlen(original_first));
	assert(memcmp(payload, original_first, payload_length) == 0);
	assert(strstr(chained_first,
		" chain_seq=1 chain_prev= chain_hash=") != NULL);
	free(original_first);
	free(chained_first);
}

/*
 * test_middle_deletion_locates_gap - remove five middle records
 *
 * Returns: None. Failures abort through assert().
 */
static void test_middle_deletion_locates_gap(void)
{
	char plain[PATH_MAX], chained[PATH_MAX], mutated[PATH_MAX];
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;

	test_path(plain, sizeof(plain), "middle.plain.log");
	test_path(chained, sizeof(chained), "middle.base.log");
	test_path(mutated, sizeof(mutated), "middle.deleted.log");
	write_plain_log(plain, 20);
	assert(audit_chain_seal_file(plain, chained, 1, 1, 0, NULL) ==
		AUDIT_CHAIN_OK);

	/* The sealed file has 20 data lines followed by one anchor line. */
	rewrite_lines(chained, mutated, 8, 12);
	assert(audit_chain_verify_file(mutated, &options, &report) ==
		AUDIT_CHAIN_E_GAP);
	assert(report.finding.code == AUDIT_CHAIN_E_GAP);
	assert(report.finding.line == 8);
	assert(report.finding.previous_seq == 7);
	assert(report.finding.expected_seq == 8);
	assert(report.finding.actual_seq == 13);
	assert(report.finding.missing == 5);
}

/*
 * test_tail_truncation - cover anchor-preserving and anchor-removing cuts
 *
 * Returns: None. Failures abort through assert().
 */
static void test_tail_truncation(void)
{
	char plain[PATH_MAX], chained[PATH_MAX], keep_anchor[PATH_MAX];
	char cut_anchor[PATH_MAX], partial[PATH_MAX];
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;
	struct stat status;
	int fd;

	test_path(plain, sizeof(plain), "tail.plain.log");
	test_path(chained, sizeof(chained), "tail.base.log");
	test_path(keep_anchor, sizeof(keep_anchor), "tail.anchor-kept.log");
	test_path(cut_anchor, sizeof(cut_anchor), "tail.anchor-cut.log");
	test_path(partial, sizeof(partial), "tail.partial.log");
	write_plain_log(plain, 20);
	assert(audit_chain_seal_file(plain, chained, 1, 1, 0, NULL) ==
		AUDIT_CHAIN_OK);

	/* Remove data sequences 16..20 but retain the terminal anchor. */
	rewrite_lines(chained, keep_anchor, 16, 20);
	assert(audit_chain_verify_file(keep_anchor, &options, &report) ==
		AUDIT_CHAIN_E_GAP);
	assert(report.finding.line == 16);
	assert(report.finding.expected_seq == 16);
	assert(report.finding.actual_seq == 21);
	assert(report.finding.missing == 5);

	/* Remove the last five data records and the anchor. */
	rewrite_lines(chained, cut_anchor, 16, 21);
	assert(audit_chain_verify_file(cut_anchor, &options, &report) ==
		AUDIT_CHAIN_E_TRUNCATED);
	assert(report.finding.code == AUDIT_CHAIN_E_TRUNCATED);
	assert(report.records == 15);
	assert(report.finding.line == 15);

	/* Cut bytes in the middle of the final anchor chain value. */
	copy_file(chained, partial);
	assert(stat(partial, &status) == 0);
	fd = open(partial, O_RDWR | O_CLOEXEC);
	assert(fd >= 0);
	assert(ftruncate(fd, status.st_size - 48) == 0);
	assert(close(fd) == 0);
	assert(audit_chain_verify_file(partial, &options, &report) ==
		AUDIT_CHAIN_E_FORMAT);
	assert(report.finding.line == 21);
}

/*
 * test_sidecar_locates_removed_tail - use the independent tail anchor
 *
 * Returns: None. Failures abort through assert().
 */
static void test_sidecar_locates_removed_tail(void)
{
	char plain[PATH_MAX], chained[PATH_MAX], cut[PATH_MAX],
		temp[PATH_MAX + 16];
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;

	test_path(plain, sizeof(plain), "sidecar.plain.log");
	test_path(chained, sizeof(chained), "sidecar.chain.log");
	test_path(cut, sizeof(cut), "sidecar.cut.log");
	snprintf(temp, sizeof(temp), "%s.tmp", cut);
	write_plain_log(plain, 20);
	assert(audit_chain_seal_file(plain, chained, 1, 1, 1, NULL) ==
		AUDIT_CHAIN_OK);

	/* Seal a separately named copy so its default sidecar is cut.log.chain. */
	assert(audit_chain_seal_file(plain, cut, 1, 1, 1, NULL) ==
		AUDIT_CHAIN_OK);
	rewrite_lines(cut, temp, 16, 21);
	assert(rename(temp, cut) == 0);

	options.no_default_sidecar = 0;
	assert(audit_chain_verify_file(cut, &options, &report) ==
		AUDIT_CHAIN_E_GAP);
	assert(report.sidecar_used);
	assert(report.finding.code == AUDIT_CHAIN_E_GAP);
	assert(report.finding.line == 15);
	assert(report.finding.expected_seq == 20);
	assert(report.finding.actual_seq == 15);
	assert(report.finding.missing == 5);
}

/*
 * test_sequence_wrap - verify UINT32_MAX to zero wrapping and a wrapped gap
 *
 * Returns: None. Failures abort through assert().
 */
static void test_sequence_wrap(void)
{
	char plain[PATH_MAX], wrapped[PATH_MAX], gap[PATH_MAX];
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;

	options.first_seq_set = 1;
	options.first_seq = UINT32_MAX;

	test_path(plain, sizeof(plain), "wrap.plain.log");
	test_path(wrapped, sizeof(wrapped), "wrap.chain.log");
	test_path(gap, sizeof(gap), "wrap.gap.log");
	write_plain_log(plain, 5);
	assert(audit_chain_seal_file(plain, wrapped, UINT32_MAX, 1, 0, NULL) ==
		AUDIT_CHAIN_OK);
	assert(audit_chain_verify_file(wrapped, &options, &report) ==
		AUDIT_CHAIN_OK);
	assert(report.records == 5);
	assert(report.first_seq == UINT32_MAX);
	assert(report.last_seq == 3);

	/* Delete the record with sequence 0, immediately after UINT32_MAX. */
	rewrite_lines(wrapped, gap, 2, 2);
	assert(audit_chain_verify_file(gap, &options, &report) ==
		AUDIT_CHAIN_E_GAP);
	assert(report.finding.line == 2);
	assert(report.finding.previous_seq == UINT32_MAX);
	assert(report.finding.expected_seq == 0);
	assert(report.finding.actual_seq == 1);
	assert(report.finding.missing == 1);
}

/*
 * test_empty_chain_values - distinguish genesis empty from invalid empties
 *
 * Returns: None. Failures abort through assert().
 */
static void test_empty_chain_values(void)
{
	char empty_hash[PATH_MAX], empty_prev[PATH_MAX];
	FILE *stream;
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;
	char *first_line;
	char *second_line;
	const char first_payload[] = "type=TEST_GENESIS index=1";
	const char second_payload[] = "type=TEST_EMPTY_PREV index=2";

	options.require_anchor = 0;

	test_path(empty_hash, sizeof(empty_hash), "empty-hash.log");
	stream = fopen(empty_hash, "w");
	assert(stream != NULL);
	assert(fputs("type=TEST_EMPTY_HASH chain_seq=1 "
		"chain_prev= chain_hash=\n", stream) != EOF);
	assert(fclose(stream) == 0);
	assert(audit_chain_verify_file(empty_hash, &options, &report) ==
		AUDIT_CHAIN_E_FORMAT);
	assert(report.finding.line == 1);

	assert(audit_chain_format_line(1, NULL, 0, first_payload,
			strlen(first_payload), &first_line) ==
		AUDIT_CHAIN_OK);
	assert(audit_chain_format_line(2, NULL, 0, second_payload,
			strlen(second_payload), &second_line) ==
		AUDIT_CHAIN_OK);
	test_path(empty_prev, sizeof(empty_prev), "empty-prev.log");
	stream = fopen(empty_prev, "w");
	assert(stream != NULL);
	assert(fputs(first_line, stream) != EOF);
	assert(fputc('\n', stream) != EOF);
	assert(fputs(second_line, stream) != EOF);
	assert(fputc('\n', stream) != EOF);
	assert(fclose(stream) == 0);
	free(first_line);
	free(second_line);

	assert(audit_chain_verify_file(empty_prev, &options, &report) ==
		AUDIT_CHAIN_E_LINK);
	assert(report.finding.code == AUDIT_CHAIN_E_LINK);
	assert(report.finding.line == 2);
}

/*
 * test_legacy_log_compatibility - unchained input remains readable
 *
 * Returns: None. Failures abort through assert().
 */
static void test_legacy_log_compatibility(void)
{
	char legacy[PATH_MAX], mixed[PATH_MAX];
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;
	FILE *stream;
	struct audit_chain_state state;
	unsigned int index;

	test_path(legacy, sizeof(legacy), "legacy.log");
	write_plain_log(legacy, 3);

	options.allow_unchained = 1;
	assert(audit_chain_verify_file(legacy, &options, &report) ==
		AUDIT_CHAIN_OK);
	assert(!report.chained);

	options.allow_unchained = 0;
	assert(audit_chain_verify_file(legacy, &options, &report) ==
		AUDIT_CHAIN_E_FORMAT);

	/* A legacy prefix followed by chained records is an upgrade layout. */
	test_path(mixed, sizeof(mixed), "mixed-legacy-prefix.log");
	stream = fopen(mixed, "w");
	assert(stream != NULL);
	assert(fputs("type=USER_LOGIN msg=audit(1700000000.001:1): "
		"pid=1 res=success\n", stream) != EOF);
	assert(fputs("type=USER_LOGIN msg=audit(1700000001.002:2): "
		"pid=2 res=success\n", stream) != EOF);
	audit_chain_state_init(&state, 1);
	for (index = 1; index <= 2; index++) {
		char payload[128];
		char *sealed;
		int length = snprintf(payload, sizeof(payload),
			"type=USER_AUTH msg=audit(1700000002.%03u:%u): "
			"pid=%u res=success", index, index + 2, 2000 + index);

		assert(length > 0 && length < (int)sizeof(payload));
		assert(audit_chain_append_suffix(&state, payload,
			(size_t)length, &sealed) == AUDIT_CHAIN_OK);
		assert(fputs(sealed, stream) != EOF);
		assert(fputc('\n', stream) != EOF);
		free(sealed);
	}
	assert(fclose(stream) == 0);

	options = strict_options();
	options.require_anchor = 0;
	options.allow_unchained = 1;
	assert(audit_chain_verify_file(mixed, &options, &report) ==
		AUDIT_CHAIN_OK);
	assert(report.chained);
	assert(report.records == 2);
	assert(report.first_seq == 1);

	options.allow_unchained = 0;
	assert(audit_chain_verify_file(mixed, &options, &report) ==
		AUDIT_CHAIN_E_FORMAT);
}

/*
 * test_million_record_performance - enforce the two-second verification goal
 *
 * Returns: None unless AUDIT_CHAIN_PERF_COUNT requests a larger run.
 */
static void test_million_record_performance(void)
{
	const char *environment_count = getenv("AUDIT_CHAIN_PERF_COUNT");
	unsigned long count;
	char path[PATH_MAX];
	FILE *stream;
	struct audit_chain_state state;
	struct audit_chain_verify_options options = strict_options();
	struct audit_chain_report report;
	struct timespec start, finish;
	double elapsed;
	unsigned long index;

	if (environment_count == NULL)
		return;
	count = strtoul(environment_count, NULL, 10);
	if (count < 1000)
		return;

	test_path(path, sizeof(path), "performance.log");
	stream = fopen(path, "w");
	assert(stream != NULL);
	audit_chain_state_init(&state, 1);
	for (index = 1; index <= count; index++) {
		char payload[256];
		char *sealed;
		int length = snprintf(payload, sizeof(payload),
			"type=SYSCALL msg=audit(%llu.%03lu:%lu): "
			"arch=c000003e syscall=0 pid=%lu comm=\"perf\" "
			"index=%lu",
			(unsigned long long)1700000000ULL + index,
			index % 1000UL, index, index % 100000UL, index);

		assert(length > 0 && length < (int)sizeof(payload));
		assert(audit_chain_append_suffix(&state, payload,
			(size_t)length, &sealed) == AUDIT_CHAIN_OK);
		assert(fputs(sealed, stream) != EOF);
		assert(fputc('\n', stream) != EOF);
		free(sealed);
	}
	assert(audit_chain_write_anchor(stream, &state) ==
		AUDIT_CHAIN_OK);
	assert(fclose(stream) == 0);

	clock_gettime(CLOCK_MONOTONIC, &start);
	assert(audit_chain_verify_file(path, &options, &report) ==
		AUDIT_CHAIN_OK);
	clock_gettime(CLOCK_MONOTONIC, &finish);
	elapsed = (double)(finish.tv_sec - start.tv_sec) +
		(double)(finish.tv_nsec - start.tv_nsec) / 1000000000.0;
	printf("PERF: %lu records verified in %.3f seconds "
		"(library reported %.3f seconds)\n", count, elapsed,
		report.elapsed_seconds);
	assert(report.records == count);
	assert(elapsed < 2.0);
}

int main(void)
{
	make_test_directory();
	printf("Testing valid chain and payload compatibility...\n");
	test_valid_chain_and_compatible_payload();
	printf("Testing middle deletion gap location...\n");
	test_middle_deletion_locates_gap();
	printf("Testing tail truncation boundaries...\n");
	test_tail_truncation();
	printf("Testing sidecar tail localization...\n");
	test_sidecar_locates_removed_tail();
	printf("Testing sequence wrap...\n");
	test_sequence_wrap();
	printf("Testing empty chain values...\n");
	test_empty_chain_values();
	printf("Testing legacy log compatibility...\n");
	test_legacy_log_compatibility();
	printf("Testing optional million-record performance...\n");
	test_million_record_performance();
	printf("audit_chain_test: all tests passed\n");
	return EXIT_SUCCESS;
}
