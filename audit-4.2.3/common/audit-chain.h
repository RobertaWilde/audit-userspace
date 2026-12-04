/* audit-chain.h -- Hash chains and precise gap detection for audit logs
 *
 * Copyright 2026 Red Hat Inc.
 * All Rights Reserved.
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 */

#ifndef AUDIT_CHAIN_H
#define AUDIT_CHAIN_H

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define AUDIT_CHAIN_DIGEST_SIZE 32
#define AUDIT_CHAIN_HEX_SIZE 64
#define AUDIT_CHAIN_SEQ_MOD 0x100000000ULL

#define AUDIT_CHAIN_SEQ_FIELD "chain_seq"
#define AUDIT_CHAIN_PREV_FIELD "chain_prev"
#define AUDIT_CHAIN_HASH_FIELD "chain_hash"
#define AUDIT_CHAIN_END_TYPE "type=AUDIT_CHAIN_END"
#define AUDIT_CHAIN_SIDECAR_SUFFIX ".chain"

enum audit_chain_status {
	AUDIT_CHAIN_OK = 0,
	AUDIT_CHAIN_E_IO = 1,
	AUDIT_CHAIN_E_FORMAT = 2,
	AUDIT_CHAIN_E_NO_CHAIN = 3,
	AUDIT_CHAIN_E_SEQUENCE = 4,
	AUDIT_CHAIN_E_LINK = 5,
	AUDIT_CHAIN_E_HASH = 6,
	AUDIT_CHAIN_E_GAP = 7,
	AUDIT_CHAIN_E_TRUNCATED = 8,
	AUDIT_CHAIN_E_ANCHOR = 9,
	AUDIT_CHAIN_E_INVALID_ARG = 10
};

/* One on-disk "sequence-previous-value-current-value" tuple. */
struct audit_chain_record {
	uint32_t seq;
	unsigned char prev[AUDIT_CHAIN_DIGEST_SIZE];
	unsigned char hash[AUDIT_CHAIN_DIGEST_SIZE];
	char prev_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	char hash_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	int prev_empty;
	int is_anchor;
	uint64_t anchor_count;
	unsigned char anchor_head[AUDIT_CHAIN_DIGEST_SIZE];
	char anchor_head_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	unsigned long line_number;
	off_t line_offset;
	const char *payload;
	size_t payload_len;
};

/* The first problem encountered while reading a chain. */
struct audit_chain_finding {
	int code;
	unsigned long line;
	off_t offset;
	uint32_t expected_seq;
	uint32_t actual_seq;
	uint32_t previous_seq;
	uint32_t missing;
	char expected_prev[AUDIT_CHAIN_HEX_SIZE + 1];
	char actual_prev[AUDIT_CHAIN_HEX_SIZE + 1];
	char expected_hash[AUDIT_CHAIN_HEX_SIZE + 1];
	char actual_hash[AUDIT_CHAIN_HEX_SIZE + 1];
	char message[1024];
};

struct audit_chain_verify_options {
	/* Require a terminal AUDIT_CHAIN_END anchor or matching sidecar. */
	int require_anchor;
	/* Treat a file without chain tuples as a legacy audit log. */
	int allow_unchained;
	/* Override the expected first sequence.  Zero means use first_seq. */
	int first_seq_set;
	uint32_t first_seq;
	/* NULL means look for <log-path>.chain for audit_chain_verify_file. */
	const char *sidecar_path;
	/* Disable automatic <log-path>.chain lookup. */
	int no_default_sidecar;
};

struct audit_chain_report {
	int status;
	int chained;
	int has_anchor;
	int sidecar_used;
	unsigned long lines;
	unsigned long records;
	unsigned long anchors;
	uint32_t first_seq;
	uint32_t last_seq;
	uint64_t anchor_count;
	uint32_t anchor_seq;
	unsigned char head[AUDIT_CHAIN_DIGEST_SIZE];
	char head_hex[AUDIT_CHAIN_HEX_SIZE + 1];
	unsigned long long bytes;
	double elapsed_seconds;
	struct audit_chain_finding finding;
};

/* Mutable writer state for one append-only chain stream. */
struct audit_chain_state {
	uint32_t next_seq;
	uint32_t last_seq;
	int has_record;
	int prev_empty;
	unsigned char prev[AUDIT_CHAIN_DIGEST_SIZE];
	uint64_t count;
};

struct audit_chain_seal_result {
	uint64_t records;
	uint32_t first_seq;
	uint32_t last_seq;
	unsigned char head[AUDIT_CHAIN_DIGEST_SIZE];
	char head_hex[AUDIT_CHAIN_HEX_SIZE + 1];
};

void audit_chain_state_init(struct audit_chain_state *state,
		uint32_t first_seq);

/*
 * Compute the chain value for one canonical record.  prev_len is either zero
 * for the empty genesis previous value or AUDIT_CHAIN_DIGEST_SIZE.
 */
int audit_chain_compute(uint32_t seq, const unsigned char *prev,
		size_t prev_len, const void *payload, size_t payload_len,
		unsigned char digest[AUDIT_CHAIN_DIGEST_SIZE]);

int audit_chain_hex_encode(const unsigned char *digest, char *out,
		size_t out_size);
int audit_chain_hex_decode(const char *hex, size_t hex_len,
		unsigned char *out, size_t out_size);

/* Build one complete audit-compatible line with the chain suffix appended. */
int audit_chain_format_line(uint32_t seq, const unsigned char *prev,
		size_t prev_len, const char *payload, size_t payload_len,
		char **line_out);

/* Append a sealed line and advance the writer state.  *line_out is malloced. */
int audit_chain_append_suffix(struct audit_chain_state *state,
		const char *payload, size_t payload_len, char **line_out);

/* Append the terminal anchor record for the records already sealed. */
int audit_chain_write_anchor(FILE *stream, struct audit_chain_state *state);

/* Parse the fixed trailing chain tuple without modifying line. */
int audit_chain_parse_line(const char *line, size_t len,
		struct audit_chain_record *record, const char **payload,
		size_t *payload_len);

int audit_chain_verify_stream(FILE *stream, const char *name,
		const struct audit_chain_verify_options *options,
		struct audit_chain_report *report);
int audit_chain_verify_file(const char *path,
		const struct audit_chain_verify_options *options,
		struct audit_chain_report *report);

int audit_chain_seal_stream(FILE *input, FILE *output, uint32_t first_seq,
		int add_anchor, struct audit_chain_seal_result *result);
int audit_chain_seal_file(const char *input_path, const char *output_path,
		uint32_t first_seq, int add_anchor, int write_sidecar,
		struct audit_chain_seal_result *result);
int audit_chain_write_sidecar(const char *log_path,
		const struct audit_chain_seal_result *result);

const char *audit_chain_strerror(int status);
void audit_chain_finding_print(const struct audit_chain_finding *finding,
		FILE *stream);

#endif
