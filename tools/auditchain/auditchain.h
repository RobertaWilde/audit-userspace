/*
 * auditchain.h - multi-node audit hash chain merger and verifier.
 *
 * The on-disk format is a sequence of length-framed records.  Every record
 * contains the SHA-256 hash of the previous record and a SHA-256 hash over
 * its canonical metadata and payload.  Merged records additionally retain
 * the originating node, source sequence number, and source record hash so
 * that a merged chain can be reconciled against every input node chain.
 */
#ifndef AUDITCHAIN_H
#define AUDITCHAIN_H

#include <stddef.h>
#include <stdint.h>

#include "auditchain-sha256.h"

#define AC_CHAIN_MAGIC "AUCHAIN1"
#define AC_CHAIN_MAGIC_LENGTH 8U
#define AC_CHAIN_VERSION 1U
#define AC_CHAIN_HEADER_LENGTH 16U
#define AC_MERGED_NODE "auditchain-merged"

/* Return codes used by the auditchain library and command line tool. */
enum ac_status {
	AC_OK = 0,
	AC_ERR_NOMEM = -1,
	AC_ERR_IO = -2,
	AC_ERR_FORMAT = -3,
	AC_ERR_HASH = -4,
	AC_ERR_SEQUENCE = -5,
	AC_ERR_COVERAGE = -6,
	AC_ERR_LOCK = -7,
	AC_ERR_USAGE = -8,
	AC_ERR_EXISTS = -9
};

/* Record flags persisted in the chain format. */
enum ac_record_flags {
	AC_RECORD_MERGED = 1U << 0,
	AC_RECORD_BACKFILL = 1U << 1
};

/* One decoded chain record.  Owned strings and payload are freed with
 * ac_record_clear(). */
struct ac_record {
	uint32_t flags;
	uint64_t sequence;
	char *node;
	char *source_node;
	uint64_t source_sequence;
	uint8_t source_hash[AC_SHA256_DIGEST_SIZE];
	uint64_t time_seconds;
	uint32_t time_milliseconds;
	char *event_id;
	uint8_t previous_hash[AC_SHA256_DIGEST_SIZE];
	uint8_t record_hash[AC_SHA256_DIGEST_SIZE];
	uint8_t *payload;
	size_t payload_length;
};

/* Summary returned after scanning or appending to a chain. */
struct ac_chain_report {
	uint64_t record_count;
	uint64_t first_sequence;
	uint64_t last_sequence;
	uint8_t head_hash[AC_SHA256_DIGEST_SIZE];
	uint32_t flags;
};

/* An event supplied by a node writer or the command line interface. */
struct ac_event_input {
	const uint8_t *payload;
	size_t payload_length;
	uint64_t time_seconds;
	uint32_t time_milliseconds;
	const char *event_id;
	uint32_t flags;
};

/* Result of merging complete node chain files into one output chain. */
struct ac_merge_report {
	size_t source_count;
	uint64_t record_count;
	struct ac_chain_report output;
};

/* Result of checking a merged chain against its source chains. */
struct ac_coverage_report {
	struct ac_chain_report chain;
	size_t source_count;
	uint64_t source_records;
	uint64_t matched_records;
};

/* Initialize all owned fields of a record to empty values. */
void ac_record_init(struct ac_record *record);

/* Release memory owned by a record. */
void ac_record_clear(struct ac_record *record);

/* Deep-copy a decoded record. */
int ac_record_dup(const struct ac_record *source, struct ac_record *target);

/* Compute the canonical record hash over every field except record_hash. */
int ac_record_compute_hash(const struct ac_record *record,
	uint8_t digest[AC_SHA256_DIGEST_SIZE]);

/* Encode a record as a four-byte little-endian frame length followed by the
 * framed record.  The returned buffer must be freed by the caller. */
int ac_record_encode_frame(const struct ac_record *record,
	uint8_t **frame, size_t *frame_length);

/* Decode and authenticate one complete frame.  The frame includes its
 * four-byte length prefix. */
int ac_record_decode_frame(const uint8_t *frame, size_t frame_length,
	struct ac_record *record);

/* Verify a chain file's header, record hashes, previous-hash links, and
 * contiguous per-chain sequence numbers. */
int ac_chain_verify_path(const char *path, struct ac_chain_report *report);

/* Write the fixed chain file header to an open descriptor. */
int ac_chain_write_header(int fd);

/* Verify and load all records from a chain file.  On success *records and
 * *count are owned by the caller; free each record with ac_record_clear()
 * and then free the array. */
int ac_chain_load_path(const char *path, struct ac_record **records,
	size_t *count, struct ac_chain_report *report);

/* Append a batch of events to a node chain.  A process-wide and file-level
 * lock serializes concurrent writers; the chain is scanned before appending
 * so sequence numbers and hash links continue from the durable tail. */
int ac_chain_append_events(const char *path, const char *node_id,
	const struct ac_event_input *events, size_t event_count,
	uint32_t common_flags, struct ac_chain_report *report);

/* Merge verified source chains into one deterministic, globally ordered
 * chain.  The output is written to a temporary file and atomically renamed
 * into place after all sources and the output chain pass authentication. */
int ac_merge_paths(const char *const *source_paths, size_t source_count,
	const char *output_path, struct ac_merge_report *report);

/* Verify a merged chain and prove that every source record is represented
 * exactly once with the same source sequence and source record hash. */
int ac_verify_coverage(const char *merged_path,
	const char *const *source_paths, size_t source_count,
	struct ac_coverage_report *report);

/* Extract seconds, milliseconds, and serial from an audit line containing
 * msg=audit(seconds.millis:serial).  Returns AC_OK when the timestamp is
 * present. */
int ac_parse_audit_timestamp(const char *line, size_t line_length,
	uint64_t *seconds, uint32_t *milliseconds,
	char *event_id, size_t event_id_size);

/* Return a static human-readable description of a status code. */
const char *ac_strerror(int status);

#endif
