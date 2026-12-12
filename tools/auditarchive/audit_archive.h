/* audit_archive.h -- indexed, verifiable audit log archiving */

#ifndef AUDIT_ARCHIVE_H
#define AUDIT_ARCHIVE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <pthread.h>

#define AA_INDEX_MAGIC "AUDIT-ARCHIVE-INDEX-1"
#define AA_INDEX_NAME "audit.log.index"
#define AA_LOCK_NAME ".audit.log.lock"
#define AA_MAX_LINE 65536
#define AA_SHA256_HEX 64

enum aa_status {
	AA_OK = 0,
	AA_ERR_NOMEM = 1,
	AA_ERR_IO = 2,
	AA_ERR_LOCK = 3,
	AA_ERR_FORMAT = 4,
	AA_ERR_CHECKSUM = 5,
	AA_ERR_GAP = 6,
	AA_ERR_LIMIT = 7,
	AA_ERR_RANGE = 8,
	AA_ERR_UNSUPPORTED = 9
};

struct aa_segment {
	char *name;
	uint64_t ordinal;
	uint64_t first_sec;
	uint32_t first_milli;
	uint64_t first_serial;
	uint64_t last_sec;
	uint32_t last_milli;
	uint64_t last_serial;
	uint64_t records;
	uint64_t events;
	uint64_t bytes;
	int compressed;
	char file_sha256[AA_SHA256_HEX + 1];
	char payload_sha256[AA_SHA256_HEX + 1];
};

struct aa_index {
	struct aa_segment **segments;
	size_t count;
	size_t capacity;
	uint64_t next_ordinal;
};

struct aa_config {
	char *directory;
	char *base_name;
	uint64_t segment_bytes;
	uint64_t max_bytes;
	unsigned int compress_level;
	int sync_writes;
	size_t batch_events;
	int strict_sequence;
	uint64_t max_gap_seconds;
};

struct aa_append_stats {
	uint64_t lines;
	uint64_t events;
	uint64_t bytes;
	uint64_t segments_sealed;
	uint64_t compressed;
	uint64_t evicted;
	int degraded;
	uint64_t before_bytes;
	uint64_t after_bytes;
};

struct aa_match_filter {
	const char *key;
	const char *type;
	const char *uid;
	const char *comm;
	const char *grep;
	uint64_t serial;
	uint64_t start_sec;
	uint64_t end_sec;
	int has_serial;
	int has_start;
	int has_end;
};

struct aa_event {
	char *text;
	size_t length;
	uint64_t sec;
	uint32_t milli;
	uint64_t serial;
	size_t records;
};

struct aa_search_result {
	uint64_t files;
	uint64_t records;
	uint64_t events;
	uint64_t matched;
	uint64_t malformed;
	uint64_t gaps;
};

struct aa_verify_result {
	uint64_t segments;
	uint64_t records;
	uint64_t events;
	uint64_t gaps;
	uint64_t corrupt;
	int active_present;
};

struct aa_store {
	struct aa_config config;
	struct aa_index index;
	pthread_mutex_t mutex;
	int lock_fd;
	int mutex_initialized;
};

/* SHA-256 helpers. The implementation is standalone and has no OpenSSL
 * dependency, keeping the archive utility usable in minimal containers. */
struct aa_sha256_ctx {
	uint32_t state[8];
	uint64_t bit_length;
	unsigned char buffer[64];
	size_t buffer_len;
};

void aa_sha256_init(struct aa_sha256_ctx *ctx);
void aa_sha256_update(struct aa_sha256_ctx *ctx, const void *data,
		      size_t length);
void aa_sha256_final(struct aa_sha256_ctx *ctx, unsigned char digest[32]);
void aa_sha256_hex(const void *data, size_t length, char hex[65]);
int aa_sha256_file(const char *path, char hex[65]);
int aa_sha256_stream(FILE *fp, char hex[65]);

/* Index and store lifecycle. */
void aa_config_init(struct aa_config *config);
void aa_config_free(struct aa_config *config);
int aa_store_open(struct aa_store *store, const struct aa_config *config);
void aa_store_close(struct aa_store *store);
const char *aa_strerror(enum aa_status status);

int aa_index_init(struct aa_index *index);
void aa_index_clear(struct aa_index *index);
int aa_index_load(struct aa_store *store);
int aa_index_store(struct aa_store *store);
struct aa_segment *aa_index_find(const struct aa_index *index,
				 const char *name);
int aa_index_add(struct aa_index *index, struct aa_segment *segment);
void aa_segment_free(struct aa_segment *segment);

/* Path and locking helpers. */
int aa_build_path(char *path, size_t size, const char *dir,
		  const char *name);
int aa_make_directories(const char *path);
int aa_lock_store(struct aa_store *store);
void aa_unlock_store(struct aa_store *store);
int aa_sync_directory(const char *directory);

/* Parsing and transparent stream reading. */
int aa_parse_audit_header(const char *line, uint64_t *sec, uint32_t *milli,
			  uint64_t *serial);
int aa_line_field_equals(const char *line, const char *field,
			const char *value);
int aa_event_matches(const struct aa_event *event,
		     const struct aa_match_filter *filter);

struct aa_reader;
struct aa_reader *aa_reader_open(const char *path);
void aa_reader_close(struct aa_reader *reader);
int aa_reader_getline(struct aa_reader *reader, char **line, size_t *capacity);
int aa_reader_is_compressed(const char *path);

/* Archive operations. */
int aa_append_buffer(struct aa_store *store, const void *data, size_t length,
		     struct aa_append_stats *stats);
int aa_append_file(struct aa_store *store, const char *input,
		   struct aa_append_stats *stats);
int aa_append_synthetic(struct aa_store *store, uint64_t events,
			uint64_t serial_start, uint64_t start_sec,
			uint32_t payload_size,
			struct aa_append_stats *stats);
int aa_rotate(struct aa_store *store, struct aa_append_stats *stats);
int aa_compact(struct aa_store *store, uint64_t max_bytes,
	       unsigned int compress_level, struct aa_append_stats *stats);
int aa_enforce_limit(struct aa_store *store, struct aa_append_stats *stats);
uint64_t aa_store_total_bytes(struct aa_store *store);
int aa_verify(struct aa_store *store, const struct aa_config *config,
	      struct aa_verify_result *result);
int aa_search(struct aa_store *store, const struct aa_match_filter *filter,
	      struct aa_search_result *result,
	      int (*emit)(const struct aa_event *, void *), void *cookie);

/* Benchmark and seven-day exercise used by the acceptance checks. */
int aa_benchmark(struct aa_store *store, uint64_t events,
		 size_t batch_events, uint32_t payload_size,
		 double *elapsed_seconds, uint64_t *rate);
int aa_soak(struct aa_store *store, unsigned int days,
	    unsigned int records_per_day, uint32_t payload_size,
	    struct aa_append_stats *stats);

#endif
