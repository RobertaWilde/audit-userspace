/*
 * auditchain-chain.c - canonical records, hash chains, and locked appends.
 */

#include "auditchain.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#define AC_MAX_FRAME_LENGTH (64U * 1024U * 1024U)
#define AC_MAX_NODE_LENGTH 65535U

struct ac_buffer {
	uint8_t *data;
	size_t length;
	size_t capacity;
};

struct ac_reader {
	const uint8_t *data;
	size_t length;
	size_t offset;
};

static void ac_buffer_init(struct ac_buffer *buffer)
{
	buffer->data = NULL;
	buffer->length = 0;
	buffer->capacity = 0;
}

static void ac_buffer_free(struct ac_buffer *buffer)
{
	free(buffer->data);
	ac_buffer_init(buffer);
}

static int ac_buffer_reserve(struct ac_buffer *buffer, size_t extra)
{
	size_t required;
	size_t new_capacity;
	uint8_t *new_data;

	if (extra > SIZE_MAX - buffer->length)
		return AC_ERR_NOMEM;
	required = buffer->length + extra;
	if (required <= buffer->capacity)
		return AC_OK;
	new_capacity = buffer->capacity == 0 ? 256 : buffer->capacity;
	while (new_capacity < required) {
		if (new_capacity > SIZE_MAX / 2)
			return AC_ERR_NOMEM;
		new_capacity *= 2;
	}
	new_data = realloc(buffer->data, new_capacity);
	if (new_data == NULL)
		return AC_ERR_NOMEM;
	buffer->data = new_data;
	buffer->capacity = new_capacity;
	return AC_OK;
}

static int ac_buffer_put(struct ac_buffer *buffer, const void *data,
	size_t length)
{
	int rc;

	if (length == 0)
		return AC_OK;
	rc = ac_buffer_reserve(buffer, length);
	if (rc != AC_OK)
		return rc;
	memcpy(buffer->data + buffer->length, data, length);
	buffer->length += length;
	return AC_OK;
}

static int ac_buffer_put_u16(struct ac_buffer *buffer, uint16_t value)
{
	uint8_t bytes[2] = { (uint8_t)(value & 0xffU),
		(uint8_t)((value >> 8) & 0xffU) };

	return ac_buffer_put(buffer, bytes, sizeof(bytes));
}

static int ac_buffer_put_u32(struct ac_buffer *buffer, uint32_t value)
{
	uint8_t bytes[4] = {
		(uint8_t)(value & 0xffU),
		(uint8_t)((value >> 8) & 0xffU),
		(uint8_t)((value >> 16) & 0xffU),
		(uint8_t)((value >> 24) & 0xffU)
	};

	return ac_buffer_put(buffer, bytes, sizeof(bytes));
}

static int ac_buffer_put_u64(struct ac_buffer *buffer, uint64_t value)
{
	uint8_t bytes[8];
	unsigned int i;

	for (i = 0; i < 8; i++)
		bytes[i] = (uint8_t)((value >> (i * 8)) & 0xffU);
	return ac_buffer_put(buffer, bytes, sizeof(bytes));
}

static int ac_buffer_put_u16_string(struct ac_buffer *buffer,
	const char *value)
{
	size_t length;
	int rc;

	value = value != NULL ? value : "";
	length = strlen(value);
	if (length > AC_MAX_NODE_LENGTH)
		return AC_ERR_USAGE;
	rc = ac_buffer_put_u16(buffer, (uint16_t)length);
	if (rc != AC_OK)
		return rc;
	return ac_buffer_put(buffer, value, length);
}

static int ac_buffer_put_u32_bytes(struct ac_buffer *buffer,
	const void *value, size_t length)
{
	int rc;

	if (length > UINT32_MAX)
		return AC_ERR_USAGE;
	rc = ac_buffer_put_u32(buffer, (uint32_t)length);
	if (rc != AC_OK)
		return rc;
	return ac_buffer_put(buffer, value, length);
}

static int ac_reader_take(struct ac_reader *reader, size_t length,
	const uint8_t **output)
{
	if (length > reader->length - reader->offset)
		return AC_ERR_FORMAT;
	*output = reader->data + reader->offset;
	reader->offset += length;
	return AC_OK;
}

static int ac_reader_u16(struct ac_reader *reader, uint16_t *output)
{
	const uint8_t *p;
	int rc = ac_reader_take(reader, 2, &p);

	if (rc == AC_OK)
		*output = (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
	return rc;
}

static int ac_reader_u32(struct ac_reader *reader, uint32_t *output)
{
	const uint8_t *p;
	int rc = ac_reader_take(reader, 4, &p);

	if (rc == AC_OK)
		*output = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
			((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
	return rc;
}

static int ac_reader_u64(struct ac_reader *reader, uint64_t *output)
{
	const uint8_t *p;
	int rc = ac_reader_take(reader, 8, &p);
	unsigned int i;

	if (rc != AC_OK)
		return rc;
	*output = 0;
	for (i = 0; i < 8; i++)
		*output |= (uint64_t)p[i] << (i * 8);
	return AC_OK;
}

static char *ac_duplicate_bytes(const uint8_t *data, size_t length)
{
	char *result;

	result = malloc(length + 1);
	if (result == NULL)
		return NULL;
	memcpy(result, data, length);
	result[length] = '\0';
	return result;
}

static int ac_reader_u16_string(struct ac_reader *reader, char **output)
{
	uint16_t length;
	const uint8_t *data;
	int rc;

	*output = NULL;
	rc = ac_reader_u16(reader, &length);
	if (rc != AC_OK)
		return rc;
	rc = ac_reader_take(reader, length, &data);
	if (rc != AC_OK)
		return rc;
	*output = ac_duplicate_bytes(data, length);
	return *output != NULL ? AC_OK : AC_ERR_NOMEM;
}

static int ac_reader_u32_string(struct ac_reader *reader, char **output)
{
	uint32_t length;
	const uint8_t *data;
	int rc;

	*output = NULL;
	rc = ac_reader_u32(reader, &length);
	if (rc != AC_OK)
		return rc;
	rc = ac_reader_take(reader, length, &data);
	if (rc != AC_OK)
		return rc;
	*output = ac_duplicate_bytes(data, length);
	return *output != NULL ? AC_OK : AC_ERR_NOMEM;
}

static int ac_reader_u32_bytes(struct ac_reader *reader, uint8_t **output,
	size_t *output_length)
{
	uint32_t length;
	const uint8_t *data;
	int rc;

	*output = NULL;
	*output_length = 0;
	rc = ac_reader_u32(reader, &length);
	if (rc != AC_OK)
		return rc;
	rc = ac_reader_take(reader, length, &data);
	if (rc != AC_OK)
		return rc;
	*output = malloc(length == 0 ? 1 : length);
	if (*output == NULL)
		return AC_ERR_NOMEM;
	memcpy(*output, data, length);
	*output_length = length;
	return AC_OK;
}

static int ac_reader_copy_bytes(struct ac_reader *reader, size_t length,
	uint8_t *output)
{
	const uint8_t *data;
	int rc = ac_reader_take(reader, length, &data);

	if (rc == AC_OK)
		memcpy(output, data, length);
	return rc;
}

static int ac_constant_time_equal(const uint8_t *left, const uint8_t *right,
	size_t length)
{
	uint8_t difference = 0;
	size_t i;

	for (i = 0; i < length; i++)
		difference |= (uint8_t)(left[i] ^ right[i]);
	return difference == 0;
}

void ac_record_init(struct ac_record *record)
{
	if (record == NULL)
		return;
	memset(record, 0, sizeof(*record));
}

void ac_record_clear(struct ac_record *record)
{
	if (record == NULL)
		return;
	free(record->node);
	free(record->source_node);
	free(record->event_id);
	free(record->payload);
	ac_record_init(record);
}

int ac_record_dup(const struct ac_record *source, struct ac_record *target)
{
	if (source == NULL || target == NULL)
		return AC_ERR_USAGE;
	ac_record_init(target);
	*target = *source;
	target->node = NULL;
	target->source_node = NULL;
	target->event_id = NULL;
	target->payload = NULL;

	target->node = strdup(source->node != NULL ? source->node : "");
	target->source_node = strdup(source->source_node != NULL ?
		source->source_node : "");
	target->event_id = strdup(source->event_id != NULL ?
		source->event_id : "");
	if (target->node == NULL || target->source_node == NULL ||
	    target->event_id == NULL) {
		ac_record_clear(target);
		return AC_ERR_NOMEM;
	}
	if (source->payload_length > 0) {
		target->payload = malloc(source->payload_length);
		if (target->payload == NULL) {
			ac_record_clear(target);
			return AC_ERR_NOMEM;
		}
		memcpy(target->payload, source->payload,
			source->payload_length);
	}
	return AC_OK;
}

static int ac_encode_canonical_body(const struct ac_record *record,
	struct ac_buffer *body)
{
	int rc;

	ac_buffer_init(body);
	rc = ac_buffer_put_u32(body, record->flags);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u64(body, record->sequence);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u16_string(body, record->node);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u16_string(body, record->source_node);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u64(body, record->source_sequence);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put(body, record->source_hash,
		AC_SHA256_DIGEST_SIZE);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u64(body, record->time_seconds);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u32(body, record->time_milliseconds);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u32_bytes(body, record->event_id != NULL ?
		record->event_id : "",
		record->event_id != NULL ? strlen(record->event_id) : 0);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put(body, record->previous_hash,
		AC_SHA256_DIGEST_SIZE);
	if (rc != AC_OK)
		goto out;
	rc = ac_buffer_put_u32_bytes(body, record->payload,
		record->payload_length);
out:
	if (rc != AC_OK)
		ac_buffer_free(body);
	return rc;
}

int ac_record_compute_hash(const struct ac_record *record,
	uint8_t digest[AC_SHA256_DIGEST_SIZE])
{
	struct ac_buffer body;
	int rc;

	if (record == NULL || digest == NULL)
		return AC_ERR_USAGE;
	rc = ac_encode_canonical_body(record, &body);
	if (rc != AC_OK)
		return rc;
	ac_sha256_hash(body.data, body.length, digest);
	ac_buffer_free(&body);
	return AC_OK;
}

int ac_record_encode_frame(const struct ac_record *record,
	uint8_t **frame, size_t *frame_length)
{
	struct ac_buffer body;
	uint8_t digest[AC_SHA256_DIGEST_SIZE];
	uint8_t length_bytes[4];
	size_t declared_length;
	int rc;

	if (record == NULL || frame == NULL || frame_length == NULL)
		return AC_ERR_USAGE;
	*frame = NULL;
	*frame_length = 0;
	rc = ac_encode_canonical_body(record, &body);
	if (rc != AC_OK)
		return rc;
	ac_sha256_hash(body.data, body.length, digest);
	declared_length = body.length + AC_SHA256_DIGEST_SIZE;
	if (declared_length > AC_MAX_FRAME_LENGTH) {
		ac_buffer_free(&body);
		return AC_ERR_USAGE;
	}
	length_bytes[0] = (uint8_t)(declared_length & 0xffU);
	length_bytes[1] = (uint8_t)((declared_length >> 8) & 0xffU);
	length_bytes[2] = (uint8_t)((declared_length >> 16) & 0xffU);
	length_bytes[3] = (uint8_t)((declared_length >> 24) & 0xffU);
	*frame_length = 4U + declared_length;
	*frame = malloc(*frame_length);
	if (*frame == NULL) {
		ac_buffer_free(&body);
		return AC_ERR_NOMEM;
	}
	memcpy(*frame, length_bytes, sizeof(length_bytes));
	memcpy(*frame + 4, body.data, body.length);
	memcpy(*frame + 4 + body.length, digest, sizeof(digest));
	ac_buffer_free(&body);
	return AC_OK;
}

int ac_record_decode_frame(const uint8_t *frame, size_t frame_length,
	struct ac_record *record)
{
	uint32_t declared_length;
	struct ac_reader reader;
	uint8_t stored_hash[AC_SHA256_DIGEST_SIZE];
	uint8_t computed_hash[AC_SHA256_DIGEST_SIZE];
	uint32_t known_flags;
	int rc;

	if (frame == NULL || record == NULL || frame_length < 4U)
		return AC_ERR_USAGE;
	declared_length = (uint32_t)frame[0] |
		((uint32_t)frame[1] << 8) |
		((uint32_t)frame[2] << 16) |
		((uint32_t)frame[3] << 24);
	if ((size_t)declared_length != frame_length - 4U ||
	    declared_length < AC_SHA256_DIGEST_SIZE +
		4U + 8U + 2U + 1U + 2U + 1U + 8U + 4U + 4U +
		AC_SHA256_DIGEST_SIZE + 4U)
		return AC_ERR_FORMAT;
	if (declared_length > AC_MAX_FRAME_LENGTH)
		return AC_ERR_FORMAT;

	ac_record_init(record);
	reader.data = frame + 4;
	reader.length = declared_length;
	reader.offset = 0;

	rc = ac_reader_u32(&reader, &record->flags);
	if (rc != AC_OK)
		goto fail;
	known_flags = AC_RECORD_MERGED | AC_RECORD_BACKFILL;
	if ((record->flags & ~known_flags) != 0) {
		rc = AC_ERR_FORMAT;
		goto fail;
	}
	rc = ac_reader_u64(&reader, &record->sequence);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_u16_string(&reader, &record->node);
	if (rc != AC_OK || record->node[0] == '\0') {
		if (rc == AC_OK)
			rc = AC_ERR_FORMAT;
		goto fail;
	}
	rc = ac_reader_u16_string(&reader, &record->source_node);
	if (rc != AC_OK || record->source_node[0] == '\0') {
		if (rc == AC_OK)
			rc = AC_ERR_FORMAT;
		goto fail;
	}
	rc = ac_reader_u64(&reader, &record->source_sequence);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_copy_bytes(&reader, AC_SHA256_DIGEST_SIZE,
		record->source_hash);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_u64(&reader, &record->time_seconds);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_u32(&reader, &record->time_milliseconds);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_u32_string(&reader, &record->event_id);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_copy_bytes(&reader, AC_SHA256_DIGEST_SIZE,
		record->previous_hash);
	if (rc != AC_OK)
		goto fail;
	rc = ac_reader_u32_bytes(&reader, &record->payload,
		&record->payload_length);
	if (rc != AC_OK)
		goto fail;
	if (reader.length - reader.offset != AC_SHA256_DIGEST_SIZE) {
		rc = AC_ERR_FORMAT;
		goto fail;
	}
	rc = ac_reader_copy_bytes(&reader, AC_SHA256_DIGEST_SIZE,
		stored_hash);
	if (rc != AC_OK)
		goto fail;
	ac_sha256_hash(frame + 4, declared_length -
		AC_SHA256_DIGEST_SIZE, computed_hash);
	if (!ac_constant_time_equal(stored_hash, computed_hash,
	    AC_SHA256_DIGEST_SIZE)) {
		rc = AC_ERR_HASH;
		goto fail;
	}
	memcpy(record->record_hash, stored_hash, sizeof(stored_hash));
	return AC_OK;

fail:
	ac_record_clear(record);
	return rc;
}

static int ac_write_all(int fd, const void *data, size_t length)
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
	int directory_fd;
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
	directory_fd = open(directory, O_RDONLY | O_CLOEXEC | O_DIRECTORY);
	if (directory_fd < 0) {
		free(directory);
		return AC_ERR_IO;
	}
	if (fsync(directory_fd) != 0)
		rc = AC_ERR_IO;
	close(directory_fd);
	free(directory);
	return rc;
}

int ac_chain_write_header(int fd)
{
	uint8_t header[AC_CHAIN_HEADER_LENGTH];

	memset(header, 0, sizeof(header));
	memcpy(header, AC_CHAIN_MAGIC, AC_CHAIN_MAGIC_LENGTH);
	header[8] = (uint8_t)(AC_CHAIN_VERSION & 0xffU);
	header[9] = (uint8_t)((AC_CHAIN_VERSION >> 8) & 0xffU);
	header[10] = (uint8_t)((AC_CHAIN_VERSION >> 16) & 0xffU);
	header[11] = (uint8_t)((AC_CHAIN_VERSION >> 24) & 0xffU);
	return ac_write_all(fd, header, sizeof(header));
}

static int ac_read_exact(FILE *file, void *buffer, size_t length)
{
	size_t offset = 0;
	uint8_t *p = buffer;

	while (offset < length) {
		size_t count = fread(p + offset, 1, length - offset, file);

		if (count == 0) {
			if (ferror(file))
				return AC_ERR_IO;
			return AC_ERR_FORMAT;
		}
		offset += count;
	}
	return AC_OK;
}

static int ac_scan_chain(const char *path, struct ac_record **records_out,
	size_t *count_out, struct ac_chain_report *report)
{
	FILE *file;
	uint8_t header[AC_CHAIN_HEADER_LENGTH];
	uint8_t length_prefix[4];
	uint8_t *frame = NULL;
	struct ac_record *records = NULL;
	size_t record_count = 0;
	size_t capacity = 0;
	uint8_t previous[AC_SHA256_DIGEST_SIZE];
	int rc;

	if (path == NULL || report == NULL)
		return AC_ERR_USAGE;
	if (records_out != NULL) {
		*records_out = NULL;
		*count_out = 0;
	}
	memset(report, 0, sizeof(*report));
	memset(previous, 0, sizeof(previous));

	file = fopen(path, "rb");
	if (file == NULL)
		return AC_ERR_IO;
	rc = ac_read_exact(file, header, sizeof(header));
	if (rc != AC_OK)
		goto out;
	if (memcmp(header, AC_CHAIN_MAGIC, AC_CHAIN_MAGIC_LENGTH) != 0 ||
	    header[8] != (uint8_t)(AC_CHAIN_VERSION & 0xffU) ||
	    header[9] != (uint8_t)((AC_CHAIN_VERSION >> 8) & 0xffU) ||
	    header[10] != (uint8_t)((AC_CHAIN_VERSION >> 16) & 0xffU) ||
	    header[11] != (uint8_t)((AC_CHAIN_VERSION >> 24) & 0xffU)) {
		rc = AC_ERR_FORMAT;
		goto out;
	}

	for (;;) {
		uint32_t declared_length;
		struct ac_record record;
		size_t frame_length;
		size_t prefix_count;

		prefix_count = fread(length_prefix, 1, sizeof(length_prefix), file);
		if (prefix_count == 0) {
			if (ferror(file)) {
				rc = AC_ERR_IO;
				goto out;
			}
			rc = AC_OK;
			break;
		}
		if (prefix_count != sizeof(length_prefix)) {
			rc = AC_ERR_FORMAT;
			goto out;
		}
		declared_length = (uint32_t)length_prefix[0] |
			((uint32_t)length_prefix[1] << 8) |
			((uint32_t)length_prefix[2] << 16) |
			((uint32_t)length_prefix[3] << 24);
		if (declared_length < AC_SHA256_DIGEST_SIZE ||
		    declared_length > AC_MAX_FRAME_LENGTH) {
			rc = AC_ERR_FORMAT;
			goto out;
		}
		frame_length = 4U + declared_length;
		free(frame);
		frame = malloc(frame_length);
		if (frame == NULL) {
			rc = AC_ERR_NOMEM;
			goto out;
		}
		memcpy(frame, length_prefix, sizeof(length_prefix));
		rc = ac_read_exact(file, frame + 4, declared_length);
		if (rc != AC_OK)
			goto out;
		rc = ac_record_decode_frame(frame, frame_length, &record);
		if (rc != AC_OK)
			goto out;
		if (record.sequence != report->record_count + 1U) {
			ac_record_clear(&record);
			rc = AC_ERR_SEQUENCE;
			goto out;
		}
		if (!ac_constant_time_equal(record.previous_hash, previous,
		    AC_SHA256_DIGEST_SIZE)) {
			ac_record_clear(&record);
			rc = AC_ERR_HASH;
			goto out;
		}
		memcpy(previous, record.record_hash, sizeof(previous));
		report->record_count++;
		if (report->record_count == 1)
			report->first_sequence = record.sequence;
		report->last_sequence = record.sequence;
		report->flags |= record.flags;

		if (records_out != NULL) {
			struct ac_record *grown;

			if (record_count == capacity) {
				capacity = capacity == 0 ? 64 : capacity * 2;
				grown = realloc(records,
					capacity * sizeof(*records));
				if (grown == NULL) {
					ac_record_clear(&record);
					rc = AC_ERR_NOMEM;
					goto out;
				}
				records = grown;
			}
			rc = ac_record_dup(&record, &records[record_count]);
			ac_record_clear(&record);
			if (rc != AC_OK)
				goto out;
			record_count++;
		} else {
			ac_record_clear(&record);
		}
	}
	memcpy(report->head_hash, previous, sizeof(previous));
	if (records_out != NULL) {
		*records_out = records;
		*count_out = record_count;
		records = NULL;
	}

out:
	free(frame);
	if (file != NULL)
		fclose(file);
	if (rc != AC_OK && records_out != NULL && records != NULL) {
		size_t i;

		for (i = 0; i < record_count; i++)
			ac_record_clear(&records[i]);
		free(records);
	}
	return rc;
}

int ac_chain_verify_path(const char *path, struct ac_chain_report *report)
{
	struct ac_chain_report local_report;

	if (report == NULL)
		report = &local_report;
	return ac_scan_chain(path, NULL, NULL, report);
}

int ac_chain_load_path(const char *path, struct ac_record **records,
	size_t *count, struct ac_chain_report *report)
{
	struct ac_chain_report local_report;

	if (records == NULL || count == NULL)
		return AC_ERR_USAGE;
	if (report == NULL)
		report = &local_report;
	return ac_scan_chain(path, records, count, report);
}

int ac_chain_append_events(const char *path, const char *node_id,
	const struct ac_event_input *events, size_t event_count,
	uint32_t common_flags, struct ac_chain_report *report)
{
	char *lock_path = NULL;
	int lock_fd = -1;
	int chain_fd = -1;
	struct stat st;
	struct ac_chain_report existing;
	uint64_t next_sequence;
	uint8_t previous[AC_SHA256_DIGEST_SIZE];
	size_t lock_length;
	size_t i;
	uint32_t appended_flags = common_flags;
	int rc = AC_OK;

	if (path == NULL || node_id == NULL || strlen(node_id) == 0 ||
	    strlen(node_id) > AC_MAX_NODE_LENGTH || event_count == 0 ||
	    (events == NULL))
		return AC_ERR_USAGE;
	if (report != NULL)
		memset(report, 0, sizeof(*report));

	lock_length = strlen(path) + strlen(".lock") + 1;
	lock_path = malloc(lock_length);
	if (lock_path == NULL)
		return AC_ERR_NOMEM;
	snprintf(lock_path, lock_length, "%s.lock", path);
	lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
	if (lock_fd < 0) {
		free(lock_path);
		return AC_ERR_IO;
	}
	if (flock(lock_fd, LOCK_EX) != 0) {
		rc = AC_ERR_LOCK;
		goto out;
	}

	chain_fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_APPEND, 0644);
	if (chain_fd < 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	if (fstat(chain_fd, &st) != 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	if (st.st_size == 0) {
		rc = ac_chain_write_header(chain_fd);
		if (rc != AC_OK)
			goto out;
		if (fsync(chain_fd) != 0) {
			rc = AC_ERR_IO;
			goto out;
		}
		rc = ac_fsync_parent_directory(path);
		if (rc != AC_OK)
			goto out;
	}
	rc = ac_chain_verify_path(path, &existing);
	if (rc != AC_OK)
		goto out;
	next_sequence = existing.record_count == 0 ? 1 :
		existing.last_sequence + 1;
	memcpy(previous, existing.head_hash, sizeof(previous));

	for (i = 0; i < event_count; i++) {
		struct ac_record record;
		uint8_t *frame = NULL;
		size_t frame_length = 0;

		ac_record_init(&record);
		record.flags = common_flags | events[i].flags;
		appended_flags |= record.flags;
		record.sequence = next_sequence++;
		record.node = strdup(node_id);
		record.source_node = strdup(node_id);
		record.source_sequence = record.sequence;
		record.time_seconds = events[i].time_seconds;
		record.time_milliseconds = events[i].time_milliseconds;
		record.event_id = strdup(events[i].event_id != NULL ?
			events[i].event_id : "");
		record.payload_length = events[i].payload_length;
		if (record.payload_length > 0) {
			record.payload = malloc(record.payload_length);
			if (record.payload == NULL) {
				ac_record_clear(&record);
				rc = AC_ERR_NOMEM;
				goto out;
			}
			memcpy(record.payload, events[i].payload,
				record.payload_length);
		}
		memcpy(record.previous_hash, previous, sizeof(previous));
		rc = ac_record_encode_frame(&record, &frame, &frame_length);
		if (rc != AC_OK) {
			ac_record_clear(&record);
			goto out;
		}
		rc = ac_write_all(chain_fd, frame, frame_length);
		if (rc != AC_OK) {
			free(frame);
			ac_record_clear(&record);
			goto out;
		}
		ac_sha256_hash(frame + 4, frame_length - 4U -
			AC_SHA256_DIGEST_SIZE, record.record_hash);
		free(frame);
		memcpy(previous, record.record_hash, sizeof(previous));
		ac_record_clear(&record);
	}
	if (fsync(chain_fd) != 0) {
		rc = AC_ERR_IO;
		goto out;
	}
	if (report != NULL) {
		report->record_count = existing.record_count + event_count;
		report->first_sequence = existing.record_count == 0 ? 1 :
			existing.first_sequence;
		report->last_sequence = next_sequence - 1;
		memcpy(report->head_hash, previous, sizeof(previous));
		report->flags = existing.flags | appended_flags;
	}

out:
	if (chain_fd >= 0)
		close(chain_fd);
	if (lock_fd >= 0) {
		flock(lock_fd, LOCK_UN);
		close(lock_fd);
	}
	free(lock_path);
	return rc;
}

int ac_parse_audit_timestamp(const char *line, size_t line_length,
	uint64_t *seconds, uint32_t *milliseconds,
	char *event_id, size_t event_id_size)
{
	static const char marker[] = "msg=audit(";
	const size_t marker_length = sizeof(marker) - 1U;
	const char *start = NULL;
	const char *end;
	size_t i;
	uint64_t secs = 0;
	uint32_t millis = 0;
	unsigned int digits = 0;

	if (line == NULL || seconds == NULL || milliseconds == NULL ||
	    event_id == NULL || event_id_size == 0)
		return AC_ERR_USAGE;
	for (i = 0; i + marker_length <= line_length; i++) {
		if (memcmp(line + i, marker, marker_length) == 0) {
			start = line + i + marker_length;
			break;
		}
	}
	if (start == NULL)
		return AC_ERR_FORMAT;
	for (i = 0; start + i < line + line_length; i++) {
		char c = start[i];

		if (c >= '0' && c <= '9') {
			if (secs > UINT64_MAX / 10U)
				return AC_ERR_FORMAT;
			secs = secs * 10U + (uint64_t)(c - '0');
		} else if (c == '.') {
			i++;
			break;
		} else {
			return AC_ERR_FORMAT;
		}
	}
	for (digits = 0; digits < 3U; digits++) {
		if (start[i] < '0' || start[i] > '9')
			return AC_ERR_FORMAT;
		millis = millis * 10U + (uint32_t)(start[i] - '0');
		i++;
	}
	if (start[i] != ':')
		return AC_ERR_FORMAT;
	i++;
	end = start + i;
	while (end < line + line_length && *end != ')' &&
	       *end != '\n' && *end != '\r')
		end++;
	if (end == start + i || end >= line + line_length || *end != ')')
		return AC_ERR_FORMAT;
	*seconds = secs;
	*milliseconds = millis;
	if ((size_t)(end - start) >= event_id_size)
		return AC_ERR_USAGE;
	memcpy(event_id, start, (size_t)(end - start));
	event_id[end - start] = '\0';
	return AC_OK;
}

const char *ac_strerror(int status)
{
	switch (status) {
	case AC_OK:
		return "ok";
	case AC_ERR_NOMEM:
		return "out of memory";
	case AC_ERR_IO:
		return "input/output error";
	case AC_ERR_FORMAT:
		return "invalid chain format";
	case AC_ERR_HASH:
		return "chain hash mismatch";
	case AC_ERR_SEQUENCE:
		return "chain sequence gap or reordering";
	case AC_ERR_COVERAGE:
		return "merged chain does not cover all source records";
	case AC_ERR_LOCK:
		return "could not acquire chain lock";
	case AC_ERR_USAGE:
		return "invalid arguments";
	case AC_ERR_EXISTS:
		return "output already exists";
	default:
		return "unknown auditchain error";
	}
}
