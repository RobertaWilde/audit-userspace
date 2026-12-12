/* audit_archive.c -- indexed audit log storage, rotation, and retention */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "audit_archive.h"
#include "audit_archive_internal.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

static int reconcile_directory(struct aa_store *store);
static int seal_active_locked(struct aa_store *store,
			      struct aa_append_stats *stats);
static int compact_locked(struct aa_store *store, uint64_t max_bytes,
			  unsigned int compress_level,
			  struct aa_append_stats *stats);

const char *aa_strerror(enum aa_status status)
{
	switch (status) {
	case AA_OK:
		return "ok";
	case AA_ERR_NOMEM:
		return "out of memory";
	case AA_ERR_IO:
		return "input/output error";
	case AA_ERR_LOCK:
		return "could not lock the archive";
	case AA_ERR_FORMAT:
		return "invalid archive index or segment format";
	case AA_ERR_CHECKSUM:
		return "archive checksum mismatch";
	case AA_ERR_GAP:
		return "archive continuity gap";
	case AA_ERR_LIMIT:
		return "archive storage limit reached";
	case AA_ERR_RANGE:
		return "invalid archive path or value";
	case AA_ERR_UNSUPPORTED:
		return "compression support is unavailable";
	}
	return "unknown archive error";
}

void aa_config_init(struct aa_config *config)
{
	if (config == NULL)
		return;
	memset(config, 0, sizeof(*config));
	config->base_name = strdup("audit.log");
	config->segment_bytes = 64U * 1024U * 1024U;
	config->max_bytes = 0;
	config->compress_level = 6;
	config->sync_writes = 0;
	config->batch_events = 256;
	config->strict_sequence = 0;
	config->max_gap_seconds = 0;
}

void aa_config_free(struct aa_config *config)
{
	if (config == NULL)
		return;
	free((char *)config->directory);
	free((char *)config->base_name);
	memset(config, 0, sizeof(*config));
}

int aa_build_path(char *path, size_t size, const char *dir,
		  const char *name)
{
	int rc;

	if (path == NULL || dir == NULL || name == NULL)
		return AA_ERR_RANGE;
	rc = snprintf(path, size, "%s/%s", dir, name);
	if (rc < 0 || (size_t)rc >= size)
		return AA_ERR_RANGE;
	return AA_OK;
}

static int make_one_directory(const char *path)
{
	struct stat st;

	if (mkdir(path, 0750) == 0)
		return AA_OK;
	if (errno == EEXIST && stat(path, &st) == 0 && S_ISDIR(st.st_mode))
		return AA_OK;
	return AA_ERR_IO;
}

int aa_make_directories(const char *path)
{
	char *copy, *cursor;
	int rc = AA_OK;

	if (path == NULL || path[0] == '\0')
		return AA_ERR_RANGE;
	copy = strdup(path);
	if (copy == NULL)
		return AA_ERR_NOMEM;
	for (cursor = copy + 1; *cursor != '\0'; cursor++) {
		if (*cursor == '/') {
			*cursor = '\0';
			rc = make_one_directory(copy);
			*cursor = '/';
			if (rc != AA_OK)
				goto out;
		}
	}
	rc = make_one_directory(copy);
out:
	free(copy);
	return rc;
}

int aa_sync_directory(const char *directory)
{
	int fd;

	fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return AA_ERR_IO;
	if (fsync(fd) != 0 && errno != EINVAL) {
		close(fd);
		return AA_ERR_IO;
	}
	if (close(fd) != 0)
		return AA_ERR_IO;
	return AA_OK;
}

int aa_index_init(struct aa_index *index)
{
	if (index == NULL)
		return AA_ERR_RANGE;
	memset(index, 0, sizeof(*index));
	return AA_OK;
}

void aa_segment_free(struct aa_segment *segment)
{
	if (segment == NULL)
		return;
	free(segment->name);
	free(segment);
}

void aa_index_clear(struct aa_index *index)
{
	size_t i;

	if (index == NULL)
		return;
	for (i = 0; i < index->count; i++)
		aa_segment_free(index->segments[i]);
	free(index->segments);
	memset(index, 0, sizeof(*index));
}

struct aa_segment *aa_index_find(const struct aa_index *index,
				 const char *name)
{
	size_t i;

	if (index == NULL || name == NULL)
		return NULL;
	for (i = 0; i < index->count; i++) {
		if (strcmp(index->segments[i]->name, name) == 0)
			return index->segments[i];
	}
	return NULL;
}

static int segment_ordinal_cmp(const void *a, const void *b)
{
	const struct aa_segment *left = *(const struct aa_segment **)a;
	const struct aa_segment *right = *(const struct aa_segment **)b;

	if (left->ordinal < right->ordinal)
		return -1;
	if (left->ordinal > right->ordinal)
		return 1;
	return strcmp(left->name, right->name);
}

static void aa_index_sort(struct aa_index *index)
{
	if (index->count > 1)
		qsort(index->segments, index->count,
		      sizeof(*index->segments), segment_ordinal_cmp);
}

int aa_index_add(struct aa_index *index, struct aa_segment *segment)
{
	struct aa_segment **grown;

	if (index == NULL || segment == NULL)
		return AA_ERR_RANGE;
	if (index->count == index->capacity) {
		size_t capacity = index->capacity ? index->capacity * 2 : 16;

		grown = realloc(index->segments,
				capacity * sizeof(*index->segments));
		if (grown == NULL)
			return AA_ERR_NOMEM;
		index->segments = grown;
		index->capacity = capacity;
	}
	index->segments[index->count++] = segment;
	return AA_OK;
}

static int parse_time_token(const char *token, uint64_t *seconds,
			    uint32_t *milliseconds)
{
	const char *dot;
	char whole[32];
	size_t length;

	*seconds = 0;
	*milliseconds = 0;
	dot = strchr(token, '.');
	if (dot == NULL) {
		errno = 0;
		*seconds = strtoull(token, NULL, 10);
		return errno == 0 ? AA_OK : AA_ERR_FORMAT;
	}
	length = (size_t)(dot - token);
	if (length == 0 || length >= sizeof(whole))
		return AA_ERR_FORMAT;
	memcpy(whole, token, length);
	whole[length] = '\0';
	errno = 0;
	*seconds = strtoull(whole, NULL, 10);
	if (errno != 0)
		return AA_ERR_FORMAT;
	errno = 0;
	*milliseconds = (uint32_t)strtoul(dot + 1, NULL, 10);
	if (errno != 0)
		return AA_ERR_FORMAT;
	return AA_OK;
}

static const char *key_value(const char *token, const char *key)
{
	size_t length = strlen(key);

	if (strncmp(token, key, length) == 0 && token[length] == '=')
		return token + length + 1;
	return NULL;
}

static int parse_index_line(char *line, struct aa_index *index,
			   uint64_t *header_ordinal)
{
	char *saveptr = NULL;
	char *token;
	struct aa_segment *segment;
	char time_token[64];
	int rc;

	if (strncmp(line, AA_INDEX_MAGIC, strlen(AA_INDEX_MAGIC)) == 0)
		return AA_OK;
	if (strncmp(line, "ordinal ", 8) == 0) {
		*header_ordinal = strtoull(line + 8, NULL, 10);
		return AA_OK;
	}
	if (strncmp(line, "base ", 5) == 0)
		return AA_OK;
	if (strncmp(line, "segment ", 8) != 0)
		return AA_OK;

	segment = calloc(1, sizeof(*segment));
	if (segment == NULL)
		return AA_ERR_NOMEM;

	token = strtok_r(line, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	segment->ordinal = strtoull(token, NULL, 10);
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	segment->name = strdup(token);
	if (segment->name == NULL)
		goto nomem;
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	snprintf(time_token, sizeof(time_token), "%s", token);
	rc = parse_time_token(time_token, &segment->first_sec,
			      &segment->first_milli);
	if (rc != AA_OK)
		goto bad;
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	segment->first_serial = strtoull(token, NULL, 10);
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	rc = parse_time_token(token, &segment->last_sec,
			      &segment->last_milli);
	if (rc != AA_OK)
		goto bad;
	token = strtok_r(NULL, " \t\r\n", &saveptr);
	if (token == NULL)
		goto bad;
	segment->last_serial = strtoull(token, NULL, 10);

	while ((token = strtok_r(NULL, " \t\r\n", &saveptr)) != NULL) {
		const char *value;

		if ((value = key_value(token, "records")) != NULL)
			segment->records = strtoull(value, NULL, 10);
		else if ((value = key_value(token, "events")) != NULL)
			segment->events = strtoull(value, NULL, 10);
		else if ((value = key_value(token, "bytes")) != NULL)
			segment->bytes = strtoull(value, NULL, 10);
		else if ((value = key_value(token, "compressed")) != NULL)
			segment->compressed = atoi(value) != 0;
		else if ((value = key_value(token, "file")) != NULL) {
			if (strlen(value) != AA_SHA256_HEX)
				goto bad;
			snprintf(segment->file_sha256,
				 sizeof(segment->file_sha256), "%s", value);
		} else if ((value = key_value(token, "payload")) != NULL) {
			if (strlen(value) != AA_SHA256_HEX)
				goto bad;
			snprintf(segment->payload_sha256,
				 sizeof(segment->payload_sha256), "%s", value);
		}
	}
	if (aa_index_find(index, segment->name) != NULL) {
		aa_segment_free(segment);
		return AA_OK;
	}
	return aa_index_add(index, segment);

nomem:
	aa_segment_free(segment);
	return AA_ERR_NOMEM;
bad:
	aa_segment_free(segment);
	return AA_ERR_FORMAT;
}

int aa_index_load(struct aa_store *store)
{
	char path[PATH_MAX];
	char *line = NULL;
	size_t capacity = 0;
	ssize_t length;
	FILE *fp;
	uint64_t header_ordinal = 0;
	int rc = AA_OK;

	if (store == NULL)
		return AA_ERR_RANGE;
	aa_index_clear(&store->index);
	store->index.next_ordinal = 1;
	if (aa_build_path(path, sizeof(path), store->config.directory,
			  AA_INDEX_NAME) != AA_OK)
		return AA_ERR_RANGE;
	fp = fopen(path, "r");
	if (fp == NULL) {
		if (errno == ENOENT)
			return reconcile_directory(store);
		return AA_ERR_IO;
	}
	while ((length = getline(&line, &capacity, fp)) >= 0) {
		if (length > 0 && line[length - 1] == '\n')
			line[length - 1] = '\0';
		rc = parse_index_line(line, &store->index,
				      &header_ordinal);
		if (rc != AA_OK)
			break;
	}
	free(line);
	if (ferror(fp))
		rc = AA_ERR_IO;
	if (fclose(fp) != 0 && rc == AA_OK)
		rc = AA_ERR_IO;
	if (rc != AA_OK)
		return rc;
	aa_index_sort(&store->index);
	if (header_ordinal > 0)
		store->index.next_ordinal = header_ordinal;
	for (size_t i = 0; i < store->index.count; i++) {
		uint64_t candidate = store->index.segments[i]->ordinal + 1;
		if (candidate > store->index.next_ordinal)
			store->index.next_ordinal = candidate;
	}
	return reconcile_directory(store);
}

int aa_index_store(struct aa_store *store)
{
	char path[PATH_MAX], template_path[PATH_MAX];
	FILE *fp;
	int fd, rc = AA_OK;

	if (store == NULL)
		return AA_ERR_RANGE;
	if (aa_build_path(path, sizeof(path), store->config.directory,
			  AA_INDEX_NAME) != AA_OK)
		return AA_ERR_RANGE;
	snprintf(template_path, sizeof(template_path), "%s/%s.XXXXXX",
		 store->config.directory, AA_INDEX_NAME);
	fd = mkstemp(template_path);
	if (fd < 0)
		return AA_ERR_IO;
	fp = fdopen(fd, "w");
	if (fp == NULL) {
		close(fd);
		unlink(template_path);
		return AA_ERR_NOMEM;
	}
	aa_index_sort(&store->index);
	if (fprintf(fp, "%s\n", AA_INDEX_MAGIC) < 0 ||
	    fprintf(fp, "base %s\n", store->config.base_name) < 0 ||
	    fprintf(fp, "ordinal %llu\n",
		    (unsigned long long)store->index.next_ordinal) < 0) {
		rc = AA_ERR_IO;
		goto out;
	}
	for (size_t i = 0; i < store->index.count; i++) {
		const struct aa_segment *s = store->index.segments[i];

		if (fprintf(fp,
			    "segment %llu %s %llu.%03u %llu "
			    "%llu.%03u %llu records=%llu events=%llu "
			    "bytes=%llu compressed=%d file=%s payload=%s\n",
			    (unsigned long long)s->ordinal, s->name,
			    (unsigned long long)s->first_sec, s->first_milli,
			    (unsigned long long)s->first_serial,
			    (unsigned long long)s->last_sec, s->last_milli,
			    (unsigned long long)s->last_serial,
			    (unsigned long long)s->records,
			    (unsigned long long)s->events,
			    (unsigned long long)s->bytes,
			    s->compressed ? 1 : 0, s->file_sha256,
			    s->payload_sha256) < 0) {
			rc = AA_ERR_IO;
			goto out;
		}
	}
	if (fflush(fp) != 0 || fsync(fileno(fp)) != 0) {
		rc = AA_ERR_IO;
		goto out;
	}
out:
	if (fclose(fp) != 0 && rc == AA_OK)
		rc = AA_ERR_IO;
	if (rc != AA_OK) {
		unlink(template_path);
		return rc;
	}
	if (rename(template_path, path) != 0) {
		unlink(template_path);
		return AA_ERR_IO;
	}
	return aa_sync_directory(store->config.directory);
}

int aa_lock_store(struct aa_store *store)
{
	if (store == NULL || store->lock_fd < 0)
		return AA_ERR_RANGE;
	pthread_mutex_lock(&store->mutex);
	while (flock(store->lock_fd, LOCK_EX) != 0) {
		if (errno != EINTR) {
			pthread_mutex_unlock(&store->mutex);
			return AA_ERR_LOCK;
		}
	}
	return AA_OK;
}

void aa_unlock_store(struct aa_store *store)
{
	if (store == NULL)
		return;
	if (store->lock_fd >= 0)
		(void)flock(store->lock_fd, LOCK_UN);
	if (store->mutex_initialized)
		pthread_mutex_unlock(&store->mutex);
}

int aa_store_open(struct aa_store *store, const struct aa_config *config)
{
	char lock_path[PATH_MAX];
	int fd, rc;

	if (store == NULL || config == NULL || config->directory == NULL ||
	    config->base_name == NULL)
		return AA_ERR_RANGE;
	memset(store, 0, sizeof(*store));
	store->config = *config;
	store->lock_fd = -1;
	rc = aa_index_init(&store->index);
	if (rc != AA_OK)
		return rc;
	if (pthread_mutex_init(&store->mutex, NULL) != 0) {
		aa_index_clear(&store->index);
		return AA_ERR_NOMEM;
	}
	store->mutex_initialized = 1;
	rc = aa_make_directories(config->directory);
	if (rc != AA_OK)
		goto fail;
	if (aa_build_path(lock_path, sizeof(lock_path), config->directory,
			  AA_LOCK_NAME) != AA_OK) {
		rc = AA_ERR_RANGE;
		goto fail;
	}
	fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
	if (fd < 0) {
		rc = AA_ERR_IO;
		goto fail;
	}
	store->lock_fd = fd;
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto fail;
	return AA_OK;

fail:
	if (store->lock_fd >= 0)
		close(store->lock_fd);
	pthread_mutex_destroy(&store->mutex);
	store->mutex_initialized = 0;
	aa_index_clear(&store->index);
	return rc;
}

void aa_store_close(struct aa_store *store)
{
	if (store == NULL)
		return;
	aa_index_clear(&store->index);
	if (store->lock_fd >= 0)
		close(store->lock_fd);
	if (store->mutex_initialized)
		pthread_mutex_destroy(&store->mutex);
	memset(store, 0, sizeof(*store));
}

uint64_t aa_store_total_bytes(struct aa_store *store)
{
	char path[PATH_MAX];
	struct stat st;
	uint64_t total = 0;

	if (store == NULL)
		return 0;
	for (size_t i = 0; i < store->index.count; i++) {
		const struct aa_segment *s = store->index.segments[i];

		if (aa_build_path(path, sizeof(path), store->config.directory,
				  s->name) == AA_OK &&
		    stat(path, &st) == 0 && S_ISREG(st.st_mode))
			total += (uint64_t)st.st_size;
		else
			total += s->bytes;
	}
	if (aa_build_path(path, sizeof(path), store->config.directory,
			  store->config.base_name) == AA_OK &&
	    stat(path, &st) == 0 && S_ISREG(st.st_mode))
		total += (uint64_t)st.st_size;
	return total;
}

static size_t count_occurrences(const void *data, size_t length,
				const char *needle)
{
	const unsigned char *p = data;
	size_t needle_length = strlen(needle);
	size_t count = 0;

	if (needle_length == 0 || length < needle_length)
		return 0;
	for (size_t i = 0; i + needle_length <= length; i++) {
		if (memcmp(p + i, needle, needle_length) == 0)
			count++;
	}
	return count;
}

static int open_active_writer(struct aa_store *store, FILE **output)
{
	char path[PATH_MAX];
	FILE *fp;

	if (aa_build_path(path, sizeof(path), store->config.directory,
			  store->config.base_name) != AA_OK)
		return AA_ERR_RANGE;
	fp = fopen(path, "ab");
	if (fp == NULL)
		return AA_ERR_IO;
	(void)setvbuf(fp, NULL, _IOFBF, 1U << 20);
	*output = fp;
	return AA_OK;
}

static int write_all(FILE *fp, const void *data, size_t length)
{
	const unsigned char *p = data;

	while (length > 0) {
		size_t written = fwrite(p, 1, length, fp);

		if (written == 0)
			return AA_ERR_IO;
		p += written;
		length -= written;
	}
	return AA_OK;
}

static int seal_active_locked(struct aa_store *store,
			      struct aa_append_stats *stats)
{
	char active[PATH_MAX], destination[PATH_MAX], segment_name[256];
	struct stat st;
	struct aa_segment *segment;
	int rc;

	if (aa_build_path(active, sizeof(active), store->config.directory,
			  store->config.base_name) != AA_OK)
		return AA_ERR_RANGE;
	if (stat(active, &st) != 0)
		return errno == ENOENT ? AA_OK : AA_ERR_IO;
	if (!S_ISREG(st.st_mode) || st.st_size == 0)
		return AA_OK;

	segment = calloc(1, sizeof(*segment));
	if (segment == NULL)
		return AA_ERR_NOMEM;
	rc = aa_scan_file(active, segment, NULL, NULL, NULL, NULL, NULL);
	if (rc != AA_OK) {
		aa_segment_free(segment);
		return rc;
	}
	segment->ordinal = store->index.next_ordinal;
	if (segment->ordinal == 0)
		segment->ordinal = store->index.count + 1;
	snprintf(segment_name, sizeof(segment_name), "%s.%06llu-%llu.log",
		 store->config.base_name,
		 (unsigned long long)segment->ordinal,
		 (unsigned long long)segment->first_sec);
	segment->name = strdup(segment_name);
	if (segment->name == NULL) {
		aa_segment_free(segment);
		return AA_ERR_NOMEM;
	}
	segment->bytes = (uint64_t)st.st_size;
	segment->compressed = 0;
	rc = aa_sha256_file(active, segment->file_sha256);
	if (rc == AA_OK)
		snprintf(segment->payload_sha256,
			 sizeof(segment->payload_sha256), "%s",
			 segment->file_sha256);
	if (rc != AA_OK) {
		aa_segment_free(segment);
		return rc;
	}
	if (aa_build_path(destination, sizeof(destination),
			  store->config.directory, segment_name) != AA_OK) {
		aa_segment_free(segment);
		return AA_ERR_RANGE;
	}
	if (rename(active, destination) != 0) {
		aa_segment_free(segment);
		return AA_ERR_IO;
	}
	(void)aa_sync_directory(store->config.directory);
	rc = aa_index_add(&store->index, segment);
	if (rc != AA_OK)
		return rc;
	store->index.next_ordinal = segment->ordinal + 1;
	rc = aa_index_store(store);
	if (rc == AA_OK && stats != NULL)
		stats->segments_sealed++;
	return rc;
}

int aa_rotate(struct aa_store *store, struct aa_append_stats *stats)
{
	int rc;

	if (store == NULL)
		return AA_ERR_RANGE;
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc == AA_OK)
		rc = seal_active_locked(store, stats);
	aa_unlock_store(store);
	return rc;
}

int aa_append_buffer(struct aa_store *store, const void *data,
		     size_t length, struct aa_append_stats *stats)
{
	FILE *output = NULL;
	struct stat st;
	off_t initial_size = 0;
	struct aa_append_stats local_stats;
	int rc;

	if (store == NULL || data == NULL || length == 0)
		return AA_ERR_RANGE;
	if (stats == NULL) {
		memset(&local_stats, 0, sizeof(local_stats));
		stats = &local_stats;
	}
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto out;
	rc = open_active_writer(store, &output);
	if (rc != AA_OK)
		goto out;
	if (fstat(fileno(output), &st) == 0)
		initial_size = st.st_size;
	rc = write_all(output, data, length);
	if (rc == AA_OK && store->config.sync_writes) {
		if (fflush(output) != 0 || fsync(fileno(output)) != 0)
			rc = AA_ERR_IO;
	} else if (fflush(output) != 0) {
		rc = AA_ERR_IO;
	}
	if (fclose(output) != 0 && rc == AA_OK)
		rc = AA_ERR_IO;
	output = NULL;
	if (rc != AA_OK)
		goto out;
	stats->bytes += (uint64_t)length;
	stats->lines += count_occurrences(data, length, "\n");
	stats->events += count_occurrences(data, length, "msg=audit(");
	if (store->config.segment_bytes > 0 &&
	    (uint64_t)(initial_size > 0 ? initial_size : 0) + length >=
		    store->config.segment_bytes) {
		rc = seal_active_locked(store, stats);
	}
out:
	if (output != NULL)
		fclose(output);
	aa_unlock_store(store);
	return rc;
}

int aa_append_file(struct aa_store *store, const char *input,
		   struct aa_append_stats *stats)
{
	struct aa_reader *reader;
	FILE *output = NULL;
	char *line = NULL;
	size_t capacity = 0;
	ssize_t line_length;
	uint64_t active_bytes = 0;
	uint64_t last_serial = 0;
	int have_last_serial = 0;
	int rc;

	if (store == NULL || input == NULL || stats == NULL)
		return AA_ERR_RANGE;
	reader = aa_reader_open(input);
	if (reader == NULL)
		return AA_ERR_IO;
	rc = aa_lock_store(store);
	if (rc != AA_OK) {
		aa_reader_close(reader);
		return rc;
	}
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto out;
	rc = open_active_writer(store, &output);
	if (rc != AA_OK)
		goto out;
	while ((line_length = aa_reader_getline(reader, &line,
					       &capacity)) > 0) {
		uint64_t seconds, serial;
		uint32_t milli;
		int has_header = aa_parse_audit_header(line, &seconds, &milli,
						     &serial) == AA_OK;

		if (store->config.segment_bytes > 0 &&
		    active_bytes >= store->config.segment_bytes &&
		    (!has_header || !have_last_serial ||
		     serial != last_serial)) {
			if (fflush(output) != 0) {
				rc = AA_ERR_IO;
				goto out;
			}
			if (fclose(output) != 0) {
				output = NULL;
				rc = AA_ERR_IO;
				goto out;
			}
			output = NULL;
			rc = seal_active_locked(store, stats);
			if (rc != AA_OK)
				goto out;
			rc = open_active_writer(store, &output);
			if (rc != AA_OK)
				goto out;
			active_bytes = 0;
		}
		rc = write_all(output, line, (size_t)line_length);
		if (rc != AA_OK)
			goto out;
		active_bytes += (uint64_t)line_length;
		stats->bytes += (uint64_t)line_length;
		stats->lines++;
		if (has_header && (!have_last_serial ||
				   serial != last_serial)) {
			stats->events++;
			last_serial = serial;
			have_last_serial = 1;
		}
	}
	if (line_length < 0)
		rc = AA_ERR_IO;
	if (rc == AA_OK) {
		if (store->config.sync_writes &&
		    (fflush(output) != 0 || fsync(fileno(output)) != 0))
			rc = AA_ERR_IO;
		else if (fflush(output) != 0)
			rc = AA_ERR_IO;
	}
out:
	free(line);
	if (output != NULL)
		fclose(output);
	aa_unlock_store(store);
	aa_reader_close(reader);
	return rc;
}

static int append_dynamic(char **buffer, size_t *length, size_t *capacity,
			 const char *format, ...)
{
	va_list args;
	char *line;
	int printed;

	va_start(args, format);
	printed = vasprintf(&line, format, args);
	va_end(args);
	if (printed < 0)
		return AA_ERR_NOMEM;
	if (*length + (size_t)printed + 1 > *capacity) {
		size_t new_capacity = (*capacity ? *capacity : 4096);
		char *grown;

		while (new_capacity < *length + (size_t)printed + 1)
			new_capacity *= 2;
		grown = realloc(*buffer, new_capacity);
		if (grown == NULL) {
			free(line);
			return AA_ERR_NOMEM;
		}
		*buffer = grown;
		*capacity = new_capacity;
	}
	memcpy(*buffer + *length, line, (size_t)printed);
	*length += (size_t)printed;
	(*buffer)[*length] = '\0';
	free(line);
	return AA_OK;
}

int aa_append_synthetic(struct aa_store *store, uint64_t events,
			uint64_t serial_start, uint64_t start_sec,
			uint32_t payload_size, struct aa_append_stats *stats)
{
	struct aa_append_stats local_stats;
	char *batch = NULL;
	size_t batch_length = 0, batch_capacity = 0;
	size_t batch_events = store->config.batch_events ?
		store->config.batch_events : 256;
	uint64_t offset;
	int rc = AA_OK;

	if (store == NULL || events == 0)
		return AA_ERR_RANGE;
	if (stats == NULL) {
		memset(&local_stats, 0, sizeof(local_stats));
		stats = &local_stats;
	}
	for (offset = 0; offset < events; offset++) {
		uint64_t index = offset;
		uint64_t serial = serial_start + offset;
		uint64_t seconds = start_sec + index / 1000U;
		uint32_t milli = (uint32_t)(index % 1000U);
		char *payload = NULL;

		if (payload_size > 0) {
			payload = malloc((size_t)payload_size + 1);
			if (payload == NULL) {
				rc = AA_ERR_NOMEM;
				break;
			}
			memset(payload, 'x', payload_size);
			payload[payload_size] = '\0';
			rc = append_dynamic(&batch, &batch_length,
					    &batch_capacity,
					    "type=SYSCALL msg=audit(%llu.%03u:"
						    "%llu) arch=c03e syscall=2 "
						    "success=yes exit=3 "
						    "a0=ffffffffffffff9c "
						    "a1=7ffd00000000 a2=1b6 "
						    "a3=0 items=1 ppid=1 "
						    "pid=%llu uid=0 euid=0 "
						    "suid=0 fsuid=0 egid=0 "
						    "sgid=0 fsgid=0 tty=(none) "
						    "ses=1 comm=\"audit-archive\" "
						    "exe=\"/usr/bin/audit-archive\" "
						    "key=\"archive-test\" "
						    "pad=\"%s\"\n",
					    (unsigned long long)seconds, milli,
					    (unsigned long long)serial,
					    (unsigned long long)(offset + 1),
					    payload);
			free(payload);
		} else {
			rc = append_dynamic(&batch, &batch_length,
					    &batch_capacity,
					    "type=SYSCALL msg=audit(%llu.%03u:"
					    "%llu) arch=c03e syscall=2 "
					    "success=yes exit=3 "
					    "a0=ffffffffffffff9c "
					    "a1=7ffd00000000 a2=1b6 "
					    "a3=0 items=1 ppid=1 "
					    "pid=%llu uid=0 euid=0 "
					    "suid=0 fsuid=0 egid=0 "
					    "sgid=0 fsgid=0 tty=(none) "
					    "ses=1 comm=\"audit-archive\" "
					    "exe=\"/usr/bin/audit-archive\" "
					    "key=\"archive-test\"\n",
					    (unsigned long long)seconds, milli,
					    (unsigned long long)serial,
					    (unsigned long long)(offset + 1));
		}
		if (rc != AA_OK)
			break;
		if ((offset + 1) % batch_events == 0 ||
		    offset + 1 == events) {
			rc = aa_append_buffer(store, batch, batch_length,
					      stats);
			batch_length = 0;
			if (rc != AA_OK)
				break;
		}
	}
	free(batch);
	return rc;
}

#ifdef HAVE_ZLIB
static int hash_gz_payload(const char *path, char hex[65])
{
	struct aa_sha256_ctx hash;
	unsigned char digest[32], buffer[65536];
	gzFile gz;
	int count;

	gz = gzopen(path, "rb");
	if (gz == NULL)
		return AA_ERR_IO;
	aa_sha256_init(&hash);
	while ((count = gzread(gz, buffer, sizeof(buffer))) > 0)
		aa_sha256_update(&hash, buffer, (size_t)count);
	if (count < 0 || gzclose(gz) != Z_OK)
		return AA_ERR_IO;
	aa_sha256_final(&hash, digest);
	for (size_t i = 0; i < 32; i++)
		snprintf(hex + i * 2, 3, "%02x", digest[i]);
	hex[64] = '\0';
	return AA_OK;
}
#endif

static int compress_segment_locked(struct aa_store *store,
				    struct aa_segment *segment,
				    unsigned int level,
				    struct aa_append_stats *stats)
{
	char source[PATH_MAX];
	char gz_path[PATH_MAX + 16], temp_path[PATH_MAX + 16];
	char new_hash[AA_SHA256_HEX + 1];
	struct stat st;
	FILE *input;
	unsigned char buffer[65536];
	size_t count;
	int rc = AA_OK;

#ifndef HAVE_ZLIB
	(void)level;
	return AA_ERR_UNSUPPORTED;
#else
	gzFile output;

	if (segment->compressed)
		return AA_OK;
	if (level == 0)
		level = 6;
	if (level > 9)
		level = 9;
	if (aa_build_path(source, sizeof(source), store->config.directory,
			  segment->name) != AA_OK)
		return AA_ERR_RANGE;
	snprintf(gz_path, sizeof(gz_path), "%s.gz", source);
	snprintf(temp_path, sizeof(temp_path), "%s.gz.tmp", source);
	input = fopen(source, "rb");
	if (input == NULL)
		return AA_ERR_IO;
	output = gzopen(temp_path, "wb");
	if (output == NULL) {
		fclose(input);
		return AA_ERR_IO;
	}
	(void)gzsetparams(output, (int)level, Z_DEFAULT_STRATEGY);
	while ((count = fread(buffer, 1, sizeof(buffer), input)) > 0) {
		if ((size_t)gzwrite(output, buffer, (unsigned)count) != count) {
			rc = AA_ERR_IO;
			break;
		}
	}
	if (ferror(input))
		rc = AA_ERR_IO;
	if (fclose(input) != 0)
		rc = AA_ERR_IO;
	if (gzclose(output) != Z_OK)
		rc = AA_ERR_IO;
	if (rc != AA_OK) {
		unlink(temp_path);
		return rc;
	}
	rc = hash_gz_payload(temp_path, segment->payload_sha256);
	if (rc != AA_OK) {
		unlink(temp_path);
		return rc;
	}
	rc = aa_sha256_file(temp_path, new_hash);
	if (rc != AA_OK) {
		unlink(temp_path);
		return rc;
	}
	if (stat(temp_path, &st) != 0) {
		unlink(temp_path);
		return AA_ERR_IO;
	}
	if (rename(temp_path, gz_path) != 0) {
		unlink(temp_path);
		return AA_ERR_IO;
	}
	unlink(source);
	free(segment->name);
	segment->name = strdup(strrchr(gz_path, '/') + 1);
	if (segment->name == NULL)
		return AA_ERR_NOMEM;
	segment->compressed = 1;
	segment->bytes = (uint64_t)st.st_size;
	snprintf(segment->file_sha256, sizeof(segment->file_sha256), "%s",
		 new_hash);
	rc = aa_index_store(store);
	if (rc == AA_OK && stats != NULL)
		stats->compressed++;
	(void)aa_sync_directory(store->config.directory);
	return rc;
#endif
}

static int compact_locked(struct aa_store *store, uint64_t max_bytes,
			  unsigned int compress_level,
			  struct aa_append_stats *stats)
{
	uint64_t total;
	int rc;

	if (stats != NULL)
		stats->before_bytes = aa_store_total_bytes(store);
	for (size_t i = 0; i < store->index.count; i++) {
		struct aa_segment *segment = store->index.segments[i];

		total = aa_store_total_bytes(store);
		if (max_bytes > 0 && total <= max_bytes)
			break;
		if (segment->compressed)
			continue;
		rc = compress_segment_locked(store, segment, compress_level,
					     stats);
		if (rc != AA_OK)
			return rc;
	}
	total = aa_store_total_bytes(store);
	if (stats != NULL) {
		stats->after_bytes = total;
		if (stats->compressed > 0 ||
		    (max_bytes > 0 && total > max_bytes))
			stats->degraded = 1;
	}
	return AA_OK;
}

int aa_compact(struct aa_store *store, uint64_t max_bytes,
	       unsigned int compress_level, struct aa_append_stats *stats)
{
	int rc;

	if (store == NULL)
		return AA_ERR_RANGE;
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc == AA_OK)
		rc = compact_locked(store, max_bytes, compress_level, stats);
	aa_unlock_store(store);
	return rc;
}

int aa_enforce_limit(struct aa_store *store, struct aa_append_stats *stats)
{
	uint64_t total;
	int rc;

	if (store == NULL || stats == NULL)
		return AA_ERR_RANGE;
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto out;
	stats->before_bytes = aa_store_total_bytes(store);
	if (store->config.max_bytes == 0) {
		stats->after_bytes = stats->before_bytes;
		goto out;
	}
	total = stats->before_bytes;
	if (total > store->config.max_bytes) {
		rc = compact_locked(store, store->config.max_bytes,
				    store->config.compress_level, stats);
		if (rc != AA_OK)
			goto out;
		total = aa_store_total_bytes(store);
		while (total > store->config.max_bytes &&
		       store->index.count > 0) {
			struct aa_segment *oldest = store->index.segments[0];
			char path[PATH_MAX];

			if (aa_build_path(path, sizeof(path),
					  store->config.directory,
					  oldest->name) == AA_OK)
				unlink(path);
			for (size_t i = 0; i + 1 < store->index.count; i++)
				store->index.segments[i] =
					store->index.segments[i + 1];
			store->index.count--;
			store->index.segments[store->index.count] = NULL;
			aa_segment_free(oldest);
			stats->evicted++;
			stats->degraded = 1;
			rc = aa_index_store(store);
			if (rc != AA_OK)
				goto out;
			total = aa_store_total_bytes(store);
		}
	}
	stats->after_bytes = total;
	if (stats->evicted > 0 || stats->compressed > 0)
		stats->degraded = 1;
out:
	aa_unlock_store(store);
	return rc;
}

static int reconcile_directory(struct aa_store *store)
{
	DIR *directory;
	struct dirent *entry;
	char path[PATH_MAX];
	int added = 0;

	directory = opendir(store->config.directory);
	if (directory == NULL)
		return AA_ERR_IO;
	while ((entry = readdir(directory)) != NULL) {
		struct stat st;
		struct aa_segment *segment;
		uint64_t ordinal;
		const char *remainder;
		char *end;

		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0 ||
		    strcmp(entry->d_name, AA_INDEX_NAME) == 0 ||
		    strcmp(entry->d_name, AA_LOCK_NAME) == 0 ||
		    strstr(entry->d_name, ".tmp") != NULL ||
		    strcmp(entry->d_name, store->config.base_name) == 0)
			continue;
		if (strncmp(entry->d_name, store->config.base_name,
			    strlen(store->config.base_name)) != 0 ||
		    entry->d_name[strlen(store->config.base_name)] != '.')
			continue;
		if (aa_index_find(&store->index, entry->d_name) != NULL)
			continue;
		if (aa_build_path(path, sizeof(path),
				  store->config.directory, entry->d_name) !=
		    AA_OK || stat(path, &st) != 0 ||
		    !S_ISREG(st.st_mode))
			continue;
		remainder = entry->d_name + strlen(store->config.base_name) + 1;
		ordinal = strtoull(remainder, &end, 10);
		if (end == remainder)
			ordinal = store->index.next_ordinal++;
		segment = calloc(1, sizeof(*segment));
		if (segment == NULL)
			continue;
		if (aa_scan_file(path, segment, NULL, NULL, NULL, NULL,
				 NULL) != AA_OK) {
			aa_segment_free(segment);
			continue;
		}
		segment->name = strdup(entry->d_name);
		segment->ordinal = ordinal;
		segment->bytes = (uint64_t)st.st_size;
		segment->compressed = aa_reader_is_compressed(entry->d_name);
		if (segment->compressed) {
#ifdef HAVE_ZLIB
			if (hash_gz_payload(path, segment->payload_sha256) !=
			    AA_OK)
				snprintf(segment->payload_sha256,
					 sizeof(segment->payload_sha256),
					 "%s", "");
#endif
		} else {
			(void)aa_sha256_file(path, segment->payload_sha256);
		}
		(void)aa_sha256_file(path, segment->file_sha256);
		if (segment->name == NULL ||
		    aa_index_add(&store->index, segment) != AA_OK) {
			aa_segment_free(segment);
			continue;
		}
		added++;
	}
	closedir(directory);
	if (added > 0) {
		aa_index_sort(&store->index);
		for (size_t i = 0; i < store->index.count; i++) {
			uint64_t candidate = store->index.segments[i]->ordinal + 1;
			if (candidate > store->index.next_ordinal)
				store->index.next_ordinal = candidate;
		}
		return aa_index_store(store);
	}
	return AA_OK;
}

int aa_benchmark(struct aa_store *store, uint64_t events,
		 size_t batch_events, uint32_t payload_size,
		 double *elapsed_seconds, uint64_t *rate)
{
	struct timespec start, finish;
	struct aa_append_stats stats;
	double elapsed;
	int rc;

	if (store == NULL || events == 0 || elapsed_seconds == NULL ||
	    rate == NULL)
		return AA_ERR_RANGE;
	if (batch_events > 0)
		store->config.batch_events = batch_events;
	memset(&stats, 0, sizeof(stats));
	if (clock_gettime(CLOCK_MONOTONIC, &start) != 0)
		return AA_ERR_IO;
	rc = aa_append_synthetic(store, events, 1, 1700000000ULL,
				 payload_size, &stats);
	if (clock_gettime(CLOCK_MONOTONIC, &finish) != 0)
		return AA_ERR_IO;
	if (rc != AA_OK)
		return rc;
	elapsed = (double)(finish.tv_sec - start.tv_sec) +
		(double)(finish.tv_nsec - start.tv_nsec) / 1000000000.0;
	if (elapsed <= 0.0)
		elapsed = 0.000001;
	*elapsed_seconds = elapsed;
	*rate = (uint64_t)((double)events / elapsed);
	return AA_OK;
}

int aa_soak(struct aa_store *store, unsigned int days,
	    unsigned int records_per_day, uint32_t payload_size,
	    struct aa_append_stats *stats)
{
	uint64_t serial = 1;
	uint64_t base_time = (uint64_t)time(NULL);
	unsigned int day;
	int rc;

	if (store == NULL || days == 0 || records_per_day == 0 ||
	    stats == NULL)
		return AA_ERR_RANGE;
	for (day = 0; day < days; day++) {
		rc = aa_append_synthetic(store, records_per_day, serial,
					  base_time + (uint64_t)day * 86400ULL,
					  payload_size, stats);
		if (rc != AA_OK)
			return rc;
		serial += records_per_day;
		rc = aa_rotate(store, stats);
		if (rc != AA_OK)
			return rc;
	}
	return AA_OK;
}
