/* audit_archive_reader.c -- audit event grouping, search, and verification */

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "audit_archive.h"
#include "audit_archive_internal.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef HAVE_ZLIB
#include <zlib.h>
#endif

struct aa_reader {
	int compressed;
	int owns_plain;
	FILE *plain;
#ifdef HAVE_ZLIB
	gzFile gz;
#endif
};

int aa_reader_is_compressed(const char *path)
{
	size_t length;

	if (path == NULL)
		return 0;
	length = strlen(path);
	return length >= 3 && strcmp(path + length - 3, ".gz") == 0;
}

struct aa_reader *aa_reader_open(const char *path)
{
	struct aa_reader *reader;

	if (path == NULL)
		return NULL;
	reader = calloc(1, sizeof(*reader));
	if (reader == NULL)
		return NULL;
	if (strcmp(path, "-") == 0) {
		reader->plain = stdin;
		reader->owns_plain = 0;
		return reader;
	}
	reader->compressed = aa_reader_is_compressed(path);
	if (reader->compressed) {
#ifdef HAVE_ZLIB
		reader->gz = gzopen(path, "rb");
		if (reader->gz == NULL) {
			free(reader);
			return NULL;
		}
		return reader;
#else
		free(reader);
		errno = ENOSYS;
		return NULL;
#endif
	}
	reader->plain = fopen(path, "rb");
	if (reader->plain == NULL) {
		free(reader);
		return NULL;
	}
	reader->owns_plain = 1;
	return reader;
}

void aa_reader_close(struct aa_reader *reader)
{
	if (reader == NULL)
		return;
#ifdef HAVE_ZLIB
	if (reader->compressed && reader->gz != NULL)
		(void)gzclose(reader->gz);
#endif
	if (!reader->compressed && reader->plain != NULL &&
	    reader->owns_plain)
		(void)fclose(reader->plain);
	free(reader);
}

int aa_reader_getline(struct aa_reader *reader, char **line,
		      size_t *capacity)
{
	if (reader == NULL || line == NULL || capacity == NULL)
		return AA_ERR_RANGE;
	if (!reader->compressed) {
		ssize_t length = getline(line, capacity, reader->plain);

		if (length < 0)
			return feof(reader->plain) ? 0 : AA_ERR_IO;
		return (int)length;
	}
#ifdef HAVE_ZLIB
	{
		char buffer[AA_MAX_LINE];
		size_t length;
		char *grown;

		if (gzgets(reader->gz, buffer, sizeof(buffer)) == NULL)
			return 0;
		length = strlen(buffer);
		if (*capacity < length + 1) {
			grown = realloc(*line, length + 1);
			if (grown == NULL)
				return AA_ERR_NOMEM;
			*line = grown;
			*capacity = length + 1;
		}
		memcpy(*line, buffer, length + 1);
		return (int)length;
	}
#else
	return AA_ERR_UNSUPPORTED;
#endif
}

int aa_hash_reader_payload(struct aa_reader *reader, char hex[65])
{
	struct aa_sha256_ctx hash;
	unsigned char digest[32];
	char *line = NULL;
	size_t capacity = 0;
	int length;

	if (reader == NULL || hex == NULL)
		return AA_ERR_RANGE;
	aa_sha256_init(&hash);
	while ((length = aa_reader_getline(reader, &line, &capacity)) > 0)
		aa_sha256_update(&hash, line, (size_t)length);
	free(line);
	if (length < 0)
		return AA_ERR_IO;
	aa_sha256_final(&hash, digest);
	for (size_t i = 0; i < 32; i++)
		snprintf(hex + i * 2, 3, "%02x", digest[i]);
	hex[64] = '\0';
	return AA_OK;
}

int aa_parse_audit_header(const char *line, uint64_t *seconds,
			  uint32_t *milliseconds, uint64_t *serial)
{
	const char *marker;
	char *end;
	unsigned long long value;

	if (line == NULL || seconds == NULL || milliseconds == NULL ||
	    serial == NULL)
		return AA_ERR_RANGE;
	marker = strstr(line, "msg=audit(");
	if (marker == NULL)
		return AA_ERR_FORMAT;
	marker += strlen("msg=audit(");
	errno = 0;
	value = strtoull(marker, &end, 10);
	if (errno != 0 || end == marker)
		return AA_ERR_FORMAT;
	*seconds = (uint64_t)value;
	*milliseconds = 0;
	if (*end == '.') {
		marker = end + 1;
		errno = 0;
		value = strtoul(marker, &end, 10);
		if (errno != 0 || end == marker)
			return AA_ERR_FORMAT;
		*milliseconds = (uint32_t)value;
	}
	if (*end != ':')
		return AA_ERR_FORMAT;
	marker = end + 1;
	errno = 0;
	value = strtoull(marker, &end, 10);
	if (errno != 0 || end == marker)
		return AA_ERR_FORMAT;
	*serial = (uint64_t)value;
	return AA_OK;
}

int aa_line_field_equals(const char *line, const char *field,
			 const char *value)
{
	const char *found;
	size_t field_length = strlen(field);
	size_t value_length = strlen(value);

	if (line == NULL || field == NULL || value == NULL)
		return 0;
	found = line;
	while ((found = strstr(found, field)) != NULL) {
		const char *after_field = found + field_length;
		const char *value_start;

		if (*after_field != '=') {
			found++;
			continue;
		}
		value_start = after_field + 1;
		if (*value_start == '"') {
			value_start++;
			if (strncmp(value_start, value, value_length) == 0 &&
			    value_start[value_length] == '"')
				return 1;
		} else if (strncmp(value_start, value, value_length) == 0) {
			char terminator = value_start[value_length];

			if (terminator == '\0' ||
			    isspace((unsigned char)terminator) ||
			    terminator == ',' || terminator == ')')
				return 1;
		}
		found++;
	}
	return 0;
}

static int event_has_type(const char *text, const char *type)
{
	char pattern[256];
	const char *found;

	if (strlen(type) + 8 > sizeof(pattern))
		return 0;
	snprintf(pattern, sizeof(pattern), "type=%s", type);
	found = text;
	while ((found = strstr(found, pattern)) != NULL) {
		const char *after = found + strlen(pattern);

		if (*after == '\0' || isspace((unsigned char)*after))
			return 1;
		found++;
	}
	return 0;
}

int aa_event_matches(const struct aa_event *event,
		     const struct aa_match_filter *filter)
{
	if (event == NULL)
		return 0;
	if (filter == NULL)
		return 1;
	if (filter->has_serial && event->serial != filter->serial)
		return 0;
	if (filter->has_start && event->sec < filter->start_sec)
		return 0;
	if (filter->has_end && event->sec > filter->end_sec)
		return 0;
	if (filter->grep != NULL && strstr(event->text, filter->grep) == NULL)
		return 0;
	if (filter->key != NULL &&
	    !aa_line_field_equals(event->text, "key", filter->key))
		return 0;
	if (filter->comm != NULL &&
	    !aa_line_field_equals(event->text, "comm", filter->comm))
		return 0;
	if (filter->uid != NULL &&
	    !aa_line_field_equals(event->text, "uid", filter->uid))
		return 0;
	if (filter->type != NULL && !event_has_type(event->text, filter->type))
		return 0;
	return 1;
}

static int append_text(char **buffer, size_t *length, size_t *capacity,
		       const char *data, size_t amount)
{
	if (*length + amount + 1 > *capacity) {
		size_t new_capacity = *capacity ? *capacity : 4096;
		char *grown;

		while (new_capacity < *length + amount + 1)
			new_capacity *= 2;
		grown = realloc(*buffer, new_capacity);
		if (grown == NULL)
			return AA_ERR_NOMEM;
		*buffer = grown;
		*capacity = new_capacity;
	}
	memcpy(*buffer + *length, data, amount);
	*length += amount;
	(*buffer)[*length] = '\0';
	return AA_OK;
}

int aa_scan_file(const char *path, struct aa_segment *metadata,
		 struct aa_search_result *result,
		 const struct aa_match_filter *filter,
		 int (*emit)(const struct aa_event *, void *), void *cookie,
		 uint64_t *serial_gaps)
{
	struct aa_reader *reader;
	char *line = NULL;
	size_t line_capacity = 0;
	char *text = NULL;
	size_t text_length = 0, text_capacity = 0;
	ssize_t line_length;
	uint64_t records = 0, events = 0, malformed = 0;
	uint64_t current_sec = 0, current_serial = 0;
	uint32_t current_milli = 0;
	int current_header = 0;
	size_t current_records = 0;
	uint64_t first_sec = 0, first_milli = 0, first_serial = 0;
	uint64_t last_sec = 0, last_milli = 0, last_serial = 0;
	uint64_t previous_serial = 0;
	int have_previous_serial = 0;
	uint64_t local_gaps = 0;
	int rc = AA_OK;

	reader = aa_reader_open(path);
	if (reader == NULL)
		return AA_ERR_IO;
	while ((line_length = aa_reader_getline(reader, &line,
					       &line_capacity)) > 0) {
		uint64_t sec, serial;
		uint32_t milli;
		int has_header;

		records++;
		if (result != NULL)
			result->records++;
		has_header = aa_parse_audit_header(line, &sec, &milli,
						  &serial) == AA_OK;
		if (!has_header) {
			malformed++;
			if (result != NULL)
				result->malformed++;
		}
		if (current_header && has_header && serial != current_serial) {
			struct aa_event event = {
				.text = text,
				.length = text_length,
				.sec = current_sec,
				.milli = current_milli,
				.serial = current_serial,
				.records = current_records
			};

			events++;
			if (result != NULL)
				result->events++;
			if (events == 1) {
				first_sec = current_sec;
				first_milli = current_milli;
				first_serial = current_serial;
			}
			last_sec = current_sec;
			last_milli = current_milli;
			last_serial = current_serial;
			if (have_previous_serial) {
				if (current_serial > previous_serial + 1)
					local_gaps += current_serial -
						      previous_serial - 1;
				else if (current_serial <= previous_serial)
					local_gaps++;
			}
			previous_serial = current_serial;
			have_previous_serial = 1;
			if (aa_event_matches(&event, filter)) {
				if (result != NULL)
					result->matched++;
				if (emit != NULL) {
					int emit_rc = emit(&event, cookie);

					if (emit_rc != 0) {
						rc = AA_ERR_IO;
						goto out;
					}
				}
			}
			text_length = 0;
			current_records = 0;
			current_header = 0;
		}
		rc = append_text(&text, &text_length, &text_capacity, line,
				 (size_t)line_length);
		if (rc != AA_OK)
			goto out;
		if (has_header) {
			if (!current_header) {
				current_sec = sec;
				current_milli = milli;
				current_serial = serial;
				current_header = 1;
			}
			current_records++;
		}
	}
	if (line_length < 0) {
		rc = AA_ERR_IO;
		goto out;
	}
	if (text_length > 0) {
		struct aa_event event = {
			.text = text,
			.length = text_length,
			.sec = current_sec,
			.milli = current_milli,
			.serial = current_serial,
			.records = current_records
		};

		events++;
		if (result != NULL)
			result->events++;
		if (events == 1) {
			first_sec = current_sec;
			first_milli = current_milli;
			first_serial = current_serial;
		}
		last_sec = current_sec;
		last_milli = current_milli;
		last_serial = current_serial;
		if (have_previous_serial && current_header) {
			if (current_serial > previous_serial + 1)
				local_gaps += current_serial -
					      previous_serial - 1;
			else if (current_serial <= previous_serial)
				local_gaps++;
		}
		if (aa_event_matches(&event, filter)) {
			if (result != NULL)
				result->matched++;
			if (emit != NULL && emit(&event, cookie) != 0) {
				rc = AA_ERR_IO;
				goto out;
			}
		}
	}
	if (metadata != NULL) {
		metadata->records = records;
		metadata->events = events;
		metadata->first_sec = first_sec;
		metadata->first_milli = (uint32_t)first_milli;
		metadata->first_serial = first_serial;
		metadata->last_sec = last_sec;
		metadata->last_milli = (uint32_t)last_milli;
		metadata->last_serial = last_serial;
	}
	if (serial_gaps != NULL)
		*serial_gaps += local_gaps;
out:
	free(line);
	free(text);
	aa_reader_close(reader);
	return rc;
}

int aa_search(struct aa_store *store,
	      const struct aa_match_filter *filter,
	      struct aa_search_result *result,
	      int (*emit)(const struct aa_event *, void *), void *cookie)
{
	struct aa_search_result local_result;
	char path[PATH_MAX];
	struct stat st;
	uint64_t serial_gaps = 0;
	int rc;

	if (store == NULL)
		return AA_ERR_RANGE;
	if (result == NULL) {
		result = &local_result;
		memset(result, 0, sizeof(*result));
	} else {
		memset(result, 0, sizeof(*result));
	}
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto out;
	result->files = store->index.count;
	for (size_t i = 0; i < store->index.count; i++) {
		const struct aa_segment *segment = store->index.segments[i];

		if (aa_build_path(path, sizeof(path), store->config.directory,
				  segment->name) != AA_OK) {
			rc = AA_ERR_RANGE;
			goto out;
		}
		rc = aa_scan_file(path, NULL, result, filter, emit, cookie,
				  &serial_gaps);
		if (rc != AA_OK)
			goto out;
	}
	if (aa_build_path(path, sizeof(path), store->config.directory,
			  store->config.base_name) == AA_OK &&
	    stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0) {
		result->files++;
		rc = aa_scan_file(path, NULL, result, filter, emit, cookie,
				  &serial_gaps);
		if (rc != AA_OK)
			goto out;
	}
	result->gaps = serial_gaps;
out:
	aa_unlock_store(store);
	return rc;
}

int aa_verify(struct aa_store *store, const struct aa_config *config,
	      struct aa_verify_result *result)
{
	char path[PATH_MAX], hash[AA_SHA256_HEX + 1];
	uint64_t previous_last_serial = 0, previous_last_sec = 0;
	int have_previous = 0;
	int rc = AA_OK;

	if (store == NULL || config == NULL || result == NULL)
		return AA_ERR_RANGE;
	memset(result, 0, sizeof(*result));
	rc = aa_lock_store(store);
	if (rc != AA_OK)
		return rc;
	rc = aa_index_load(store);
	if (rc != AA_OK)
		goto out;
	for (size_t i = 0; i < store->index.count; i++) {
		const struct aa_segment *indexed = store->index.segments[i];
		struct aa_segment actual;
		struct aa_search_result scan;
		uint64_t serial_gaps = 0;
		int hash_rc;

		memset(&actual, 0, sizeof(actual));
		memset(&scan, 0, sizeof(scan));
		if (aa_build_path(path, sizeof(path), store->config.directory,
				  indexed->name) != AA_OK) {
			rc = AA_ERR_RANGE;
			goto out;
		}
		result->segments++;
		hash_rc = aa_sha256_file(path, hash);
		if (hash_rc == AA_OK && indexed->file_sha256[0] != '\0' &&
		    strcmp(hash, indexed->file_sha256) != 0) {
			result->corrupt++;
			rc = AA_ERR_CHECKSUM;
		} else if (hash_rc != AA_OK) {
			result->corrupt++;
			rc = AA_ERR_IO;
		}
		if (aa_scan_file(path, &actual, &scan, NULL, NULL, NULL,
				 &serial_gaps) != AA_OK) {
			result->corrupt++;
			rc = AA_ERR_IO;
			continue;
		}
		result->records += actual.records;
		result->events += actual.events;
		result->gaps += serial_gaps;
		if (indexed->records != 0 &&
		    indexed->records != actual.records) {
			result->corrupt++;
			rc = AA_ERR_FORMAT;
		}
		if (indexed->events != 0 && indexed->events != actual.events) {
			result->corrupt++;
			rc = AA_ERR_FORMAT;
		}
		if (config->strict_sequence && have_previous &&
		    actual.first_serial != previous_last_serial + 1)
			result->gaps++;
		if (config->max_gap_seconds > 0 && have_previous &&
		    actual.first_sec > previous_last_sec &&
		    actual.first_sec - previous_last_sec >
			    config->max_gap_seconds)
			result->gaps++;
		previous_last_serial = actual.last_serial;
		previous_last_sec = actual.last_sec;
		have_previous = 1;
	}
	if (aa_build_path(path, sizeof(path), store->config.directory,
			  store->config.base_name) == AA_OK) {
		struct stat st;

		if (stat(path, &st) == 0 && S_ISREG(st.st_mode) &&
		    st.st_size > 0) {
			struct aa_segment actual;
			struct aa_search_result scan;
			uint64_t serial_gaps = 0;

			memset(&actual, 0, sizeof(actual));
			memset(&scan, 0, sizeof(scan));
			result->active_present = 1;
			if (aa_scan_file(path, &actual, &scan, NULL, NULL, NULL,
					 &serial_gaps) == AA_OK) {
				result->records += actual.records;
				result->events += actual.events;
				result->gaps += serial_gaps;
				if (config->strict_sequence && have_previous &&
				    actual.first_serial !=
					    previous_last_serial + 1)
					result->gaps++;
			} else {
				result->corrupt++;
				rc = AA_ERR_IO;
			}
		}
	}
	if (result->corrupt != 0)
		rc = AA_ERR_CHECKSUM;
	else if (config->strict_sequence && result->gaps != 0)
		rc = AA_ERR_GAP;
out:
	aa_unlock_store(store);
	return rc;
}
