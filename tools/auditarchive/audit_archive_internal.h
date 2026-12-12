/* audit_archive_internal.h -- shared scanner helpers */

#ifndef AUDIT_ARCHIVE_INTERNAL_H
#define AUDIT_ARCHIVE_INTERNAL_H

#include "audit_archive.h"

/*
 * Scan one stored segment. When filter and emit are non-NULL, matching
 * complete events are delivered to emit. The returned scan counters are
 * accumulated in result when result is non-NULL.
 */
int aa_scan_file(const char *path, struct aa_segment *metadata,
		 struct aa_search_result *result,
		 const struct aa_match_filter *filter,
		 int (*emit)(const struct aa_event *, void *), void *cookie,
		 uint64_t *serial_gaps);

int aa_hash_reader_payload(struct aa_reader *reader, char hex[65]);

#endif
