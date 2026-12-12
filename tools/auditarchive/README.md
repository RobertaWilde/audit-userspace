# audit-archive

`audit-archive` is a small, dependency-light archive and retrieval tool for
Linux Audit logs. It keeps rotated and cold segments searchable, records
per-segment metadata and SHA-256 digests in an atomic index, detects serial
and time gaps, supports gzip cold storage, and enforces a configurable
storage budget without blocking concurrent writers.

The C implementation is built as part of audit-userspace:

```sh
autoreconf -f --install
./configure
make
make check
```

The `audit-archive` binary and its unit test are built in
`tools/auditarchive/`. The optional gzip path uses zlib when `configure`
finds `zlib.h` and `gzopen`; the plain-text index, search, verification,
concurrency, and retention paths still build without zlib.

## Archive layout

For `--dir /var/log/audit/archive --base audit.log`, the store contains:

- `audit.log`: active append-only segment.
- `audit.log.index`: atomic manifest with one `segment` line per sealed
  segment, first/last timestamp and event serial, record/event counts,
  stored size, and SHA-256 digests.
- `audit.log.NNNNNN-<first-seconds>.log`: sealed plain-text segment.
- `audit.log.NNNNNN-<first-seconds>.log.gz`: compressed cold segment.
- `.audit.log.lock`: `flock` coordination file.

Index updates use a temporary file, `fsync`, atomic rename, and directory
fsync. On startup or before an operation, the index loader reconciles segment
files that were renamed but not yet recorded, so a crash between segment
rename and index update does not make evidence disappear.

## Common workflows

Import an existing audit log or compressed log and seal it:

```sh
audit-archive append \
  --dir /var/log/audit/archive \
  --input /var/log/audit/audit.log.1 \
  --rotate --json
```

Import stdin:

```sh
cat /var/log/audit/audit.log |
  audit-archive append --dir /var/log/audit/archive --input - --rotate
```

Rotate the active store independently, for example from a periodic timer:

```sh
audit-archive rotate --dir /var/log/audit/archive --json
```

Search complete events across active, numbered, indexed plain, and gzip
segments:

```sh
audit-archive search --dir /var/log/audit/archive \
  --key regulatory-key --comm auditctl --serial 9001

audit-archive search --dir /var/log/audit/archive \
  --start 1700000000 --end 1700086400 --grep /etc/shadow
```

Verify hashes, counts, serial continuity, and day-scale time gaps:

```sh
audit-archive verify --dir /var/log/audit/archive \
  --strict-sequence --max-gap-seconds 86400 --json
```

Compress cold segments and apply a hard storage budget:

```sh
audit-archive compact --dir /var/log/audit/archive --max-bytes 20G

audit-archive append --dir /var/log/audit/archive \
  --input /var/log/audit/audit.log \
  --max-bytes 20G --compress-level 6
```

When the budget is exceeded, the manager first compresses oldest plain
segments. If the store is still over budget, it evicts the oldest indexed
segments and removes their index entries. Append operations continue and the
JSON/human result reports `degraded=true`, `compressed=N`, and/or
`evicted=N`. Operators should size the budget for the required retention
window and monitor these counters; the seven-day soak uses an unbounded store
and proves the no-gap path.

## Use with ausearch and aureport

`ausearch` and `aureport` now discover `audit.log.index` next to the
configured `audit.log` and can read `.gz` log streams. Point the existing
tools at an archive directory:

```sh
ausearch --input /var/log/audit/archive -k regulatory-key -i
aureport --input /var/log/audit/archive --start today --end now
```

A regular `.gz` file can also be passed directly:

```sh
ausearch --input /var/log/audit/archive/audit.log.000001-1700000000.log.gz \
  -k regulatory-key
```

The archive scanner groups all records sharing an audit timestamp and serial
into one event before applying filters or emitting output. Multi-record
syscall/PATH events are therefore returned as complete events rather than
isolated records.

## Acceptance checks

After building, run the focused unit test and the full deterministic
acceptance script:

```sh
make -C tools/auditarchive check
bash tools/auditarchive/run_checks.sh
```

The script writes machine-readable evidence under
`tools/auditarchive/evidence/`:

- `unit.txt`: C unit tests, including 16 concurrent in-process writers.
- `benchmark.json`: 100,000-event throughput measurement and threshold.
- `soak.json`: seven days, 24 events/day, seven sealed segments, zero gaps.
- `concurrency-rotate.json` and `concurrency-verify.json`: four writer
  processes and 1,000 events without corruption.
- `storage-limit.json`: compression/eviction degradation and retrieval of
  the newest event.
- `acceptance.json`: consolidated pass summary.

The C test binary can also be run under ThreadSanitizer:

```sh
gcc -g -O1 -fsanitize=thread -pthread -DHAVE_ZLIB \
  -Itools/auditarchive \
  tools/auditarchive/test/audit_archive_test.c \
  tools/auditarchive/audit_archive.c \
  tools/auditarchive/audit_archive_reader.c \
  tools/auditarchive/audit_archive_sha256.c \
  -lz -o /tmp/audit-archive-tsan -lpthread
/tmp/audit-archive-tsan
```

## Requirement mapping

- Rotated/archived events remain retrievable and complete: atomic index,
  event grouping, plain/gzip readers, `audit-archive search`, and
  `ausearch --input DIR`.
- Archive throughput at or above 100,000 events/s: buffered batches,
  per-store mutex plus `flock`, optional fsync only when requested, and the
  enforced `bench --min-rate 100000` check.
- Storage overflow degradation: oldest-first gzip compaction followed by
  oldest-segment eviction with observable degraded counters.
- Concurrent writes without loss: in-process mutex, process-wide advisory
  lock, whole-batch writes, C thread test, and four-process CLI test.
- Seven continuous days without gaps: deterministic `soak` with daily sealed
  segments and strict serial/time verification.
