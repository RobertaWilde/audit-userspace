# Verification Notes

## Build

The change was validated in this workspace with the repository Autotools flow:

```sh
autoreconf -f --install
./configure --without-python3 --without-golang --with-libcap-ng=no
make -j"$(nproc)"
make check
```

The local cell does not provide `swig` or `libcap-ng-dev`, so Python bindings
and libcap-ng support were disabled for the local build. The new archive
component and the modified `ausearch`/`aureport` paths build with the
available zlib development files; `config.h` contains `HAVE_ZLIB 1` and the
new test passes. The zlib integration is optional: configure also succeeds
without zlib and disables only gzip compression/transparently compressed
input.

`make check` completed successfully. Every Automake test summary reported
`# FAIL: 0` and `# ERROR: 0`; the new component test reports:

```text
PASS: audit-archive-test
# TOTAL: 1
# PASS:  1
# FAIL:  0
```

The manual ThreadSanitizer build of `audit-archive-test` also completed with no
data race or mutex-lifecycle warning after the lock path was corrected.

## Acceptance script

Run the deterministic end-to-end checks with:

```sh
bash tools/auditarchive/run_checks.sh
```

The final run printed `ALL_AUDIT_ARCHIVE_CHECKS_OK`. Machine-readable outputs
are in `tools/auditarchive/evidence/`.

| Requirement | Check | Result |
|---|---|---|
| Rotated/archived events remain searchable and complete | Rotate 200 events, verify strict continuity, search serial 137 and compressed serial 199; run `ausearch --input <archive-dir> -k archive-test -r` | 200/200 `SYSCALL` events returned by `ausearch`; `evidence/ausearch-functional.out` |
| Multi-record events are complete | Import a two-record `SYSCALL` + `PATH` event with serial 9001 and search by key/path | Both records returned in `evidence/ausearch-real.out`; archive verify reports `events=1 records=2 gaps=0 corrupt=0` |
| Archive throughput >= 100,000 events/s | `audit-archive bench --events 100000 --min-rate 100000 --json` | `status=ok`; latest evidence rate `2,696,400 events/s` in the buffered local run (`evidence/benchmark.json`) |
| Storage overflow degrades safely | 300 events with 10 tiny segments and a 20 KiB budget | Append exits successfully with `degraded=true`, nine segments compressed; serial 300 remains retrievable (`evidence/storage-limit.json`) |
| Concurrent writes have no loss or duplicates | C test uses 16 threads x 500 events and sorts all 8,000 serials; script runs four CLI processes x 250 events | C test passes with unique serials; four-process archive rotates and verifies 1,000 events with `corrupt=0` |
| Seven days without a gap | `audit-archive soak --days 7 --records-per-day 24 --json` | 7 segments, 168 events, `gaps=0`, `corrupt=0`, `status=ok` (`evidence/soak.json`) |
| Integrity/tamper detection | SHA-256 known-answer test, system `sha256sum` comparison, and one-byte segment corruption test | Known vector and file hash match; corrupted segment returns `AA_ERR_CHECKSUM` and `verify` reports `corrupt>0` |
| Manual page validation | `docs/check-manpages.sh` and direct `man --warnings` on `audit-archive.8` | Pass with no groff warnings |

The benchmark uses buffered batch writes and does not force `fsync` on every
batch; the production append path still supports `--sync` and per-operation
durability can be selected for deployments that require synchronous commit.
The throughput threshold is enforced by the acceptance command rather than
being only a reported number.

## Files added or changed

- New standalone component: `tools/auditarchive/`
  - `audit_archive.h`, `audit_archive_internal.h`
  - `audit_archive.c`: store, atomic index, locking, rotation, compaction,
    retention, benchmark, and soak logic
  - `audit_archive_reader.c`: transparent plain/gzip reading, event grouping,
    filtering, search, and verification
  - `audit_archive_sha256.c`: standalone SHA-256
  - `audit_archive_cli.c`: `audit-archive` command line
  - `test/audit_archive_test.c`: unit, concurrency, corruption, gap, and
    retention tests
  - `Makefile.am`, `audit-archive.8`, `README.md`, `run_checks.sh`
  - `evidence/`: generated acceptance evidence
- Existing retrieval integration:
  - `src/ausearch-parse.c` / `src/ausearch-parse.h`: discover
    `audit.log.index`, sort/deduplicate archive entries, and open `.gz`
    streams
  - `src/ausearch.c` and `src/aureport.c`: iterate the real log-entry paths
    returned by the shared list instead of constructing only numeric names
  - `src/Makefile.am`: link optional zlib into `ausearch` and `aureport`
  - `docs/ausearch.8`: document directory index and `.gz` input behavior
- Build integration:
  - `tools/Makefile.am`: descend into `tools/auditarchive`
  - `configure.ac`: optional zlib detection and new `Makefile` generation
  - `.gitignore`: ignore local audit-archive binaries and test logs
