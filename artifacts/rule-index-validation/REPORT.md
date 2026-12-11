# UID 80384 audit rule throughput validation

## Change summary

- Added `auparse/rule-index.c` and public API in `auparse/auparse.h`: bounded,
  immutable rule generations with a rule-dimension-key inverted index.
- Changed `audisp/plugins/filter/audisp-filter.c` to match through the index
  and publish/replace whole generations on SIGHUP. This removes the old path
  that appended another full OR expression to the same `auparse_state_t` on
  every reload.
- Added `auparse/test/rule_index_test.c` and `auparse/test/rule_index_bench.c`,
  registered the functional test in `auparse/test/Makefile.am`, and added
  `docs/audit_rule_index.3` plus the filter manual update.

## Commands and results

- `./auparse/test/rule_index_test` passed repeatedly, including scale,
  differential semantics, multi-record events, limits and 8-thread matching.
- `make -C auparse/test check TESTS=rule_index_test`: `PASS: rule_index_test`.
- `make -j16 check`: all Automake suites passed; the new test and
  `docs/check-manpages.sh` both passed.
- ASan + UBSan build of `rule_index_test` with the new module:
  `rule_index_test: all tests passed`.
- TSan build/run of the same concurrency test:
  `rule_index_test: all tests passed`.
- Full benchmark (`--rules 5000 --events 100000 --soak-rounds 64
  --soak-events 1000`):
  - legacy combined OR, worst-case last-rule match: best `12,757,212,044 ns`,
    about `7,839 events/s`.
  - indexed matcher: best `15,425,470 ns`, about `6,482,785 events/s`.
  - scaled/small index retention ratio: `1.1106`; gate `>= 0.80` passed.
  - 64 reload/window soak trend ratio: `0.9128`; gate `<= 1.10` passed.
  - peak RSS HWM: `53,424 KiB`; gate `<= 262,144 KiB` passed.
- Final quick benchmark (`--quick`) passed with retention `0.8449`, soak
  trend `0.8581`, and HWM `7,300 KiB`.
- End-to-end `audisp-filter` with 5,000 `uid == i` rules and 1,000 complete
  two-record events produced exactly 2,000 output records
  (`1000 SYSCALL`, `1000 EOE`) in about 1.06 s including startup/timeout.
- Reload end-to-end harness performed 20 SIGHUP generations while sending
  500 events; final output had 1,000 records and syslog reported
  `queue_overflow=0`.
- Deterministic differential fuzzing compared the index against the legacy
  OR evaluator: 3,000 mixed-rule events and 5,000 exclusive UID events with
  exact rule-id selection all matched with zero mismatches.

## Long-duration note

The repository benchmark supports a wall-clock ten-hour accelerated run:

```bash
./auparse/test/rule_index_bench --rules 5000 --events 100000 \
  --soak-seconds 36000
```

The executed 64-generation soak repeatedly creates and destroys index
generations and reuses thread-local candidate storage. The production reload
path replaces the global generation atomically on the single auplugin worker
thread and destroys the previous generation after publication; there is no
per-event rule accumulation.
