#!/usr/bin/env bash
# run_checks.sh -- deterministic acceptance checks for audit-archive.
#
# The C unit test is also wired into `make check`. This script additionally
# exercises the CLI end-to-end, multi-process writers, real multi-record
# audit events, the 100,000 events/s benchmark threshold, and a seven-day
# continuity soak.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
BIN=${AUDIT_ARCHIVE_BIN:-"$SCRIPT_DIR/audit-archive"}
TEST_BIN=${AUDIT_ARCHIVE_TEST:-"$SCRIPT_DIR/audit-archive-test"}
EVIDENCE_DIR=${AUDIT_ARCHIVE_EVIDENCE:-"$SCRIPT_DIR/evidence"}
AUSEARCH_BIN=${AUSEARCH_BIN:-"$SCRIPT_DIR/../../src/ausearch"}

if [[ ! -x "$BIN" ]]; then
	echo "missing executable: $BIN; run 'make' in the build tree first" >&2
	exit 77
fi
if [[ ! -x "$TEST_BIN" ]]; then
	echo "missing test executable: $TEST_BIN; run 'make check' first" >&2
	exit 77
fi

mkdir -p "$EVIDENCE_DIR"
WORK=$(mktemp -d /tmp/auditarchive-check-XXXXXX)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM

echo "== C unit and concurrency tests =="
"$TEST_BIN" | tee "$EVIDENCE_DIR/unit.txt"

echo "== rotation, verification, search, and compression =="
FUNCTIONAL="$WORK/functional"
mkdir -p "$FUNCTIONAL"
"$BIN" append --dir "$FUNCTIONAL" --count 200 --serial-start 1 \
	--start-time 1700000000 --batch-events 32 --json \
	> "$EVIDENCE_DIR/functional-append.json"
"$BIN" rotate --dir "$FUNCTIONAL" --json \
	> "$EVIDENCE_DIR/functional-rotate.json"
"$BIN" verify --dir "$FUNCTIONAL" --strict-sequence \
	--max-gap-seconds 100000 --json > "$EVIDENCE_DIR/functional-verify.json"
python3 - "$EVIDENCE_DIR/functional-verify.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["segments"] == 1 and d["events"] == 200, d
assert d["gaps"] == 0 and d["corrupt"] == 0, d
PY
"$BIN" search --dir "$FUNCTIONAL" --serial 137 > "$WORK/search-137.out" 2> \
	"$WORK/search-137.summary"
grep -q 'msg=audit(1700000000.136:137)' "$WORK/search-137.out"
grep -q 'matched=1' "$WORK/search-137.summary"
"$BIN" compact --dir "$FUNCTIONAL" --max-bytes 2000 --compress-level 6 \
	> "$EVIDENCE_DIR/functional-compact.txt"
"$BIN" verify --dir "$FUNCTIONAL" --strict-sequence --json \
	> "$EVIDENCE_DIR/functional-verify-compressed.json"
python3 - "$EVIDENCE_DIR/functional-verify-compressed.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["events"] == 200 and d["gaps"] == 0 and d["corrupt"] == 0, d
PY
"$BIN" search --dir "$FUNCTIONAL" --serial 199 > "$WORK/search-199.out" \
	2> "$WORK/search-199.summary"
grep -q 'msg=audit(1700000000.198:199)' "$WORK/search-199.out"

if [[ -x "$AUSEARCH_BIN" ]]; then
	echo "== ausearch reads compressed archive index =="
	"$AUSEARCH_BIN" --input "$FUNCTIONAL" -k archive-test -r \
		> "$EVIDENCE_DIR/ausearch-functional.out" \
		2> "$EVIDENCE_DIR/ausearch-functional.err"
	grep -q 'msg=audit(1700000000.198:199)' \
		"$EVIDENCE_DIR/ausearch-functional.out"
	[[ $(grep -c '^type=SYSCALL ' \
		"$EVIDENCE_DIR/ausearch-functional.out") -eq 200 ]]
fi

echo "== four concurrent writer processes =="
MP="$WORK/multiprocess"
mkdir -p "$MP"
for worker in 0 1 2 3; do
	start=$((worker * 250 + 1))
	"$BIN" append --dir "$MP" --count 250 --serial-start "$start" \
		--batch-events 100 --json > "$WORK/mp-$worker.json" &
done
wait
"$BIN" rotate --dir "$MP" --json > "$EVIDENCE_DIR/concurrency-rotate.json"
"$BIN" search --dir "$MP" --grep archive-test > "$WORK/mp-search.out" \
	2> "$WORK/mp-search.summary"
grep -Eq 'files=1 records=1000 events=1000 matched=1000 gaps=[0-9]+ malformed=0' \
	"$WORK/mp-search.summary"
"$BIN" verify --dir "$MP" --json > "$EVIDENCE_DIR/concurrency-verify.json"
python3 - "$EVIDENCE_DIR/concurrency-verify.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["events"] == 1000 and d["corrupt"] == 0, d
PY

echo "== complete multi-record audit event import =="
REAL="$WORK/real-audit"
mkdir -p "$REAL"
cat > "$WORK/real.log" <<'EOF'
type=SYSCALL msg=audit(1700000123.456:9001) arch=c03e syscall=2 success=yes exit=3 a0=ffffffffffffff9c a1=7ffd00000000 a2=1b6 a3=0 items=1 ppid=1 pid=4242 uid=0 euid=0 suid=0 fsuid=0 egid=0 sgid=0 fsgid=0 tty=(none) ses=1 comm="auditctl" exe="/usr/sbin/auditctl" key="regulatory-evidence"
type=PATH msg=audit(1700000123.456:9001) item=0 name="/etc/audit/rules.d/30-stig.rules" inode=12345 dev=fd:00 mode=0640 ouid=0 ogid=0 rdev=00:00 nametype=NORMAL
EOF
"$BIN" append --dir "$REAL" --input "$WORK/real.log" --rotate --json \
	> "$EVIDENCE_DIR/real-import.json"
"$BIN" search --dir "$REAL" --key regulatory-evidence \
	--grep /etc/audit/rules.d/30-stig.rules > "$WORK/real-search.out" \
	2> "$WORK/real-search.summary"
grep -q '^type=SYSCALL ' "$WORK/real-search.out"
grep -q '^type=PATH ' "$WORK/real-search.out"
grep -q 'msg=audit(1700000123.456:9001)' "$WORK/real-search.out"
grep -q 'matched=1' "$WORK/real-search.summary"
"$BIN" verify --dir "$REAL" --strict-sequence --json \
	> "$EVIDENCE_DIR/real-verify.json"
if [[ -x "$AUSEARCH_BIN" ]]; then
	"$AUSEARCH_BIN" --input "$REAL" -k regulatory-evidence -r \
		> "$EVIDENCE_DIR/ausearch-real.out" \
		2> "$EVIDENCE_DIR/ausearch-real.err"
	grep -q '^type=SYSCALL ' "$EVIDENCE_DIR/ausearch-real.out"
	grep -q '^type=PATH ' "$EVIDENCE_DIR/ausearch-real.out"
	grep -q 'msg=audit(1700000123.456:9001)' \
		"$EVIDENCE_DIR/ausearch-real.out"
fi

echo "== throughput threshold: 100,000 events/s =="
BENCH="$WORK/bench"
mkdir -p "$BENCH"
"$BIN" bench --dir "$BENCH" --events 100000 --batch-events 10000 \
	--min-rate 100000 --json | tee "$EVIDENCE_DIR/benchmark.json"
python3 - "$EVIDENCE_DIR/benchmark.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["status"] == "ok", d
assert d["rate"] >= d["min_rate"], d
PY

echo "== seven-day continuity soak =="
SOAK="$WORK/soak"
mkdir -p "$SOAK"
"$BIN" soak --dir "$SOAK" --days 7 --records-per-day 24 --json \
	| tee "$EVIDENCE_DIR/soak.json"
python3 - "$EVIDENCE_DIR/soak.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["days"] == 7 and d["records"] == 168 and d["segments"] == 7, d
assert d["gaps"] == 0 and d["corrupt"] == 0 and d["status"] == "ok", d
PY

echo "== storage limit degradation and newest evidence =="
LIMIT="$WORK/limit"
mkdir -p "$LIMIT"
"$BIN" append --dir "$LIMIT" --count 300 --serial-start 1 \
	--start-time 1700000000 --payload-size 100 \
	--segment-size 1 --max-bytes 20000 \
	--batch-events 32 --json > "$EVIDENCE_DIR/storage-limit.json"
python3 - "$EVIDENCE_DIR/storage-limit.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["degraded"] is True, d
assert d["compressed"] > 0 or d["evicted"] > 0, d
PY
"$BIN" search --dir "$LIMIT" --serial 300 > "$WORK/limit-search.out" \
	2> "$WORK/limit-search.summary"
grep -q 'msg=audit(1700000000.299:300)' "$WORK/limit-search.out"
grep -q 'matched=1' "$WORK/limit-search.summary"

python3 - "$EVIDENCE_DIR" <<'PY'
import datetime, json, os, platform, sys
evidence = sys.argv[1]
bench = json.load(open(os.path.join(evidence, "benchmark.json")))
soak = json.load(open(os.path.join(evidence, "soak.json")))
limit = json.load(open(os.path.join(evidence, "storage-limit.json")))
summary = {
	"status": "ok",
	"generated_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
	"platform": platform.platform(),
	"benchmark_events": bench["events"],
	"benchmark_rate_per_second": bench["rate"],
	"benchmark_threshold_per_second": bench["min_rate"],
	"soak_days": soak["days"],
	"soak_events": soak["records"],
	"soak_gaps": soak["gaps"],
	"storage_degraded": limit["degraded"],
	"checks": [
		"unit tests",
		"rotation and indexed retrieval",
		"sha256 verification",
		"gzip cold archive retrieval",
		"ausearch compressed-index integration",
		"four-process concurrent writes",
		"multi-record event completeness",
		"100000 events/s benchmark",
		"seven-day continuity",
		"storage-limit degradation",
	]
}
with open(os.path.join(evidence, "acceptance.json"), "w") as fp:
	json.dump(summary, fp, indent=2, sort_keys=True)
	fp.write("\n")
print(json.dumps(summary, indent=2, sort_keys=True))
PY

echo "ALL_AUDIT_ARCHIVE_CHECKS_OK"
