#!/bin/sh
# End-to-end acceptance tests for the auditchain command line tool.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN=${AUDITCHAIN_BIN:-}
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
	for candidate in "$SCRIPT_DIR/../auditchain"; do
		if [ -x "$candidate" ]; then
			BIN=$candidate
			break
		fi
	done
fi
if [ -z "$BIN" ] || [ ! -x "$BIN" ]; then
	echo "SKIP: auditchain binary not found; build tools/auditchain first" >&2
	exit 77
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/auditchain-integration.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM

echo "Using auditchain: $BIN"

"$BIN" append --chain "$TMP_DIR/node-a.chain" --node node-a \
	--count 120 --payload-size 180 >"$TMP_DIR/a-append.out"
"$BIN" append --chain "$TMP_DIR/node-b.chain" --node node-b \
	--count 90 --payload-size 180 >"$TMP_DIR/b-append.out"
"$BIN" append --chain "$TMP_DIR/node-c.chain" --node node-c \
	--count 60 --payload-size 180 >"$TMP_DIR/c-append.out"

"$BIN" merge \
	--input "$TMP_DIR/node-a.chain" \
	--input "$TMP_DIR/node-b.chain" \
	--input "$TMP_DIR/node-c.chain" \
	--output "$TMP_DIR/merged.chain" >"$TMP_DIR/merge.out"
grep -q 'records=270' "$TMP_DIR/merge.out"

"$BIN" verify "$TMP_DIR/merged.chain" \
	--source "$TMP_DIR/node-a.chain" \
	--source "$TMP_DIR/node-b.chain" \
	--source "$TMP_DIR/node-c.chain" >"$TMP_DIR/verify.out"
grep -q 'records=270' "$TMP_DIR/verify.out"
grep -q 'source_records=270' "$TMP_DIR/verify.out"
grep -q 'matched=270' "$TMP_DIR/verify.out"

cp "$TMP_DIR/merged.chain" "$TMP_DIR/bad-merged.chain"
CHAIN_SIZE=$(wc -c <"$TMP_DIR/bad-merged.chain")
CORRUPT_OFFSET=$((CHAIN_SIZE - 40))
printf '\000' | dd of="$TMP_DIR/bad-merged.chain" bs=1 \
	seek="$CORRUPT_OFFSET" count=1 conv=notrunc status=none
if "$BIN" verify "$TMP_DIR/bad-merged.chain" \
	--source "$TMP_DIR/node-a.chain" \
	--source "$TMP_DIR/node-b.chain" \
	--source "$TMP_DIR/node-c.chain" >"$TMP_DIR/bad-verify.out" 2>&1; then
	echo "FAIL: corrupted merged chain verified successfully" >&2
	exit 1
fi
grep -Eq 'hash mismatch|coverage verification failed|chain hash' \
	"$TMP_DIR/bad-verify.out"

: >"$TMP_DIR/node-a-backlog.log"
i=1
while [ "$i" -le 40 ]; do
	ms=$((i % 1000))
	serial=$((900000 + i))
	printf 'type=SYSCALL msg=audit(1700000000.%03d:%d) backfill=%d res=success\n' \
		"$ms" "$serial" "$i" >>"$TMP_DIR/node-a-backlog.log"
	i=$((i + 1))
done
"$BIN" catchup --chain "$TMP_DIR/node-a.chain" --node node-a \
	--spool "$TMP_DIR/node-a-backlog.log" >"$TMP_DIR/catchup.out"
grep -q 'appended=40' "$TMP_DIR/catchup.out"
"$BIN" verify "$TMP_DIR/node-a.chain" >"$TMP_DIR/a-verify.out"
grep -q 'count=160' "$TMP_DIR/a-verify.out"
grep -q 'last_seq=160' "$TMP_DIR/a-verify.out"

"$BIN" merge \
	--input "$TMP_DIR/node-a.chain" \
	--input "$TMP_DIR/node-b.chain" \
	--input "$TMP_DIR/node-c.chain" \
	--output "$TMP_DIR/merged-after-catchup.chain" \
	>"$TMP_DIR/merge-catchup.out"
grep -q 'records=310' "$TMP_DIR/merge-catchup.out"
"$BIN" verify "$TMP_DIR/merged-after-catchup.chain" \
	--source "$TMP_DIR/node-a.chain" \
	--source "$TMP_DIR/node-b.chain" \
	--source "$TMP_DIR/node-c.chain" >"$TMP_DIR/verify-catchup.out"
grep -q 'records=310' "$TMP_DIR/verify-catchup.out"
grep -q 'matched=310' "$TMP_DIR/verify-catchup.out"

PIDS=""
i=0
while [ "$i" -lt 16 ]; do
	"$BIN" append --chain "$TMP_DIR/concurrent.chain" \
		--node concurrent-node --count 25 --payload-size 96 \
		>>"$TMP_DIR/concurrent-writes.out" 2>&1 &
	PIDS="$PIDS $!"
	i=$((i + 1))
done
for pid in $PIDS; do
	wait "$pid" || {
		echo "FAIL: concurrent append process $pid failed" >&2
		cat "$TMP_DIR/concurrent-writes.out" >&2
		exit 1
	}
done
"$BIN" verify "$TMP_DIR/concurrent.chain" >"$TMP_DIR/concurrent-verify.out"
grep -q 'count=400' "$TMP_DIR/concurrent-verify.out"
grep -q 'last_seq=400' "$TMP_DIR/concurrent-verify.out"

i=0
while [ "$i" -lt 4 ]; do
	"$BIN" merge \
		--input "$TMP_DIR/node-a.chain" \
		--input "$TMP_DIR/node-b.chain" \
		--input "$TMP_DIR/node-c.chain" \
		--output "$TMP_DIR/concurrent-merged.chain" \
		>"$TMP_DIR/concurrent-merge-$i.out" 2>&1 &
	i=$((i + 1))
done
wait
"$BIN" verify "$TMP_DIR/concurrent-merged.chain" \
	--source "$TMP_DIR/node-a.chain" \
	--source "$TMP_DIR/node-b.chain" \
	--source "$TMP_DIR/node-c.chain" \
	>"$TMP_DIR/concurrent-merged-verify.out"
grep -q 'matched=310' "$TMP_DIR/concurrent-merged-verify.out"

"$BIN" bench --events 20000 --nodes 4 --payload-size 128 \
	--dir "$TMP_DIR/bench" >"$TMP_DIR/bench.out"
grep -q 'coverage=ok' "$TMP_DIR/bench.out"

"$BIN" soak --cycles 5 --records-per-cycle 50 --nodes 2 \
	--dir "$TMP_DIR/soak" >"$TMP_DIR/soak.out"
grep -q 'soak ok' "$TMP_DIR/soak.out"

mkdir -p "$TMP_DIR/watch-source"
"$BIN" append --chain "$TMP_DIR/watch-source/node-watch.chain" \
	--node watch-node --count 10 --payload-size 96 \
	>/dev/null
"$BIN" watch --source-dir "$TMP_DIR/watch-source" --interval 1 \
	>"$TMP_DIR/watch.out" 2>&1 &
WATCH_PID=$!
sleep 2
kill -TERM "$WATCH_PID" 2>/dev/null || true
wait "$WATCH_PID" 2>/dev/null || true
grep -q 'watch ok sources=1 records=10' "$TMP_DIR/watch.out"

echo "auditchain integration tests passed"
