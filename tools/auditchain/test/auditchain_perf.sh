#!/bin/sh
# Performance acceptance for the auditchain merger.  The default workload is
# larger than the compliance target and fails if sustained merge throughput
# is below 50,000 records per second.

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
[ -x "$BIN" ] || { echo "auditchain binary not found" >&2; exit 77; }

EVENTS=${AUDITCHAIN_PERF_EVENTS:-300000}
NODES=${AUDITCHAIN_PERF_NODES:-4}
MIN_RATE=${AUDITCHAIN_PERF_MIN_RATE:-50000}
WORK_DIR=${AUDITCHAIN_PERF_DIR:-}
if [ -z "$WORK_DIR" ]; then
	WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/auditchain-perf.XXXXXX")
fi
trap 'rm -rf "$WORK_DIR"' EXIT HUP INT TERM

"$BIN" bench --events "$EVENTS" --nodes "$NODES" \
	--payload-size 256 --dir "$WORK_DIR" --min-rate "$MIN_RATE"
