#!/bin/sh
# Run the million-record hash-chain verification performance gate.

set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test_binary=${AUDIT_CHAIN_TEST:-"$script_dir/audit_chain_test"}
count=${AUDIT_CHAIN_PERF_COUNT:-1000000}

if test ! -x "$test_binary"; then
	echo "$test_binary must be built by 'make check' first" >&2
	exit 1
fi

AUDIT_CHAIN_PERF_COUNT="$count" "$test_binary"
