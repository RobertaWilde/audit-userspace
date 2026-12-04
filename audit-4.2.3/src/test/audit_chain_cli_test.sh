#!/bin/sh
# End-to-end checks for the auchain command and audit parser compatibility.

set -eu

auchain=${AUCHAIN:-../auchain}
ausearch=${AUSEARCH:-../ausearch}

if test ! -x "$auchain"; then
	echo "$auchain must be built before running this test" >&2
	exit 1
fi

directory=$(mktemp -d "${TMPDIR:-/tmp}/audit-chain-cli.XXXXXX")
trap 'rm -rf "$directory"' EXIT HUP INT TERM

input=$directory/audit.log
chain=$directory/audit.chain.log

i=1
while test "$i" -le 30; do
	printf 'type=SYSCALL msg=audit(1700000000.%03d:%d): arch=c000003e syscall=0 pid=%d comm="cli-test" index=%d\n' \
		"$i" "$i" "$((1000 + i))" "$i" >> "$input"
	i=$((i + 1))
done

"$auchain" seal -i "$input" -o "$chain" --sidecar 2>"$directory/seal.err"
grep -q 'sealed 30 record(s)' "$directory/seal.err"
"$auchain" verify "$chain" | grep -q '^OK: .*30 record(s), 1 anchor(s)'
grep -q '^chain_seq=1 chain_prev= chain_hash=' "$chain" ||
	grep -q ' chain_seq=1 chain_prev= chain_hash=' "$chain"

# Middle deletion: original lines 10..14 are data sequences 10..14.
cp "$chain" "$directory/mid.log"
sed -i '10,14d' "$directory/mid.log"
if "$auchain" verify --no-sidecar "$directory/mid.log" \
		>"$directory/mid.out" 2>"$directory/mid.err"; then
	echo "middle deletion was accepted" >&2
	exit 1
fi
grep -q 'gap located at line 10' "$directory/mid.err"
grep -q '5 record(s) missing' "$directory/mid.err"
grep -q 'expected sequence 10' "$directory/mid.err"
grep -q 'found sequence 15' "$directory/mid.err"

# Tail cut removes data records 21..30 and the terminal anchor.
head -n 20 "$chain" > "$directory/tail.log"
if "$auchain" verify --no-sidecar "$directory/tail.log" \
		>"$directory/tail.out" 2>"$directory/tail.err"; then
	echo "tail truncation without anchor was accepted" >&2
	exit 1
fi
grep -q 'missing terminal chain anchor' "$directory/tail.err"
grep -q 'last sequence 20' "$directory/tail.err"

# The sidecar preserves the expected final count and head.
head -n 20 "$chain" > "$directory/side.log"
cp "$chain.chain" "$directory/side.log.chain"
if "$auchain" verify "$directory/side.log" \
		>"$directory/side.out" 2>"$directory/side.err"; then
	echo "sidecar tail gap was accepted" >&2
	exit 1
fi
grep -q 'tail gap located by sidecar anchor' "$directory/side.err"
grep -q '10 tail record(s) are missing' "$directory/side.err"

# 32-bit sequence wrap from UINT32_MAX to zero.
wrap_input=$directory/wrap.log
wrap_chain=$directory/wrap.chain.log
i=1
while test "$i" -le 4; do
	printf 'type=USER_AUTH msg=audit(1700000001.%03d:%d): pid=%d res=success\n' \
		"$i" "$i" "$((2000 + i))" >> "$wrap_input"
	i=$((i + 1))
done
"$auchain" seal -i "$wrap_input" -o "$wrap_chain" --start 4294967295 \
	>"$directory/wrap-seal.out" 2>"$directory/wrap-seal.err"
"$auchain" verify --start 4294967295 "$wrap_chain" |
	grep -q '^OK: .*sequences 4294967295\.\.2,'

# Empty current chain value is a malformed record.
printf 'type=TEST_BAD_HASH chain_seq=1 chain_prev= chain_hash=\n' \
	>"$directory/empty-hash.log"
if "$auchain" verify --no-anchor --no-sidecar "$directory/empty-hash.log" \
		>"$directory/empty.out" 2>"$directory/empty.err"; then
	echo "empty chain hash was accepted" >&2
	exit 1
fi
grep -q 'malformed chain tuple' "$directory/empty.err"

# Legacy logs are accepted only when explicitly requested.
"$auchain" verify --allow-unchained --no-sidecar "$input" |
	grep -q '^UNCHAINED:'
if "$auchain" verify --no-sidecar "$input" >/dev/null 2>"$directory/legacy.err"; then
	echo "unchained legacy log was accepted without --allow-unchained" >&2
	exit 1
fi

# The existing audit reader should still parse the audit-style text lines.
if test -x "$ausearch"; then
	compat_input=$directory/compat.log
	compat_chain=$directory/compat.chain.log
	cat > "$compat_input" <<'EOF'
type=USER_LOGIN msg=audit(1700000000.001:9001): pid=9001 uid=0 auid=0 session=9 res=success
type=USER_LOGIN msg=audit(1700000001.002:9002): pid=9002 uid=0 auid=0 session=9 res=success
EOF
	"$auchain" seal -i "$compat_input" -o "$compat_chain" \
		>"$directory/compat-seal.out" 2>"$directory/compat-seal.err"
	"$ausearch" --input "$compat_chain" --raw > "$directory/ausearch.out" \
		2>"$directory/ausearch.err"
	grep -q 'type=USER_LOGIN msg=audit(1700000000.001:9001)' \
		"$directory/ausearch.out"
	grep -q 'chain_hash=' "$directory/ausearch.out"
fi

echo "audit_chain_cli_test: all checks passed"
