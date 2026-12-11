# auditchain

`auditchain` is a self-contained C utility for merging audit records from
multiple nodes into one verifiable hash chain. It uses only the standard C
library and pthreads; its SHA-256 implementation is built in.

## Chain model

- Each node writes an append-only `AUCHAIN1` binary chain.
- Every record has a contiguous node sequence, canonical metadata, payload,
  `prev_hash`, and `record_hash`.
- `merge` orders records by `(event time, node id, source sequence)` and
  writes a new contiguous merged chain.
- Each merged record stores `source_node`, `source_sequence`, and
  `source_hash`.
- `verify --source ...` checks both chain authentication and exact source
  coverage.

The format is length-framed and little-endian. Record hashes use SHA-256
over the canonical encoded fields through the payload.

## Quick acceptance

Build the whole project with the normal Autotools flow, or compile the tool
directly for a quick check:

```sh
gcc -std=gnu11 -D_GNU_SOURCE -Wall -Wextra \
  -Itools/auditchain \
  tools/auditchain/auditchain-cli.c \
  tools/auditchain/auditchain-chain.c \
  tools/auditchain/auditchain-merge.c \
  tools/auditchain/auditchain-sha256.c \
  -lpthread -o /tmp/auditchain

AUDITCHAIN_BIN=/tmp/auditchain \
  sh tools/auditchain/test/auditchain_integration.sh

AUDITCHAIN_BIN=/tmp/auditchain \
  sh tools/auditchain/test/auditchain_perf.sh
```

The integration script covers three-node merge, tamper detection, offline
spool catch-up, 16 concurrent appenders, four concurrent mergers, repeated
soak cycles, and `watch`.

## Operational workflow

1. Each node agent appends audit records to `/var/lib/audit-chain/<node>.chain`
   with `auditchain append --chain ... --node <node-id> --input ...`.
2. If a node is offline, its local audit spool is replayed with
   `auditchain catchup --chain ... --node <node-id> --spool <recovered.log>`.
3. The collector runs
   `auditchain watch --source-dir /var/lib/audit-chain/nodes` under
   systemd or another supervisor.
4. Forensics runs
   `auditchain verify /var/lib/audit-chain/nodes/merged/merged.chain \
     --source /var/lib/audit-chain/nodes/node-*.chain`.
5. Periodically record the verified head hash in an external immutable
   store or signed audit log.

## Performance target

The performance script defaults to 300,000 records across four nodes and
fails unless merge throughput is at least 50,000 records/s:

```sh
AUDITCHAIN_PERF_EVENTS=300000 \
AUDITCHAIN_PERF_NODES=4 \
AUDITCHAIN_PERF_MIN_RATE=50000 \
  sh tools/auditchain/test/auditchain_perf.sh
```

On the development container used for this implementation, the observed
300,000-record merge rate was about 109,000 records/s with coverage
verification passing. Actual throughput depends on CPU, storage, payload
size, and filesystem fsync behavior.
