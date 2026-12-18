# DISTPROVE — Distributed chunked proving (client-side split / dispatch / merge)

This document covers only **how to spread the proof of one large block across several machines**, plus the
boundaries we hit. The circuit itself is in [`CIRCUIT`](CIRCUIT.md), deployment and self-checks in
[`OPS`](OPS.md), and the cross-engine equivalence criteria in [`FABRIC`](FABRIC.md).

> **One-line layering**: `zk_binius` is a **stateless service** (`payload → proof`; it knows nothing about
> "chunks"). **Splitting, dispatching and merging all happen in the client.** The client can be Go
> (`cmd/distprove`, also used inside the node) or Python (`zkp/dist_prove.py`); both produce proofs that are
> **field-by-field equivalent and interchangeable**.

## 1. Division of labour

| Role | Does | Does not do |
|---|---|---|
| **prover** (`zk_binius`, horizontally scalable) | `prove` / `verify` / `stats-chip` / `replay --out` (for cross-checks) | split, schedule, or keep state across requests |
| **client** (Go / Python) | build the witness → compute the 19-element state chain → `split` → dispatch → collect → `merge` → (optional) verify | build circuits or produce proofs |

```
client                                          prover × N (stateless)
  │  ① StateChain: per-step final states of the 19 elements (splitting depends on it)
  │  ② split: steps[a..b] + z0=states[a-1] + zn=states[b-1]
  ├──────── ssh pipe (payload via stdin) ────────▶ machine 1  prove → stdout
  ├──────── ssh pipe ───────────────────────────▶ machine 2  prove → stdout
  │  ③ merge: concatenate chunks in order + recompute the top-level digest (sha256, client-side)
  └─ ④ verify (optional): zk_binius verify --proof merged.json --payload p.json
```

**Why merge can run on the client**: the top-level `circuit_digest` / `vk_digest` are
`sha256(version ‖ fields… ‖ total steps ‖ AND count)`, and in chip mode the AND count is
**independent of the step count** (see §6); the client can compute it with the same formula without prover
cooperation.

## 2. Prerequisites

| Prerequisite | How to check | Consequence if unmet |
|---|---|---|
| **identical `zk_binius` on every machine** | compare `sha256sum .../zk_binius.<hash>` against `cat zkp/bin/zk_binius.<hash>.pin` | `circuit_digest`/`vk_digest` mismatch, y rejects the merged proof |
| **the client can ssh to every prover** (one-way is enough) | `ssh -o BatchMode=yes H 'echo ok'` | dispatch fails |
| machines ≥ chunks | `len(hosts) >= len(parts)` | hard error (one chunk per machine) |
| each machine can hold **one chunk** in RAM | 32 steps ≈ 2.1 GB, 64 steps ≈ 3.7 GB peak | OOM |

> The network only needs to be **one-way**: we measured host A (10.0.0.0/24) reaching host B
> (10.1.0.0/24) while the reverse did not work — so put the **client on host A** and have it dispatch
> chunks to host B; this works fine.
>
> Distribute the binary with `scp`; never compile on each machine (Go/Rust toolchain differences change the
> artifact).

## 3. Quick start

### 3.1 Go client (`fabric/src/cmd/distprove`)

```bash
cd /opt/pocdemo3/fabric/src && go build -o /tmp/godist ./cmd/distprove

# multi-process on the local machine (to validate the pipeline)
/tmp/godist --payload p.json --pieces 2

# across machines: one chunk per machine (run the client where connectivity exists)
/tmp/godist --payload p.json --pieces 2 \
  --hosts root@127.0.0.1,root@HOST_B \
  --remote-bin /opt/pocdemo3/zkp/bin/zk_binius.blake3 \
  --ssh-opt -i --ssh-opt /root/.ssh/id_ed25519_demo \
  --ssh-opt -o --ssh-opt StrictHostKeyChecking=no
```

| Flag | Meaning |
|---|---|
| `--payload` | Input (**must contain `states`**; missing means immediate rejection, never fetched from the prover) |
| `--pieces` | Number of chunks (default `ceil(steps/chunk)`) |
| `--chunk` | Max steps per chunk (default 64; passed to the prover as `--chunk` so the remote never re-splits) |
| `--par` | Local concurrency (default = number of chunks; ignored across machines) |
| `--hosts` | `user@host[,user@host:/path/zk_binius]...`; empty = local multi-process |
| `--remote-bin` | Remote prover path (used when a `--hosts` item has no `:path`) |
| `--transport` | `auto` (default: pipe first, fall back to scp) / `pipe` / `scp` |
| `--ssh-opt` | Extra ssh/scp options, repeatable (`-i` / `-p` / `-o …`) |
| `--workdir` `--keep` | Intermediate directory / keep intermediate files |
| `--verify` | Verify again locally after merging (off by default, see §6.3) |

### 3.2 Python client (`zkp/dist_prove.py`)

```bash
export ZK_SSH_OPTS="-i /root/.ssh/id_ed25519_demo -o StrictHostKeyChecking=no"

python3 /opt/pocdemo3/zkp/dist_prove.py --payload p.json --pieces 2 \
  --hosts root@127.0.0.1,root@HOST_B
```

Flags map one-to-one with the Go side (`--pieces/--chunk/--par/--hosts/--transport/--workdir/--keep/--verify`);
ssh options come from `ZK_SSH_OPTS`, the prover path from `ZK_EXE`.

Exit code `0` means the merge succeeded (with `--verify`, verification must pass as well).

## 4. Transport: pipe first, fall back on failure

| `--transport` | Shape | Notes |
|---|---|---|
| `auto` (default) | pipe first, automatic fallback to scp | works even if the remote binary is old |
| `pipe` | `ssh -T host 'bin prove --payload - --out -'` | payload over stdin, proof over stdout, **nothing touches disk** |
| `scp` | `mkdir → scp upload → ssh prove → scp fetch → rm -rf` | legacy path, for debugging |

**Why the pipe uses markers**: `ssh host 'cmd'` merges remote shell start-up output (banners, `echo` in
`.bashrc`) into stdout, so the proof is wrapped as:

```
===BEGIN-ZK-PROOF===
{ ... }            ← the whole proof.json
===END-ZK-PROOF===
```

The client takes only what lies between the markers; **a missing marker is a failure** (a truncated proof is
never treated as success). Three constants must match byte for byte:

| Location | Constant |
|---|---|
| `zkp/src/main.rs` (`--out -` branch) | `===BEGIN-ZK-PROOF===` / `===END-ZK-PROOF===` |
| `fabric/src/chainlogic/dist.go` | `ProofBeginMark` / `ProofEndMark` |
| `zkp/dist_prove.py` | `BEGIN` / `END` |

`-T` (no tty) is mandatory: otherwise stdin gets line-wrapped or echoed and megabyte-scale JSON is corrupted.

The pipe also removes **same-host chunk collisions**: nothing is written, so no `/tmp` directory contention.
The `scp` path avoids it by using `/tmp/distprove_<pid>_<chunk>`.

## 5. In-node integration (production path)

When the x node produces a proof, environment variables decide whether it is distributed; **unset means the
original single-chunk behaviour, zero impact**.

> ⚠ **Only the fabric (Go) engine implements node-side sharding.** The Python node's proving path has no
> `POC_ZK_*` handling at all; for cross-machine sharding use the standalone client `zkp/dist_prove.py` (§3.2).
>
> ⚠ **The shard count is capped by the block's step count**: `pieces` is clamped to `min(pieces, steps)`, so a
> one-step block (a single mint/transfer) yields **1 shard** even with `POC_ZK_PIECES=2` — the log still says
> "2 machines" but only one piece runs. Put several transactions in the block to actually spread the work.

| Variable | Effect |
|---|---|
| `POC_ZK_HOSTS` | `h1,h2,...` (supports `user@host:/path/zk_binius`); empty = local |
| `POC_ZK_PIECES` | number of chunks (must be ≤ number of machines) |
| `POC_ZK_CHUNK` | max steps per chunk (default 64) |
| `POC_ZK_PAR` | local concurrency (only without `POC_ZK_HOSTS`) |
| `POC_ZK_TRANSPORT` | `pipe` / `scp` (empty = auto) |
| `POC_ZK_BIN_REMOTE` | remote prover path |
| `POC_ZK_SSH_OPTS` | space-separated ssh options, e.g. `-i /root/.ssh/id -p 2222` |

```bash
# start the stack on the client machine and dispatch 2 chunks to local + HOST_B while proving
POC_ZK_PIECES=2 \
POC_ZK_HOSTS=root@127.0.0.1,root@HOST_B \
POC_ZK_SSH_OPTS="-i /root/.ssh/id_ed25519_demo -o StrictHostKeyChecking=no" \
DEMO_X_ENGINE=fabric bash run.sh start both
```

The log states the chunk count and transport:

```
[zk] h1 distributed proving: 2 shards (2 machines, pipe first, fall back to scp, chunk=64)
```

The block proof's `snark` section then carries `chunks` (with multiple chunks, `proof_b64` is empty):

```json
"snark": { "mode": "chip-chunked", "n_chips": 1,
           "chunks": [ { "proof_b64": "...", "z0": [...], "zn": [...], "num_steps": 64, ... } ] }
```

**y needs no changes**: `zkp.verify` already supports `chunks` — it checks
`circuit_digest`/`vk_digest` per chunk and hands the whole set to `cli_verify` for the `zn→z0` chaining.

## 6. Performance: fixed overhead and speedup

### 6.1 Model

```
single machine:  T(n)   = F + c·n
multiple:        T(n,N) = F + c·(n/N) + O        (each machine pays F once, so F never shrinks with N)
speedup = T(n) / T(n,N)
```

Measured parameters (host B, i5-9300H, chip mode, `n_chips=1`):

| Item | Value | Source |
|---|---|---|
| fixed cost per machine `F` | **≈4.25 s** | `SegCtx::build` 1.19 s (`ZK_PHASE=1` instrumentation) + ≈3.06 s fixed per-chunk prove |
| per-step cost `c` | **≈0.365 s/step** | fitted from 32 steps 16.15 s and 64 steps 27.82 s; confirmed by 128 steps 52.4 s |
| client overhead `O` | **≈0.1 s** | transfer (≈0.05) + merge + (AND taken as a constant, no verify) |

### 6.2 How far two identical machines get (projected)

| Block size | Single machine | Two machines | Speedup |
|---|---|---|---|
| 64 steps | 27.8 s | 16.1 s | 1.73× |
| 128 steps | 50.9 s | 27.8 s | 1.83× |
| 256 steps | 97.7 s | 51.1 s | 1.91× |
| 1024 steps | 377 s | 191 s | 1.98× |

The ceiling is **2×** and is never reached — every machine pays that 4.25 s independently. The bigger the
block, the closer you get.

### 6.3 How to push the fixed overhead down

| # | Measure | Gain | Status |
|---|---|---|---|
| 1 | **AND count as a constant**: `stats-chip` returns `(0, 162493)` for 1..1024 steps (the chip circuit size is fixed; steps only change table rows); table keyed by parameter fingerprint | −0.89 s per run | implemented |
| 2 | **client does not verify by default** (y verifies anyway) | −1.84 s | implemented (Go defaults to no verify; Python needs `--verify`) |
| 3 | **keep the chunk length constant at 64**, and **never shrink chunks to get more parallelism** | avoids repeated circuit builds and an 11% regression (measured 2×32 serial 30.9 s > single 64-step 27.8 s) | configuration constraint |
| 4 | resident service + `SegCtx` cache bucketed by `(n_steps, n_chips)` | −1.19 s per block per machine on consecutive proofs; **no gain for a single block across machines** | not done |
| 5 | `-C target-cpu=native` (or a uniform `x86-64-v3`) to shrink `c` | absolute times improve, **speedup unchanged** | not done; must verify artifacts stay identical |

Note on #4: the 3.06 s per chunk is a hard cost (M4 commit depends on witness values and cannot be reused
across witnesses); a resident service can only save the 1.19 s circuit build.

### 6.4 Optimal configuration (identical machines)

```
pieces = number of machines (exactly one chunk each; do not over-split)
chunk length = block steps / machines (naturally maximal)
chunk length constant (reuse the same parameters across blocks, avoid rebuilds)
do not shrink --chunk further
client verify off, AND count taken as a constant
```

## 7. Measurements

### 7.1 Two heterogeneous machines (host B i5-9300H + host A i5-1235U, 128 steps → 2×64)

| Configuration | wall | Speedup |
|---|---|---|
| host A single machine, single chunk | 47.85 s | 1.00× |
| host A two local processes | 38.14 s | 1.25× |
| **host A + host B across machines (pipe)** | **29.6 s** | **1.61×** |

`chunks=[64,64]`, `zk_binius verify` → `chip chunked verification passed (2 chunks / 128 steps)`, no `/tmp`
residue on host B.

### 7.2 The two clients are equivalent (same input, same split)

| Client | Elapsed | Merged artifact |
|---|---|---|
| Python `dist_prove.py` | 29.16 s | top-level 7 fields + 2×6 chunk fields **identical** to Go |
| Go `cmd/distprove` | 29.65 s | — |

⇒ Either side can be the client with the other acting as a pure prover; y cannot tell them apart.

### 7.3 Limits of local parallelism

Multiple processes on one machine: 64 steps 32.5 s (vs 28.1 s single), 128 steps 57.5 s (vs 52.4 s) —
**slower**, because they contend for memory bandwidth. Do not expect speedup from multiple processes on one
machine; the value is across machines.

## 8. Cross-checks and self-tests

| What you want to confirm | Command |
|---|---|
| the client's 19-element state chain is correct | `zk_binius replay --payload p.json --out st.json`, compare element by element against the client `StateChain` |
| the AND constant table has not drifted (after a parameter change) | `POC_ZK_CHECK_AND=1 <client command>` forces one `stats-chip` call and compares |
| Go and Rust witnesses agree | `go test ./chainlogic -run WitnessParity -v` (`POC_WITNESS_ENGINE` switches the channel) |
| split/merge logic | `go test ./chainlogic -run "Digest\|StateChain\|Split\|Merge\|ExtractProof\|ParseHosts"` |
| the whole chain | `cd verify && bash verify_all.sh all` (15 checks) |

`replay --out`'s `ok` means **the state-chain final state == payload.zn**, not "written to disk" — a wrong
`zn` returns non-zero immediately, instead of exploding much later in verify.

## 9. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `hosts(2) fewer than shards(4)` | one chunk needs one machine | lower `--pieces` or add machines |
| `did not return the proof with the marker` | old remote binary (no `--out -`) / polluted stdout | switch to `--transport scp`, or scp the new binary over |
| `no executable prover found on <host>` | wrong `--remote-bin` | specify per host with `--hosts h:/path/zk_binius` |
| `vk_digest missing or mismatched` | binaries differ between machines (different pin/params) | scp one identical binary everywhere |
| `shard steps total X != block steps Y` | wrong split boundaries (`states` count) | check that `payload.states` is `len(steps)` |
| `payload is missing states` | the client did not compute the state chain | run `StateChain` (Go) or `_state_chain` (Python) first |
| `ssh: Permission denied (publickey)` | passwordless login missing / wrong key | `--ssh-opt -i <key>`, or configure `~/.ssh/config` |
| local multi-process slower than a single chunk | memory bandwidth bound | expected; switch to multiple machines |

## 10. Related documents

| Document | Relationship |
|---|---|
| [`CIRCUIT`](CIRCUIT.md) | circuit, chip-mode constraint size, `--chunk` and split boundaries |
| [`OPS`](OPS.md) | deployment self-check (C10 validates the pin), test entry points |
| [`FABRIC`](FABRIC.md) | the Go engine and how equivalence is proven |
| [`SPEC`](SPEC.md) | byte-level header / txroot spec (semantic source of the `zn→z0` chaining) |
