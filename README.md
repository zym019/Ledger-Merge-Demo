# Ledger Merge Demo

**Three independent source chains (x1/x2/x3) submit block headers and commitments to one merging chain (y).**
y never touches transaction plaintext; it does exactly three things: **order the records**, **verify the
endorsement** (SNARK or multi-signature), and **maintain global uniqueness of cross-chain addresses**.
Each source chain is responsible for **intra-chain UTXO non-double-spending** and **value conservation**.
This repository is a runnable POC of that model.

```
     x1 ──┐  header + marker + proof/multisig   ┌── ordering (height strictly +1; forks/gaps rejected)
     x2 ──┼──────────────►  y  ─────────────────┼── endorsement check (zk: SNARK / tee: 3-of-4 multisig)
     x3 ──┘                  │                  └── cross-chain address dedup (xout_seen / xin_seen, real sets)
                             └── cross-chain addr → push `import` to the receiving chain
                                 (y stores commitments only; it cannot see who paid whom)
```

## 1. What this demo demonstrates

| Claim | Where it lands | Entry point |
|---|---|---|
| Cross-chain addresses are globally unique (no address can be exported/imported twice) | `xout_seen` / `xin_seen` accumulate **inside the circuit**; y additionally dedups against the real set (not just the root) | `test_cum_tree.py`, `verify/cross_chain*.py` |
| Intra-chain UTXOs cannot be double-spent | UTXO leaf deletion + a `next_idx` slot counter in the public state, continuous across blocks; replays and mis-bindings are rejected | `test_cum_tree.py`, `stress_invariant` |
| Value conservation / no over-issuance | Issued amount must equal the amount authorized by y; `auth_acc` (an authorization hash chain) enters the public state and is committed by the proof | `test_mustzero.py`, `verify/auth_gate.py` |
| The merger never sees transactions | y receives only headers + chain id + endorsement; transaction content never leaves the source chain | [`THREAT-MODEL`](docs/THREAT-MODEL.md) §1 |

It is **not** a production chain, a consensus framework, or a bridge contract. There is no P2P network,
no account model, no gas, and only a single asset.

## 2. System layout

| Role | Process | Port | Responsibility |
|---|---|---|---|
| Source chains x1/x2/x3 | `x_node.py` or `fabric/bin/xchain` | 8401-8403 | Produce blocks, validate transactions, export (CCO) / import (CCI) |
| Merger y | `y_node.py` | 8400 | Accept headers, verify endorsements, maintain cross-chain address sets, issue mint/burn authorizations |
| TEE members t1-t4 | `tee/run.py` → Gramine | 9401-9404 | Independently recompute header + marker, then BLS-sign as a member (4 independent keys, quorum = 3/4) |
| Proof backend | `zkp/bin/zk_binius.<hash>` (one per hash, e.g. `zk_binius.blake3`) | none (no daemon) | binius64 + BLAKE3-256, invoked directly by chain processes via `subprocess` |
| Monitor page | `monitor/server.py` | 8500 | Read-only: processes, ports, RSS, block height, mempool, stuck chains |

**Two endorsement paths** (`params.proof_mode`, pick one, or run both for demos):

| Mode | What makes a block acceptable | Cost |
|---|---|---|
| `zk` | binius64 SNARK (162,493 AND — total circuit size, independent of step count; 19-element public state; no vk/pp files) | block time ≈5.2 s (3-step block prove; measured on 4 vCPU / 8 GB; highly CPU-dependent) |
| `tee` | BLS multisig from any 3 of the 4 enclaves (48 B aggregate; min-sig: signature in G1 48 B / member public key in G2 96 B) | block time ≈0.15 s, but requires TEE |
| none given | Both paths enabled (**demo only**; any failure blocks the block) | For real deployments, state `zk` or `tee` explicitly |

## 3. One cross-chain transfer, end to end

Discovery is **pushed by the sender** (having the receiver poll would leak the payee): the CCO block is
submitted to y → once accepted, the source chain's background thread pushes `import` to the target
chain (`POST /import`: CCO plaintext + two-level SPV + `tree_y` path + y header signature) → the
receiver verifies four things offline → the coin enters its ledger and becomes spendable.

```text
# 0) register            POST x1/register, x2/register
# 1) issue               POST x1/authorize {op:"mint", amount:1000} → POST x1/submit → POST x1/mine
# 2) export (1-in-1-out) POST x1/submit {ins:[…], outs:[{amount:600, to:<x2 address>, dst:"x2"}]} → /mine
# 3) push import (auto)  POST /import, driven by an x1 background thread every 5 s; GET x2/ref shows landed records
# 4) spend               POST x2/submit {ins:[{ref:<source txid>, src:"x1"}], outs:[…]} → /mine
```

The cross-chain leg is **strictly 1-in-1-out with equal amounts** (an audit-driven choice); all splitting
and consolidation happens intra-chain:

| Scenario | How to write it |
|---|---|
| Land a cross-chain transfer (A→B, 100) | ① CCI: `cross-chain input 100 → 100 as a native x2 UTXO` (no signature); ② if B already holds coins, a same-block `self 2→1` consolidation |
| Cross-chain output (B holds 300, sends 200 out) | ① `/cco` performs a signature-free split `300 → 200+100`; ② spend the 200 CCO. Both in the **same block**; only ② needs a signature |
| Issue/burn without a cross-chain leg | `0_in + CCO` / `CCI + 0_out` are rejected at pool admission (`CCO_NO_INPUT` / `CCI_NO_OUTPUT`) |

Field-level details, including copy-pasteable curl commands, are in [`API`](docs/API.md) §3.

## 4. Quick start

```bash
cd <demo>
python3 -m pip install --break-system-packages -r requirements.txt   # only 3 dependencies

bash run.sh check                  # deployment self-check (41 items); also runs automatically before start
bash run.sh start                  # default: zkp only (no TEE)
bash run.sh start tee              # tee only (does not invoke zk_binius)
bash run.sh start both             # zkp + TEE together (demo only)
bash run.sh status                 # probe ports + show the mode and x engine actually running
bash run.sh stop                   # SIGTERM first so y seals its block, SIGKILL after 5 s
bash monitor/start.sh              # monitor page on :8500
```

**First run after cloning** — the repository deliberately ships **no keys**: `tee/data/tee_sealed/`
and `tee/data/sim_key.json` are git-ignored, so in the tee/http mode you must generate the four members'
sealed keys once with `python3 tee/keygen.py --force` before `run.sh start` (preflight enforces it, exit 6).

Four must-reads:

- **Switching the hash algorithm is config-only: no code edit and no recompile**:
  edit `config.zkp.json` field `hash`, then `bash run.sh reset && bash run.sh start zk`.
  Five algorithms are available: `blake3` (default), `sha256`, `sha3` (all 256-bit, 32B values),
  `sha3-384` (384-bit, 48B values), and `sha3-512` (512-bit, 64B values, higher quantum margin).
  The value width is a compile-time array type, so five prebuilt binaries ship in `zkp/bin/`
  (`zk_binius.blake3` / `.sha256` / `.sha3` / `.sha3-384` / `.sha3-512`, one hash each);
  the algorithm is compiled in, so **one binary carries exactly one hash** (no runtime branch). `start` deploys
  the matching binary+pin to the fixed entry path, exports `POC_HASH`, and realigns the
  `genesis_bal_commit` anchors to the new width (32B / 48B / 64B). `check.py` C4 rejects a width/hash
  mismatch against the binary self-report. A ledger cannot cross hashes (txids/roots change), so
  `start` refuses on a stale `data/.hash_variant` marker (exit 7) until you `reset`. `bash run.sh status`
  shows the active `hash` and its width.
- **Switching mode or engine requires `bash run.sh reset` first**: `zk` and `tee` blocks have different
  shapes, so accumulators and the enclave cursor cannot continue across modes ⇒ `start` compares
  `data/.proof_mode` and refuses to start on mismatch (exit 7). Go and Python storage formats are also
  incompatible (exit 10).
- **`start` runs `check.py` first**; a failure refuses to start (exit 8) and prints the failing items.
- **The http mode requires `python3 tee/keygen.py` first**, to generate the four members' sealed private
  keys (otherwise preflight exits).
- **All four members default to `direct`**: `bash run.sh start …` runs t1/t2/t3/t4 under `gramine-direct`,
  so the whole stack comes up with one command even on machines/VMs without SGX. For real execution
  isolation use `DEMO_TEE_SGX=t1` (t1 under `gramine-sgx`, 128 M), or `DEMO_TEE_SGX=all` for four real SGX
  units (SGX1 machines usually have 94 MiB EPC, not recommended). If `/dev/sgx_enclave` is missing,
  `tee/start.sh` **reports the reason and exits** (exit 6) instead of leaving a crippled 3-vote quorum.
  The page store always lives inside the enclave; there is no `data/pages`. See [`TEE`](docs/TEE.md).

## 5. Two x engines

The x node can be the Python reference implementation or the Go implementation (`fabric/bin/xchain`).
**The HTTP contract is identical and they can be mixed**, but storage formats differ (`python-json`
vs `go-keydb`; switching engines also requires `reset`). y / ZK / TEE are always Python.

```bash
bash run.sh start both x1=fabric,x2=python,x3=python   # mixed
DEMO_X_ENGINE=fabric bash run.sh start both            # all three x nodes in Go
```

The Go binary is **not** shipped in the repository. Build it once before using the `fabric` engine
(requires go ≥1.22 on PATH); the Python engine needs no build step:

```bash
bash fabric/build.sh all   # -> fabric/bin/xchain{,.384,.512}
```

## 6. Layout

```
pocdemo/
├── run.sh / check.py        start/stop; deployment self-check (runs automatically before start)
├── requirements.txt         3 Python dependencies (coincurve / blspy / blake3)
├── config.{y,x1,x2,x3}.json node configs; config.t{1..4}.json signers; config.tee/zkp.json parameters
├── chain/                   Python chain side: block production, hash conventions, persistence,
│                            HTTP roles, TEE verification, zkcore/ (circuit and witness)
├── tee/                     enclave unit: keygen / run / tee_server + manifest template
├── zkp/                     zk_binius: src/ (Rust), build.sh (pins on build),
│                            bin/ (prebuilt zk_binius.<hash> + .pin, one binary per hash —
│                            the deployed executable; check.py C10 validates each .pin),
│                            target/ (local Cargo build dir, not used at runtime)
├── fabric/                  Go implementation of the x node (src/ + bin/xchain) + chaincode-side changes
├── verify/                  verify_all.sh: 15 cross-engine parity checks
├── monitor/                 read-only monitor page (:8500)
├── docs/                    11 design documents (see §7)
├── logs/                    runtime logs; run.sh archives them into logs/archive/ on every start
└── data/<chain_id>/         chain data (purely derived state; delete the whole directory and replay to rebuild)
```

## 7. Documentation

| Document | What it covers |
|---|---|
| [`SPEC`](docs/SPEC.md) | Byte-level spec of the block header / txroot — **the single cross-language authority** |
| [`CIRCUIT`](docs/CIRCUIT.md) | Circuit, proof backend, chain/circuit/TEE convention mapping, error codes, change checklist |
| [`DATA`](docs/DATA.md) | On-disk layout, 20-element txid, UTXO state, invariant list |
| [`API`](docs/API.md) | HTTP contract + Go/Python equivalence criteria + cross-chain call sequence |
| [`OFFLINE-MODEL`](docs/OFFLINE-MODEL.md) | Offline tickets and the offline float |
| [`TEE`](docs/TEE.md) | TEE multisig: implementation, state, persistence, restart, measured EPC, boundaries |
| [`FABRIC`](docs/FABRIC.md) | The Go engine and how its equivalence is proven |
| [`CONFIG`](docs/CONFIG.md) | Every field of `config.*.json` (`node` / `params` / `storage` / mode) |
| [`OPS`](docs/OPS.md) | Deployment self-check, test entry points, monitor page, ops cheat sheet, install and rebuild |
| [`THREAT-MODEL`](docs/THREAT-MODEL.md) | **What can and cannot be proven** |
| [`DISTPROVE`](docs/DISTPROVE.md) | Multi-machine chunking: client split/dispatch/merge, ssh-pipe transport, performance model and tuning |

## 8. Testing

```bash
cd verify && bash verify_all.sh all     # 15 checks: api 4 + offline 3 + cross-chain 3 + semantics 3 + stability 2
bash verify_all.sh --fast               # skips the whole cross-chain layer (3 checks), leaving 12
cd chain && bash test/run_all.sh        # full offline suite: 41 checks, ~100 s, no stack required
```

**Run `bash run.sh reset` first**: the scripts pollute each other's balances (if you see failures without
resetting, suspect this first). Per-scenario entry points are in [`OPS`](docs/OPS.md) §6.

## 9. Key numbers

| Item | Value |
|---|---|
| Constraints per step | **162,493 AND** (`62/64/16/12/32`, 254 source chains; `zk_binius stats-chip --steps 1`) |
| Public state | **19 elements** (includes `block_hash` / `prev_height` / `auth_root`; `height` is a witness) |
| txid | fixed width, **20 elements** (excludes `remark`, includes `ts`) |
| Tag partitioning | `2^k ≥ len(SRC_CHAINS)+2`; 254 chains ⇒ k=8 / 256 partitions, effective depth per partition = 62−8 = 54 bits |
| Per-block limit on y | 4,096 records; larger batches are split automatically |
| Proof | binius64 + BLAKE3-256, **no vk / pp files**; 3-step block ≈355 KB, prove ≈5.2 s (including circuit construction and setup; see docs/CIRCUIT.md §6.1) |

## 10. Known limitations

- **Key sealing in the TEE mode is simulated**: `seal_share` = plaintext XOR `sha256(public measurement)`,
  with no CPU Seal Key ⇒ anyone who can read `tee/data/tee_sealed/` can recover the member private keys,
  and **the 3-of-4 multisig holds under that premise**. Real SGX (`DEMO_TEE_SGX=t1`, or `=all`) provides
  genuine execution isolation, but **not** key confidentiality.
- **No remote attestation**: no quote / RA-TLS; the `measurement` returned by `/health` is an application-level
  `sha256(config)`, not the CPU's `mr_enclave`. The paper's stance is that remote attestation is adopted as
  mature technology; the demo does not simulate the protocol itself.
- **No authentication on any interface**: y's write surface accepts loopback only (`403 LOOPBACK_ONLY`), but
  x's `/authorize` is open (the demo page needs it to issue mint/burn) ⇒ anyone on the LAN can borrow x to
  obtain y's signature and mint. A real deployment must add identity/authorization.
- **Spend authorization is outside the proof**: UTXO leaves carry no pubkey; the gate lives in x's
  `validate_tx` (x is the trust root for this).
- **Offline tickets are not open-ended cheques**: ≤200 per transfer, ≤90 days to expiry; the daily limit of
  10 and the balance threshold are enforced by the issuing software (the chain cannot prevent
  "signed but never redeemed"). Tickets do not lock funds; the offline float caps exposure.
- **Single asset**, no `token`; two curve families (secp256k1 for accounts/authorizations, BLS12-381 for
  identities and TEE multisig).

## Appendix: byte conventions

An element is the field's **32 B slot read as a little-endian integer**; digests are used as-is, and
`bytes_of_elem(elem_of_bytes(b)) == b` holds exactly (round-trip). The implementation lives in
`chain/model.py` (`elem_of_bytes` / `bytes_of_elem` / `slot_hex` / `chain_elem` / `u64_elem`); the single
authority is [`docs/SPEC.md`](docs/SPEC.md) (§2, production conventions).
