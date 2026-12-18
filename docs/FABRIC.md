# fabric/ — the x node shipped with pocdemo (Go) + Fabric chaincode-side changes

**Only runnable artifacts live here.** The nine-step cross-language parity suite is **not distributed with
this repo** (optional external directory; its absence does not affect building or running).

> **Measured boundary**: `bash fabric/build.sh` reads no verification directory, and
> `go list -deps ./cmd/xchain` contains no verification package — deleting the verification directory only
> affects "can the nine parity steps run".

| Subdirectory | What it is | Who uses it |
|---|---|---|
| `src/` + `bin/` | **the x node itself** (Go implementation, the `fabric` engine of `run.sh`) | `run.sh start … x1=fabric` |
| `chaincode/` | **Hyperledger Fabric side**: change notes and the authoritative patch | when building a real Fabric network |

## Layout

```
fabric/
├── bin/xchain                 build artifact (run.sh uses it by default)
├── src/                       Go module (module fabric)
│   ├── cmd/xchain/            main program (HTTP service)
│   ├── chainlogic/            chain logic: sparsetree.go (sparse Merkle), pack/txid/validate/witness/prove…
│   ├── blockfmt/              88B fixed-width binary header (storage) + Expand160() to 5×32B
│   ├── headerhash/            160B five-slot hash (same source as the circuit / Python model)
│   ├── fabricadapter/ gen/ pybridge/ yclient/
│   └── go.mod go.sum
├── build.sh                   build script
├── vectors/                   golden vectors (Go unit tests read ../vectors/*.json; also the only copy for the parity suite)
├── chaincode/                 Fabric chaincode-side changes
├── proto/                     block-format .proto (generated output in gen/)
└── (no .md here: docs live in ../docs/SPEC.md and FABRIC.md)
```

## Build / test: full rebuild from source

**Yes, but the same toolchain is required.** `bin/xchain` is only an artifact, rebuilt from the 73 `.go`
files in `src/`. Baseline on this machine (`go1.22.2`; two consecutive builds give the same md5 ⇒ the build
itself is deterministic):

| | md5 | Size |
|---|---|---|
| `bin/xchain` in the repo = rebuilt locally from `src/` | `487a3fa52f9ab32d1c640019df76c40d` | 12,230,200 B |

⇒ "delete and rebuild, md5 unchanged" holds **only** with a byte-identical toolchain: change the Go
version or distribution and the md5 changes (upstream tarball vs Ubuntu package differ by 2.4 KB and up;
a major Go version change can differ by 10 KB or more). After switching toolchains, **record a new
baseline**; never use an old md5 to claim "the source was modified".

The source already includes: **strict amount parsing** (`1.5`/`true` are no longer truncated to 1),
`/cco` stage 2 **shape-identical** to Python (7 keys), atomic `/transfer/batch`, `addrOrRaw` public-key
addresses, `SubmitPair(nil)`, offline-ticket `offline:true` co-signing, and `/accounts?account=` filtering.
No pocdemo2, no network, no real Fabric runtime required.

### Version baseline

| Item | Value | Source |
|---|---|---|
| Source | 73 `.go` files, **source snapshot (no `.git`)** | `fabric/src/` |
| Go | **1.22.2** (`go.mod` declares `go 1.22.0` + `toolchain go1.22.2`) | `go version` |
| Module / main | `module fabric` / `cmd/xchain` | `src/go.mod:1`, `src/cmd/xchain/` |
| Binary | `bin/xchain`, 12 MB | build artifact |

Direct dependencies (full versions in `src/go.mod`):

| Package | Version | Purpose |
|---|---|---|
| `hyperledger/fabric-protos-go` | v0.3.7 | Fabric block protobuf (the x node uses **the cached original**, not the patched v0.2.0 from the verification directory) |
| `decred/dcrd/dcrec/secp256k1/v4` | v4.3.0 | secp256k1 (verifying y signatures) |
| `supranational/blst` | v0.3.17 | BLS12-381 multisig |
| `zeebo/blake3` | v0.2.4 | BLAKE3 hashing |
| `gogo/protobuf` | v1.3.2 / `google.golang.org/protobuf` v1.36.3 | protobuf |
| `golang.org/x/crypto` | v0.31.0 | crypto primitives |
| `syndtr/goleveldb` | v1.0.1-… | keydb storage (`go-keydb` format) |

> Dependencies already sit in the build machine's **module cache (`$GOMODCACHE`, default
> `$HOME/go/pkg/mod`)** and `build.sh` defaults to `GOPROXY=off` — offline builds work. A first build on a
> new machine either needs the network or a copied module cache.

### Rebuild from source

```bash
cd <demo>
bash fabric/build.sh                       # -> bin/xchain (offline, GOPROXY=off by default)
GOPROXY=https://proxy.golang.org bash fabric/build.sh   # first time on a new machine
cd fabric/src && go test ./...             # headerhash reads ../vectors/*.json
go vet ./...                               # static checks (same directory)
md5sum fabric/bin/xchain && rm -f fabric/bin/xchain && bash fabric/build.sh >/dev/null \
  && md5sum fabric/bin/xchain              # the two values must match (reproducible)
```

`build.sh` does exactly one thing: `cd src && go build -o ../bin/xchain ./cmd/xchain`, plus checking that
`go.mod` exists and `go` is available. It **never touches** `verify/`, `chaincode/` or real Fabric sources —
those are unrelated to compilation.

### Offline verification tools (`cmd/*`, read-only)

Four one-shot tools plus two unit-test / round-trip criteria: take **Python-written chain data** and recompute
it on the Go side, without starting a node or using the network.
(The byte format itself is specified in [`SPEC.md`](SPEC.md); this section only covers how to verify.)

| Tool | Usage | Criterion |
|---|---|---|
| `cmd/txidcheck` | `go run ./cmd/txidcheck <data/x1>` | whether each persisted transaction `txid` can be recomputed from `txid_elems` (one wrong field/encoding/order breaks equality) |
| `cmd/packcheck` | `go run ./cmd/packcheck <data/x1>` | re-pack the block from `data/` + `header/`; is `txroot` and the proof commitment bit-identical to the persisted header |
| `cmd/replay` | `go run ./cmd/replay <data/x1>` | UTXO set exported by pure block replay (`chain\|txid\|index\|amount\|addr\|dst\|slot`); **stdout is the data to diff** |
| `cmd/verifychain` | `POC_USER_MASTER=<n> go run ./cmd/verifychain <data/x1>` | per-block header-chain check + per-transaction `ValidateTx` + final UTXO set |
| `go test ./blockfmt` | `cd fabric/src && go test ./...` | 88B compact header ↔ 160B slots: golden vectors from **real blocks**, `HeaderHash` bit-equal (`compact_test.go`) |
| `cmd/pybridge` | `go run ./cmd/pybridge <data/x1>` | whole-chain protobuf round-trip: txid list / `txroot` / header hash unchanged (the "two storage forms are interchangeable" criterion) |

Three conventions (all learned the hard way):
- **cross-chain imports must be preloaded**: `ref/imp_*.json` holds **unspent** imports (Python's
  `_load_imports()` reads only these), while `ref/r{h}_{j}.json` holds the source transaction plaintext of
  **spent** imports (as a fallback). Reading only `r*` misses the imported-but-unspent coin (final set short by
  one); reading only `imp_*` makes blocks that spend an import report "cross-chain input does not exist".
- `replay` logs go to **stderr** only: stdout stays pure data so it can be diffed line by line against a
  Python replay.
- `verifychain`'s `POC_USER_MASTER` must be **that chain's own** (derived from `node.salt` in
  `config.<id>.json`; each chain differs); omit it and every signature check fails.

### What we deliberately do not do

- **No real Fabric network needed**: "Fabric" here means the x-node implementation plus the chaincode-side
  hash change spec; the x node itself is a plain Go HTTP service and never talks to an orderer/peer.
- **No real Fabric source (~94 MB) and no patched protos**: the former is only input for "step 9 re-checks
  against real Fabric"; the x node uses the cached `fabric-protos-go v0.3.7` with no `replace`. Neither is
  needed to build this directory.

Five-way (Python/Go/Fabric/ZK/TEE) spec-consistency verification is **not here** (optional external suite,
not shipped in this repo).

## TEE block endorsement: native Go (`src/teec`)

The x node's multisig endorsement is implemented in pure Go under `src/teec`; it **no longer** runs
`exec python3 chain/tee_sign_stdin.py` (that path needed Python plus the whole chain code, wrote state in
another language, and started one process per block; link details in [`TEE.md`](TEE.md) §4).

| Module | Responsibility |
|---|---|
| `teec/elem.go` | Fq encoding (`slot_hex`/`chain_elem`/`mark_to_fq`) and `mark_digest` |
| `teec/txparts.go` | transaction dict → `TxIn/TxOut/AuthPayload` (for `src_elems`) |
| `teec/blockdata.go` | `block_data` assembly: `auth_spv` / `in_spv` (two-level SPV + `src_elems`) / `y_chain_new` |
| `teec/multisig.go` | BLS12-381 **Aug** multisig: single verify / aggregate / registry verify |
| `teec/store.go` | sealed-state persistence (`state_<member>.wal` + `.sealed`, 4B length prefix + fsync) |
| `teec/attest.go` | member protocol: load → per-member `/sign` → independent verify → commitment agreement → quorum → aggregate → persist |

**The convention is pinned by golden vectors**: `teec/testdata/vectors.json` is generated on the Python side
(`model` / `bls_multisig`), and `go test ./teec/` compares item by item — encoding, `mark_digest`,
`txid_elems`, Aug single signature, aggregate bytes, six quorum decisions; any drift fails immediately.

Two **must-remember** traps (both documented in code comments):
- in blst's `Verify(..., optional...)`, `optional` is `(useHash, aug)`, and `useHash` must be `true`
  (hash_to_curve); passing `false` yields "signature valid but does not verify" while the aggregate still
  comes out correct.
- the chain side's `anySliceToHex` produces `[]string`, while y's JSON response produces `[]any` ⇒ the path
  array must accept both shapes (accepting only one shows up as "CCI witness assembly failed: h_sib is not an
  array").

**Fallback switch**: `POC_TEE_SIGN=<script>` still routes through the Python adapter (canary comparison /
emergency); unset means native.

## ZK proof verification: native Go (`chainlogic/zkverify.go`)

`/sync` must verify the "source-chain block + inclusion proof" that y provides. Rust is still the SNARK core
(`zk_binius verify`), but the **orchestration** moved into Go and no longer goes through
`chain/zk_verify_stdin.py`:

| Step | Go implementation | Python counterpart |
|---|---|---|
| public inputs ↔ header binding | first half of `ZKVerify` | `zkp.verify` ①–② |
| z0 start constraints | first six checks of `zkVerifyRust` | head of `_verify_rust` |
| local recomputation of `circuit_digest` / `vk_digest` | `CircuitDigest` / `VkDigestChip` + `StatsChip` | `zk_binius.*` |
| SNARK + per-element `zn↔pub_ins` comparison | `cliVerify` + tail comparison | `cli_verify` + tail of `_verify_rust` |

★ **The 8-digit impl digest inside `circuit_id` is injected at build time**: it equals Python's
`zkp._circuit_impl_digest()` over `step_xaddr.py/hashing.py/merkle.py` (currently `085daf5a`).
`fabric/build.sh` runs `fabric/tools/impl_digest.py` (**the same algorithm as Python**) and injects the value
via `-ldflags "-X fabric/chainlogic.zkImplDigest=…"`; `zkImplDigest` is therefore a `var`, not a constant, and
`prove.go` falls back to `chainlogic.DefaultZKParams().CircuitID()` (a single source of truth).

**Do not hand-edit that value.** It used to be copied as a constant; changing the three Python files without
also updating it made every Go proof fail y's "circuit changed" check — fail-closed, but the only trace was one
`circuit_id mismatch` line. `xchain` now prints `circuit_id=…` at start-up, so a drift is visible immediately.

Parity tool: `fabric/tools/zkv_parity.py` (same batch of tampered inputs; compares Python vs Go per case);
17 cases measured with 0 disagreement; after removing `chain/zk_verify_stdin.py`, `/sync` still reports
`proof_ok=52`.

> ⚠ **Two state-persistence implementations share one on-disk format**: `chain/enclave_core.StateStore`
> (Python) and `teec/store.go` (Go). Any format change (length prefix, file names, snapshot content) must be
> made **on both sides**, otherwise alternating the Python and fabric engines on the same `data/tee` cannot
> load each other's state.
>
> File names are `state_<member>_<chain>.sealed` / `.wal` (**per member + chain**). The older per-member
> layout loses data in multi-chain deployments: the snapshot holds one chain while the WAL clear is
> unconditional, so other chains' deltas are deleted too (see `TEE.md` §6.4).

## Relationship to run.sh

```bash
bash run.sh start both x1=fabric,x2=python,x3=python   # x1 uses fabric/bin/xchain
DEMO_X_ENGINE=fabric bash run.sh start both            # all three x nodes use fabric
DEMO_FABRIC_X_BIN=<xchain path> bash run.sh start both # explicit path
```

Resolution order: `DEMO_FABRIC_X_BIN` → `fabric/bin/xchain`.

## What the chaincode side changes (two places)

In real Fabric's `protoutil`, the header and block-data hashes are re-implemented (byte spec in
[`SPEC.md`](SPEC.md) §2/§3):

| Function | Before | After |
|---|---|---|
| `BlockHeaderBytes` | **ASN.1 DER** (`Number, PreviousHash, DataHash`) | **160B five-slot binary** `[chain_id][height][prev][data_hash][timestamp]` (32B per slot) |
| `BlockDataHash` | `sha256(concat(Data))` | **sparse Merkle** (depth 16, leaf = `sha256(envelope)`, empty leaf = 32 zero bytes) |

`BlockHeaderHash` / `VerifyBlockHash` are **untouched** — they call these two functions, so the whole Fabric
hash chain follows automatically.

### Field-name mapping (Fabric ↔ Python)

Slot order `chain_id` (chain number, `[0:32]`) / `number` (→ Python `model.header_elems`'s `height`, block
height, `[32:64]`) / `previous_hash` (→`prev`, previous header hash, `[64:96]`) / `data_hash` (→`txroot`,
transaction Merkle root, `[96:128]`) / `timestamp` (→`ts`, unix seconds, `[128:160]`); slot width 32B, fields
never straddle slots, `height`/`ts` are u64 little-endian at the slot head. The two sides agree on **slot
order, slot width and byte order; only three field names differ** — those are Fabric upstream's names
(details in [`SPEC.md`](SPEC.md) §2):

**Decision: no renaming.** Replacing `number`/`previous_hash`/`data_hash` means forking all of Fabric
(`GetNumber()` is everywhere in orderer/peer) — high cost, zero benefit: hashes depend on bytes, not on
identifiers. What must really agree is the **slot order**.

> Hard constraint: `chain_id ≤ 8 bytes` (the circuit only compares word0 of slot 0). Real Fabric channel
> names are often `mychannel` (9B) — to attach such a chain the name must be ≤8B, otherwise
> `BlockHeaderBytes` panics outright.

File map:

| Path | Purpose |
|---|---|
| `chaincode/_upstream/protoutil/blockutils.go` | patched Fabric `protoutil` (`BlockHeaderBytes` / `merkleRoot` / `BlockDataHash`) |
| `chaincode/_upstream/protoutil/blockutils_test.go` | unit tests |
| `chaincode/_upstream/common/common.proto` + `common.pb.go` | `BlockHeader` field extension (chain_id / timestamp) |
| `chaincode/_upstream/fabric-poc.patch` | authoritative diff (including the `replace … => <verify-dir>/protos-patched` form) |
| `chaincode/blockutils_A.go.txt` | reference location for option A (a `.txt`, not compiled) |

> The patched `fabric-protos-go` differs from upstream v0.2.0 only in `common/common.pb.go`; it is shipped with the verification suite, not in this repo.

**Same source as the x node**: `src/blockfmt` (88B fixed header, storage) + `src/headerhash` (160B five-slot
hash, commitment) + `src/chainlogic/sparsetree.go` (sparse Merkle) — the hashes computed on both sides must be
byte-identical, otherwise cross-language parity steps 6/9 expose it immediately.

> The storage format (88B) and the commitment format (160B) are **deliberately decoupled**: however
> `blockfmt` arranges fields, the on-chain header hash is unaffected.

## What to change on the Go side when the convention changes

The authority for the byte layout is [`SPEC.md`](SPEC.md) (§2 production convention, §7 layers to touch).
Should the convention ever change, these four Go places must change **together** — leaving one with the old
byte order produces "the block is on chain but the hash does not match":

| Location | Role |
|---|---|
| `src/headerhash` | 160B five slots → header hash (**commitment side**) |
| `src/blockfmt` | 88B compact header ↔ 160B expansion (**storage side**; layout never affects the commitment) |
| `src/fabricadapter` + `src/gen` | chaincode-side header / data-hash assembly |
| `src/cmd/fabemit` | the 40B metadata exported to Fabric (`chain slot ‖ ts`) |

## Boundaries

- **fabric replaces the x node only**. y stays Python; **both TEE and ZK verification are now native Go**:
  TEE = `src/teec` (previous section); ZK = `chainlogic/zkverify.go` + `cmd/zkvcheck`, with block production
  and verification calling the hash-selected `zkp/bin/zk_binius.<hash>` directly (`ZKBinary()` prefers `POC_ZK_BIN` exported by `run.sh`, else `<exe>/../../zkp/bin/…`);
  Python is out of the loop. Fallback switches: `POC_TEE_SIGN=<script>` (TEE), `POC_ZK_VERIFY=<script>` (ZK).
- **Storage format is incompatible with Python** (`data/x1/FORMAT=go-keydb` vs `python-json`), so switching
  engines requires `bash run.sh reset`; run.sh's FORMAT gate blocks mixing them.
- The two implementations expose **identical interfaces**, so `x1=fabric` and `x2=python` can run side by side
  and exchange cross-chain packets; `chaincode/` lives outside the `src/` Go module and **does not take part
  in x-node compilation**.
- Real Fabric sources and patched protos are not here — they are inputs to the optional verification suite;
  without them the corresponding steps are skipped.
