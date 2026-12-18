# Deployment, self-check and testing

> Covers four things: configuration fields (who reads them / defaults / valid ranges) → the deployment-time self-check `check.py` → test entry points and preconditions → monitoring and ops commands. Config files live in the demo root (pointed at by `run.sh` and `DEMO_CONFIG`), test entry points live in `chain/test/`; every `python3 test/xxx.py` in the examples runs from `chain/`.

## §1 Configuration file overview

**All paths in the configuration are relative (relative to the demo root)**, so the whole demo tree can be renamed or moved freely.

| File | Copies | Read by |
|---|---|---|
| `config.<node>.json` | one per node (x1/x2/x3/y) | that node's process (`DEMO_CONFIG` names it) |
| `config.t<member>.json` | one per TEE signer (t1/t2/t3/t4) | the corresponding enclave (`tee/start.sh` injects `DEMO_CONFIG`) |
| `config.tee.json` | 1 | the chain process (`chain/config.py`) and the enclaves under `tee/` |
| `config.zkp.json` | 1 | `chain/zkcore/zkp.py` (the proving unit) |

That is 8 node-side files (x1/x2/x3/y/t1..t4) plus 2 shared ones. **Public-key consistency across those 8 files is verified centrally by `check.py`** (`bash run.sh check`; `run.sh start` runs it first automatically, see §5): `y.pubkey`, the TEE member public-key registry, the threshold and the endpoints ports must line up across files; `genesis_bal_commit` must equal the value computed from "current salt + current hash variant" (so changing `POC_HASH` invalidates it). Check numbering is in §5.3.

**Ports (globally unique, verified by C3)**: one per `node.port`; TEE member enclaves use `node.tee_port` = **9401-9404** (t1→9401 … t4→9404, matching `config.tee.json:endpoints` one to one); y's page/interface is on `:8400` (when it listens on loopback only, use `ssh -L 8400:127.0.0.1:8400`); the monitor page is `:8500`.

## §2 Node parameters (moved to [`CONFIG.md`](CONFIG.md))

The per-field meaning of every configuration item, its default, and "what happens if you change it" all live in [`CONFIG.md`](CONFIG.md), **keeping this file's §2.x numbering**.
From this section on, this file covers **ops actions** only.

> Two things to read before changing configuration: ① changing `node.salt` / the circuit convention / tree depths ⇒ account addresses and roots all change and a `reset` is mandatory (§4.2);
> ② `zk_profile` / `zk_depths` / `src_chains` decide the circuit shape, and changing them invalidates every old proof ([`CONFIG.md`](CONFIG.md) §2.7).

## §3 `config.tee.json`, `config.t<member>.json` and `config.zkp.json`

### §3.1 `config.tee.json`

| Field | Meaning |
|---|---|
| `backend` | `http` = deployment tier (the chain process holds no private key and asks the endpoints for member signatures); `sim` = development tier (no gramine) |
| `endpoints` | URL of each of the 4 enclaves (9401-9404) |
| `members` / `threshold` | member list and t/n |
| `sim_keyfile` | **sim tier** key file (generated on first start, reused afterwards); both tiers use **no seed at all** |
| `sim_pubkeys` | sim-tier member public-key table (the public anchor). Compared with `sim_key.json` at startup and refused on mismatch (written back by `init_anchors.py`) |

Both tiers share one config file; switch with `DEMO_TEE_BACKEND=sim|http`, no file edit needed.

### §3.2 `config.t<member>.json` (TEE signer)

| Field | Meaning |
|---|---|
| `node.id` | member name (`t1`..`t4`), corresponding to `threshold.members` |
| `node.tee_port` | listening port of this member's enclave (9401-9404) |
| `params.threshold` | multisig quorum and member list (same convention as `config.tee.json`) |
| `y.*` | public parameters: member public-key registry (4 entries) + y's authorization public key |

★ **Private keys are not in the configuration**: they are generated inside the enclave at keygen time and sealed, and the host only ever gets ciphertext (`tee/data/tee_sealed/<member>.bin`). The configuration holds public values only.

### §3.3 `config.zkp.json`

| Field | Meaning |
|---|---|
| `bin` | the proving unit's executable (`zk_binius`); `exe` is also accepted as an equivalent key |

## §4 Environment variable overrides and startup self-check

### §4.1 Environment variables

| Variable | Effect |
|---|---|
| `DEMO_CONFIG` | path to this node's configuration file (**required**) |
| `DEMO_PROFILE` | optional parameter profile: reads `profiles.<name>` from the config and deep-merges it. **The shipped config has no `profiles` section, so leave it empty in general** |
| `ZK_EXE` | overrides the `zk_binius` executable path (relative paths resolve against the demo root) |
| `ZK_PP_DIR` / `--pp-dir` | on-disk cache directory for `PublicParams` (`run.sh` passes `zkp/params`). The key includes circuit_id + a digest of the circuit contents, so changing the circuit invalidates it automatically. The gain is a few seconds — once pp is on disk a restart loads it directly instead of rebuilding; the file is ≈35 MB (`pp_*.bin`, filename contains circuit_id, old ids can simply be deleted) |
| `ZK_PARAMS_DIR` | overrides the vk public-parameter directory |
| `DEMO_AUTH_TOKEN` | overrides `params.auth_token` (the `/authorize` shared secret) |
| `Y_VERIFY_TEE_ALL` | `1` = at load time verify **every** y block-header signature **and** the multisig of **every** x entry. By default only the ECDSA signature of the y chain tip is verified (3.4 ms), with the rest anchored by the `prev` chain and the `root_y` binding |
| `DEMO_SKIP_TEE_LOADCHECK` | `1` = skip re-verification of x entries' multisigs at load time (only for mixed-tier debugging; affects audit mode only) |
| `DEMO_PROOF_MODE` | overrides `proof_mode`: `zk` / `tee` (`run.sh start <tier>` uses it); without a tier it takes `both`, which is for the demo only |
| `DEMO_TEE_BACKEND` | overrides `tee_backend` (http; `sim` is test-only and needs `POC_ALLOW_SIM=1`) |
| `DEMO_ZKP_BACKEND` | overrides `zkp_backend` (`python-noproof` is test-only and needs `POC_ALLOW_NOPROOF=1`) |
| `DEMO_CHAIN` | chain id on the command line, used purely as a cross-check (to stop an x1 config from starting x2) |

### §4.2 Salt and identity

Changing `node.salt` (or the circuit convention, or tree depths) ⇒ **account addresses/roots all change**, and `data/` must be cleared and re-run. The salt **is** `node.salt` in each node's configuration (32B hex, independent per node; clearing `data/` does not lose identity); `bal_salt` is derived from it by domain separation and never written to disk.

**Read convention (single source, no fallback)**: `keyfile.load_or_create()` takes `node.salt` only from `config.<n>.json` (accepting both `cfg.salt` and `cfg.node.salt` shapes), and **reads and writes no file at all**; a missing or illegal-length salt raises `ValueError` outright and suggests running `chain/init_anchors.py` to generate and write it back into the config. So there is no "file > config > generate" precedence chain and no salt invented out of thin air — changing the salt = changing the identity (`y.addr`, every account address, `genesis_bal_commit`, the BLS master key and the TEE measurement all change with it), and the on-site symptom is usually just "some block fails verification". Regression: `chain/test/test_keyfile_salt_guard.py` (missing salt errors and names `node.salt`, no file is written into the directory when it errors, a configured salt is used directly, derivation from the same salt is deterministic, illegal length errors).

### §4.3 Startup self-check (refuse on mismatch)

| Check | Anchor (configuration) | Location |
|---|---|---|
| y's `node_salt` | `y.pubkey` (y plus x1/x2/x3, four config files) | `config.load()` |
| x's `node_salt` + `bal_salt` | `genesis_bal_commit` (one value per x) | `Chain.__init__` |
| sim keys | `config.tee.json: sim_pubkeys` | `config.load()` sim branch |
| http keys | `y.tee_bls_pubkeys` | `config.load()` http branch (missing/illegal ⇒ error) |
| `tee_sealed` present | file exists | `run.sh start` pre-check |

After `data/` has been cleared, `run.sh start` runs `chain/init_anchors.py` automatically: it **generates a salt for nodes missing `node.salt` and writes it back into the configuration**, writes `y.pubkey` / `genesis_bal_commit` / `sim_pubkeys` back as well, and then starts the processes.

## §5 Deployment-level self-check `check.py`

> Goal: settle in one shot **at deployment time** whether "this deployment's public keys and public anchors are self-consistent, whether the eight config files describe one and the same operating tier, and whether the circuit binary and the off-chain hash variant / circuit-shape digest come from the same source". `check.py` **is not part of the chain logic**: it takes part in no consensus path, only reads configuration and key material from disk, and reports an error on any inconsistency (**reports only, never fixes**).

### §5.1 Why it is needed (the chain's own self-check is not enough)

The chain's startup self-check (`load()` in `chain/config.py`, `Chain.__init__` in `chain/chain.py`) is **per node**: each process sees only its own config file. So these **deployment-level** inconsistencies look self-consistent to every node in isolation:

| Inconsistency | Per-node view | Actual consequence |
|---|---|---|
| x1's `y.pubkey` says A, x2's says B | each of the two is legal | the chain starts; x1 verifies with A and x2 with B ⇒ authorization verification behaves inconsistently |
| the TEE member public-key registry is transcribed wrongly among the 8 files | every file "has a registry" | block production cannot verify a quorum ⇒ the chain stalls |
| `config.tee.json:endpoints` ports and `config.t*.json:node.tee_port` are misaligned; or two files use the same listening port | each is legal | the chain looks for t1 on 9401 while t1 actually listens on 9402 ⇒ the quorum is never reached; a port clash ⇒ the later node cannot bind and the cluster is missing a member |
| keygen rotated the keys but only the config was updated, not the seal (or vice versa) | the config is self-consistent | the registry and the actual key-holding members are misaligned ⇒ signatures fail |
| x2's `proof_mode` / `tee_backend` differs from the other nodes | each can start | incompatible block shapes (one has a proof, one does not) ⇒ only discovered at submission |
| the `zk_binius` binary was swapped (or compiled with another hash variant) | nothing off-chain changed | it blows up at the first proof, with the block already on disk |

**Changing the hash variant** (`POC_HASH`) is even more insidious: `genesis_bal_commit` = H(0, bal_salt derived from the salt), and H is a configurable application-layer hash ⇒ after switching the variant the value computed from the same salt changes, so the value written into the config under the old variant is immediately stale, yet **every config file still looks "legal" on its own**. `check.py` checks these **cross-file / cross-node** relationships in one pass and points out **exactly where** the mismatch is.

### §5.2 Usage

Entry points: `python3 check.py` (full run, printing item by item; the item count changes as checks are added or removed, trust the summary at the end) / `python3 check.py --quiet` (print only on errors) / `bash run.sh check` (equivalent entry point).

Exit code: `0` = everything passed; `1` = some inconsistency. The closing summary **reports separately** "N consistent / M skipped": skipped (that tier has no such material) is not the same as passed. A missing salt **errors outright** — otherwise the "anchors go stale after a hash-variant change" defence would silently disappear (already fixed). `run.sh start` **runs it automatically first** (after the anchor pre-check — only then, with the salt just generated/aligned, can the derived values really be verified); if it does not pass, startup is **refused** (`exit 8`) with repair guidance.

### §5.3 Check items

**A. Public-key configuration consistency**

| ID | What is checked | Consequence of inconsistency |
|---|---|---|
| **A1** | `y.pubkey` is byte-identical across the 8 files (x1/x2/x3/y/t1..t4) | x1 and x2 verify y authorizations with different keys |
| **A2** | the `y.tee_bls_pubkeys` registry is identical across the 8 files | block production cannot verify a quorum |
| **A3** | registry member set == `config.tee.json:members` (nothing more, nothing less) | a retired member is still registered / a registered member has no config |
| **A4** | member public keys are legal 48B G1 compressed points and **mutually distinct** | registering the same key as two members ⇒ the quorum threshold stops meaning anything |
| **A5** | the threshold is legal (`t ≥ 2f+1` and `2t > n`), and every node's `params.threshold` matches `config.tee.json` | the threshold is lowered (`t=2` lets two disjoint groups each sign a block) |
| **A6** | the endpoints key set == members, and the ports match each member's `node.tee_port` | the member cannot be found ⇒ the quorum is never reached |
| **A7** | `config.tee.json:sim_pubkeys` == the public keys in `tee/data/sim_key.json`; and that file's `t` / `members` == `config.tee.json:threshold/members` | sim-tier keys rotated without syncing; a t/members mismatch ⇒ sim startup rewrites the keys and the public anchor goes stale |
| **A8** | `tee/data/tee_sealed/<m>.pub` == that member's public key in the registry | keygen rotated the keys but the registry was not synced |
| **A9** | `y.pubkey` == the public key derived from y's `node_salt` | salt and public key are not one set ⇒ x cannot verify y's authorizations |
| **A10** | `tee/data/tee_sealed/<m>.bin`, unsealed under the **current measurement**, yields the registered public key | the salt / `y.pubkey` / member set changed without re-running keygen ⇒ the blob unseals to garbage under the new measurement (sealing here is simulated, so the host can recompute it; under a real TEE only the enclave can check this) |

**B. Salt → hash derived-value consistency**

| ID | What is checked | Consequence of inconsistency |
|---|---|---|
| **B0** | print the current application-layer hash variant (`POC_HASH`) | —— (helps localisation) |
| **B1** | every node's `node_salt` exists and is 32-byte hex — the authoritative single source is **`config.<n>.json:node.salt`** (clearing `data/` does not lose identity) | missing salt ⇒ anchors cannot be checked; leaked salt ⇒ every account private key of that chain can be derived |
| **B2** | each x chain's `genesis_bal_commit` == H(0, `derive_bal_salt(node_salt)`), **with H of the current variant** | **changing the hash variant / changing the salt ⇒ the value goes stale** |
| **B3** | the `genesis_bal_commit` mapping in `config.y.json` matches each x's own config item by item | y and x disagree on the anchor of the balance commitment |

★ **B2 is the item that "self-checks even after a hash change"**: `genesis_bal_commit = fq_to_hex(hash_elems([0, bal_salt]))`, where `bal_salt = derive_bal_salt(node_salt)` (domain-separated derivation, never written to disk) and `hash_elems` is the H in `chain/zkcore/hashing.py` that **is configurable via `POC_HASH`**.

Five binaries, one hash each (compiled in, no runtime branch in the circuit): `zk_binius.blake3` (default) / `.sha256` / `.sha3` (256-bit), `.sha3-384` (384-bit) and `.sha3-512` (512-bit); `config.zkp.json.hash` selects which one is deployed. Changing the variant ⇒ the derived value changes ⇒ the stale config value ⇒ **B2 reports an error**, and `chain/init_anchors.py` must be re-run to recompute. Note that deriving `bal_salt` itself uses a **fixed SHA-256** unrelated to `POC_HASH`; the variant only affects the final H step.

**C. Operating tier / ports / circuit backend consistency**

| ID | What is checked | Consequence of inconsistency |
|---|---|---|
| **C1** | the 8 files agree on `params.proof_mode / tee_enabled / tee_backend / auth_expiry_height / xout_grind_max`; the 4 chain nodes agree on `params.zkp_backend` (enclave members produce no SNARK and do not take part) | incompatible block shapes, discovered only when assembling a quorum; y's default window diverges from x's upper bound |
| **C2** | `config.tee.json:threshold.n` == number of `members` | the threshold does not match the number of registered members |
| **C3** | `node.port` / `node.tee_port` are globally distinct across the 8 files | a port conflict ⇒ the later node cannot bind |
| **C4** | with binius64 enabled, the hash-selected `zkp/bin/zk_binius.<hash>` exists and is executable, and the `hash_variant` it reports from `zk_binius hash` == the off-chain `HASH_TAG` | off-chain computes BLAKE3 while the circuit is SHA-256 (or the binary lacks the variant) ⇒ it blows up at the first proof |
| **C5** | print the off-chain circuit shape (`Z_LEN` / the five depths / number of source chains / tag bits) | —— (helps a human cross-check a tier change) |
| **C6** | with binius64 enabled, the `version_tag / z_len / z_names / params / hash_variant / shape_digest` reported by `zk_binius hash --digest` match the off-chain values item by item | the Rust binary and the `chain/` source are not the same circuit ⇒ it blows up at the first proof |
| **C7** | `auth_expiry_height` (2..2^32) and `xout_grind_max` (1..4096) are written explicitly and legally in all 8 files; and leftover deprecated keys `auth_expiry_window` / `auth_expiry_max_window` are checked for | a window <2 ⇒ the default authorization y just signed is judged "too short" immediately; >2^32 ⇒ silently clamped by `min()` and the setting is moot; mixing old and new keys ⇒ y's default diverges from x's upper bound |
| **C8** | if a node also sets `params.tee_sim_keyfile`, it must equal `config.tee.json:sim_keyfile` | nodes load different sim keys ⇒ multisigs fail to verify against each other |
| **C10** | `zkp/pin.py verify`: the `sha256` of `zkp/bin/zk_binius.<hash>` matches `zkp/bin/zk_binius.<hash>.pin`, and the **content digest** of `zkp/src/*.rs` + `Cargo.toml` still equals the one recorded in the pin (CRLF-normalized) | sources edited without rebuilding (or the binary swapped without re-pinning) ⇒ **the audited source ≠ the deployed code**; C4/C6 cannot catch this drift |
| **C11** | each node's `node.data_root` is distinct and not nested inside another (`storage.root` is the shared root and is not compared) | two nodes on one directory ⇒ ledgers overwrite each other (no directory lock on the Python side); parent/child nesting ⇒ `reset` deletes the other side's data too |

**`shape_digest` formula (byte-identical on both sides, compile-time constants only)**

```text
sha256(VERSION_TAG ‖ "|shape|" ‖ Z_LEN ‖ "|" ‖ STATE_NAMES.join(",") ‖ "|" ‖ params_fingerprint() ‖ "|" ‖ HASH_TAG)
```

Rust side `main.rs::shape_json()`, emitted via `zk_binius hash --digest`; off-chain `chain/zkcore/zk_binius.py::shape_digest()`. C6 first compares field by field (which points straight at the element that differs), then compares the digest (catching any unlisted constant drift). It **does not include** `circuit_id` / `n_steps` / constraint counts ⇒ it is independent of step count and proofs and can be compared before the chain starts; the proof-time `circuit_digest` / `vk_digest` (the latter including the `and=` scale) keep acting as the backstop. ★ C1 compares `zkp_backend` only for **nodes that take part in proving**: `t1..t4` are enclave members, and a placeholder `zkp_backend` there does not affect correctness, so they are excluded from this item.

### §5.4 Read-only, never auto-fix

`check.py` **reports only**: when it finds "a configured value does not match the current salt/hash", it may mean "this should be recomputed" or "the config was tampered with", and auto-fixing would conflate the two. The repair action is carried out by a human per the hint:

| Error | Repair |
|---|---|
| A1 / A9 / B1 / B2 / B3 | `cd chain && python3 init_anchors.py` (recompute with the current salt and current hash variant, rewriting `y.pubkey` and the balance anchor; B1 means the config lacks `node.salt`) |
| A2 / A8 / A10 | `python3 tee/keygen.py` (re-run keygen and write the registry back; **`data/` must be cleared afterwards**) |
| A3 / A5 / A6 | edit `config.tee.json` (member set / threshold / endpoints) to line up with each `config.*.json` |
| A7 | `python3 tee/keygen.py --sim` (re-align the sim public anchor); on a t/members mismatch delete `tee/data/sim_key.json` and re-run (clearing `data/`) |
| C1 | align `params.proof_mode/tee_enabled/tee_backend/auth_expiry_height/xout_grind_max` across the 8 `config.*.json` (and `zkp_backend` across the 4 chains) |
| C2 | change `config.tee.json`'s `threshold.n` or `members` so the counts match |
| C3 | change the conflicting `node.port` / `node.tee_port` and make sure they fall in 1..65535 |
| C4 | rebuild/place `zkp/bin/zk_binius.<hash>` (and its `.pin`), and it must be the same variant as the off-chain `POC_HASH` |
| C6 | rebuild `zk_binius` from the current `chain/` source (`cargo build --release`), or revert the source to match the binary |
| C7 | write `auth_expiry_height` (default 86400) and `xout_grind_max` (default 64) into all 8 files within their ranges; delete every deprecated key |
| C8 | delete the node's `params.tee_sim_keyfile`, or unify it with `config.tee.json:sim_keyfile` |
| C11 | give every node its own `node.data_root` (default `data/<node>`), not the same directory and not nested |
| C10 | `bash zkp/build.sh` (rebuild from the current source; it ends with an automatic `pin.py write`); a **deliberately** swapped binary (rebuilt on another machine) is also this item |

### §5.5 Relation to the in-chain self-check

| | Location | Scope | Timing |
|---|---|---|---|
| in-chain self-check | `chain/config.py` / `chain/chain.py` | **single node**: its own config file + its own salt | at process start, fail-closed |
| project-level self-check | `check.py` | **the whole deployment**: the 8 configs compared against each other + salt/hash derived values + tier/ports/circuit backend | before starting the chain (`run.sh start` does it automatically) or manually |

### §5.6 Implementation notes

- **Chain runtime state is not imported**: it imports only `chain/zkcore/hashing.py` (H), `chain/zkcore/step_xaddr.py` (circuit constants and depths, read-only), `chain/keyfile.py` (salt derivation), `chain/secp256k1.py` (public keys), `chain/bls_multisig.py` (G1 point checks) and `chain/model.py` (`fq_to_hex`) — none of them **touches `config.load()`** (which would create files), and no write operation is produced. C4 / C6 additionally call `zk_binius hash` via `subprocess`; C10 calls `zkp/pin.py verify` via `subprocess` (pure file digests, no circuit built) (with no arguments it returns the hash variant, with `--digest` the shape digest; pure constant output, no circuit construction).
- **Differences must show up in the output**: when A1/A2 fail, list **which files carry which value** (one wrong file out of eight is the most common case and must be pinpointed at a glance).
- **`is_pk48` takes a hex string** (it does its own `fromhex` internally); passing `bytes` is treated as non-hex and is always `False`.

### §5.7 Not yet covered (backstopped by runtime fail-closed)

① **Environment variables silently downgrading the production tier** — `check.py` only reads `config.*.json` and cannot see `DEMO_ZKP_BACKEND` / `POC_ALLOW_*`; `run.sh start` hard-blocks leftover `POC_ALLOW_NOPROOF` / `POC_ALLOW_SIM` at the earliest point (`exit 9`), and test tiers that run `chain/*.py` directly without `start` are unaffected. ② **Circuit logic changed but compile-time constants unchanged** — C6 covers constants only; **"source edited without rebuilding" is caught by C10** (content digests of `zkp/src` + `Cargo.toml`, independent of mtime), and **"rebuilt but constraints weakened" is refused at proving time by `vk_digest`** (which includes the `and=` scale); the three complement each other. ③ **`data/.proof_mode` versus the startup tier** — hard-blocked by `run.sh`'s `_check_mode_mark` at `start` (`exit 7`); `check.py` run on its own does not check it. ④ **Constraint counts / the concrete `circuit_id` value** — bound at proving time by `circuit_digest` / `vk_digest` and not part of the deployment-time self-check.

## §6 Testing: scenario ↔ entry point

One **single** entry point per scenario. Before running, read the "Preconditions" column: an `offline` one needs no stack and finishes in seconds.

### §6.1 Tiers (`DEMO_PROOF_MODE`) and testing

Under the three tiers `both` / `zk` / `tee`, **offline items run regardless** (independent of the tier); **stack-level items** differ:

| Entry point | Applicable tier | When not applicable |
|---|---|---|
| `auth_onchain_test.py` | all three | — |
| `third_party_verify.py` / `tee_restart_recovery_test.py` | the former only zk / both; the latter only tee / both | `third_party_verify` is skipped entirely in the tee tier (that tier produces no SNARK, so there is no proof package to verify); `tee_restart_recovery_test` does not apply in the zk tier (there is no TEE) |

The decision is made automatically by **`chain/test/_mode.py`**: it reads `<demo>/data/.proof_mode` (written by `run.sh start`; deleted by `reset` and rewritten by the next `start`; if unreadable it falls back to `DEMO_PROOF_MODE`, then to `both`). Assertions that do not apply print `[SKIP]` with the reason and are **not counted in PASS/FAIL**. When writing a new test:

```python
from _mode import features, skip
FEAT = features()                      # {"mode": ..., "zk": bool, "tee": bool}
if FEAT["zk"]: ok(...) else: skip("…(this tier produces no proof)")
```

⚠ **Stack-level tests must not run back to back on the same chain**: `auth_onchain_test` asserts the existence of a UTXO with `amount == 1000`, and if the chain already holds balances from other chain-writing tests it raises `IndexError`. **Each chain-writing test needs its own `bash run.sh reset` + `start`**; running read-only items on one chain (`verify_y` / `third_party_verify`) is safe.

### §6.2 Local regression baseline

The full baseline measured on a single machine (4 vCPU / 8 GB, AVX2), all reproducible:

| Item | Command | Result |
|---|---|---|
| deployment self-check | `python3 check.py` | **all 41 pass** |
| full offline set (no stack needed) | `cd chain && bash test/run_all.sh` | **41/41**, ~100 s |
| binary pin verification | `python3 zkp/pin.py verify` | passes (`sha256` + `src_digest`) |
| whole-stack cross-check (Go x1 + Python x2/x3, `both` tier) | `verify/verify_all.sh all` | **15/15**, ≈5 min |
| cross-chain end to end | `verify/cross_chain.py` | all pass (run once in the `tee` tier and once in `both`) |

> ★ The whole-stack cross-check **must be preceded by `bash run.sh reset`**: the scripts pollute each other's balances (if you see failures without a reset, suspect this first). Switching engines (`x1=fabric` ↔ `python`) likewise requires a reset, see §8.

> ★ A whole-stack test case must include "wait for the authorization to reach y" (the same convention as `e2e_ui_flow.wait_auth`), otherwise a direct `authorize → submit` necessarily gets 503 `AUTH_NOT_ON_Y`.

### §6.3 Circuit / proving backend

| Entry point | Scenario | Preconditions |
|---|---|---|
| `e2e_binius.py --tamper` | real proofs for a 3-step block (in-chain / CCO / CCI); tampering with z0 or with the proof bytes must both be rejected | offline |
| `chip_test.py 3` | the same block via **chip (M4)** mode (one sub-circuit per step) | offline |
| `chip_neg.py` | **sharding** negatives: reorder / drop a chip / change a chip's z0 / change the block's zn / change the top-level and chip-level `vk_digest`, `circuit_digest` | offline (calls `chip_1024.py`) |
| `chip_1024.py N [chips] [chunk]` | a 1024-step "empty transaction" synthetic block (measure memory/prove/proof); also reused by `chip_neg` | offline |
| `prod_path_test.py` | production-path smoke: `zkp.prove` / `zkp.verify` (chip by default) | offline |
| `zk_binding_test.py` | circuit-binding negatives on real proofs: `circuit_digest` / `vk_digest` missing and tampered (chip path included) + the net amount taken from the circuit's zn | offline |
| `test_mustzero.py` | **unused slots must be 0** (`mz.us_*` / `mz.uc_*`): baseline passes + 3 tamper cases rejected | offline |
| `test_cum_tree.py` | cumulative-root continuity (xout/xin/utxo/balance/next_idx) + rebase attack; `FULL=1` adds real proofs | offline |

### §6.4 Cross-chain (CCI)

| Entry point | Scenario | Preconditions |
|---|---|---|
| `test_ref_rebuild.py` | **precondition check for deleting `imp_`**: r/s carry digests, a consumed import can be rebuilt from r/s, tampering with the amount is rejected, balance is consistent across a restart replay, `z0` enters the state digest, a missing `state_binding` is refused, block-level `xin_key` deduplication | offline (noproof) |
| `test_cci_claim_selfheal.py` | **CCI landing self-healing + import deduplication conventions** (14 cases): after import an automatic claim enters the pool, `health.cci_unclaimed` counts it; if the pool already holds a claim ⇒ pending is not duplicated; **a full push package resubmitted only answers `duplicate` and touches no ledger, no catch-up**; **a same-txid package with a tampered merkle path ⇒ fails verification (SPV first, dedup after, so no verification-free existence probe is offered)**; after simulating a restart that loses the pool, `sweep_pending_claims` restores a 1in/1out **equal-amount signature-free** claim; repeated sweeps are idempotent; after block production the import form drops to zero and the payee receives a native equal-amount UTXO of this chain; the `throttle_s` and "ledger rebuilding" short-circuits. **The sender stops after a successful push; catch-up is borne only by the receiving chain's background** | offline (in-process) |

### §6.5 Authorization / tickets / transfers

| Entry point | Scenario | Preconditions |
|---|---|---|
| `transfer_test.py` | transfer authorization (online whole-transaction / offline ticket) + **in-block closure** of one UTXO per account + `/transfer` `/accounts` `/consolidate` | offline (spawns its own x_node process) |
| `test_cco_split.py` | **reserve split for a cross-chain output** (31 cases): with `mode=pair` the split outputs `[600 reserve, 400 balance]`, both outputs return to the same person and are **unsigned**; the cco input is pinned to `(split.txid, 0)`; both enter the pool as a pair and at block production **split precedes cco, same block**, leaving 1 coin at block end; a full export uses `mode=single`; over-limit ⇒ `INSUFFICIENT`; submitting a self-split alone ⇒ `BARE_SINGLE`; an incomplete pack is **dropped as a group**, never left half-done; custodial signing (priv injected) enters the pool directly | offline (in-process) |
| `test_block_priority.py` | **in-block atomicity + priority** (19 cases): execution order `paired transactions > CCI landing > ordinary` (split first within a pair); **the CCI landing entry point pre-generates `self 2→1` immediately** (`/submit` returns `paired_consolidate`), both transactions registered as one pair, same block with landing first, 1 coin at block end; **first landing** (no old UTXO) pairs no consolidation and produces no noise transaction; when the payee address is occupied by a pair, that transaction is **pushed to the next block**; a CCO `1→2` is same-block with split first | offline (in-process) |
| `stress_invariant.py` | **randomised stress** (`python3 test/stress_invariant.py [rounds] [seed]`): randomly interleaves transfers / partial CCO export / full export / CCI landing, asserting at every block end — ① every address holds ≤1 UTXO of this chain; ② `this chain's balance + exported == initial mint + CCI imports`; ③ txids unique within the block; ④ both transactions of a pair are present with the first one first; ⑤ no half pair left in the pool. 5 seeds × 100 rounds all green (about 578 assertions) | offline (in-process) |
| `test_submit_backoff.py` | **submission backoff** (14 cases): cap `SUBMIT_BACKOFF_MAX=10s` (the old value was 60s, cumulative 122s, leaving the downstream chain waiting two minutes); during backoff a network-type failure pings y every second, and **the backoff ends early the moment y recovers** with the counter reset; an explicit refusal from y (4xx / `ok:false`) does **not** wake it early (avoiding a wasted re-proof every round); a truly unreachable y sleeps out the window; `submit_to_y` classification: network exception/5xx ⇒ net=True, 4xx/`ok:false` ⇒ net=False | offline (in-process) |
| `test_witness_replay_chain.py` | **both paths of the proving witness helper tables agree** (22 cases): in-block `split 600/400 → cco spends out[0]`, the block-production witness can look up 600 and every input has an amount; a cross-chain output (dst≠this chain) **does not enter** the table; `utxo_tree_in` (z0) is still the **pre-block** tree; **after a restart replay rebuilds the witness** the same item is still lookupable with no missing entry (before the fix it was `None` ⇒ the circuit read 0 ⇒ `.cco.amt[0] 0 != 600` + `gs.key` + `conservation.sum` failing 3 times in a row ⇒ fail-stop); after the rebuild the ledger/balances/coin count/UTXO keys agree; `_fill_wit_lookups` is idempotent; single is unaffected | offline (in-process) |
| `test_wit_amount_failfast.py` | **a missing entry in the witness amount table errors in the chain layer (without waiting for the circuit)** (33 cases): `missing_amount_keys` looks up per input (local + cross-chain CCI forms, deduplicated, `None` does not count as missing); `_build_block` **given an incomplete table ⇒ `WitnessLookupMissing`** (message carries src/txid/index, millisecond scale, never enters the circuit), while `amount_lookup=None` self-consistent mode is still allowed; **deleting one item from a real block's table ⇒ `prove` raises the missing entry in 0.00s** (before the change it took the whole proof to fail); **a missing entry at block production ⇒ `ChainError(WIT_LOOKUP)`**, with block count/balances/UTXOs/`_gen_witness`/`data/` all rolled back and mempool transactions not lost; **a missing entry before proving ⇒ returns False + counts one deterministic failure**, with 0 calls to the proving backend | offline (in-process) |
| `run_all.sh` | **the unified entry point** (`bash test/run_all.sh`): runs the offline cases in one go (currently 41, about 100s); `--full` adds real proofs; `--e2e` adds the whole stack and is **exclusive** — before each whole-stack case it automatically does `reset`+`start` (the cases all require an empty chain), which wipes the current `data/`, and the tier is read from `data/.proof_mode` and passed to `start` explicitly. **Every log line carries a `[HH:MM:SS.mmm]` timestamp, and `reset` archives the old `logs/*.log` into `logs/archive/` (keeping the last 10)** — without archiving, repeated runs land in one file and "stuck at h1" is easily misread as the current run's on-site state | — |
| `test_snapshot_coverage.py` | **state-snapshot meta-test** (10 cases): parses `__init__`'s 27 mutable containers and asserts that every "ledger state" is covered by `_snapshot_state` (each exemption must state its reason and must not rot); no orphan keys in the snapshot; `_gen_witness` really is popped on failure branches; after tampering with the ledger `_restore_state` restores it completely | offline (in-process) |
| `test_guard_branches.py` | **defensive branch regressions** (8 cases): `SPLIT_SIGNED` (a self-split carrying a signature ⇒ refused, defence in depth: `validate_tx` refuses it too), `BLOCK_TOO_LARGE` (triggered by temporarily lowering the cap), `UTXO_SLOT_EXHAUSTED` (pushing `next_idx` past `2^DEPTH`), and no false positives in the normal case | offline (in-process) |
| `e2e_ui_flow.py` | **full page functional test (offline tickets / online-offline balances included)** (72 cases, needs `run.sh start`): runs with **the same request bodies** as `x_index.html` — `GET /` contains the new panel ids, ③ "POST /transfer/batch", ④ only mint/burn left; verifies `/state.utxos[]` is `addr/amount/dst/slot` (no `pubkey`/`token`) and balances come from `/accounts`; ① `/transfer` custodial 1in/2out; ② `/cco` custodial enters the pool directly, self-custody uses a two-stage bare tx JSON submission; ③ **one batch request** (`mode=batch` / `count=2`, one mempool) + **atomic failure rolling the whole batch back** (0 in the pool); transferring again to a payee that already has a balance ⇒ `2in/2out` merged automatically; ④ mint / burn with the same body; ≤1 coin per address at block end; **additional coverage** ④ issuance to a custom recipient, ② full export `mode=single`, ③ single address / three recipients / over-limit batch rejection, ① 65B public-key recipient, read-only display of `/state` `/utxos` `/blocks` `/accounts`, the `/sync` and `/register` buttons at the top; **8) ⑤ offline tickets**: `/offline/accounts`, `/quote` obtaining σ_B, `/quote/verify` refusing by design when nothing is pinned, `/transfer {offline:true}` signing a ticket into the pool and emitting `decls`, crediting at block production, `decls` replay ⇒ `DECL_REPLAY`, `/offline/issue` issuing a key and `/offline/reclaim` sweeping back, and an online/offline balance view that can be told apart | whole stack (x1); **actually run in the zk tier** |
| `test_ui_batch_binding.py` | **page ③ binding + front-end interaction + offline tickets + balance-classification regression** (38 cases, purely static): parses `x_index.html` and asserts that ③'s labels/buttons/hints all mean `/transfer/batch` atomic batch semantics; `doChain()` really uses `api('/transfer/batch')`, passes `to:rows` in one call, **has no for loop** and no per-transaction `/transfer`; the failure/success hints contain "entire batch not submitted · atomic rollback" and `r.count`; the page has no leftover `/transfer/chain` / "one by one" / `multi-transfer`; ① is still a single transaction; DOM ids match the event functions, with zero external scripts | offline (static) |
| `test_transfer_batch.py` | **atomic batch offline** (43 cases): a batch of 3 succeeds with **no pair registration / no group_need**; making the 2nd illegal ⇒ the whole batch rolls back (mempool 0, UTXO keys unchanged, pending unpolluted); an over-limit total ⇒ rejected at pre-check; a repeated payee ⇒ the temporarily two in-block coins converge to one 150 at block end; **may span blocks** (the first transaction in one block, the last two in the next); with an idle UTXO available it **does not** pick the one occupied by the pool (an explicit `ref` to the occupied one still reports the conflict truthfully); **a consolidation occupying a slot does not block the batch** (`consolidate:` is a housekeeping action and `_submit` makes way) | offline (in-process) |
| `e2e_transfer_batch.py` | **atomic batch whole stack** (19 cases, needs `run.sh start`): atomic failure ⇒ 0 in the pool and the ledger unchanged; 3 transactions in one request ⇒ the same mempool, block produced and y's recorded height advances (real proof) → four-party balances and 1 coin per address, total conserved; an over-limit total ⇒ the whole batch rejected and the pool empty | whole stack (x1/y); **19/0 in each of the zk / tee / both tiers** |
| `e2e_multi_transfer.py` | **multiple recipients with real proofs** (19 cases, needs `run.sh start`): 3 consecutive `/transfer` calls (deliberately not waiting for block production) → assert the 3 share one mempool, 3 in one block, y's recorded height advances (SNARK passes) → transfer once more to bob who already has a balance ⇒ `2in/2out` merged automatically → four-party balances and 1 coin per address, total conserved | whole stack (x1/y); **19/0 in each of the three tiers** |
| `e2e_cci_pair.py` | **real CCI end to end (automatic landing)** (15 cases, needs `run.sh start`): x1 mints → `/cco` exports 400 to x2 → y records it + 2-level SPV → x2 `/import` **lands automatically** (no `/submit` needed) → assert two transactions in the block (claim first, consolidation after), no cross-chain-form UTXO left in the ledger, alice holding 1 coin of 900 at block end. Waiting uses the **landing result** (balances + ledger form) and a **relative baseline** (`height > baseline`) rather than a hard-coded block number — an empty pool never produces a block, so an absolute-height assertion would wait until timeout | whole stack (x1/x2/y); **15/0 in each of the three tiers** |
| `test_shape_rules.py` | **closed loop of shape/binding/declaration-alignment/limit negatives** (35 cases, each asserting `ChainError.code`): shape gate — `SHAPE_INPUT_ORDER` / `SHAPE_BARE_ONLY` / `SHAPE_INPUTS`+`SHAPE_OUTPUTS` (rejected at the layout layer already, `K_USPEND/K_UCREATE=2`) / `SELF_DECLARE`; address binding — **`in[1].addr != out[0].addr` ⇒ `BARE_NOT_RECIPIENT`**, `out[1].addr != in[0].addr` ⇒ `CHANGE_NOT_SENDER`; credit slot and bare input — `MUST_CREDIT_RECIPIENT` / `CHANGE_ZERO` / `BAD_AMOUNT` / `BARE_SINGLE` / `BARE_MIXED_OWNER` / `IDENTITY_REFRESH`; declaration alignment (real offline ticket, BLS dual signature) — `DECL_TO_MISMATCH` / `DECL_OUTPUT_MISMATCH` / `DECL_AMOUNT` / `REMARK_MISMATCH` / `MULTI_DECLARE` / `MIXED_PERMIT` / `DECL_CROSS` / `PERMIT_MISSING`; limits and double spend — `DECL_QUOTE_MISSING` / `DECL_AMOUNT_CAP` / `DECL_KEY_BALANCE` / `DECL_KEY_QUOTA` / `MEMPOOL_CONFLICT` / `UTXO_SPENT`; the positive case 2in/2out is accepted with its slots checked | offline (in-process, `_submit`) |
| `test_block_closure.py` | **the hard end-of-block invariant "one UTXO per address"** (27 cases): two/three coins in a block ⇒ `self 2→1` added **within the same block** (k coins take k−1 transactions) with amounts checked at block end; no noise transaction when there is no multiplicity; appended transactions enter `txroot` (self-consistent with `blk.txs`); the chain-wide total is conserved; when a mempool transaction references a UTXO awaiting consolidation ⇒ that transaction is dropped to make way and closure still holds; ≤1 coin verified block by block across consecutive blocks | offline (in-process, `_pack_block`) |
| `test_trust_anchor.py` | **trust-root pinning**: the pin file pins once only / `--force` rotation leaves a record / shape and 0600; not pinned ⇒ 409 with no fallback; **B supplying its own `bls_pub` (self-made master) ⇒ 403 `TRUST_ANCHOR_MISMATCH`**; `b_id` subject ≠ payee (impersonation / prefix confusion / double date) ⇒ `owner:false`; key expiry, ticket expiry (bts+N), over-limit and tampering diagnosed item by item; `offline_trust_pub` in the config not matching reality ⇒ refuse to start | offline |
| `test_offline_only.py` | **offline pool** (config-override path): override-table validation (main self-reference / handle prefix / key_id subject ⇒ refuse to start); one-way valve; two-stage expiry (`time` stops signing, `time+N` falls back); per-period keys; lineage succession | offline |
| `test_offline_addr_rule.py` | **the address is the rule**: `offline_accounts = {}` throughout; address parsing (illegal shape refused), pk/userId first-character encoding, `time` (UTC expiry date), address as key, two-stage expiry, **no expiry in the ticket / no A ts (only b_ts)**, ticket expiry = `bts + N`, anchored N changed ⇒ refuse to start, lineage derived from expiry instants, key issuance `key_id = address` | offline |
| `test_offline_http.py` | **HTTP smoke**: `/identity`'s `trust_anchor` + `offline_accounts`; `/offline/accounts`; `/quote` → `/quote/verify` 409 when unpinned → `trust_pin.py` pins locally → 200 `pub_source=pin` → injecting a fake `bls_pub` 403; `/offline/issue` success / second issuance 409; `/offline/reclaim` | offline (spawns its own x_node process) |
| `test_offline_cfg_bypass.py` / `test_offline_override.py` | the former (**rule-source comparison**): ① deleting an override entry still refuses (the expiry date is read from the address); ② the prefix check blocks "assigning the balance to somebody else"; ③ two nodes with different configs reach the **same** verdict (no fork); ④ emptying the override table still refuses. The latter (**the two axes of the override table**): stopping issuance may only tighten, fallback may only extend (the lower bound is locked to the address's own `time+N`); override field validation / bad config refuses startup / legacy sync | offline |
| `test_offline_renew.py` | **renewal = address change**: 1in/1out, user BLS online application, same userId / same N / strictly later period advancing in whole periods, no going back, historical block replay, lineage succession (old tickets redeem at the next-period address), HTTP two-stage. ★ **Target legality is refused already in stage 1 (build)**; the time window (sweep) is judged only in **ledger execution** by block time (not at submission, for replay determinism) | offline |
| `test_auth_replay.py` / `test_auth_spv_storage.py` | the former: one authorization can be referenced by only one transaction (sole criterion `auth_hash`) — y has not recorded it ⇒ `AUTH_NOT_ON_Y` **at submission** (fail-closed, not pooled, only positive results cached); a second one already in the pool `DUP_AUTH`; already in a block `AUTH_REPLAY`; missing nonce `AUTH_NONCE_MISSING`. The latter: the authorization SPV lives only in the block-level `auths`, and never enters the transaction or the on-disk file | offline |
| `auth_onchain_test.py` | the full authorization-on-chain path (issue → seal → fetch SPV → mint block → y accepts → burn back to zero); **16 items** | **needs an empty chain + `run.sh reset && run.sh start zk`** (four nodes y/x1/x2/x3; the `zk` tier suffices, no TEE enclave needed) |

> **The segmented structure of `validate_tx`** (once a 694-line single function, now split by function): `_v_tx_basics` (chain + input dedup) → `_v_input_utxo` (availability / offline one-way valve) → `_v_input_auth` (dispatch) → `_v_decl_input` / `_v_decl_signature` / `_v_decl_anti_replay` (declarations and offline tickets) → `_v_declared_or_bare` → `_v_fixed_template` / `_v_bare_only` (A→B template, consolidation and self-split) → `_v_cross_legs` (cross-chain uniqueness / pass-through ban) → `_check_shape_and_conservation`. `validate_tx` itself is down to 28 lines of orchestration. **The call order is the rejection priority** (locked by `ChainError.code` assertions), so when changing a rule, locate the segment first and never reorder.

> **Error-code coverage boundary** (`grep` convention: `chain.py`/`x_node.py` hold 100 `code=` in total, 58 of which are named in tests). The unnamed ones fall into three classes, none of which is a "missing test" but rather **untestable or reached through another entry point**: · **unreachable at the construction layer**: `SHAPE_INPUTS` / `SHAPE_OUTPUTS` — the layout layer `txid_elems` (`K_USPEND/K_UCREATE=2`) rejects them first with `ValueError: shape out of bounds`, so those two spots in `validate_tx` are defensive branches (`test_shape_rules.py` asserts the preceding guard); · **interface / whole stack**: `BAD_JSON`/`BAD_QUERY`/`BAD_REQUEST`/`BAD_TXID`/`MISSING_TXID`/`ACCOUNT_NOT_FOUND`/`SELF_TRANSFER`/`NO_KEY`/`DECL_REQUIRED`/`DECL_TYPE_MISMATCH` (HTTP parameters and the custodial-signing entry point), `AUTH_*`/`DECLARE_AMOUNT`/`TEE_REJECT`/`CCI_SPV`/`CCO_CONSUMED`/`SHAPE_1IN`/`SHAPE_1OUT` (need y / the cross-chain whole stack, asserted behaviourally by `e2e_binius.py --tamper`, `auth_onchain_test.py`); · **extreme / ops states**: `MEMPOOL_FULL`/`BLOCK_FULL`/`BLOCK_TOO_LARGE`/`CHAIN_HALTED`/`BALANCE_NEG`/`UNIQ_COLLISION`/`UTXO_SLOT_EXHAUSTED`/`DUPLICATE_TX`/`BLS_UNAVAILABLE` (needing 2^54 slots, a full block, or blspy uninstalled).

### §6.6 Chain-layer invariants / others

| Entry point | Scenario | Preconditions |
|---|---|---|
| `test_mode_isolation.py` | structural isolation of y's two acceptance paths (zk / tee) | offline |
| `test_keyfile_salt_guard.py` | **salt = identity**: the salt comes only from the config's `node.salt` (both the `node.salt` / `salt` shapes accepted), and `load_or_create` **reads and writes no file**; a missing salt raises `ValueError` naming `node.salt`, an illegal length errors (no silent truncation); deriving `bal_salt` from the same salt is deterministic | offline |
| `test_tee_independence.py` / `test_tee_hardening.py` | the former: the TEE does not read the ZK public inputs (`pub_ins`); the latter: the quorum gate (`t=2/n=4` refuses to start) / advisory does not fail-stop / atomicity of refusing to sign on a missing y prefix | offline |
| `test_tee_y_prefix.py` | **an authorization-only block** (no CCI) must still submit a consecutive y segment: without it ⇒ point 9 refuses to sign; with it ⇒ passes; referencing an old header already in the prefix is not a false kill | `POC_ALLOW_SIM=1 DEMO_TEE_BACKEND=sim` |
| `tee_restart_recovery_test.py` | sign a block → stop → start → sign again, verifying WAL recovery of the member cursor | **needs run.sh** (brings its own stop/reset) |
| `zk_singlelock_test.py` | single-instance gate (including automatic release after kill -9) | offline |
| `verify_y.py` / `third_party_verify.py` | the former: y's on-disk data is self-consistent (b/s pairing, headers, inclusion roots); the latter: a third party independently verifies read-only block headers + proof packages | the former needs `data/y`; the latter needs a block (`data/x1/header/h0.json`) |
| `check.py` (demo root, not `chain/test/`) | **project-level self-check** (not part of the chain logic): public-key configuration + salt/hash derived values + operating tier/ports/circuit shape consistency; `run.sh start` runs it automatically first and refuses to start if it fails (`exit 8`) | offline (see §5) |

### §6.7 Libraries (not tests; reused by the above)

| File | Purpose |
|---|---|
| `e2e_xaddr.py` | `build_block()`: builds a 3-step block (z0 / per-step witness / per-step tree); called by `e2e_binius` / `chip_test` / `chip_1024` / `test_mustzero`. **It has no `__main__`**: the command-line entry point is uniformly `e2e_binius.py` |
| `_scaffold_cci_real.py` / `_scaffold_tee_verify.py` | the former: a module-level isolated environment (x1/x2 + in-process y) with `mint` / `find_utxo` / `mine` helpers, reused by `test_auth_spv_storage.py`; the latter: a TEE sim isolated environment, reused by `test_tee_y_prefix.py`. Their old `main()` has been trimmed; they are **not tests** (the leading underscore keeps the batch regression from picking them up) |

### §6.8 Conventions for running tests

* For speed: `ZK_DEPTHS=8,8,8,8,8` (the auth partition has only 2^5 slots, so ticket/declaration cases will **collide in slots**; those must use the demo tier);
* Tier: `DEMO_PROOF_MODE=both|zk|tee` (default zk); stack-level items pick their assertions automatically per §6.1; TEE ones: `POC_ALLOW_SIM=1 DEMO_TEE_BACKEND=sim`; placeholder backend: `DEMO_ZKP_BACKEND=python-noproof` (no zk binary needed);
* Every case brings its own temporary data directory and cleans it up at start (`tempfile.mkdtemp` / `shutil.rmtree`), so they do not interfere; **exception**: `zk_singlelock_test.py` runs `demo_crosschain.py`, which writes this demo's `data/`, and the script already forces `ZK_DEPTHS` out of the child process (otherwise `data` would be written with a small tier and a later load with the demo tier would report "inclusion root does not match block-header root_y"). To get clean again afterwards: `bash run.sh reset`;
* The only-tier form must pass `ZK_DEPTHS=62,64,16,12,32`: `TREE_Y` is clamped to 32 on the Python side, so writing `40` on the command line is rejected as "parameter mismatch" with the Rust side (see [`CONFIG.md`](CONFIG.md) §2.7).

## §7 Monitoring page and stalled-chain detection

Read-only monitoring: chain processes (y/x1/x2/x3) and TEE members (t1-t4, enclave tier). **The proving backend is a direct `zk_binius` CLI invocation with no resident process/port to monitor**; whether the binary is in place is covered by the startup self-check and `bash run.sh status`. It shows **online / port / PID / CPU / RSS / uptime / key metrics** (block height, submitted height, UTXOs, mempool…). Start/stop: `bash monitor/start.sh` (background, default `:8500`) / `bash monitor/stop.sh`; open `http://<demo host IP>:8500/` in a browser (listens on 0.0.0.0 by default).

### §7.1 Stalled-chain detection

A chain process's `GET /healthz` carries a `stuck` field: `null` = normal; non-null means **proving at that height failed permanently** (`{"height":h,"error":"…","tries":n}`), at which point the submit thread has stopped re-proving and the chain is halted. Handling: judge it an **implementation-level bug** (same height, same error, unrelated to backend availability) ⇒ the node has already fail-stopped (stops producing blocks / stops re-proving / refuses new transactions) and the `data/` scene is preserved. The only way out is **fixing the code and redeploying** — the chain does not roll back. Note: a failed or timed-out `zk_binius` subprocess call is an infrastructure fault and is only retried, never triggering `stuck`. The monitor page should flag `stuck != null` in red with a persistent banner.

Common causes (the `error` text carries the exception type, so it can be localised from there):

| Symptom | Code path | Handling |
|---|---|---|
| the cross-chain witness does not hold | `CCI_SPV` — the local import record and the chain data fail the L1/L2/L3 recomputation | deterministic; only fixing the data/code helps. Note `CCI_MISSING` is the opposite: the import may arrive later, so it is **retryable** |
| TEE recomputation refuses / refuses to sign | `TEE_REJECT` — host self-check or the enclave judges the block illegal | check `verify_block`'s refusal reason; a member being "behind" is not this class (recoverable, never enters `stuck`) |
| the circuit is necessarily unsatisfiable | `BALANCE_NEG` / `UNIQ_COLLISION` | should have been caught at packing; reaching here means an implementation-level bug |
| deterministic proving-backend error | `zk_binius` CLI returns a non-timeout error | compare against `CIRCUIT.md` §5 / §8.3; timeouts/subprocess failures do **not** land here |

### §7.2 Cross-chain backlog (cci_pending) and the header badge

`GET /healthz`'s `cci_pending` = the number of cross-chain inputs in the mempool **still waiting for y** (no anchor, so they are not packed). Being >0 for a long time with `y_reachable=false` ⇒ cross-chain payments are blocked by y (in-chain transactions keep producing blocks); `y_reachable=true` but `cci_pending` not dropping ⇒ look in the log for the reason behind `this block carries no N CCI for now` (source header not yet included / record inconsistent with the source block).

### §7.3 Notes

Implemented in `monitor/server.py` (Python standard library only) with no extra dependencies; the page polls `GET /api/status` every 2s. Process discovery: `ss -ltnp` reverse-looks up PIDs by the ports in each config; resources are read from `/proc/<pid>`. Read-only, does not control processes; listens on `0.0.0.0:8500` by default (internal network). To watch from the local machine only: `python3 monitor/server.py --host 127.0.0.1 --port 8500`, then forward over an SSH tunnel. The header badge shows the **actual running tier**: `enclave` (backend=http, 4 independent gramine enclaves) or `sim` (the share lives inside the chain process). In the sim tier there are no independent enclave processes (9401-9404), so "TEE member" showing offline is normal; the enclave tier should show 4/4 online, and all-offline raises a warning.

## §8 Ops quick reference

| Action | Command | Key points |
|---|---|---|
| full self-check | `bash run.sh check` / `python3 check.py [--quiet]` | reports only; `0` pass / `1` inconsistent (§5.2) |
| start | `bash run.sh start [zk\|tee\|fabric\|python]` | anchor pre-check first → `check.py` (fails ⇒ `exit 8`) → `tee_sealed` pre-check; the tier goes through `DEMO_PROOF_MODE`, omitted = `both` (demo only); `fabric`/`python` engine switches **require `reset`** |
| stop / status | `bash run.sh stop` / `bash run.sh status` | `status` is also how you confirm the `zk_binius` binary is in place |
| reset | `bash run.sh reset` | clears `data/`, archives `logs/`; **mandatory after a tier/engine/salt change** ([`CONFIG.md`](CONFIG.md) §2.7) |
| rebuild anchors only | `cd chain && python3 init_anchors.py` | rewrites `y.pubkey` / `genesis_bal_commit` / `sim_pubkeys` (A1/A9/B1-B3) |
| re-run keygen | `python3 tee/keygen.py` (add `--sim` in the sim tier to re-align `sim_pubkeys`, A7) | rewrites the member registry and `tee_sealed`; **`data/` must be cleared afterwards** (A2/A8) |
| pin the trust root | `cd chain && python3 trust_pin.py` | pins `P_pub` locally (0600); `/quote/verify` trusts only it |
| monitoring page | `bash monitor/start.sh` / `stop.sh` | default `:8500`; read-only, does not control processes (§7) |
| measure circuit size | `./zkp/bin/zk_binius.<hash> stats-chip --steps 1` | check `n_and_chip` / `chip_wiring_bits` before changing tier or chain count ([`CONFIG.md`](CONFIG.md) §2.7) |

**Common exit codes**: `7` = `data/.proof_mode` does not match the startup tier (`_check_mode_mark`); `8` = `check.py` failed; `9` = leftover `POC_ALLOW_NOPROOF` / `POC_ALLOW_SIM` detected.

> ⚠ **Do not put the demo under `/tmp`** (same for `/var/tmp`): the manifest mounts `/tmp` as **tmpfs** (for Python temporary files), so `/tmp/<demo>/…` gets shadowed by itself — the symptom is the enclave repeatedly reporting `can't open file '/tmp/<demo>/tee/enclave_tee.py'`, which looks like a missing file. `/opt`, `/srv` or a home directory all work fine.
>
> Every other path is **relative to the demo root** (`data_root` / `storage.root` are relative; scripts locate themselves via `__file__`), so a whole-tree `cp -a` elsewhere runs as-is: `check.py` passes all 41 items and `run.sh start` brings up all four nodes, with the manifest re-rendered at the current location on every start. The only external dependency is a Rust **rebuild**: `zkp/Cargo.toml` uses `../../binius64`, requiring binius64 to sit beside the demo; with only the prebuilt binary, it is not needed (see appendix A.2).

### §8.1 Implementation-level pitfall list (each of these once cost half a day or more)

| Pitfall | Conclusion |
|---|---|
| secp256k1 signatures "never verify" | Python's `sign/verify` **hashes with sha256 again** internally |
| `dcrd` signature serialisation | `Serialize()` returns **DER**; take `sig.R()/sig.S()` as 32B big-endian each and concatenate to 64B |
| `mark` passed as null | mark is the signature pre-image: with an authorization reference ⇒ that y block header's hash; without ⇒ `v`(2/3) |
| empty `y_chain_new` segment | the enclave maintains a y-header prefix tree, and a block containing authorizations must carry it (4096 chunks) |
| LevelDB concurrency | one directory allows only one opener ⇒ a single in-process handle |
| the name `set0()` | it means "set to 0"; the authorization SPV's `height_ge_0` must be set to 1, otherwise `hash_y` stays 0 |
| `bal_salt` | derived from `node.salt` by domain separation; not a random number and must not be truncated to uint64 |
| sparse tree `l >> level` | level=64 is UB (Python's `L>>64` legally yields 0) ⇒ `occ_shift()` |
| `in_amts` serialisation | Rust wants an array of hex strings; Go passing integers is rejected |
| `imp_` deleted after the CCI block lands | submitting to y still needs that material to assemble the TEE witness; without it the block can be produced but **never makes it to y** |
| `mark ≠ v` for a block containing CCI | it must be the hash of "the y block that CCI references" |
| cross-chain inputs skipping the amount check | equal to allowing coins to be minted from nothing; it must be required to really exist in the view |
| the number of `chains` affects k | `gensteps` derives the partition bit width from `len(chains)` (254 ⇒ k=8) |
| the witness trees must evolve across steps | step j uses the end-state tree of step j-1; `blockCreated` supplies the outputs of earlier transactions in the block |
| the conservation formula | `d = +xin − xout + auth_mint − auth_burn`; **local** UTXO spends/creations do not enter d |
| tier precedence | environment variable > `data/.proof_mode` > config > `both` |
| an amount of `1.5` | both sides once truncated it to 1; now both sides reject it strictly (`toU64Strict` / `_int_amount`) |

## Appendix A Installation and rebuild (formerly `TEE.md` §9.3 / §9.4)

### §A.1 Installing a real enclave on an SGX1 machine

Target machine: i5-9300H (SGX + `sgx_lc`/FLC, BIOS PRM 128M ⇒ EPC 94M), Ubuntu 24.04 noble, kernel 7.0.0 (built-in SGX driver, no out-of-tree `/dev/isgx` needed).

**apt sources** (if `packages.gramineproject.io` is slow or unreachable, use a proxy; `download.01.org` is directly reachable):

```bash
mkdir -p /etc/apt/keyrings
curl -fsSLo /etc/apt/keyrings/gramine-keyring-noble.gpg \
  https://packages.gramineproject.io/gramine-keyring-noble.gpg
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/gramine-keyring-noble.gpg] \
  https://packages.gramineproject.io/ noble main" > /etc/apt/sources.list.d/gramine.list
curl -fsSLo /etc/apt/keyrings/intel-sgx-deb.asc \
  https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key
echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/intel-sgx-deb.asc] \
  https://download.01.org/intel-sgx/sgx_repo/ubuntu noble main" > /etc/apt/sources.list.d/intel-sgx.list
apt update && apt install -y gramine libsgx-enclave-common libsgx-launch \
  libsgx-urts libsgx-uae-service
```

Confirm after installing: `gramine-sgx --version` (1.9), `systemctl is-active aesmd` (active), and both `/dev/sgx_enclave` + `/dev/sgx_provision` present.

**Real-enclave smoke test**: write a minimal manifest (Gramine 1.9 uses `libos.entrypoint` and `sgx.max_threads`, not the old `entrypoint`/`thread_num`), render with `gramine-manifest` → `gramine-sgx-gen-private-key` → `gramine-sgx-sign` (development key; a debug enclave needs no Intel licence) → `gramine-sgx <app>`. **EINIT succeeds** (the debug warning appears and loading starts; a subsequent `init_elf_objects: ENOENT` only means libc is not mounted and has nothing to do with SGX).

**Default configuration**: `bash run.sh start tee fabric` makes t1/t2/t3/t4 **all `gramine-direct`** (so a single command works even on a machine/VM without SGX); the page store lives inside the enclave and there is no `data/pages`. For real execution isolation: `DEMO_TEE_SGX=t1` puts t1 on `gramine-sgx` (128M), `DEMO_TEE_SGX=all` makes all four real SGX (SGX1 machines usually have 94M EPC, not recommended). When `/dev/sgx_enclave` is missing, `tee/start.sh` reports clearly and exits first (exit 6) instead of leaving a crippled quorum of only 3 votes. `enclave_size` does not enter the `measurement` (sha256 of the public config), so changing it does not affect already-sealed private keys.

### §A.2 Rebuilding `zk_binius` on a machine without AVX-512

Symptoms (easily misdiagnosed as SGX or circuit problems): ① in the `both` / `zk` tiers every block reports `proof failed: RustWitness: gensteps output parsing: unexpected end of JSON input ()` — the subprocess produced no stdout at all; ② `check.py`'s C6 `zk_binius hash --digest` fails, so **even the project self-check cannot pass** (`run.sh start` is refused); ③ `dmesg` shows `trap invalid opcode ... in zk_binius` (SIGILL, rc=132).

Cause: the old `zkp/build.sh` used `RUSTFLAGS=-C target-cpu=native`. A binary built on an AVX-512-capable machine contains `zmm` / `vpermi2d` instructions and dies with SIGILL when moved to a machine with only AVX2.

★ It now defaults to **`-C target-cpu=x86-64-v3` (AVX2)** so the artifact is portable across machines; squeeze performance only when you really are on an AVX-512 machine with `ZK_NATIVE=1 bash zkp/build.sh` (that artifact is **not** portable).

Rebuild steps (about 1 minute incrementally, about 3 minutes clean):

```bash
# 1) dependency source: zkp/Cargo.toml uses path = "../../binius64/..." ⇒ put the binius64 source outside the demo tree, beside the demo
#    (copy it from a machine that has the binius64 source; do not copy target: 8.6G → 8.4M)
tar xzf binius64-src.tar.gz -C /opt        # binius64 uses edition 2024 ⇒ needs Rust ≥ 1.85

# 2) Rust (official rustup installer; configure a mirror only if the default endpoint is unreachable)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable

# 3) key point: drop target-cpu to v3 (AVX2), do not use native
cd <demo>/zkp
RUSTFLAGS="-C target-cpu=x86-64-v3" cargo build --release
```

Measured after the rebuild: `hash --digest` gives `shape_digest=fe6f2c36…` matching the off-chain value (check.py C4/C6 all pass); `test/e2e_binius.py --tamper` passes end to end (prove 5.7s / verify 1.6s / proof 355KB, both tamper cases rejected); in the `both` tier a single block takes "3.5s to produce + 9.5~11.5s to reach y".

> Do not use `objdump | grep zmm` as the criterion: binius64 keeps `#[target_feature(avx512…)]`-specialised paths in the binary (chosen at runtime by CPU capability and never taken), so a non-zero `zmm` count is normal. The only two real criteria are: `zk_binius hash --digest` returns, and a real proof (prove/verify) completes.
