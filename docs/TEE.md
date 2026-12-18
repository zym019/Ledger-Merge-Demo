# TEE multisig

The TEE side of the "two proofs" (enabled by the `tee` tier; the demo runs both together when demonstrating): x takes a **quorum-of-n multisig** over the block header + mark, and y verifies it against the **member public-key registry**. The two backends (`http` / `sim`) share the same verification/signing code; the only differences are **where the private key comes from** and **whether there is isolation**.

## 1 Positioning and trust model

### 1.1 Deployment stance: one enclave serves exactly one x chain

An enclave runs **inside one x chain's isolated domain**, accepting only that chain's blocks and maintaining only that chain's ledger. Internally it is organised as `_ledger[chain_id]` / `_cursor[chain_id]` for "the same code is reusable for any chain" and "if several chains ever share a deployment they are isolated by construction"; in a normal deployment that dict has **one key**, so no chain whitelist is needed (and it never verifies another chain). Hence the per-chain state below (ledger/cursor/snapshot/WAL) really exists **once**; `chain_id` as the key serves only code reuse and co-location isolation, not simultaneous verification of several chains. The y-chain prefix `_ytree` is **one global copy** (there is only one y chain), independent of which x chain this enclave belongs to.

### 1.2 Trust model and state machine

**The trust root is y's node private key** (y self-signs its block headers when sealing, §5.6; y is also the only acceptor, see the start of §5); **each TEE has its own independent private key → the public key is registered with y → y can revoke a single TEE**, which is exactly the multisig semantics (§2); **the TEE is a stateful verifier**, advancing block by block (below), holding its own ledger and cursor (§6), not a stateless signing machine.

The TEE is a **state machine advancing block by block**:

```
genesis (h=0, prev=0) → verify block → update ledger → record cursor(hash) → sign
                          ↑______________________|
```

**The cursor = the (hash, height, ts) triple of the last verified block header** (the anchor of point 0b / point 0c); ts follows the same convention as the circuit's `ts.mono` and y ③b: a non-genesis block must satisfy `ts > previous ts` (strict); there is exactly one signing entry point, `/append` (stateful), and a host wanting a dry run uses the same code with its own ledger copy, **producing no signature**, avoiding any drift between "self-check passed" and "enclave refuses"; continuity: if `last_verified` is empty ⇒ it must be genesis (`prev == 0`), otherwise `header.prev` must equal the cursor hash, `height == cursor height+1`, and `ts > cursor ts`; the most recently signed block hash may be **re-signed idempotently** (after a y refusal, resubmitted at the same height, in which case point 0c is skipped); a consortium chain produces blocks by BFT, so headers never fork and the TEE does only mechanical checks, never fork choice.

## 2 Multisig vs threshold

**Why multisig rather than a threshold scheme**: this project's trust model is "each TEE has its own independent private key → the public key is registered with y → y can revoke a single TEE". That is precisely multisig semantics (n independent keys used together); a threshold scheme is "one group key split into n shares", where t shares suffice to interpolate the rest — contrary to "independent and individually revocable". Both have the same signature length (min-sig variant: one G1 compressed point = 48 B); the difference is in the **verification input**: a threshold scheme needs one group public key, multisig needs the list of "who signed". **Why no VSS is needed**: VSS solves "are the shares from the same polynomial"; multisig has no polynomial and no shares; each member's private key proves itself (the public key derived after unsealing must equal the one in the registry).

## 3 Deployment and startup (http / sim tiers, keygen, commands)

### 3.1 http tier vs sim tier

| | `http` (deployment tier, the only one usable for an external demo) | `sim` (testing only, not a TEE) |
|---|---|---|
| Startup | `bash run.sh start` | test only (see §3.2) |
| Enclave form | 4 independent processes (gramine-direct), :9401-9404 | n `SimEnclave` objects inside the chain process |
| Private-key source | **system-randomly generated** inside each enclave and sealed on the spot (`--genkey`) | the same generation logic running in the chain process, persisted to `sim_keyfile` |
| Does the chain process hold key material | **no** (public values only: endpoints + member public-key registry) | yes (`tee/data/sim_key.json` holds every private key) |
| Isolation | process isolation (**no hardware root**, see §7.1) | none (same address space) |
| quorum / n | **3 / 4** (= 2f+1, f=1) | any `t ≤ n` (3/4 locally) |
| Startup check | unseal the private key → the derived public key must equal this member's entry in the registry, else exit; a missing registry entry errors at config load | failure if the private key does not match `config.tee.json: sim_pubkeys` (with an anchor present it is fail-closed) |
| What it can prove | **flow correctness**: keys are generated/used only inside the enclave, verification and signing come from the same source, the host lacks something the chain process holds (process isolation) | only "the flow and code match the deployment tier" |
| **What it cannot prove** | **it does not prove key secrecy**: sealing is a software simulation the host can unseal offline (§7.1) | likewise (and not even process isolation) |

### 3.2 sim tier (local functional verification only, not a TEE)

`sim` does exactly one thing: on a machine without gramine / without enclaves, make the chain "nine-item recomputation (+4 block-level hardening) → multisig → y acceptance" run end to end. It shares the same `chain/enclave_core.py::SgxEnclave` with the deployment tier, with an **identical code path**; but **not one** of the three properties a TEE should have holds:

| Property | `sim` tier | `http` tier (for comparison) |
|---|---|---|
| process isolation (keys not in the chain process's address space) | ✗ same address space as the chain process | ✅ 4 independent processes |
| private-key secrecy (nobody can see the private key plaintext) | ✗ every private key sits in `tee/data/sim_key.json` | ⚠ simulated sealing, the host can unseal (§7.1) |
| multisig quorum (fewer than quorum members cannot sign) | ✗ one process holds all n private keys ⇒ equivalent to a single signature | ✅ 4 enclaves each hold one |

⇒ **External demos, acceptance, and any conclusion of the form "the multisig was produced by several independent processes" must use the `http` tier** (3-of-4). `sim` is for local functional verification only; and the `http` tier's sealing is equally simulated, see §7.1 and [`THREAT-MODEL.md`](THREAT-MODEL.md) §5.

| File | Purpose |
|---|---|
| `chain/tee_sim/keygen.py` | generates n independent member private keys in-process → `keys` / `pubkeys`, persisted to `sim_key.json` (file-locked, reused if present) |
| `chain/tee_sim/enclave.py` | `SimEnclave` (inherits `enclave_core.SgxEnclave`) + `make()` + `probe_signature()` |
| `chain/tee_sim/__init__.py` | `MultisigTEE` (same interface as `tee_http.MultisigTEE`), `coordinator()` cache, `describe()` |

### 3.3 The switch: `params.tee_enabled` (no default, fail-closed)

`params.tee_enabled` in each node's configuration **must be written explicitly**; the code has no default at all:

| Value | Result |
|---|---|
| `true` | assemble the multisig from `config.tee.json`'s t/n/members/endpoints; blocks carry `tee.multisig` (48 B) + `signers`, and y verifies per block |
| `false` | `cfg["tee"] = None`, `tee_backend = "off"`: the chain produces blocks as usual but **blocks carry no `tee` field** and y verifies no signature — equivalent to `proof_mode=zk`, leaving only the ZK half |
| **omitted** | **startup errors outright** (`chain/config.py`), the process is not started |

The TEE is a trust root, hence fail-closed: omission must error at startup, and the state "the chain runs, y verifies nothing" must never look normal. The switch and the backend are two different things: `tee_enabled` decides **whether** to multisign; `tee_backend` only decides **where the private keys come from** (`http` = generated and sealed inside each of the 4 enclaves; `sim` = the same logic running inside the chain process and persisted).

### 3.4 Keys and registry

- Each member has one **independent** private key; the public key (96 B G2 compressed) goes into y's registry `y.tee_bls_pubkeys` (`{t1: <192 hex>, …, t4: …}`), which every node config and y share **the same copy** of (8 configs in total). Signing uses the **Aug scheme** (BLS12-381, blspy): `σ_i = sk_i · H(pk_i ‖ m)`, still 48 B after aggregation. Mixing the member public key into the message prevents **rogue-key** attacks: an attacker registering a "cancelling" public key to make the aggregate key whatever they want can forge unilaterally under naive multisig; under Aug every signature is re-checked with `(pk_i, m)`, so this key-selection attack fails.
- The verification input is a **name list**: `verify_registered(registry, signers, msg, sig, quorum)` — every signer must be registered, the list must have no duplicates, the count must be ≥ quorum, and then `aggregate_verify` re-checks each member. ★ **The quorum is validated at startup**: `t >= bft_params(n)[1] (2f+1)` and `2t > n`; n=4 ⇒ only t≥3 is accepted. Blocking only `3t <= n` would let n=4 accept t=2 (two disjoint 2-member groups could each sign a block). ★ **Fault tolerance (quorum < n)**: **≥ 3** valid signatures suffice to aggregate, and unreachable/refusing members are skipped; aggregation uses the signatures **actually obtained** (in member order) rather than always the first 3. `3-of-4` tolerates at most 1 signer offline or malicious; losing 2 means insufficient signatures and block production is refused. Byzantine fault tolerance lives in the verifier layer, not the chain layer. `signers` records **the members that actually signed** (usually 3): an offline member is absent, yet the quorum still holds.
- ★ **The quorum denominator is always the original verifier set (4)**: revocation or an offline member only reduces "available signers" and **never lowers the threshold**. Recomputing quorum=1 from the remaining 3 would drop f from 1 to 0 and collapse security; the correct behaviour when available < 3 is **fail-stop** (stop producing blocks), not degraded operation.
- `tee/keygen.py`: runs `enclave_tee.py --genkey` once per member (system randomness inside the enclave → sealed under the measurement → public key + ciphertext on stdout) → persists `tee/data/tee_sealed/<member>.{bin,pub}`, and writes the registry back into the 8 configs' `y.tee_bls_pubkeys`. **No DKG, no seed, no group public key**. ★ **The two tiers are independent**: http's 4 private keys are generated inside their own enclaves; sim is another set (persisted to `sim_keyfile`), and differing public keys are normal. Mixing them reports "private key does not match the registry" when building the enclave. (In the sim tier the private keys are right there in `sim_key.json` — read permission on that machine is the key.) **Revocation (not demonstrated in this demo)**: revoking means removing the member from the registry and deleting its sealed private key; since the quorum is always 3, the remaining 3 members must all sign to keep producing blocks, and dropping to 2 is fail-stop. Implementation-wise it is just deleting that entry from `y.tee_bls_pubkeys` and restarting (this demo is fixed at 3-of-4 and implements no online revocation flow).

- ★ **Identity chain: rotating the salt is not just "new addresses"**. `node.salt` → (`keyfile.derive_node_priv`) →
  `y.pubkey` → (into `enclave_config`) → `measurement` → (`seal_share`) → every member's ciphertext. So changing the
  salt, the `y.pubkey`, or the member set all mean **a different enclave**: the old blob unseals to garbage under the
  new measurement and the start-up `private-key self-check` (unsealed public key must equal the registry) exits on the
  spot. There is exactly one remedy: `python3 tee/keygen.py --force`, **then clear `data/`** (old block signatures no
  longer match the new key set). The self-check splits this chain into three guards: **A9** salt and `y.pubkey` must be
  one set; **A10** the blob must unseal, under the **current measurement**, to the key in the registry (the host can
  recompute this because sealing is simulated; with a real sealed file only the enclave can); the start-up self-check
  remains the last line of defence.
- ★ **Order on a clean clone**: `init_anchors.py` (generates and writes `node.salt` when missing) → `tee/keygen.py` →
  `run.sh start`. Getting the order wrong cannot produce a dead blob: `keygen` refuses when the salt is missing and
  prints the correct order.

### 3.5 Commands

```bash
# deployment / demo: http tier
python3 tee/keygen.py          # first run: one independent private key generated inside each of the 4 enclaves (reused afterwards; skipped when ciphertext exists)
python3 tee/keygen.py --force  # re-key (new keys; data/ must be cleared afterwards)
python3 tee/keygen.py --sim    # generate/align sim keys (sim_key.json ↔ config.tee.json:sim_pubkeys)
bash run.sh start              # tee=http + zkp=binius64 (4 gramine-direct by default)
DEMO_TEE_SGX=t1 bash run.sh start   # for real execution isolation: t1 on gramine-sgx (needs /dev/sgx_enclave)
# the http tier never generates keys automatically: run.sh exits with a hint when ciphertext is missing; the sim tier generates on first start

# testing only: sim tier (run.sh offers no sim / noproof entry point)
DEMO_TEE_BACKEND=sim python3 chain/init_anchors.py   # ← cold start must first align anchors for the sim tier
cd chain
POC_ALLOW_SIM=1 DEMO_TEE_BACKEND=sim DEMO_CONFIG=../config.y.json python3 y_node.py
# add POC_ALLOW_NOPROOF=1 DEMO_ZKP_BACKEND=python-noproof ⇒ no SNARK, finishes in seconds

cd <demo>                               # ← demo root (any directory name)
bash run.sh start [zk|tee]              # start (deployment tiers only; sim/noproof are test-only)
bash run.sh status                      # probe ports
bash run.sh stop  [zk|tee]              # stop

curl -s localhost:9401/health           # {runtime, share_source, pubkey, measurement…}
curl -s localhost:9401/selftest         # member signing self-test (returns a 48B signature)
```

- **A cold start must run `chain/init_anchors.py` once with `DEMO_TEE_BACKEND=sim`**: `config.tee.json:sim_pubkeys` is the sim tier's anchor; if it still holds the http tier's values (or `data/` was just cleared / `sim_key.json` deleted), the four chains exit with "the member public keys in `sim_key.json` do not match `config.tee.json:sim_pubkeys`" (`check.py` A7 catches it too). `DEMO_TEE_BACKEND=sim|http` overrides `config.tee.json`'s `backend`; the two tiers' keys are independent and seedless, so differing public keys are normal. Mixing them (data signed in the http tier but started in sim) reports "private key does not match the member public-key registry" and requires clearing `data/`. **Test isolation**: the three TEE-sim tests point `tee_sim_keyfile` at their own temporary directories, so `load_or_create` cannot rewrite the demo root's global `sim_key.json` on a `t/members` mismatch (which would pollute the A7 anchor).

### 3.6 Paths and sandbox

The manifest mounts `{{ demo_root }}` read-only into the enclave, with `demo_root` taken from the demo's own location; configuration paths are likewise relative to the demo root, so the whole tree can be renamed or moved. But the manifest also has `{ type = "tmpfs", path = "/tmp" }` — **a demo placed under `/tmp` is shadowed by that tmpfs** and the enclave reports `can't open file .../enclave_tee.py`; putting it in /opt, /root or another conventional directory works.

### 3.7 File responsibilities

| File | Responsibility |
|---|---|
| `chain/tee_verify.py` | the verification half (nine items + 4 block-level hardening checks + `to_plain` + `snapshot_state`; `cross_check_pub_ins` is test-only) |
| `chain/enclave_core.py` | enclave core logic (**pure Python, no Gramine dependency**): sealing/unsealing, `ecall_verify_and_sign`, measurement and identifier |
| `chain/bls_multisig.py` | multisig primitives: `keygen/sign/aggregate/verify_registered`, BFT parameters (2f+1) |
| `chain/tee_http.py` | http-tier coordinator: transport + aggregation + self-verification against the registry (zero private keys) |
| `chain/tee_sim/` | sim tier: `SimEnclave(SgxEnclave)` + in-process keygen + coordinator (see its README) |
| `tee/keygen.py` | orchestrates 4 `--genkey` runs → sealed to disk, registry written back to config |
| `tee/run.py` / `tee/tee_server.py` | host launcher: render the manifest, start the enclaves, proxy HTTP |
| `tee/enclave_tee.py` | the service process inside the enclave: `--genkey`, `/sign`, `/health`, `/selftest` |
| `tee/start.sh` / `stop.sh` | start/stop the 4 members (stop is scoped to this directory's paths, so it cannot kill another stack on the same machine) |

### 3.8 The enclave HTTP model (single-threaded, with deadlines)

The HTTP server inside each member process is **single-threaded** (`model.serve(..., threaded=False)`).
An enclave is a single state machine, so signing has to be serial and concurrency buys nothing; on the other
hand `ThreadingHTTPServer` starts **one enclave thread per connection**, and under SGX every thread costs a TCS
plus stack pages (`sgx.max_threads=8`). During a back-fill burst (one `/sign` per block) the threads hit the cap
and later requests spin in the queue: a 65 ms request degrades to 1.1 s / 7.9 s / 30 s+, which shows up as
"the member keeps timing out while its CPU is pinned".

The price of single-threaded is head-of-line blocking, so there are three bounds:

| Mechanism | Default | Purpose |
|---|---|---|
| `POC_TEE_HTTP_TIMEOUT` | 10 s | per-socket read/write bound (a connect-and-say-nothing client holds it at most this long) |
| `POC_TEE_HTTP_DEADLINE` | 30 s | **whole request** wall-clock bound; the body is read in 64 KB slices and the deadline is checked between them, else `408 REQUEST_TIMEOUT` |
| `chain/tee_http.member_timeout` | 30 s | x-side **per-member** call timeout; on timeout the member counts as unreachable and the quorum is decided by the rest (one member no longer stalls a block for 5 minutes) |

Requests taking ≥ 2 s log one `[web] slow request …` line, which is what you look at to find "who blocked the
member". The `(single-threaded)` marker in the start-up line is this model's fingerprint; x/y nodes stay
multi-threaded (they must answer `/state` while proving).

## 4 Block production and signing chain (path A produces blocks / path B signs + submits, decoupled)

Block production (`pack_block`, path A) and TEE signing + submission to y (`_submit_loop`, path B) are
**decoupled**: producing a block only builds + executes + persists it, **without producing a proof, signing or
submitting to y**; the proof and signature are generated at "the moment this block is to be submitted to y".

```
x_node.pack_block                         ← path A: autonomous, does not wait for y
 ├─ snapshot_state() + verify_block()    ← tee_verify.py (chain-side pre-check, a bad block is refused on the spot; here it only caches the proof witness)
 └─ build + execute + write data/ then header/ (on disk = flagged) ⇒ the block enters self.blocks in memory

CHAIN._submit_loop (background daemon)    ← path B: catches up on submitted_height → tip-lag_m
 └─ _prove_and_submit_one(h)
      ├─ zkp.prove(...)                   ← the ZK proof is produced only at submission time (including tree_y sampling)
      ├─ verify_block() nine-item recomputation (+4 block-level hardening checks)
      ├─ http: MultisigTEE(tee_http.py) ──POST /sign{block_data,mark}──▶ 4 enclaves
      │        └─ inside the enclave: ecall_verify_and_sign → sign mark_digest → 48B G1 member signature
      │        chain side: **aggregate as soon as ≥ quorum(3) are received** (a single member offline/refusing does not block)
      │              → add the signatures (Aug) → self-verify against the registry (aggregate_verify)
      └─ sim : tee_sim.coordinator() ──function call──▶ SimEnclave (same ecall code, same process)
              chain side: the same aggregation + self-verification
      └─ blk.tee = {multisig, signers, t, n} submitted to y with the block; y accepts ⇒ advance submitted_height, write state.json
```

When y is down or unregistered, path A keeps producing blocks to disk and path B retries next round — signing and
submission **never block block production**; `mark_digest = H(chain_id, height, prev, txroot, ts, mark)`
(`model.mark_digest`), with the field order matching the block header (chain/height/prev/txroot/ts), mark appended
last, and `mark` inside the signature ⇒ changing the mark after the fact is caught by verification.

★ **The signed surface is only these 6 elements and contains no state quantity**: y never touches x's
transactions, and putting balances/flow/UTXO roots into the signed surface would leak amounts to y. Balances and
double spends are guaranteed by the enclave's own ledger (§5.2 / §6), and balance continuity also happens inside
the enclave (`balance_in` = the `vstate.balance` it wrote back for the previous block).

★ **Cross-block continuity has an additional "state commitment chain"** (`state_commit`, formula and four
verification points in §6.7): it **does not enter the signed surface** but is returned to x alongside the
multisig → y stores `(height, sc)` per height and requires `sc_prev == the previous block's record`. Hence
"swap in another ledger / roll back with an old snapshot / skip feeding blocks" is refused at the next block,
while y only ever sees a 32B digest (and no amounts). The 4 members are also required to agree exactly on `sc`;
disagreement refuses aggregation outright — this is the only place where a "ledger fork" can be caught on the
spot.

## 5 The single entry point inside the enclave and the verification criteria

y is the **only acceptor**: after x produces a block it submits the ZK proof and the TEE multisig as two
independent answers, and y uses them to decide "can this block be accepted". The point is that y must verify
**all in-chain legality** — conservation, issuance authorization, double spend, ranges, shape, balance bounds —
otherwise in-chain minting from nothing would be invisible to y and verifying only the cross-chain part would be
meaningless. **The sole exception is spend authorization (who may spend)**, because x gates that exclusively when
pooling and the y side has no account model.

### 5.1 The only entry point inside the enclave (`enclave_core.SgxEnclave.ecall_verify_and_sign`)

1. rebuild the transactions from `block_data.txs` (filling `is_mint/is_burn` back in);
2. `tee_verify.verify_block()` **nine independent recomputations**: txroot / cross-chain key uniqueness / UTXO replay / conservation / balance / two-level SPV / tree_y three-stage commitment / mark / authorization signatures; **plus 4 block-level hardening checks**:
   - point 4b **cross-chain shape**: CCI/CCO strictly 1-in-1-out, no pass-through, no CCI mixed with in-chain inputs in one transaction;
   - point 5b **amounts are positive integers** (same convention as `chain.validate_tx`; 0/negative would break conservation semantics); ★ **the recipient's form is not checked**: the TEE does not verify spend authorization, so a pubkey is merely "bytes to commit" to it (form belongs to the chain / is interpreted when spending); checking the form would only create inconsistency with the circuit and block no attack;
   - point 5c **amounts and balance < 2^64** (the circuit's `assert_range64` bound, so the TEE never signs a block the circuit cannot prove);
   - point 9b **authorization leaf `auth_hash` replay protection (the only criterion)**: the enclave's own ledger `used_auths` (all history, append-only) plus in-block duplicates; a hit refuses to sign. The nonce is merely the salt the issuing side uses to avoid `AUTH_TAG` leaf-position collisions per the circuit's `KDEPTH`, and takes no part in deduplication.
3. **zero-knowledge proofs are not consumed**: `pub_ins` / `tree_y` are products of the zkp side and the TEE never reads them; `cross_check_pub_ins()` survives only in unit tests (guarded by `test_tee_independence.py`) and the signing path does not reference it;
4. `mark` is **recomputed by the enclave itself**, and a mismatch with what was passed in is refused;
5. only when everything passes is the private key unsealed and `mark_digest` signed.

**It is not a signing machine**: sending a forged txroot to `:9401/sign` yields
`{"ok": false, "error": "enclave[t1] refused to sign: point1 txroot recomputation … ≠ block header txroot …"}`.

### 5.2 What the TEE verifies (points 0b–9b, matching the circuit point by point)

| Check | TEE point | What it blocks | Chain-layer counterpart |
|---|---|---|---|
| header prev / height continuity | 0b | chain rollback / fork | `submit_block` ⑤c |
| txroot recomputation consistent | 1 | tampered transaction set | `_load_from_disk` |
| xout / xin accumulated key uniqueness | 2,3 | cross-chain import/export replay | `_xout_tree` / `_xin` |
| UTXO set replay (double spend) | 4 | spending the same coin twice | `gated_spend` |
| cross-chain shape (CCI/CCO strictly 1+1, no pass-through) | 4b | illegal shape | `validate_tx` ③/③b |
| **per-transaction conservation Σin == Σout** | 5 | minting from nothing (in-chain + cross-chain) | circuit L533-548 |
| **accumulated balance ≥ 0 and < 2^64** | 5 / 10 | conservation bound violation | `_assert_balance_ok` |
| positive amounts + range | 5b / 5c | negative / overflow bypassing conservation | `validate_tx` ③ |
| y header signature (two-level SPV) | 6b / 7 | forged cross-chain import | `verify_cci_witness` |
| v / mark derivation | 8 | inconsistent state marker | circuit |
| **issuance / redemption authorization ECDSA** | 9 | **in-chain minting requires y's authorization** | `submit_block` ④b |
| authorization leaf `auth_hash` replay protection | 9b | mint / burn replay | `used_auths` |

> Besides the two-level SPV, point 7 also enforces **`w.c == source chain identifier`** (same convention as the circuit's `spv.src==hdr.chain`; the chain layer's `_verify_cci_witness` checks it too) ⇒ a header from chain B cannot vouch for an import into chain A.

The key conclusion, **directly answering the concern "y does not know about in-chain minting"**: an in-chain
`mint` **must carry y's ECDSA authorization** (point 9 re-verifies independently: payload.chain == this chain,
signature valid, op consistent with the shape, block height < expiry_height), **and the authorized amount is
pinned by point 5's conservation equation** (`mint: authorized amount == Σout; burn: authorized amount == Σin −
Σout`). Without y's authorization, or with a mismatched amount, the block fail-stops at the TEE and never reaches
y. Conservation (point 5) also guarantees the accumulated balance never goes negative or overflows ⇒ any block
that "quietly adds balance" is refused. The authenticity of cross-chain imports is guaranteed by **two-level SPV
(point 7) + y header self-signature (point 6b)**, the same logic as in-chain conservation.

**The ZK path is fully symmetric**: the circuit's issuance/redemption constraints commit **`auth_acc` (the
authorization hash chain) + each step's `auth_hash`** (the authorized amount ≡ the committed amount, the chain
affiliation, the op marker), and **do not verify the ECDSA signature** — a known provability gap (secp256k1
verification inside a circuit is infeasible at this order of magnitude). The signature is verified independently
by **the verifier y at `submit_block ④b`** (ECDSA + expiry height + `SPENT_AUTHS` / `auth_hash` replay
protection), and y folds **its own signature-verified `auths` in order with `H(acc, auth_hash)`** and compares
with the proof's `auth_acc` ⇒ guaranteeing that "the authorizations x submitted" are exactly "the authorizations
the block actually used" (under-reporting/over-reporting/reordering all mismatch). **The pure ZK path holds just as
well, without depending on the TEE.**

**Amounts are pinned the same way**: the circuit's z[13]/z[14] `auth_mint_sum` / `auth_burn_sum` accumulate this
block's Σmint / Σburn into **public quantities committed by the SNARK**; at `submit_block ④b` y **sums its own
signature-verified `auths` per `op`** and compares (also checking both accumulators' initial values
`z0[13]/z0[14] == 0`) ⇒ the coin supply is no longer self-reported by x. The TEE path has plaintext, so point 9 can
derive the same two numbers transaction by transaction; the TEE path additionally re-verifies at point 9 (it has
the plaintext and can compare entry by entry), which merely fail-stops earlier and avoids "discovered only after
the block is already on disk at y". Both paths agree that "issuance requires y's authorization"; the only
difference is that the TEE verifies it one more time.

### 5.3 The one thing not verified: spend authorization (who may spend) — x's responsibility, not a hole

"Is this money spent with its owner's authorization" depends on x's account system (UTXO owner, user
public keys/handles, client-held keys). The y side has no account model, so **neither proof path verifies it**:

- TEE: a UTXO leaf = `P(txid, idx, amt)`, without a pubkey, so there is nothing to verify against; in custodial / handle mode the enclave has no `user_master` to derive public keys from either (handing it over = spreading account-derivation capability, a larger trust surface). Circuit: same convention, the UTXO leaf carries no pubkey.

Ownership / authorization is gated **exclusively** by x's `validate_tx` (signature + ownership + pooling policy),
and a block is submitted to y only after x has checked it. If the two proof paths each re-implemented account /
signature checking, that would create a third and fourth convention, and any inconsistency with x would produce
"the proof passes but the chain rejects" or the reverse.

⇒ **Residual risk**: if x's `validate_tx` is bypassed or buggy (e.g. it lets through a transaction with a forged
spend authorization), neither proof will notice — they simply do not answer "who may spend". In production the
gate must live in x: clients hold keys, x only verifies; the `userId` handle mode (public keys derived from the
node master key) is for the demo only and should be turned off in a real deployment.

> An already-landed adjustment related to "what the signature covers": **remark was brought into the signed message** (`signature_payload = txid ‖ index ‖ H(remark)`). It affects only x's verification convention, not the txid / circuit / vk (preventing the remark from being rewritten without a key).

### 5.4 Authorization `op` and transaction shape

The circuit requires `auth_op == 1 + auth_burn` (mint=1 / burn=2), while `model.auth_elems` encodes an **unknown
op** as **0** ⇒ the step where shape and op mismatch **cannot be satisfied**. Three places share the convention:

| Layer | Behaviour |
|---|---|
| y `/authorize` | refuses before issuing: only `mint` / `burn` / `redeem` are recognised (otherwise it would issue an authorization that "stalls the chain the moment it is used") |
| x `validate_tx` | `AUTH_OP`: a mint shape requires op='mint'; a burn shape requires 'burn'/'redeem' |
| TEE point 9 | validates op against its **structurally derived** `is_mint`/`is_burn` (never the host-injected `tx.is_mint`) |

### 5.5 The x header cursor (points 0b / 0c, anchored inside the enclave)

`SgxEnclave` maintains **a pair of cursors per chain** (they must be paired; losing one degrades the check):
`_cursor[chain]` = the hash of the last verified block header, `_cursor_h[chain]` = that header's height,
`_cursor_ts[chain]` = that header's ts (the baseline for point 0c), `_cache[chain]` = recently signed blocks
(bounded at 64, for **idempotent re-signing**). Both cursors advance **only after a successful signature** and
never come from the host. Rules:

| Case | Decision |
|---|---|
| the block hash is in `_cache` | idempotent re-sign (resubmitting the original block after a y refusal), allowed |
| cursor empty | must be genesis (`prev == 0`) |
| cursor non-empty | `prev == _cursor` **and** `height == _cursor_h + 1` **and** `ts > _cursor_ts` |
| otherwise | refuse to sign ("point0b discontinuous" / "point0b height discontinuous") |

★ **Why the pair is mandatory**: `prev` only pins "which block this follows", not "how many blocks were skipped
in between"; and `height` is the input to point 9's `expiry` decision (whether an issuance/redemption
authorization has expired) ⇒ comparing prev alone would let one feed `h+N` straight from the cursor, making a
revoked authorization valid again.

★ **Point 0c (strict ts monotonicity)**: the same convention as the circuit's `ts.mono` / y ③b. The reason
mirrors height — ts is an input to the authorization `expiry` decision and to the header hash, so allowing
equality/rollback would allow re-feeding an old block with a new ts. The check lives in the branch over the
enclave's own cursor and **is skipped for idempotent re-signing**; chain-layer block production takes
`max(now, prev_ts+1)`, so the normal flow never deadlocks itself.

★ **Persistence**: all three cursors are sealed to disk with the state — WAL increments carry `"height"` / `"ts"`,
snapshots carry `"cursor_height"` / `"cursor_ts"`; `import_delta` / `import_snapshot` restore them. Old-format
records without a `height` field ⇒ `_cursor_h` is not set, point 0b degrades to "compare prev only" and **prints a
warning** (never silently), and full verification resumes automatically after that member's next signature.

★ When the cursor really is empty after a restart (this chain was never signed), the first block is accepted once
as bootstrapping (a TOFU window) — that window can only be closed by "pinning a checkpoint in the configuration at
deployment time" or "a real TEE's monotonic counter"; this demo does neither.

### 5.6 The y header signature: y signs it itself (single key, not the TEE multisig) and the y prefix (points 6b / 6c)

**Point 6b — y's own signature is the anchor; `tree_y` is unnecessary and the y chain need not be walked**: when
sealing, y signs `y_block_digest` with **its own node private key** using secp256k1 and sends the signature along
with the y header. For each CCI the enclave receives `y_headers + y_tee`, verifies with `y.pubkey` (**already in
the measurement**), and checks that "the signed header" is the very header this step's witness used
(chain/height/prev/root_y all equal) ⇒ a single block proves its own authenticity; the signature naturally covers
height and prev, so y-chain continuity need not be verified again.

`y_tee = {"alg":"secp256k1", "pubkey":…, "sig":…}` is signed by **the y process** with its node private key
(`y_node._sign_y_header`), and both the enclave and x verify it with `y.pubkey`.

**Why y signs it itself**: in the demo y is **a single node with no consensus**, so having the enclave group sign
would make it unclear who is vouching; and if the group-signing endpoint only checks `chain_id/height/hex length`,
any process able to reach the port (including a compromised host) could obtain a group signature over an arbitrary
`(height, prev, root_y)` ⇒ the "y anchor" would be worthless. **What is trusted now**: y's node private key is the
only trust root (the same key that signs issuance/redemption authorizations). It does **not** prove "y's consensus
members approved this header" — there are no members. y's block-order uniqueness comes from y's single-process
sequential table. **The cost**: a single key ⇒ a single point; upgrading to "multi-member endorsement" means the
BFT QC of §10.4 (not implemented).

**The y-chain prefix (self-held y headers + mandatory consecutive submission)**. Premise: the TEE and y **do not
communicate directly** (the TEE sits in x's isolated domain and can only talk to x), and y's block headers are also
**relayed by x**. So `tree_y` cannot be supplied by x (it is a root handed over by the party being verified), yet
the TEE cannot work from a single y header either — it could not maintain a trustworthy prefix tree. ⇒ Mechanism:
**the enclave accumulates a prefix out of "y headers whose signature it has verified"**, and x must submit
consecutive segments to obtain a signature.

| Stage | Implementation |
|---|---|
| self-held state | `_ytree = {y height: y header hash}` (**one global tree**, there is only one y chain); `_ycursor` = highest confirmed height (-1 = empty) |
| mandatory check | `_apply_y_chain(seg)`: must start at `_ycursor+1` and increase by 1 per block; per block verify the **y signature** (with the measured `y.pubkey`) + the **prev link** + no same-height conflict; any mismatch ⇒ `TeeError` ⇒ **refuse to sign** |
| call site | inside `ecall_verify_and_sign`, **before** `verify_block` (verify on a **copy** and build the "prefix including the new segment", passing it to points 6c / 9; the `_ytree/_ycursor` are committed **only after a successful signature** ⇒ a refusal leaves no half prefix; a cache-hit idempotent re-sign has no side effects) |
| membership | `verify_block` point 6c: the y header this block references **must already be** in the prefix, otherwise refuse ⇒ "a single header without the consecutive segment" hard-fails |
| query interface | `GET /verified?chain=x1` additionally returns **`ychain_height`**; x takes the **minimum** across members +1 as the starting point |
| data source | `block_data.y_chain_new` carries the y header segment "consecutive from the confirmed height +1"; y gains `GET /y_headers?from=H&to=H2` → `[[height, header, sig], ...]` (≤4096 per call) |
| persistence | the sealed snapshot carries `cursor` + `cursor_height` + `ychain_cursor` + `yheads`; the WAL delta carries `block_hash` + `height` + `prev` + `yheads_add` + `ycursor` ⇒ **a cold start restores directly**, without replaying from genesis |

**Capability boundary** (must be stated):

- ✅ every leaf in the prefix is necessarily a header y really signed, with no gap in the sequence; ✅ y rollbacks / same-height double headers are detectable (both headers' signatures are individually valid; only the accumulated record reveals the contradiction); ❌ **it does not guarantee "this is the whole y chain"** — x may stop submitting at some height (at the cost of being unable to use later blocks). So it **cannot replace the signature anchor**: the y-side anchor remains y's signature over the block header `P(chain,height,prev,root_y,ts)`.
- ★ **Atomicity**: `_apply_y_chain` advances only on a copy, and commits wholesale only after `verify_block` passes and the signature succeeds; point 9's authorization checks may use the copy "including this block's new segment" and **never** leave a "prefix without a WAL record" because of a refusal. ★ **The authorization path does not force prefix coverage**: point 9 only requires "if a self-held record exists for that y height, it must agree" (same-height double header / y rollback detection); an independently deployed TEE relies on y's signature proving itself and does not maintain the full y chain, so forcing the prefix would cause false refusals.

> The self-built `tree_y_self` (in `derived`) is merely a compact commitment to "the set of y headers this enclave has seen", used for equivocation comparison across members/paths; it **takes no part in the signing decision** and is not compared for equality with zkp's `pub_ins.tree_y` (the leaf sets differ: one is y's full history, the other the part the TEE was fed).

★ **Cursor self-healing (`heal_ycursor`)**: `_ycursor` means "the leaves for h0..h are all present".
Persistence is "WAL deltas + periodic snapshots", so a lost or half-written record can leave "cursor at h but
the leaf for h is gone". A new segment must then start at h+1 while h itself can never verify again
(`no local record for h-1`) ⇒ the member refuses **forever**; with a quorum still met nobody notices until a
second member drops.

So the cursor is first rolled back to the end of the **contiguous prefix**: x's `y_chain_new` start
(= min(member cursors)+1) moves forward on its own and the missing segment arrives with the next block
(members never talk to y; everything still comes through x — if x does not refill, the member stays stuck, so
"dare to admit the gap" and "x can refill" must exist together). ★ Only the cursor is rolled back, **leaves are
kept**: a leaf is the evidence that y really signed that header, and dropping it would throw away the
same-height-conflict / rollback detector.

### 5.7 `tree_y` / `pub_ins` are not accepted

★ This is a **hard constraint**, not a convention: `enclave_core` passes `tree_y` as a hard `None` (the host
cannot get one in), and `tee_verify.verify_block` refuses outright if it ever receives a non-empty `tree_y` ("the
TEE does not accept a host-supplied tree_y"). `tree_y` is the compression of the y-side public inputs into one
root and serves only zkp.prove; `in_spv` still carries the ybit path, likewise for zkp only. Reason: `tree_y` is
generated by **the block producer x**, which could build a whole tree with fake y headers plus matching paths;
using it as an anchor would hand the TEE's trust root to the party being verified. The signature anchor (point 6b)
is the independent evidence — the private key is in y and the public key is in the measurement.

> **mark conventions (identical to zkp)**: every y header a CCI in a block depends on carries a height; `hash_y / height_y` roll per "`y_h >= running value` ⇒ take the new one", and `mark = hash_y` (`mark = v` without CCI). The signature anchor and the member anchor share the same `y_hdr` computation ⇒ mark comes from one source in both deployment forms.

> Point 9b's `used_auths` **does not come from a host snapshot**: it is a ledger the enclave holds itself,
> accumulated block by block and anchored by `sd`; the authority for deduplication is `auth_hash` (same source as
> y's `SPENT_AUTHS` / the circuit's `AUTH_TAG`). Only the snapshot's `utxos` / `balance_in` are host-supplied prior
> quantities, and they serve block-level fail-stop only.

## 6 State model (ledger / cursor / snapshot / WAL)

### 6.1 Current capabilities

Status: ① `verify_block` takes `vstate` (a map ledger) + a hash cursor; ② the enclave holds the ledger/cursor + `GET /verified` + queries all members; ③ sealed snapshot + WAL (no replay on restart, §6.4); ④ x resumes via `/verified` (feeding the missing heights when the TEE lags, §8.4; verify-only, the signature is discarded) — **all ✅ implemented**.

### 6.2 State content

Held by the TEE (one copy per chain):

| Item | Per entry | Growth | Prunable |
|---|---|---|---|
| `utxos`: `(txid,idx) → (amount,pubkey)` | ≈107 B | per block: outputs − inputs | no (working set) |
| `xin_seen`: consumed cross-chain input keys | ≈38 B | one per CCI, **never reclaimed** | no (otherwise imports could repeat) |
| `xout_seen`: created cross-chain output keys | ≈36 B | one per CCO | no |
| `balance` | 8 B | — | derivable by summing `utxos` |
| cursor hash | 32 B | — | — |
| cursor height / ts | 16 B | — | — |

**Not maintained**: `utxo_root / xin_root / xout_root` (no counterpart to compare with — computing them serves
nobody), `next_idx` (a sparse-tree slot notion, meaningless after the map). Full-load capacity and growth rates
are in §9.1.

### 6.3 Persistence: WAL + snapshot (principles)

For every verified block: ① append a WAL entry `{chain, block_hash, state delta}`, and **return the signature only
after fsync** — guaranteeing "signed ⇒ on disk"; ② every N blocks take a **sealed snapshot**, then truncate the
WAL; ③ atomicity: the snapshot is `tmp + rename`, and **the cursor and the state are written in the same record**,
ruling out "the cursor advanced but the state did not land"; both snapshot and WAL are encrypted + HMAC'd with a
measurement-derived key (§7.2).

> Note: **the height does not enter the TEE's authoritative state** — the cursor is a hash and the height is looked up by x from that hash (§1.2); the WAL records only `block_hash` and the delta.

### 6.4 Implemented: sealed snapshot + WAL (`StateStore`)

```
per signed block: the enclave produces a **sealed delta** state_delta (sent with the /sign response)
           → host StateStore.append_delta(): append state_<member>_<chain>.wal + fsync
           ⇒ "the signature is out" is equivalent to "the delta is on disk"
every N blocks:  GET /state_snapshot ⇒ the whole sealed ledger
           → host commit_snapshot(): tmp + rename atomic replace, clear the WAL
restart:     read state_<member>_<chain>.sealed ⇒ POST /load_state ⇒ then replay the WAL entry by entry
           ⇒ the cursor lands directly on the last verified block, **no replay from genesis**
```

- **On-disk files are split by `(member, chain)`**: `state_<member>_<chain>.sealed` / `.wal`. A snapshot payload contains **one** chain only (`export_snapshot(chain)`), while one member serves several x chains; with one file per member plus `commit_snapshot(drop_wal=True)` clearing the WAL unconditionally, a snapshot triggered by one chain would **delete the other chains' deltas**, whose history would then exist only in the enclave's memory and be lost on restart (measured: x1/x3 cursors vanished outright). With files split, clearing the WAL affects only that chain. Sealing format in §7.2.
- Gramine's `file:` mounts are **read-only** inside the enclave (see the manifest comment in `tee/enclave_tee.py`) ⇒ it is not "the enclave writes to disk" but "the enclave emits a sealed blob and the host persists it". What the host gets is always ciphertext.
- **Every WAL entry carries `prev`**: on replay it must equal the current cursor; the same `block_hash` counts as a duplicate (an idempotent re-sign makes the host append the same entry again). A mismatch **stops** (not errors) — the already-applied part is still a true history prefix and can never be stitched into a fake state.
- Snapshot period `POC_TEE_SNAPSHOT_EVERY` (default 100 blocks) decides "how many blocks a restart replays at most". The sim tier **does not persist by default**; setting `POC_TEE_STATE_DIR=<dir>` enables it, using the same `StateStore` as the http tier.

### 6.5 Failure semantics

- **`_apply_y_chain` is atomic**: it verifies/advances on a copy and commits `_ytree/_ycursor` only after `verify_block` passes and the signature succeeds; any refusal leaves no half prefix. Writing before verifying could leave, after a restart, a cursor above the tree's coverage, making CCI blocks permanently un-signable.
- **`/load_state` does not hide gaps**: when the WAL does not connect it returns `ok:false` + `loaded.stopped`, the host's `_ensure_loaded` warns and allows a retry next time; if it returned `ok:true` while the member stopped at an old cursor, a silent 4→3 would occur.
- **`_persist` is fail-closed**: an `append_delta` failure is raised (the signature is out but the state is not on disk ⇒ retry the whole block); a snapshot export/commit failure keeps the WAL count and warns, with no `continue` / `except: pass`.
- **The commitment scheme carries a generation (`sd_scheme`)**: both the snapshot and every WAL entry record `sd_scheme` (currently `ledger-digest-v1`, see `chain/state_commit.py`); loading checks the generation first, then the ledger. Old payloads without the field are interpreted as "before this field existed" and allowed ⇒ **introducing it changes no existing ciphertext**; a generation mismatch raises `TeeStateGap` stating "generation changed, clear `state_*.wal` / `*.sealed` and replay from genesis", instead of leaving operators to diagnose "ledger digest mismatch" downstream as data corruption.
- **`/load_state` chunking (solving the 8 MB boundary)**: when the whole snapshot exceeds `chunk_limit` (default 4 MB, `POC_TEE_LOAD_CHUNK_LIMIT`) the host switches to pushing chunks, and the enclave's `ChunkAssembler` stitches them by offset, unsealing only once `snapshot_total` is reached; the WAL is likewise batched by `POC_TEE_LOAD_DELTA_BATCH` (default 64). A discontinuous offset / exceeding the total / exceeding `POC_TEE_LOAD_MAX_BYTES` (default 256 MB) ⇒ **the buffer is dropped and an error raised**. The decision is a byte-budget one: if it fits, the single-shot request is still used (protocol unchanged, old enclaves are never fed chunk fields).

### 6.6 What the mechanism does hold (and what it does **not**)

> ⚠ This section is about "whether the mechanism is right", not "the TEE's security guarantee"; the sealing formula and the derivation of "the host can unseal the private key and recompute the HMAC" are in §7.1. The checks below stop **tampering** but not "understand it and rebuild an equivalent copy"; only a real implementation closes the latter.

- **Changes are detected**: ciphertext fails the HMAC (`unseal_state` raises `TeeError`); ledger contents are never in plaintext. **Order is checked**: every WAL entry carries `prev`, and replay requires it to equal the current cursor — a mismatch stops rather than signing on top of a wrong state. **Double spends are blocked**: the enclave uses **its own in-memory ledger**, not a host read each time ⇒ pushing old "already spent" records back has no entry point. **Replay only degrades performance**: only the history already on y can be replayed, and re-verification yields the same result (§8.2).
- **What is not held**: in the simulation tier, "whoever can read `tee/data/` can forge an equally valid new ciphertext". That is the dividing line between simulation and a real TEE, and exactly what this PoC does not intend to examine.

### 6.7 The state commitment chain (cross-block continuity over utxo/xout/xin/balance/y prefix)

"Ciphertext fails the HMAC" only says **changes** are detected, not whether a change is **consistent with history**:
in the simulation tier the host can recompute the HMAC, so a ciphertext with "a swapped but self-consistent
ledger" still loads. Hence each member additionally maintains a **state commitment chain**
(`chain/state_commit.py`):

```text
sd_h = H("TEE_STATE_V1" ‖ chain ‖ utxo set ‖ xout set ‖ xin set ‖ balance
         ‖ used_auth set)                 # ledger structure digest (deterministic, order-independent)
sc_h = H("TEE_SC_V1" ‖ sc_{h-1} ‖ block_hash_h ‖ sd_h)
sc_{-1} = H("TEE_STATE_V1" ‖ chain ‖ "genesis")     # pre-genesis sentinel
```

> ★ **A ledger field change = a format change**: `sd` is a field-by-field hash of the ledger structure, so any field addition/removal (e.g. dropping `used_nonces` and keeping only `used_auths`) makes old WAL / sealed snapshots recompute a different `sd` ⇒ `import_snapshot` / `import_delta` refuse outright (digest mismatch / `TeeStateGap`). This is **expected fail-closed behaviour**: after an upgrade, `data/*.wal` and `*.sealed` must be cleared and replayed from genesis; old sealed state cannot be hot-upgraded.

`block_hash_h = H(chain, height, prev, txroot, ts)` is **the block-header hash**, so:

| What one might try | Result |
|---|---|
| push a spent UTXO back / delete an xin / change the balance / delete a used authorization leaf | `sd` changes ⇒ `sc` changes |
| roll back to an old block, or switch to another history (different prev) | the `sc` chain does not match |
| start a "lagging but self-consistent" member from an old snapshot | its `sc` differs from the other 3 |

Four verification points; failing any one means **no block** is produced: ① **within a member**: `sc` is returned
with the signature; the WAL/snapshot carry `sd/sc/sc_prev`, and replay **recomputes before writing**
(`import_delta`), so a modified delta cannot proceed; loading a snapshot checks against the recomputed `sd`
(`import_snapshot`), failing on the spot if the ledger was swapped. ② **between members**: `tee_http` / `tee_sim`
require every member inside the quorum to agree **exactly** on `sc`, refusing aggregation otherwise (ledger fork /
a member's state was swapped). ③ **on the y side**: `state_commit(_prev)` goes on chain with the multisig, and y
stores `(height, sc)` per height, requiring `sc_prev == the previous block's recorded sc`, height +1, and
`sc == H(sc_prev ‖ block header hash ‖ sd)`; **y sees only a 32B digest and no amounts**, consistent with the
convention that "y takes no part in x's transactions". ④ **audit**: `GET /verified` returns `state_commit`, which
can be compared block by block against y's record.

**The y header prefix follows the same convention**: the snapshot/WAL store **the raw segment (including the y
signature)** rather than leaf hashes, and re-verify each signature on restore (`_check_yseg`) ⇒ a host re-sealing
the ciphertext still cannot fabricate "a fake y header whose signature checks out".

> ⚠ The upper bound that still holds: `sc` **does not enter the signed surface** (which is "block header + mark"); it is a quantity the enclave computes and the host relays. So a host able to rewrite all 4 on-disk states and keep lying about `sc` can still bypass this **in the simulation tier**; after a real deployment moves to hardware sealing, changing any member's state makes its `sc` disagree with the other 3 and is caught at the very next block. This layer turns "the state was swapped" from **undetectable** into **comparable block by block**.

## 7 On-disk format and the seal boundary

### 7.1 ⚠ Sealing is simulated: it models the "flow", not "confidentiality"

A real TEE's sealed file is encrypted with the CPU's Seal Key (recoverable only on the same platform with the same
measurement), which the host cannot do. `gramine-direct` is a LibOS **without such a root**, so this demo's sealing
degrades to:

```
ks_i     = sha256(measurement ‖ u32_be(i))         i = 0,1,2,…
plaintext key = ciphertext XOR ks
measurement = sha256(canonical({enclave, member, t, members, y_pubkey}))
```

All five inputs to `measurement` **are public values** (all present in `config.*.json`, and `/health` even echoes
`identifier`) ⇒ anyone able to read `tee/data/tee_sealed/<member>.bin` (32 bytes, no IV, no tag) can recover the
member private key offline and forge any 3-of-4 multisig; the WAL's HMAC key
`sha256("pocdemo-state-v1|" ‖ measurement)` is equally recomputable. **This is deliberately kept as a "known
boundary" rather than patched**: what this demo validates is the TEE **flow** — `--genkey` generates inside the
enclave → seals under the measurement → the public key is written back to the registry → restart unseals and
**self-checks the public key** → independent recomputation per block → member signature → delta/snapshot persisted
→ cold start restores the cursor. That chain has the same shape as a real TEE, and switching to `gramine-sgx` +
real sealed files requires replacing only `enclave_core`'s `seal_share` / `unseal_share` (three functions), **with
not a single line changed above them**. Honest markers in the code: `SEAL_SCHEME`, `seal_is_hardware_backed()`
(always `False`), `seal_scheme_note()`.

### 7.2 Sealing format

Format `MAGIC | HMAC-SHA256 | XOR(keystream)`, key = `SHA-256(measurement)`. **The HMAC is mandatory**: a garbled
chunk surfaces as an invalid signature, but a garbled ledger could be silently accepted as "a legal but empty
state"; tampering must be refused on the spot.

### 7.3 Paged state (wired in, `POC_PAGED_STATE=1` by default)

At full load of 65,536 transactions per block the state grows by about 240 GB/day (§9.1), which does not fit in
enclave memory. Target shape: **the enclave keeps only `state_root` (32B) + a hot page cache; the host stores
sealed pages; a fetched page must always be verified up to the self-held root.**

#### 7.3.1 How the TEE "obtains" host-stored data

The host is **untrusted storage**: it can read, modify, roll back and selectively withhold. So it is not "the host
pushes state to the enclave and the enclave believes it", but one of three channels, chosen to be **verify-on-fetch**:

| Channel | Mechanism | Verdict |
|---|---|---|
| **① read a read-only mount inside the enclave** ✅ | add an `fs.mounts` entry to the manifest (`file:` is **read-only** inside Gramine) and `open()/pread()` the page file inside the enclave; the LibOS compiles it into an OCALL to the host | **adopted**. The access pattern is decided by the enclave (keys derived from transaction plaintext), and the host can only "give / not give" |
| ② carry pages as ECALL arguments | the host stuffs pages into `block_data` of `POST /sign` | a batch-prefetch optimisation only: the host can selectively omit |
| ③ shared memory / mmap | infeasible under SGX (file I/O must go through OCALL), and adds no trust | not considered |

**Write-back**: `file:` is read-only ⇒ the enclave cannot write the host's disk. Dirty pages are returned in the
**response body** of `POST /sign` (today it already returns `vstate_delta`), and the host's `teec`/`tee_http` does
`tmp + fsync + rename`; rebuilding goes through the whole-export path `GET /state_snapshot`. **The enclave returns
only the new root + the changed items**, and the node's host replays them by the same rules before persisting
(if it writes them wrong, the next proof betrays it).

#### 7.3.2 Tree and pages (`chain/smt.py`, `chain/pagestore.py`)

```
bucket leaf = SHA256(0x00 ‖ n(1B) ‖ ⋃(key_hash32 ‖ value_hash32))   # within the bucket, sorted by key_hash
branch      = SHA256(0x01 ‖ depth(1B) ‖ bitmap(2B) ‖ child[0..15])   # missing = 32×0
empty root  = 32 zero bytes
```

**Fixed-width 16-ary + bucket leaves**, depth 16 (16 nibbles = 64 bits). Why not a compressed Patricia trie: ① a
compressed trie compares only the nibble at branch depth, **so a skipped position cannot be detected as a fork** ⇒
the same key set in a different insertion order yields a different root (the root must be a function of the key set
alone); ② deleting down to a single child requires merging prefixes, which changes the child's hash ⇒ stateless
advancement would have to read that child back. The price of a fixed-width tree is longer proofs (measured below).
64-bit prefix collisions (for 10^7 keys ≈ 2.7e-6) land in the same bucket, and the bucket is sorted before
hashing ⇒ no key is lost.

**Values are stored separately in "content-addressed value pages"** (`t:"val"`, page name = `value_hash(value)`):
the tree commits only the value hash, and a read = get the vh from the proof → read the value page → recompute
`H(value) == vh`. So a single-key read is 16 path pages + 1 value page; value pages are naturally deduplicated
too (identical values stored once).

**A page** = one node record (content-addressed, page name = record hash), sealed to `<root>/<hh>/<hash>.pg`;
`pagestore.PageStore` handles `seal/unseal` (the key is injected by the caller — in production the
measurement-derived `seal_state`), hash recomputation, and rejection of pages "from the future". **An old page is
not an error**: unchanged subtrees are legitimately reused by later blocks; freshness is decided by the **Merkle
root** (an old page does not match the new root ⇒ no verification), and the height tag only blocks "future pages"
(forgery / cross-store mixing) and enables GC. This was a pitfall: rejecting anything "below the current height"
kills every shared subtree.

#### 7.3.3 What is verified after fetching a page

① **path → root**: the `proof` is folded layer by layer back to `state_root`, and a mismatch ⇒ `TeeError`, refuse
to sign (**no retry**). ② **page integrity**: unseal HMAC + recomputed record hash == page name ⇒ a single
flipped bit blows up. ③ **a missing page / missing proof = refuse to sign**: withholding pages can only cause an
observable DoS, never a wrong signature; "the key does not exist" must also be proven with an empty-slot proof
(otherwise claiming absence enables a double spend). ④ **write path**: `smt.apply(root, proof, new_value)`
computes the new root from root+proof alone, **without reading back**.

#### 7.3.4 Measurement and cost (50,000 keys)

| Metric | Value |
|---|---|
| nodes / pages | 637,906 (≈12.8 per key, due to the sparse branches of a fixed-width tree) |
| per-page record | 204B average, 1,134B maximum (fits a 4 KB page) |
| per-key proof | 6,626B, 16 levels ⇒ a single-key read touches 16 pages (upper levels hit the hot cache) |
| tree build | 7.2 s (50k keys, pure Python) |

Tuning direction: dropping `DEPTH` to 8 (32-bit prefixes) cuts proofs to ~3.3 KB and halves the nodes, at the cost
of needing more thorough testing of the in-bucket collision path; **correctness comes first for now, hence 16**.

#### 7.3.5 Integration status

| Stage | Status | Key pieces / regression |
|---|---|---|
| ① trees and pages | ✅ | `smt.py` + `pagestore.py`; `test_smt.py` 25 items, `test_pagestore.py` 18 items (same root under a different insertion order, 160 put/del steps matching the in-memory tree root step by step, tampered / re-measured / future page / withheld page all refused) |
| ② ledger integration | ✅ | `vstate.PagedLedger` implements the same `Ledger` (12 methods): reads go "proof→root / value page→vh", writes use `smt.apply` computing the new root from root+proof without reading back; `supports_full_state=False` ⇒ `tee_verify` returns `vstate_out=None` + `state_root`. `test_paged_ledger.py` 14 items |
| ③ commitment generation | ✅ | `state_commit` gains `paged-tree-v2` / `commit_paged` (`sd` = the root, the `sc` formula unchanged); `SgxEnclave(paged=True)` is enabled by **`POC_PAGED_STATE=1` (the default in `tee/start.sh`)**, `/sign` returns `state_root`, and the WAL carries `root` validated per v2. `test_paged_enclave.py` 12 items |
| ④ migration and host | ✅ | the live `data/tee` is already a v3 snapshot (`{root, pages}`) + paged WAL; `tools/paged_migrate.py --write <dir>` rebuilds the page store from the old snapshot + WAL (`state_commit` writes the old `sc` y already recorded). **No re-anchoring and no wiping needed**: the 4 members yield the same root for the same chain, consistent with y's `tee_sc` per chain, and the chain can continue (y treats `sd` as an opaque 32B) |

> Where the page store lives and "why it is no longer external" are in §7.3.6; `POC_PAGED_STATE=0` exists only to keep old v2 / `ledger-digest-v1` data working.

#### 7.3.6 The page store lives inside the enclave (`POC_PAGED_EXTERNAL=0` by default)

| Stage | Implementation |
|---|---|
| ledger pages | `PagedLedger`'s overlay + the enclave-internal `_pages` mirror; a hit is used, a miss raises `LedgerUnavailable` and refuses to sign (no host read) |
| manifest | the `/pages` mount and the `data/pages/` allowed_files entry are removed; the host no longer has a page directory |
| `/sign` response | returns only `state_root` and the commitment; no longer returns `pages_dirty` / `pages_sealed`, saving the JSON serialisation and sealing of whole page blocks |
| snapshot / WAL | still ciphertext stored by the host (`state_<member>_<chain>.{sealed,wal}`), with each page's hash recomputed at load |
| member private keys | `tee/data/tee_sealed/t*.bin`, the host sees ciphertext only |

**Why it is no longer external**: external pages put only the **persistent full state** on the host; every block
still had to build `dirty_nodes()` inside the enclave and `json.dumps` the whole `pages_sealed`, needing a second
buffer. In the early small-address-space tier `MemFree≈9.7MB` was measured, and under stress cases the dirty pages
plus the JSON buffer consumed it all (`MemoryError`). With a fixed 128M and the internal-page tier, all 15/15 pass
and t1 still has ~72MB free after the run.

#### 7.3.7 Mounts and directories are **configured automatically per mode**

The external tier is not "always mount `/pages` and use a switch to decide whether to use it" — that would leave a
permanently empty mount point in the default tier and force the host to pre-create directories. Both now follow the
mode:

| Item | `POC_PAGED_EXTERNAL=0` (default, page store inside the enclave) | `=1` (page store on the host) |
|---|---|---|
| manifest `fs.mounts` | **no** `/pages` | `{ path = "/pages", uri = "file:<data>/pages/<member>" }` |
| `sgx.allowed_files` | `[]` (no page directory mounted) | `["file:<data>/pages/<member>/"]` |
| host directory | **not created** | `mkdir -p` before startup (a `file:` mount source must already exist) |

> **Render timing**: `tee_server.py` / `tee_sgx_all.sh` pass `-Dpaged_external`, and the template expands conditionally with `{% if paged_external == "1" %}`.

Three supporting constraints:

1. **The mount source must be at the same level as the host's write path**: the host's `tee_http._persist_pages` writes `<data>/pages/<member>/<chain>/<hh>/<h>.pg` and the mount source is `<data>/pages/<member>` ⇒ inside the enclave `/pages/<chain>/…` lines up exactly; get the level wrong and pages are always missing (`LedgerUnavailable`, refuse to sign).
2. **`run.sh reset` deletes the whole `data/pages` tree**: the page store is split into directories per page (`<hh>/`), so `find -type f -delete` alone leaves hundreds or thousands of empty shell directories (measured: 725 after just 2 blocks).
3. **Switching back to the default tier without a reset**: `tee_server` warns in each member's log that "leftover external page store found … this tier does not read it", and only warns without deleting (deleting data always goes through `run.sh reset`).

Regression: `chain/test/test_paged_external.py` (9 items: default tier mounts nothing / external tier mounts with
allowed files, mount source points at the right path, not in `trusted_files`, host↔enclave path levels agree),
already merged into `test/run_all.sh`; running `verify_all.sh all` in the external tier is recorded in §9.

**Measured scale** (`DEMO_TEE_SGX=t1` tier: t1 `gramine-sgx` 128M + t2/t3/t4 direct; the current default is all four
direct, full stack of 15 items): t1 `pages_total=2497` (x1 1394 / x2 975 / x3 128), `py_objects≈21.3k`,
`VmPeak≈52MB`, `MemTotal≈123.7MB`, `MemFree≈72MB`. The ledger pages themselves are the authoritative copy inside
the enclave, and the host's `data/pages` does not exist.

> ⚠ The table above is measured in the `DEMO_TEE_SGX=t1` tier (t1 real SGX + t2/t3/t4 `gramine-direct`); **the default tier has all four members on `gramine-direct`**. Both tiers use the same business code. Even a real enclave gives no key confidentiality (see §10). The host can see the **access pattern** (which keys were read); hiding that needs ORAM, which this PoC does not defend against.

## 8 Restart and catch-up

### 8.1 Restart: no replay from scratch

```
startup
 ├─ read state.sealed (supplied by the host, decrypted inside the enclave)
 │   └─ {cursor_hash, height, state_root, page_manifest}
 ├─ verify state_root against page_manifest
 ├─ expose GET /verified?chain=x1 → cursor_hash (+height for display)
 └─ x looks the height up from that hash and feeds from the **next block** on
```

- **Normal restart**: load the snapshot → continue after the cursor, **no replay**. **Snapshot corrupt/missing**: replay the WAL to the last entry. **WAL also unusable**: replay from genesis (the last resort) — which requires x to keep **all** historical blocks, and that must be confirmed at deployment (otherwise the enclave is bricked).

### 8.2 Sealed state is "performance", not a "security boundary"

`state.sealed` only saves a restart from re-verifying from genesis: integrity relies on "ciphertext + HMAC + cursor
continuity" (§6.4 / §7.2), and historical uniqueness on y's `SRC` + BFT (replaying an old snapshot can only
re-enact history that is **already on y**). The only cost of replay is a lagging TEE ⇒ snapshot often. ⚠ In the
simulation tier the HMAC key is recomputable ⇒ it detects "changed wrongly" but not "understood and rebuilt"
(§7.1).

> Benign exception: when a height was **never on y**, two candidate blocks can both be legal; y takes the first to
> arrive and the other's signature becomes void (first come, first served). The TEE **does not communicate with y**
> (data does not leave the domain): y's signature is always carried by x in `block_data` and verified locally by the
> enclave; if an external freshness anchor is ever needed, it can only come through that same path (x piggybacking a
> y-signed checkpoint) — no TEE↔y channel is built.

### 8.3 Transport: batched per block, never per transaction

Sending 65,536 transactions one by one at the hard cap = 65,536 RTT round-trips, which is not a viable protocol. Shape: ① **one
request per block**: binary encoding ≈ **13 MB** (200 B per transaction at full load), JSON encoding about 40–64
MB; ② **chunking + early stop** (only when a single block is too large): slice by tx index, each chunk carrying a
subtree proof against `header.txroot`, the enclave verifying chunk by chunk and stopping at the first failure; ③
**resume**: `GET /verified` for the cursor hash, then continue from the next block.

The ref data a CCI depends on (currently ≈1.9 KB per transaction at current depths):

| Field | Current | Optimisation |
|---|---|---|
| source transaction plaintext | ≈200 B | required (txid recomputation) |
| Level-1 path (16 levels, `TXDEPTH=16`) | 512 B | required; use a **multi-proof** for several transactions of the same source block |
| Level-2 path (12 levels, `YDEPTH=12`) | 384 B | required |
| y header + y signature | 160 + 48 B | **deduplicate by y height** (shared by several transactions of the same block) |
| `src_elems` (19×32) | 608 B | **not sent**: the enclave recomputes from the source transaction plaintext |

Estimated at full load of 65,536 transactions: raw ≈128 MB → ≈88 MB after dropping `src_elems`; deduplicating by y
height and adding multi-proofs compresses it further (several transactions of one block share the y header and
paths).

### 8.4 Catch-up (x feeding a lagging TEE) — ✅ implemented (x block history), with two known boundaries

**Mechanism**: when the TEE refuses to sign it returns the **reason** (`attest_block` returns `refused_reasons`),
and x distinguishes which class is missing and uses the matching remedy:

| Refusal reason | What is missing | Who supplies it |
|---|---|---|
| `point0b discontinuous / height discontinuous` | **x block history** | `Chain.resync_tee_member()`: post the missing blocks one by one to that member's `/sign` by `(chain,height)`, discarding the signature |
| `point6c y height … not in the confirmed prefix` / prefix discontinuous | **y header segment** | the existing `y_chain_new` (`_apply_y_chain` enforces a consecutive segment) |

Implementation notes (three blockers, each addressed): ① **"verify only, do not submit"**: `MultisigTEE.sync_member()`
POSTs that member's `/sign` directly and discards the signature, **not** going through `attest_block` (which would
submit the result to y, and y only accepts the first block for a given `(chain,height)`); **but its `state_delta`
must be persisted** — otherwise the member falls back to the old cursor at its next restart and the catch-up is
wasted. ② **Per member**: new per-member entry points (`member_cursor()` + `sync_member()`) bypass `attest_block`'s
"≥ t members succeeded" aggregation semantics. ③ **Starting point**: `/verified` still returns only the hash (the
convention that x maintains the height is unchanged), and x looks the height up from its local header hash.

Automatic trigger: when `_prove_and_submit_one` sees `point0b` in `refused_reasons` ⇒ it immediately calls
`resync_tee_member` for that member, with no manual intervention.

**The Go (fabric/xchain) side is already aligned**: `teec.SignOne(member, chain, blockData, mark)` signs one block
for **one** member only and discards the signature, but `state_delta` and `pages_sealed` are persisted as usual
(otherwise the member falls back to the old cursor on restart); `xchain.resyncTEEMember(member)` looks the height up
from `/verified`'s cursor hash, then per block `blockData(h)` → `buildTEEInput` → fills `y_chain_new` according to
**that member's own y cursor** → `BuildBlockData` → `SignOne`; `tryResyncTEEMembers()` runs it for all members
(idempotent). It has one trigger more than Python: when `Attest` returns a non-empty `refused` but the **quorum is
still met**, a catch-up is also required (the block proceeds, but that member has fallen behind; Python triggers on
`refused` after `attest_block` returns, same semantics). It also triggers when `err` contains "point0b
discontinuous".

Measured (stop t4 → t1~t3 produce 2 blocks → start t4 again → next block): `[teec] caught up t4: 4 blocks
(signature discarded)`, after which all 4 members show `x_height` = h4 and an identical `state_commit`, and the
next block has no refusals.

**The Python side was tightened to the same convention**: `resync_tee_member` used to pass `state =
w["tee_snap"]` (**the whole ledger snapshot**, which exists only in the in-memory witness `_gen_witness`) ⇒ any
restart of x produced `gap` and no catch-up. It now passes the same **minimal state** as Go's
`teec.BuildBlockData`:

```python
_state_min = {"bal_salt": self.bal_salt,
              "y_pubkey": self.y_pubkey.hex() if self.y_pubkey else None}
```

The basis is `tee_verify.verify_block`'s contract: an http-tier enclave uses **its own ledger**, and `state` is
only consulted for `bal_salt` (the blinding factor) and `y_pubkey` (the latter overridden by the enclave's own
configuration anyway). With this change, historical blocks can be rebuilt at any time and no longer depend on "x
has been running all along". Measured (Python engine): stop t4 → t1~t3 produce 2 blocks → start t4 again → the next
block automatically catches up `{'ok': 3, 'failed': [], 'start': 1, 'sent': 3}`, after which all 4 members show
`h=3` and an identical `state_commit` (`72c969f6319a…`).

**CCI blocks**: for blocks containing CCI, the Python side's historical `in_spv` was previously not persisted
(§8.4 boundary ②) ⇒ a catch-up could only `gap`. It is now **rebuilt on demand**, matching Go's on-demand
`blockData(h)`:

```python
_r2, _ty2, _in_spv, _meta2 = self._collect_cci_refs(blk.txs, anchor=None, height=blk.height)
# anchor=None ⇒ fetch the tree_y root from y on demand (empty only when the block comes from disk / an old witness)
_cci_src = [m.get("src_tx") for m in _meta2]
_yhdr    = [m.get("y_header") for m in _meta2]
_ytee    = [m.get("y_tee")    for m in _meta2]
```

At the same time `_need` (the upper bound for supplying the y header segment) was widened from "only the
authorization SPV's `y_h`" to `max(auth_spv.y_h, cci.y_header.height)` — otherwise the y header referenced by a CCI
is not in the segment and the enclave judges "point6c discontinuous".

Measured (Python engine, where x2's h1 is itself a CCI block): clear t4's WAL for x2 (leaving it empty) + **restart
x2** (the in-memory witness is lost too) → x2 produces the next block → t4 refuses with "point0b the first block
must be genesis" → automatic catch-up `{'ok': 3, 'failed': [], 'start': 0, 'sent': 3}` (h0 genesis + h1 CCI + h2),
after which all 4 members show `h=2` for x2 and an identical `state_commit` (`36298a097308…`). ⇒ Both x engines'
catch-up capability is now **fully aligned**: look the height up from the cursor hash, rebuild `block_data` block by
block (including the CCI two-level SPV), supply segments per the member's own y cursor, and persist `state_delta`
and `pages_sealed`.

**Two known boundaries** (stated explicitly in the response, never silent):

| Boundary | Explanation |
|---|---|
| the block's witness is required | `_gen_witness[h]["tee_snap"]`. Present while x keeps running (after a successful block it is **retained, not cleared**); if x restarted, it was built only for the unsubmitted tail ⇒ no catch-up from the break point (returns `gap`), and x must be restarted so it rebuilds by `wit_from` |
| CCI blocks' `in_spv` is not persisted | a historical CCI block's two-level SPV witness was computed at block-production time, and `ref/s{h}_{j}.json` stores the SPV package rather than `in_spv` in its Fq form ⇒ it stops on encountering one (returns `gap`). The fix is to write `in_spv` into ref as well (old data must be rebuilt) |

## 9 Measured capacity, EPC and performance

### 9.1 Full-load capacity

At the current `TXDEPTH=16` **in-block hard cap of 65,536 transactions**, estimating 1.5 outputs / 1 input (3 s per
block at full load):

| Item | Per block (full load) | Per day (3 s per block) |
|---|---|---|
| net UTXO growth | ≈ 32,768 × 107 B ≈ 3.5 MB | ≈ 100 GB |
| `xin_seen` (all-CCI blocks) | ≈ 2.5 MB | ≈ 72 GB |
| `xout_seen` (all-CCO blocks) | ≈ 2.4 MB | ≈ 68 GB |
| total | ≈ 8 MB | **≈ 240 GB/day** |

⇒ **Sustained full-load operation is not viable** (the UTXO set only grows). A real deployment should keep blocks
at the 2^11–2^12 transaction level for its business rate; the hard cap is decided by `TXDEPTH`, and changing the
depth changes the circuit.

### 9.2 Enclave memory and SGX1 / EPC

The manifest currently sets `sgx.enclave_size = "128M"` and `sgx.max_threads = 8`. Only t1 is real SGX by default;
the other three are direct. Key points:

- **`enclave_size` is the virtual address-space limit per enclave instance**, not a shared value; SGX1's EPC (Enclave Page Cache) is the machine-wide physical limit, typically 128MB (256MB on some servers), and what actually consumes EPC is **the pages really used**, not this number. Measured at 128M/8 threads: ~50MB RSS / ~118MB VmSize for the body; 2497 paged-state pages take a few MB. ⇒ state is not the memory bottleneck, **the Python 3.12 + Gramine LibOS runtime** is (tens of MB per instance).
- On SGX1, Linux has EPC paging as a fallback ⇒ a single SGX instance runs stably by paging through RAM; four all-SGX instances on a 94M EPC machine squeeze each other's working sets, which is not recommended. Changing `enclave_size` changes MRENCLAVE (it enters the manifest) ⇒ under real SGX remote attestation the private keys must be re-sealed; in the simulation tier the measurement is computed from public configuration and does not depend on it, so this change does not affect existing sealed data.

### 9.3 Installing a real enclave / rebuilding without AVX-512

These two belong in the **ops manual**, not in the architecture document: see [`OPS.md`](OPS.md) **appendix A** —
§A.1 installing a real enclave on an SGX1 machine (apt sources, manifest, signing, EINIT verification);
§A.2 rebuilding `zk_binius` on a machine without AVX-512 (the three SIGILL symptoms + rebuild steps).

### 9.4 Enclave memory headroom: `GET /mem` (read-only, allocates nothing)

```bash
curl -s http://127.0.0.1:9401/mem            # MemTotal / MemFree / VmPeak / page count / Python objects
curl -s 'http://127.0.0.1:9401/mem?alloc=8'  # allocate 8MB once and free it immediately, to check "how much is really left"
```

Measured at the 128M tier (`DEMO_TEE_SGX=t1`: t1 real SGX + 3 direct; the default tier is all four direct, internal
pages, full stack of 15 items):

| Metric | Value |
|---|---|
| `MemTotal` (total available to the enclave) | 126680 kB ≈ **123.7 MB** |
| `VmPeak` (peak used) | 53296 kB ≈ **52.0 MB** |
| `MemFree` | 73668 kB ≈ **72.0 MB** |
| `pages_total` | 2497 pages (x1 1394 / x2 975 / x3 128) |
| `py_objects` | ≈ 21.3k |

- **`MemFree` is trustworthy**: it agrees with the boundaries found by allocation probing, showing that Gramine's fake `/proc/meminfo` really reflects the LibOS's available quota under SGX (`MemTotal` ≈ enclave_size − metadata). ⚠ **Check `RLIMIT_DATA` first**: Gramine sets its soft limit to ~5MB by default (`[5275648, -1]`) — a large heap then raises `MemoryError`, very easily misdiagnosed as "the enclave is out of memory". `enclave_tee.py` already raises the soft limit to the hard limit (unlimited) at startup. Even so, **a single large allocation** (e.g. a 6MB `bytearray`) can still fail (Gramine's contiguous-memory/fragmentation limits); the ledger's hot pages are allocated **page by page** (~4kB each) and are unaffected.
- **The ledger is not the memory hog**: 2497 pages are still a few MB; the 52MB is all Python 3.12 + Gramine LibOS runtime. So "the data all lives in enclave memory" holds, with ~72MB free at 128M, and the ledger can keep growing; really running a large ledger requires first solving the runtime footprint (a lighter entrypoint / trimming the mount surface). The external-page tier has been removed from the scripts and can no longer be switched on.

### 9.5 Performance directions (directions, no promises)

This section gives **directions only, no promised figures**: circuit size and per-chunk proving cost follow
`zk_binius stats-chip --steps 1` and the measurements in [`CIRCUIT.md`](CIRCUIT.md) §6.1 (currently a single tier
of 162,493 AND, independent of step count). On the TEE side, txroot recomputation is still in Python and slows
down as blocks grow, and each CCI transaction additionally pays for a two-level SPV path ⇒ **only theoretical
correctness is guaranteed**. Optimisation directions (ordered by payoff; whether they happen is another matter): ①
**move the verifier to Rust** (the circuit is Rust already, but txroot recomputation is still Python): migrate the
recomputation to Rust; ② **SHA-256 + 16-ary + page-level increments for the TEE's private state tree** (§7.3); ③
**slim the ref data**: drop `src_elems`, deduplicate y headers, multi-proofs (§8.3); ④ **hot cache**: keep the top
levels of the state tree resident in the enclave to shorten paths and host I/O; ⑤ **binary encoding** instead of
JSON (both blocks and ref).

## 10 Boundaries

### 10.1 No remote attestation (no quote / debug enclave)

- **No remote-attestation protocol** (Gramine quote / RA-TLS); the measurement and identifier are demo-grade artefacts, and what is demonstrated is the **flow** "change the configuration ⇒ the measurement changes ⇒ the old ciphertext unseals to something that does not match" (the public key derived after unsealing must equal the registry), **not** "the private key cannot be recovered" — simulated sealing derives its key from public configuration, so the host could always unseal it itself (§7.1).
- The real-SGX smoke test uses `gramine-sgx-sign`'s **development key** (debug enclave, no Intel licence needed, with a debug warning after EINIT), not a production enclave (see `OPS.md` appendix A.1).
- Key distribution only does "the private key enters and leaves through the sealing interface and never enters the chain process": what the host moves is ciphertext, **with no authentication** and no remote attestation of public-key ownership (same as above).
- ⚠ **In the simulation tier**: an attacker who can read the host disk **can** recover the private key plaintext (§7.1) and can also block signing (denial of service); only real hardware sealing (`gramine-sgx` + sealed file) closes the former.
- In the sim tier the private keys sit on disk in `tee/data/sim_key.json` and run on the same machine as the chain process: **there is no secret**, and it only serves to run the flow where gramine is unavailable (the http tier, under **simulated sealing**, is equally non-confidential towards the host, with only an extra layer of process isolation and the "in and out through the sealing interface" shape).

### 10.2 The measurement binds y's authorization public key (static configuration)

`enclave_config()`'s fields are `{enclave, member, t, members, **y_pubkey**}`, where `y_pubkey` comes from this
member's static configuration (`y.pubkey`) and is **not a runtime parameter**:

- Changing y's authorization key ⇒ the measurement changes ⇒ old sealed private keys/state cannot be unsealed ⇒ a re-keygen is mandatory. **It cannot be swapped quietly.**
- Otherwise the sentence "the enclave verified y's authorization signature" would have no boundary: the host could change the parameter and the same enclave would vouch for another y, with remote attestation unable to tell.
- `/health` echoes `y_pubkey` and `pubkey` (both public values), so operators can check "which y this enclave works for / which key is in the registry".
- keygen (`--genkey`) and runtime go through **the same** `_y_pubkey_of(cfg)`, so the measurement is identical in both; if it cannot be resolved it exits outright (fail-closed) and never degrades to "an empty string in the measurement".

> ⚠ The measurement includes `y_pubkey`: changing y's authorization key ⇒ old sealed private keys/state cannot be unsealed, and `tee/keygen.py` must be re-run with `data/` cleared (the keys changed, so historical block signatures fail to verify too).

### 10.3 Known boundaries

- The in-block hard cap = `2^TXDEPTH` = 65,536 transactions (currently `TXDEPTH=16`); the full-load rate is not a sustainable rate (§9.1).
- Verification of large blocks is slow in pure Python; only correctness is guaranteed.
- A state rollback only costs "re-verification", never a fork: historical uniqueness is provided by y + BFT; the TEE does not communicate with y, and y's signature is carried by x and verified locally.
- Replaying from genesis requires x to keep the full history; otherwise the enclave is bricked once it loses state (this must be confirmed before deployment).
- The TEE does not track other chains' headers: the authenticity of a CCI source depends entirely on y's inclusion signature.
- **The state root is not in the block header**: an x header has only `{chain, height, prev, txroot, ts}`, while `utxo_root / next_idx` are ZK **public inputs** and do not enter the header. **The TEE tier neither promises a state root nor needs one**: y does not touch transactions, and `utxo_root/next_idx/balance` are maintained only in the enclave's own ledger (point 4 decides double spends, point 5 decides conservation, `balance_in` carries block to block). The ZK tier's state root is a **public input used by y for cross-block succession**; the TEE tier's equivalent is the enclave's own ledger + 3-of-4 recomputation, bypassing y — which is also why the tee tier needs no `zkp`.
- **Snapshots go in and out whole**: `/load_state` used to be limited by `model.MAX_BODY_BYTES` (8 MB), returning 413 at roughly 3–4 ×10⁴ UTXOs (≈150 B of JSON per entry, plus base64 at 4/3). **Solved**: the host now pushes chunks by byte budget automatically (§6.5) and the enclave stitches by offset before unsealing. ⚠ The export side (`GET /state_snapshot`) is still **one whole response**, not subject to the body limit, but the host must read the whole JSON into memory at once ⇒ for a larger ledger the paged storage of §7.3 is still needed (then the snapshot degrades to `state_root` and this item disappears by itself).
- **A snapshot is an O(state) rewrite**: exporting the whole ledger every N blocks gets expensive as the ledger grows (also part of the §7.3 work).
- Catch-up (x feeding the missing heights via `/verified`) **is implemented** (§8.4, x block history via `resync_tee_member`). Two residual `gap` boundaries: after an x restart the historical witnesses are incomplete, and historical CCI blocks' `in_spv` is not persisted ⇒ the response explicitly reports `gap` and stops at the current height, never silently and never skipping blocks.

### 10.4 y-side consensus state (PBFT membership change) — **design note only, not implemented in the demo**

The demo's `t/n` and y member set are fixed and never triggered. Key points for a future implementation: widen
the y block signature message to `P(domain, chain, height, prev, root_y, active_set_hash, effective_height,
new_set_hash)` (the y header hash is still 5 fields, and `set_hash` only enters the signature ⇒ `tree_y` and
circuit point 8 are untouched); the TEE stores `sets = [(effective_height, set_hash)]` and picks the set by height
lookup; a change is signed by the **old set**, requires `effective_height > height`, and only one change per height
is allowed; the genesis set and the y genesis header hash are pinned in the configuration and enter the
measurement. Counter-example: simply trusting a "new set" delivered by x ⇒ x could insert itself into the verifier
set.

> Today it is "member public-key registry + BFT quorum (2f+1)": the signer set itself is part of the verification
> input, and revoking a member means removing it from the registry (multisig aggregation) — this decides the TEE's
> verifier and must be settled before implementing anything.
