# Data structures and on-disk formats

> Code: `chain/model.py` (transactions/hash conventions), `chain/storage.py` (on-disk), `chain/chain.py` (state), `chain/y_node.py` (y ledger), `chain/proof_store.py` (proof packages).
> Every hash is **BLAKE3-256** (full 256 bit, no modulus); `H(...)` below means this hash (implemented in `zkcore/hashing.py::blake3_hash`).
> Every `*_hex` is **32-byte hexadecimal** (no `0x`; integers enter slots little-endian, see SPEC §2), unless noted otherwise (public key 65 B, BLS multisig signature 48 B, member public key 96 B).

## 1. On-disk layout

> **`data/` is purely derived state and the whole directory may be deleted**: afterwards `bash run.sh start ...` rebuilds from genesis (measured `mv data /tmp && bash run.sh start tee fabric` → first block in 5.0s, page store/snapshots all rebuilt automatically). **Identity data is not under `data/`**: member private keys live in `tee/data/tee_sealed/`, chain keys are carried by `config.*.json`.

```
data/<chain_id>/
├── header/h{h}.json        x: block h's header        y: y-block h's header
├── data/tx{h}_{j}.json     x: transaction j of block h (plaintext)
├── data/b{yh}_{j}.json     y: entry j of y-block yh (**stores only the x block header**, no transactions)
├── data/s{yh}_{j}.json     y: that entry's full proof package (zk proof + multisig)
├── ref/r{h}_{j}.json       x: referenced source CCO transaction plaintext + source header (with digest/binding)
├── ref/s{h}_{j}.json       x: that reference's two-level SPV proof package (with digest/binding)
├── ref/imp_{src}_{t16}_{i}.json  x: **unspent** import (deleted once a CCI spends it; dependency data already in r/s)
├── tmp/b{chain}_{h}.json   y: **accepted but unsealed** entry staging (moved into data/ when sealed)
├── pushed.idx              x: **cross-chain push cursor** (`chain|txid|index`, append-only; no re-push after restart)
│                             (used in preference when present; bal_salt is derived from node_salt by domain separation, never written to disk)
└── state.json              x: **submission checkpoint only** (submitted_height + z0)   y: chain-tip root/cumulative roots/nonce
```

> **The authority for the salt is `node.salt` in `config.<n>.json`** (32B hex, independent per node; clearing `data/` does not lose identity); `data/`+`header/` are **one set**: switching `node_salt` ⇒ account addresses and balance commitments (`bal_salt` is derived from it) all change, historical UTXOs become unspendable and `pub_ins.balance` no longer verifies — backups/migrations must carry them together. The salt never enters a proof; deployment compares its **public anchors** (`y.pubkey`, `genesis_bal_commit`) at startup and refuses on mismatch (see `OPS.md` "startup self-check").

`data/` holds only **this chain's own** transactions; `ref/` sits beside `data/` and holds **referenced data from other chains** (prefixes `r`/`s` distinguish it from `tx`, so "everything called tx" does not get confusing).

> ★ Besides the 5-field header, `header/h{h}.json` also carries **submission-time metadata that does not enter the header hash**: `mark`, `tee` (multisig), `auths[]` (authorization list, each entry with its authorization SPV). They serve only submission / resubmission and restart restoration, do not enter `core()`, and do not affect `txroot`.

### 1.1 Write order: **data first, header last** (header = the commit flag)

Each file is written atomically on its own (tmp + `os.replace`), but **multiple files cannot be atomic together** ⇒ the "header" is used as the commit flag:

```
write data/tx{h}_{j}.json … ──▶ write header/h{h}.json   ← written last; only its presence means the block is completely on disk
```

- Crashing in between ⇒ only **orphan data** is left (no matching header) ⇒ loading trusts the header, ignores the orphan and **cleans it up automatically**; the reverse (header written first) ⇒ a broken block "header present, data missing" ⇒ the txroot check necessarily fails at load ⇒ **the whole chain fails to load** (one bad file wastes the entire history).
- **Ownership comes from the filename, not from guessing**: the filenames `tx{h}_{j}.json` / `b{yh}_{j}.json` **carry their own height** ⇒ loading **scans data files of that height by filename**, and the indices must be **consecutive from 0** (a missing index ⇒ explicit error, never silently accept a truncated block). So the header **does not need** to record "how many transactions this block has".

### 1.2 Block production (path A) and submission to y (path B) are decoupled

| Stage | Path A: block production (autonomous) | Path B: submit to y (background thread) | y side |
|---|---|---|---|
| Trigger | `x_node` calls `pack_block()` | `CHAIN._submit_loop` catches up on `submitted_height → tip-lag_m` | — |
| Action | build + execute + **write `data/` first, then `header/`** (on disk = flagged) | for each height to submit: only **at submission time** generate the ZK proof + TEE multisig + mark, then `POST /submit_block` | verify (nine checks + 4 hardening checks + ZK + multisig) |
| Success | block is on disk, the x ledger advances | y accepts ⇒ advance `submitted_height` and **write only `state.json` (the submission checkpoint)** | entry written to **`tmp/`** (**not into `data/`**) |
| Failure | not written to disk (transactions go back to the mempool, retried on the next block) | y down/refuses ⇒ x is unaffected, the thread retries next round | refuse and return the reason |
| Sealing | ← (x has no notion of sealing) | — | entry **moves from `tmp/` into `data/`**, header written ⇒ truly on chain |

- **Block production does not wait for y**: path A does not call `submit_to_y`, does not write `state.json`, does not compute proofs/signatures; when y is down x keeps producing blocks to disk with nothing left in memory. **"x ahead of y" is the normal state**: the submit thread catches up in the background; after a restart it resumes from `submitted_height+1` (never back to x0).
- **Submission backoff caps at 10s, and network-type failures can be cut short by recovery**: the old implementation did 2+4+8+16+32+60≈122s, so a single y hiccup (on reset+start x often listens before y) left the downstream chain waiting two minutes. Now during backoff it pings y once per second and retries immediately on success; an **explicit refusal** from y (4xx / `ok:false`) does not take this fast path and still follows exponential backoff.
- y's `data/` holds **only what is truly on chain**, aligned with the x ledger through the `submitted_height` checkpoint.

### 1.3 state.json: x keeps only a submission checkpoint / y is the authoritative state

| Role | Contents | Writer | Purpose |
|---|---|---|---|
| **chain x** | **submission checkpoint only**: `submitted_height` + `z0` (public-input accumulator of the highest submitted block) + `state_digest` + `state_binding` (bound to that height's block-header hash) | **the submit thread only**, after y accepts | after a restart the submit thread resumes proving from `submitted_height+1`, avoiding duplicate proofs |
| **chain y** | chain-tip root/cumulative roots/nonce/`pending`/… (including the per-height root table `TREE_Y_ROOTS` for `tree_y`, see §7) | the y process (on accept/seal) | authoritative state at startup (cumulatives can also be rebuilt from `public_inputs` in `data/s*.json`, see §12) |

★ **x's ledger state is not in `state.json`**: on restart x **fully replays `data/`+`header/`** to rebuild UTXO/balances/counters and only then reads `state.json` for the submission checkpoint. **x's on-disk ledger is only `data/`+`header/`** (no ledger snapshot). Self-proof of x's checkpoint: digest mismatch / header binding mismatch / binding value **missing or mismatched** ⇒ **the whole file is ignored** (fail-closed: deleting a field cannot bypass it) and the submit thread re-chases from `-1`. For the binding semantics on the y side see the end of §7.

## 2. txid: 20-element fixed-width layout (including `ts`)

Defined by `model.txid_elems()`; the circuit's `step_xaddr` recomputes the same layout inside R1CS (§1.2b), so **every structural field of a transaction is committed by the proof**, not a free witness.

| Position | Field | Notes |
|---|---|---|
| 0 | `chain_id` | `fq_str(chain_id)`, must equal the block header's `chain_id` (circuit constraint) |
| 1 | `n_in` | number of inputs |
| 2 | `n_out` | number of outputs |
| 3-5 | **input slot 1** | `(ref_txid, index, src)`, `src` = the **chain identifier** of the chain holding the spent UTXO (`fq_str`). The two slots are **isomorphic and not split by class**: `src == chain_id` means an in-chain spend, `src != chain_id` means a cross-chain input (CCI). Unused ⇒ 0 |
| 6-8 | **input slot 2** | same as above |
| 9-11 | **local output slot 1** | `(amount, pubkey, dst)`, `dst == chain_id`. Unused ⇒ 0 |
| 12-14 | **local output slot 2** | same as above |
| 15-17 | **cross-chain output slot 1** | same triple, `dst != chain_id`; unused ⇒ 0 |
| 18 | `auth_hash` | authorization commitment = `H(op, chain_id, amount, expiry, nonce)`, 0 when there is no authorization |

**Why 2 input slots and 3 output slots** (not a typo):

| | Slot count and composition | Reason |
|---|---|---|
| Inputs | **2 slots** (`TXID_IN_SLOTS=2`), no classification | an in-chain spend (cap `K_USPEND=2`) and a cross-chain input (`K_IN=1`) are **isomorphic tuples** — both "reference an existing output" — so one `src` field tells them apart; the two classes are never mixed in one transaction (in a claim step with `xin_en=1` all `us_*` are 0), so 2 slots suffice. **But the gating slots are separate**: `us_*` caps at `K_USPEND=2`, `xin_*` caps at `K_IN=1` ⇒ at most 2 in-chain inputs and exactly **1** cross-chain input (see `CIRCUIT.md` §3) |
| Outputs | **3 slots = 2 local + 1 cross-chain** | the two classes go through **different gadgets**: a local output inserts into the `utxo` tree (with a sequential slot `next_idx`, `K_UCREATE=2`); a cross-chain output inserts into the `xout` uniqueness set (carrying the destination chain, strictly one-to-one, `K_OUT=1`). The slots must be grouped to stay in the circuit's order |

Rules: inputs enter slots in transaction order, outputs are **local first, cross-chain last** (the same order as the circuit's `uc`/`xout` slots), unused slots are 0; exceeding the slot count (in>2 / local out>2 / cross-chain out>1) raises "transaction shape out of bounds"; cross-chain transactions additionally have a strict **exactly 1-in-1-out** check. Cross-chain uses only 1-in-1-out for **minimum exposure** — the smaller the cross-chain surface the better; complex shapes such as change are left to in-chain transactions (i.e. ordinary transfers with dst = this chain). The thresholds come from `step_xaddr`'s `K_USPEND/K_UCREATE/K_IN/K_OUT` (**chain layer and circuit share one source**), not constants written by the chain layer itself; the chain layer additionally enforces "cross-chain inputs and in-chain inputs must not be mixed".

## 3. Transaction JSON (`Transaction.to_json()`)

```json
{"chain_id": "x1", "remark": "mint-1000", "txid": "<32B hex>",
 "in":  [{"ref": "<32B hex>", "index": 0, "src": "x1"}],
 "out": [{"amount": 1000, "pubkey": "04…(65B)", "dst": "x1"}],
 "auth": {"payload": {"op": "mint", "chain_id": "x1", "amount": 1000,
                      "expiry_height": 123, "nonce": "<hex>"},
          "leaf": "<hex of auth_hash>", "y_height": 7}}
```

> `pubkey` is a **receiver** field with two forms distinguished by length: **65 B 256k1 public key → hex (130 chars)**; **userId handle → UTF-8 plaintext** (e.g. `"bob"`, at most 31 bytes). `txid` commits the raw bytes only and is independent of the JSON representation.

- `auth` appears only on issuance/redemption and records only **3 fields** (if the client did send a `sig`, it is kept as-is):
  - `payload` — the five items `{op, chain_id, amount, expiry_height, nonce}`, **the only content that enters `auth_hash`**, excluding the receiver;
  - `leaf` — the hex of `auth_hash`. A derived quantity, kept so it can be used directly with `GET /auth?hash=` without the caller recomputing it;
  - `y_height` — the height of the y block this authorization was sealed into. **At packing time** it is written from y's `/auth` response and is the real value.
    ★ It no longer echoes the `/authorize` response envelope (`status` / `onchain` / `ok` / nested `auth.payload`):
      `status=pending` / `onchain=false` are a snapshot **at issuance time**, while a block being packed means the
      authorization gate has just confirmed it is on chain — keeping them in the file would be a self-contradictory
      record of "pending yet already in a block"; those two fields are also merely another way of saying
      "`y_height` is non-empty", i.e. redundant.
- `is_mint` / `is_burn` are **chain-side runtime flags**: they do not enter txid and do not enter `to_json`. **4 places** downstream read them: ① `_execute`'s balance maintenance (`balance_out` includes `auth_src − auth_sink`); ② `zkp.prove`'s `auth_en / auth_burn / auth_amt`; ③ TEE point 5/point 9. ★ **They are set only by `validate_tx`** (`has auth and no input = mint / no output = burn`), and **replay does not go through `validate_tx`** ⇒ `_load_from_disk` must **re-derive** them by the same convention. Across HTTP/function boundaries they are still carried explicitly by `tee_verify.to_plain()` and filled back on the enclave side.
- Spend authorization takes part in no commitment. **Ownership is not checked at the merge layer**: the merge only guarantees DAG correctness (no double spend, no over-issuance, amount conservation, cross-chain uniqueness); ownership is verified by each x itself inside `validate_tx`.

## 4. UTXO and x-side state

**Leaf** = `P(txid, index, amount)` — carries the amount, **not the pubkey**. When spending, the real amount is read out by a membership proof ⇒ the amount is constrained by the proof rather than by an off-chain claim. **Ownership does not enter the leaf**: the merge only guarantees DAG correctness, and who owns this UTXO is verified by each x itself (see §3).

> **x ledger state is not stored in `state.json`**: the fields in the table below are the runtime ledger rebuilt when x restarts by **replaying `data/`+`header/`**, and they are **not in `state.json`**. `state.json` (x) holds only the submission checkpoint of §1.3.

| Field | Meaning | Rebuilt at restart by |
|---|---|---|
| `utxos` | `{ "chain_id:txid:idx": {chain_id, txid, index, amount, pubkey, dst, slot} }` | replay (local outputs) + `sync_from_y` (cross-chain imports) |
| `spent` | set of spent keys (local ledger against replay) | replay (`_execute` adds each to `spent`) |
| `imported` | cross-chain UTXOs **imported** by this chain (`{chain_id, txid, index, amount, pubkey}`), coming from CCI | **`sync_from_y`** (synced from y at startup; not in `data/header`) |
| `xout_seen` / `xin_seen` | cross-chain output/input keys already used (same convention as the circuit's two key trees) | replay |
| `auth_seen` / `used_auth_leaves` | used authorization leaves `auth_hash` (**the only** replay criterion) | **replay** (`_execute` collects by `auth_hash_of`; without rebuilding ⇒ old authorizations are reusable after a restart = duplicate issuance) |
| `src_headers` | synced source-chain block headers (the SPV source for CCI) | **`sync_from_y`** |
| `synced` | position synced from y | **`sync_from_y`** |
| `balance` | total coins on chain (enters the circuit state): `+CCI +auth_src −CCO −auth_sink` | replay (`_execute` maintains it, see §3) |
| `total_supply` | **same source and same value as `balance`** (one and the same quantity), a derived field kept only for `/state` compatibility, **not accumulated independently** | replay (`= self.balance`) |
| `next_idx` / `utxo_slots` | sequential slot counter / slot occupancy table | replay |
| `state_digest` | content digest of the **submission checkpoint** (covers `submitted_height` + `z0` **key by key as key=value** + the other state fields) | read `state.json` (mismatch ⇒ ignore the whole file) |
| `state_header_hash` | block-header hash of the checkpoint's height | same as above |
| `state_binding` | `H(state_digest, block-header hash)`: binds the checkpoint into the chain history | same as above |
| `schema_version` | on-disk format version | — |
| `acct_hist` | **the last 10 events per account** (`acct_hist_keep`); `/accounts`'s `history` reads it directly | replay (append per transaction, then trim to the last 10) |
| `used_decl_nonce` | ticket numbers already used by **offline tickets**: `{nonce_hex: millisecond instant of bts+N}` | replay (see §4.1; pruned on expiry) |
| `txid_index` | `txid → (height, index)`, for `/tx` `/ref` lookups | replay |
| `_pending_cco` | cross-chain output keys accepted but not yet in a block (to prevent double acceptance) | replay / `sync_from_y` |
| `auth_spv` | **authorization SPV witness** (y header + two Merkle paths), indexed by **authorization hash** | runtime cache: fetched from y's `/auth?hash=` at packing time. The witness lands with the block in the header's `auths[]` and is restored on restart |

> **How uniqueness is assembled** (expansion of the `xout_seen` / `xin_seen` row above): global uniqueness = each source chain proving itself + `src` as a slot-tag partition. `xin_key(ref, dst)` and `xout_key(txid, dst)` are **the same function** (`model.xin_key` calls `xout_key` directly); the same CCO has identical low-order key bits on both sides but a different tag (source side `XOUT_TAG`, import side the source-chain number), so it lands in a different partition and the two never overwrite each other; the consuming side only needs the `gated_insert` empty-slot assertion to decide "this output is consumed exactly once". A CCO has exactly one output, so `index` does not enter the key; `src` does not enter the key either and serves only as the tag — the paper writes a three-part address `[txid][index][source chain identifier]`, which means the same thing (for a single output `index ≡ 0`).

**Slot rules**: `xout`/`xin` = `slot_of(key, source chain, KDEPTH)` = **tag partition** + low-order key bits (same key and same source chain always give the same slot, preserving uniqueness; different source chains land in different partitions and never collide across chains); `utxo` uses a **sequential `next_idx`** (zero collisions, only ever incremented).

#### Where the authorization SPV lives

The authorization SPV (authorization leaf →(path)→ `root_y` →(y header commitment)→ `tree_y` root) is a **proof**, not transaction data — like the CCI SPV it stays at the chain/block level and does not enter the transaction (neither `txid` nor `auth_hash` contains it):

| Stage | Location |
|---|---|
| Packing | fetched from y's `/auth?hash=` into the `self.auth_spv` cache (key = `auth_hash`) |
| On disk | `auths[]` in `header/h{h}.json`, each entry carrying `spv` (absent from `data/tx*.json`) |
| Loading | `blk.auth_spv` restored from `auths[]` (looked up by tx) |
| Consumers | circuit `zkp.prove(auth_spv=…)`, TEE `verify_block(auth_spv=…)`; y checks issuance/redemption amounts against the block-level `auths` |
| Transaction | keeps only `auth.payload`; `Transaction.to_json()` strips spv |

The cache key is `auth_hash` rather than txid: one authorization can only be referenced by one transaction, and hanging different authorizations off the same txid would cross-contaminate them.

#### Authorization replay protection: the only criterion is `auth_hash` (the nonce only avoids tree-slot collisions)

**One authorization can be referenced by exactly one transaction.** Authorization identity = `auth_hash_of(auth)` = `BLAKE3(op, chain_id, amount, expiry_height, nonce)` (5 items, 0 when there is no authorization; it does not include the ECDSA signature / receiver / token / issue time). The full definition is in `CIRCUIT.md` §3.1.

| Where | Deduplication ledger | Granularity |
|---|---|---|
| Circuit | `xin` key tree, reserved partition `AUTH_TAG` (`gated_insert` forces an empty slot) | all history (`xin_root` carries across blocks) |
| Chain layer x | `auth_seen` (already in a block) + `used_auth_leaves` (in-pool contention during submission) | all history + within a block |
| y | `SPENT_AUTHS` (occupied on acceptance, persisted with the entry / rebuilt at restart) | all history |
| TEE | `used_auths` (ledger held by the enclave, append-only, enters `sd`) | all history |

- **`nonce` is not a replay credential**, merely a salt for the **issuing side to avoid collisions in the `AUTH_TAG` partition tree's slots (leaf positions)**. Slots are computed by **circuit depth**: `slot = AUTH_TAG·2^(KDEPTH−k) + auth_hash mod 2^(KDEPTH−k)`, with `k = ceil(log2(chains+2))` (254 chains ⇒ k=8, KDEPTH=62 ⇒ **2^54 leaves per partition**), bit-for-bit consistent with `circuit.rs`'s `k_tag` / `bit_of(key_m, d<KDEPTH−k)`. What it guards against is the collateral damage of "two **different** `auth_hash` values landing in the same leaf position", not replay. y's `_auth_slots_taken` does the lookup, and `authorize` switches the nonce on a collision (at most 64 times; an explicitly supplied nonce is refused outright). The full three-layer division of labour is in `CIRCUIT.md` §3. The consuming side does **not** maintain a set of used nonces.
- `auth_acc` (state z[12]) is the **within-block** authorization hash chain (cleared every block) used only to check "the auths x submitted == the ones actually used in the block"; it does not prevent replay.
- **Blocked at submission** (not left until block production): `used_auth_leaves` takes the slot the moment a transaction enters the pool ⇒ the pool can never hold two transactions referencing the same authorization; the block-level `DUP_AUTH` / `AUTH_REPLAY` are defence in depth. **A missing nonce is still refused** (`AUTH_NONCE_MISSING`), but that is payload completeness (the nonce is the 5th item of `auth_hash`, and y always fills it), not deduplication.
- **Occupying and releasing**:

  | Moment | Action |
  |---|---|
  | submitted into the pool | occupies `used_auth_leaves` |
  | block production succeeds | released (the leaf has entered `auth_seen` = used on chain) |
  | block production fails and rolls back | restored together with `_snapshot_state` |
  | authorization expired and dropped | released (it never made it into a block ⇒ the authorization is **not yet used**, so the client may resubmit the same one) |
  | evicted to make way for consolidation | released |

### 4.1 Transfer authorizations and the account view (likewise derived state, not stored in `state.json`)

The A→B transaction shape is fixed as `in[0]=A's UTXO (signed)` + `in[1]=B's UTXO (bare input, sig=null)` → `out[0]=B total` + `out[1]=A change (omitted when 0)`. **Crediting needs no participation from B; spending must be signed by A.** Address binding: `in[1].addr == out[0].addr` (a bare input must reference the recipient's own UTXO), `out[1].addr == in[0].addr`.

- **The declaration does not enter `txid`**: `decl` is merely an extra field of `TxIn` and the 20-element `txid` layout does not contain it ⇒ changing `remark/offline/nonce` does not change the transaction's identity, and the circuit inputs and `txroot` remain exactly the same.
- **Two kinds of replay keys**: **online** (whole-transaction signature) binds the spent UTXO's `txid` (it signs `txid‖H(remark)`) ⇒ a UTXO can be spent only once and a replay hits `UTXO_NOT_FOUND` directly, so **no** extra set is needed; an **offline ticket** (`offline:true`) does not bind the txid (so it still redeems if the UTXO changed after A signed) ⇒ replay is prevented by the ticket-number uniqueness set `used_decl_nonce = {nonce_hex: bts+N milliseconds}`, and a replay reports `DECL_REPLAY`. A ticket carries **two signatures** (σ_B quote + σ_A payment), separating authentication from replay protection.
- `used_decl_nonce` stores the **absolute millisecond instant of `bts + N`** rather than a boolean, so that "expired ⇒ cleared" works: every block trims entries with `expiry <= current height`, and the set does not grow without bound with the chain (expired tickets are rejected by `DECL_EXPIRED` anyway).
- **Two kinds of paired transactions (atomic packs)**, assembled at the entry point rather than patched at block end:

  | Pack | First transaction | Second transaction | Trigger |
  |---|---|---|---|
  | CCO reserve split | `self 1→2` (signature-free split) | cross-chain output `1in/1out` | `/cco` |
  | CCI landing (`/import` automatic) | `1in/1out` (cross-chain input → local address) | `self 2→1` (signature-free consolidation) | the address **already holds** one coin when landing automatically |

  The second transaction is fed by the first one's output (its `ref` points at its txid), so they **must be in the same block and in order**. `_tx_group_seq` records the order and `_group_tx_group_of` sorts by it; when a pairing breaks (`_repair_broken_pairs`, the old UTXO was taken by someone else) it drops the second transaction and lets the first one go into a block alone.
- **How in-block references pass `validate_tx`** (cases like "A transfers to B and C at once"): `validate_tx` only knows `self.utxos` (UTXOs already on chain), while the second transaction wants to spend the first one's change — which is not on chain yet ⇒ submitting it directly necessarily gives `UTXO_NOT_FOUND`. The fix is **not to relax that criterion** (which would amount to switching off the double-spend check) but **shadow execution**:

  ```python
  _snap = self._snapshot_state()
  try:
      self._execute(tx1, ts)     # temporarily execute the first tx ⇒ its outputs enter self.utxos
      self.validate_tx(tx2)      # at this instant tx2's inputs "exist"; all criteria run as usual
  finally:
      self._restore_state(_snap) # roll back; the ledger returns to its pre-submission state
  ```

  Not one rule has changed; what changes is "the ledger state at the instant of validation". At runtime `pack_block` sorts by `_tx_group_seq` → `_execute` runs **sequentially** ⇒ tx1's output lands in `self.utxos` first and tx2 spending it is legal by construction. Only one place still uses this trick: `_check_cco_pair` (split→cco); consecutive `/transfer` calls instead use "temporarily inject the pool's preceding output into the ledger" to advance the state (again without relaxing any rule).
- **The split structure of `validate_tx`** (the consensus judge; any change must keep the three parts independent): the body is down to "chain consistency → input loop (UTXO/offline valve/authorization form) → declaration alignment → exception decisions", with two blocks already extracted whole: · `_check_out_cross_keys(tx)` — strict uniqueness of cross-chain addresses (key level + slot level), forbidding CCI→CCO pass-through, amounts positive integers; · `_check_shape_and_conservation(tx, has_cco)` — ③b shape constraints (CCI/CCO strictly 1in+1out, one side empty for mint/burn, the 2in/2out template), `Σin == Σout`, duplicate txid. Those two blocks **depend only on `tx` / `has_cco` / `self`**, so they are a safe boundary that guarantees unchanged semantics; the remainder is not split further for now because too many intermediate values cross (add tests first before changing it).
- **Witness conventions for in-block references** (a pit that was hit): `amount_lookup` / `addr_lookup` are **witness helper tables** and must cover **every** UTXO referenced during this block's execution — including those **created by earlier transactions of the same block** (the reserve split out by `self 1→2` being spent by a CCO in the same block). `utxo_tree_in` (the accumulated UTXO root in z0) **must** keep the pre-block state and never be stuffed with in-block UTXOs (otherwise the root is discontinuous and y refuses). · The tree = "this UTXO existed at block start"; the lookup = "what is this UTXO's amount/owner". The **existence** of an in-block reference is guaranteed by inter-step constraints, not by the tree; but **reading the amount** can only come from the lookup.
- ★ **Missing entries no longer silently become 0 (three-level interception in the chain layer; before the change it took ~20s of proving to fail)**: · `zkp.missing_amount_keys()` — looks up per input, by exactly the same convention as `amt_of()` (cross-chain CCI inputs included); · **block production** `_pack_block`: still missing after filling ⇒ `ChainError(WIT_LOOKUP)` + **roll back this block** (not into the chain, not on disk, mempool/balances/UTXOs restored as they were). Better to skip a block this round than to land one that is doomed to fail proving; · **before proving** `_prove_and_submit_one`: a missing entry is judged a "deterministic failure" and **never reaches the proof backend**, with the log naming `(src, txid, index)`; the restart rebuild path only warns (it must not fail to start because of this); · `zkp._build_block()` backstop: if `amount_lookup` **is given it must be complete**, and a missing entry raises `WitnessLookupMissing` (`None` is the only self-consistent mode). `test_wit_amount_failfast.py` locks all three levels.
- ★ **Both witness-building paths must be filled**: block production `_pack_block` **and** restart replay `_load_from_disk` (the latter builds witnesses only for the tail with `h >= submitted_height+1`). Filling only the block-production path ⇒ after a restart, re-proving that "in-block split→cco" block reads an amount of 0, fails 3 times in a row, is judged a "deterministic failure" ⇒ fail-stop the whole chain (the block is already on disk and cannot be rolled back, so it can never be handed to y). Both places go through `Chain._fill_wit_lookups()` (which **returns** the still-missing keys after filling so the caller can fail fast); `test_witness_replay_chain.py` locks this consistency.
- **Consistency across the three tiers** (zk / tee / both): the block-level mechanisms above (paired transactions, in-block closure, in-block references) are **independent of the proof tier** — the TEE's independent recomputation (`tee_verify.snapshot_state` + replay in block order) handles in-block references. `e2e_cci_pair` and `e2e_multi_transfer` run **once in each of the three tiers**.
- **Atomic batch (`/transfer/batch`)**: one request, one lock, N transactions built in order. If any fails ⇒ `_snapshot_state` / `_restore_state` rolls the whole thing back (the mempool is copied wholesale, so even withdrawn consolidation transactions come back) and nothing half-done is left in the pool; on success all N enter the pool together. **It only guarantees submission atomicity** — it does not register pairs and does not force the same block; `_order_by_inputs` lets later transactions move to the next block, so completion may span blocks. Pair registration is reserved **only** for the two "address temporarily holds two coins" scenarios: CCI landing / CCO splitting. Concurrency precondition: the account's **ledger UTXOs are not occupied by user transactions in the pool** (`MEMPOOL_CONFLICT`); being occupied only by **consolidation** (`consolidate:`) does not count — that is the chain's own housekeeping, and `_submit` makes way for it.
- **Automatic CCI landing**: after `/import` writes an import-form UTXO to disk, the node immediately submits a `1in/1out` signature-free claim (`_auto_claim_cci`) turning it into a native UTXO of this chain. A cross-chain input cannot share a transaction with an in-chain input (circuit claim step), so this step cannot be skipped; but it is equal-amount, signature-free and involves no user input. When the payee address already holds a UTXO of this chain, `_submit` also pre-generates a `self 2→1` pair executed in the same block. The claim lives only in the mempool and is lost on restart ⇒ **the receiving chain self-heals**: after startup it sweeps `sweep_pending_claims` every 20s to finish them, and `/healthz.cci_unclaimed` shows the backlog. The sender stops after a successful push (`pushed.idx`); a duplicate delivery **verifies the package fully first (two-level SPV + y signature) and only then answers duplicate**, and **does no catch-up** (deduplication comes after verification ⇒ a trimmed or tampered package cannot earn a duplicate). No page entry point is needed.
- **In-block execution order**: `paired transactions (0) > CCI landing (1) > ordinary (2)` (`_prioritize`, stable sort). `_close_multi_utxo` at block end is still kept as a **fallback**: should a pre-generated pack fail, the end-of-block invariant still holds.
- **Move the whole group when it cannot be completed** (**pairs only**): a pair missing one transaction ⇒ the whole group waits for the next block (`_group_tx_group_of`); if a transaction's payee address is currently occupied by a pair ⇒ that transaction moves to the next block (`_defer_into_paired`), otherwise the address would end the block with two coins.
- **Multiple recipients = consecutive `/transfer` calls, no special endpoint needed**: `A→B + change`, `change→C + remainder`. Each transaction is automatically merged by `_with_credit_inputs` with the recipient's old UTXO, so "a recipient holding several coins" never appears; the change txid is finalised while the previous transaction is built (signatures do not enter txid) ⇒ at validation time it is temporarily injected into the ledger (no rule relaxed) and the N transactions complete **in the same block**. `_order_by_inputs` topologically sorts by "is the input available": those produced only by this block go after their provider; those this block cannot provide either **push only that one transaction**. This step is **mandatory**: `_execute` is fail-stop when "a local input is not in the UTXO set" (to prevent inflation), so not picking them out in advance makes every block throw and stalls the whole chain. **In one sentence**: pairs are only for CCI landing / CCO splitting (to avoid "an address temporarily holding two coins"); multiple recipients rely on the ordering of "referencing an output not yet produced" and need no atomic group.
- **One UTXO per account is a hard end-of-block invariant**: any entry point (transfer / issuance / cross-chain import / pending CCO reserve) may create a second coin **within a block**, and `_pack_block`'s **in-block closure** (`_close_multi_utxo`) converges it **inside the same block** with "two coins merged into one" — k coins ⇒ k−1 transactions in that block, exactly 1 at block end, **never across blocks** (hanging two coins across a block, the next block cannot form a 2in shape and `utxo_of()` only recognises one). Both inputs of a consolidation transaction are **bare inputs** (the amount returns 100% to the same owner, no signature needed). `auto_consolidate()` degrades to a **fallback**; `/accounts`'s `single_utxo_all` is there for observation.
- `acct_hist` is tallied only inside `_execute` (which is also where "who owns the spent UTXO" is visible) ⇒ **history needs no separate file**, replay rebuilds it naturally, and rollback reverts it with `_snapshot_state`.

## 5. State snapshot for the TEE (`block_data.state`)

Before producing a block, `tee_verify.snapshot_state(chain_id)` takes the **prior state** (before `_execute`), and the enclave uses it for independent recomputation:

```json
{"xout_seen": ["<hex>"], "xin_seen": [["<hex>", "<source chain>"]],
 "utxos": {"chain_id:txid:idx": {"chain_id","txid","index","amount","pubkey","dst","slot"}},
 "balance_in": 400, "next_idx_in": 3, "y_pubkey": "04…"}
```

The deduplication set is **not** provided with the snapshot: the enclave uses its own per-block accumulated `used_auths` (all-history authorization leaves) for point 9b, so the host cannot replay an old snapshot to "revive" a used authorization. `utxos` / `balance_in` etc. in the snapshot are still prior quantities supplied by the host and only serve block-level fail-stop.

The other `block_data` keys (**feed only the transaction-side data**): `chain_id / header / txs(to_json) / state / in_spv / cci_src_txs / y_headers / y_tee / mark`. `y_headers` + `y_tee` (per-CCI-aligned y block headers + y's own node signature) are the y-side anchor, and the enclave only verifies signatures. **`pub_ins` / `tree_y` are not passed** — both are zkp products, and the TEE verifies transaction plaintext directly without consuming proofs. Here `header` is the **5-field block header** (`chain/height/prev/txroot/ts`, without mark) and `mark` is a **separate key** (the same shape as the x→y submission).

## 6. Block header and the "mark"

> **The sole authority for the byte layout is [`SPEC.md`](SPEC.md) §2** (160B = 5×32B slots, u64 little-endian at the start of a slot, chain name left-aligned); this section covers only field **semantics**, the derivation of mark, and the three-stage commitment chain — do not write two copies of either.

| Object | Fields | hash / normalisation |
|---|---|---|
| **x block header** | `{chain_id, height, prev, txroot, ts}` | `H(chain_id, height, prev, txroot, ts)` (5 fields = `Block.core()`). x's own hash is not sent with the payload; y recomputes it from the same fields |
| **mark** | **submitted with the block**: in the x→y payload it sits in the same object as the 5-field header and does not enter the header hash | enters the **inclusion leaf** and the **multisig** |
| **y block header** | `{chain_id, height, prev, root_y, ts}` | `H(chain_id, height, prev, root_y, ts)` ⇒ **this hash is a leaf of `tree_y`** |
| **inclusion leaf** | `P(chain_id, height, prev, txroot, mark)` — the leaf of a source-chain x header inside some y block's `root_y` tree | the 5th element is **mark** (not a hash): `model.mark_to_fq()` normalises both forms into one field element |

The two forms of mark (normalised by `mark_to_fq`): **hash form** (64 hex chars) — this block has CCI ⇒ the value is the hash of the "existing y block" it depends on; **integer form** (`2` / `3`) — no CCI ⇒ the value is simply the balance predicate `v`.

★ **mark is a derived quantity, not an independent field**:

```
mark = (hash_y ≠ 0) ? hash_y : v
```

`hash_y` / `v` are both in the proof's **public inputs** (committed by the SNARK), `tee_verify`'s `derived.mark` uses the same formula as the circuit, and the enclave also folds it into the `mark_digest` signature. ⇒ **y does not have to "guess by format"**: it computes `ident` straight from `pub_ins` by the formula and compares it with the `mark` x sent — a mismatch means `mark_digest` / the inclusion leaf used a different value, and it is rejected outright; when the value is in hash form it further checks that "this y block hash was produced by this node".

`mark_digest = H(chain_id, height, prev, txroot, ts, mark)` is bound by the **TEE multisig** ⇒ changing mark or ts after the fact is caught by y's signature verification (ts is not inside mark, so it must enter the signed surface separately).

### 6.1 The two tiers obtain the value from different sources (zkp / TEE)

| Tier | Where mark comes from | Who guarantees it was not changed |
|---|---|---|
| **zkp / both** | y computes it **itself** from the proof's public inputs: `hash_y` or `v` (SNARK-committed) ⇒ it does not trust the `mark` x reports, and compares after computing | SNARK + inclusion leaf (5th element = mark) |
| **TEE** | the payload carries no proof to read ⇒ it takes the `tee.mark` returned by the enclave's recomputation | 3-of-4 multisig (`mark_digest` = 5-field header + mark) |

The two tiers have different trust roots (cryptographic commitment vs multisig endorsement), but y's criterion is unified into a single field element (`mark_to_fq`).

**Why the zkp tier does not let x report mark back**: sending mark along would work too, but y has to compute it from `pub_ins` anyway in order to compare — reporting it adds no information and adds one more untrusted input surface, so the prototype accepts only public inputs and derives it itself.

### 6.2 Correspondence with the paper's "three kinds of marker data"

The paper splits the marker into three presets (start / middle / end) plus `hash(y[h_m])`; the prototype collapses them into **a single derived quantity**:

| Paper | Prototype | Notes |
|---|---|---|
| `hash(y[h_m])` (with CCI) | the mark when `hash_y ≠ 0` | it is the hash of the y block being depended on |
| third preset (token remainder 0, end) | `v = 3` (balance == 0) | balance predicate |
| second preset (flow, no CCI) | `v = 2` (balance > 0) | balance predicate |
| first preset (no flow, start) | **not produced by the prototype** | the demo has tokens from genesis, so no block "without token flow" exists; a real chain will have them, represented by `v = 1` then |

The position and ordering of "start / middle / end" are **not given separate markers**; two things carry them: ① the anchored height of the `tree_y` prefix root — the anchor must already be in an earlier y block, and a reference later than the anchor is rejected outright; ② cross-block state-root succession — this block's `z0` must succeed the previous block's `zn`.

> **The inclusion leaf does not contain ts** (the leaf is fixed at 5 elements and the 5th is mark): an x header's ts is committed by "the header hash (which includes ts)", and that hash is anchored by the next block's `prev` and by y's `SRC.x_header_hash`; y's `b*.json` stores the full 5-field header for auditing and `recomputed hash` checks. A y header's ts, by contrast, **is** inside the `tree_y` leaf (point 8 recomputes `yb_t` in-circuit).

**The three-stage commitment chain** (one `tree_y` root is enough to prove "this `root_y` belongs to some real block on the y chain"):

```
tree_y root →(leaf = y header hash)→ y header →(commits root_y)→ root_y →(path)→ source-chain x block header
```

## 7. The y-side ledger

In-memory index (rebuilt from `header/` + `data/` at startup): `SRC[(chain_id, height)] = {header, x_header_hash, tee, chain_url, y_height, entry_index}`.

`b{yh}_{j}.json` (the body, **stores only the header**):

```json
{"header": {"chain_id": "x1", "height": 0, "prev": "00…00",
            "txroot": "<hex>", "ts": 1793443627, "mark": "2"}}
```

> Note: the `header` here is **y's own record structure** — besides the 5-field header it stores one extra parsed `mark` key.

`state.json` (y): `chains / utxo_root / xout_root / xin_root / balance / next_idx / pending / spent_nonces / tree_y_roots(length of the per-height root table) / schema_version` — y records just **one root per chain** (O(1)) and maintains no key sets and no deduplication. **The cumulatives are concentrated in this one file**, while per-block history is in `header/` + `data/`. The y side likewise has `state_digest` / `state_tip_hash` / `state_binding` (bound to the **y chain tip header hash**, i.e. the last leaf of the tree_y accumulator).

★ **tree_y verification uses the per-height root table `TREE_Y_ROOTS`**: `TREE_Y_ROOTS[h]` = the tree_y root at height `h` (append-only, covering **all history**). Verification semantics `∃ h1 ≤ H_current : TREE_Y_ROOTS[h1] == pub_ins.tree_y`; x builds its proof from the "current root", and root changes between submission and sealing do not affect verification. Persisted in `data/y/tree_y_roots.jsonl` (+ rolling digest `tree_y_roots.digest`), read back and verified at startup; only when the table is unusable does it fall back to per-block rebuild (see §12). Its length is still recorded in `state.json` (`tree_y_roots`) for self-check.

★ **Sealing order: `Y_BLOCKS.append` → `_tree_y_append` → write `AUTHS` → `save_header`**. The `exists` criterion of `/auth?hash=` is `AUTHS[leaf]`, while `tree_y_siblings` comes from `TREE_Y_LEAVES` (written by `_tree_y_append`). If `AUTHS` is written before the leaf is appended, there is a **millisecond-scale window** between them: a query at that instant gets `exists:True` plus **empty** `tree_y_siblings`, and the x side indexes by a fixed depth ⇒ `IndexError` ⇒ misjudged as a "deterministic proof failure" ⇒ fail-stop the whole chain (the block is already on disk and cannot be rolled back). x's `_auth_spv_from_y` has an additional length check (mismatch ⇒ 503, retryable) as a fallback for version mismatch.

★ **The cumulatives can be rebuilt from disk**: these scalars can also be rebuilt from `public_inputs` in `data/s{yh}_{j}.json` (`utxo_root` / `xout_root` / `xin_root` / `balance` / `next_idx`) since y stores complete proofs ⇒ a corrupted snapshot does not zero them (zeroing would make later blocks be judged "cumulative root discontinuous" and be **refused permanently**). Uniqueness is proven by each x chain in-circuit, and `txid` commits `chain_id` ⇒ each chain judging for itself yields global uniqueness.

## 8. Proof package `s{yh}_{j}.json`

```json
{"chain_id": "x1", "height": 0,
 "proof": {
   "backend": "binius64",
   "z0":      ["<19 elements>"],                  // starting state of this block (z[15..18] = header chain + ts + auth_root anchor; 0-based)
   "public_inputs": {
     "chain_id": "<32B>",
     "xout_root": "<32B>", "xin_root": "<32B>", "utxo_root": "<32B>",
     "balance": "<32B>", "v": "<32B>", "next_idx": "<32B>", "tx_count": 1,
     "txroot": "<32B>", "tree_y": "<32B>", "hash_y": "<32B>", "height_y": "<32B>",
     "block_hash": "<32B>",            // z[15]: in = previous block's header hash, out = this block's header hash (recomputed in-circuit)
     "prev_height": "<32B>",           // z[16]: in = previous block's height, out = this block's height (height==prev+1)
     "prev_ts": "<32B>",               // z[17]: in = previous block's ts (0 at genesis), out = this block's ts; the input state must satisfy ts > prev_ts
     "auth_root": "<32B>",             // z[18]: same root as xout_root/xin_root (the merge-uniqueness tree)
     "auth_acc": "<32B>",              // final state of the authorization hash chain (committed by the SNARK)
     "auth_mint_sum": "<32B>",         // block-cumulative issued amount Σmint (committed by the SNARK)
     "auth_burn_sum": "<32B>",         // block-cumulative redeemed amount Σburn (committed by the SNARK)
     "auth_mint_total": 1000, "auth_burn_total": 0,   // audit fields (not a security basis)
     "auth_nonces": ["<hex>"]                        // audit fields (not a security basis)
   },
   "witness_digest": "<hex>",
   "snark": {"circuit_id": "poc_xaddr_k62_d64_t16_y12_ty32_n254_<impl>_blake3",
             "num_steps": 1, "proof_b64": "<≈12 KB base64>",
             "vk_digest": "<hex>", "z0_hex": ["<19 elements>"], "zn": ["<19 elements>"],
             "zk_exe": "<demo>/zkp/bin/zk_binius.blake3"}
 },
 "tee": {"signers": ["t1", "t2", "t3"], "multisig": "<48B hex>", "t": 3, "n": 4}}
```

- `snark` appears only when `backend=binius64`; `python-noproof` (tests) has only `public_inputs / z0 / witness_digest`, with no SNARK. **The TEE tier stores no proof at all**: x's submission payload has no `proof` field (see `_tee_only()` in `chain.py`) and the `s` file has only `tee`; a `pub-ins-only` proof package is rejected outright by `zkp.verify`.
- The **19 state fields** of `public_inputs` (= `STATE_NAMES`, plus audit fields such as `auth_mint_total` / `auth_burn_total` / `auth_nonces`) and `zn` must be element-wise equal (y's continuity check). **This block's height `height` has been demoted to a witness and is not in `public_inputs`** (it is nailed down by `prev_height`'s final state and the block-header hash).
- `public_inputs.chain_id` is a **64-character field-element hex** (=`fq_to_hex(fq_str(chain_id))`), **not** the raw string `"x1"`; y's `verify` compares using `fq_to_hex(fq_str(header["chain_id"]))` by the same convention (contract in `CIRCUIT.md` §7).

## 9. `ref/`: referenced source-chain data

```json
// r{h}_{j}.json —— the referenced source CCO transaction (plaintext, recomputable)
{"kind": "referenced_tx", "src": "x1", "txid": "<hex>", "index": 0,
 "src_height": 2, "src_hash": "<hex>",
 "src_header": { … }, "src_tx": { … },
 "state_header_hash": "<= src_hash>", "state_digest": "<hex>", "state_binding": "<hex>"}

// s{h}_{j}.json —— the two-level SPV proof package
{"kind": "spv_proof", "src": "x1", "txid": "<hex>", "index": 0,
 "src_height": 2, "src_hash": "<hex>",
 "y_header": { … }, "y_tee": { … },
 "y_inclusion": {"y_height": 2, "index": 3, "included_root": "<root_y>", "siblings": [ … ]},
 "x_header": { … },
 "x_tx_spv": {"out_index": 0, "tx_index": 0, "siblings": [ … ],
              "txroot": "<hex>", "leaf": "<txid>"},
 "state_header_hash": "<= src_hash>", "state_digest": "<hex>", "state_binding": "<hex>"}
```

The three files are **one import at different stages**, and only one of them exists at any moment:

| File | Semantics | Lifecycle |
|---|---|---|
| `ref/imp_{src}_{t16}_{i}.json` | an **unspent** import (spendable index) | written by `import_cco`; deleted once a CCI spends it |
| `ref/r{h}_{j}.json` | **source transaction plaintext + source header** of a spent import | written when the CCI lands in a block, **never pruned** |
| `ref/s{h}_{j}.json` | **two-level SPV paths** of a spent import | same as above |

★ The precondition for deleting `imp_` is precisely that r/s are already complete: `chain._read_ref_pair()` aligns the two by `(src, txid, index, src_height, src_hash)`, recomputes `amount/addr/txid` from r, re-checks "source tx ∈ source block txroot" from s, and rebuilds a **read-only view** isomorphic to `imp_` (**writes nothing to disk, does not enter `imported`**). Replay (`_load_block_imports`) and re-proving historical blocks (`_collect_cci_refs`) both go through this path ⇒ they depend neither on y nor on the already-deleted `imp_`.

★ **Integrity**: r/s each carry `state_digest` (a digest of their own contents) + `state_binding` (= H(digest‖source block-header hash)), checked first at load and refused on mismatch (no silent book-building), the same convention as `imp_`'s three-way check. Old-format files (without a digest) are accepted only when the txid / header hash / L1 path all recompute correctly, and are upgraded in place to the digest-bearing format.

`ref/` serves two paths at once: the witness source for ZK proofs and the TEE's independent recomputation (**not an out-of-ledger step**). **Only x nodes have `ref/`** (y never touches transaction plaintext). `GET /ref` only allows reading the flat files `r<height>_<index>.json` / `s<height>_<index>.json` under **this node's** `ref/`; parent directories, subdirectories and any other filename are refused outright (`x_node.api_ref` whitelist + `Storage.ref_path`'s realpath check, two layers).

## 10. Accounts and addresses

```
user_master = H( node salt ‖ 48B(node private key) ) mod N
user_priv(uid) = H( user_master ‖ uid ) mod N            // 256k1
```

`user_master` is derived from **this node's private key** ⇒ the http / sim tiers produce **exactly the same** addresses; changing the convention requires clearing data (addresses change, and the ownership of old UTXOs no longer lines up).

The `pubkey` field of a UTXO allows two forms: a 65 B public key (`04…`) or a userId handle (UTF-8, e.g. `alice`). When off-chain `validate_tx` meets a handle it computes the public key on the fly with `derive_user_pub(master, uid)` and then verifies; the circuit commits bytes only.

### 10.1 BLS12-381 identity keys (the identity proof for offline tickets)

```
master    = SHA256("xchain-bls-master-v1|" ‖ seed) mod r or 1   // seed = str(user_master)
q(id)     = hash_to_scalar(id)          // scalar, publicly computable
d(id)     = master · q(id) mod r        // 32B scalar, only the KGC can compute
P_pub     = master · G2                 // G2 compressed 96B, public (bls_pub of GET /identity)
H(m)      = hash_to_G1(m)               // message → G1 point
σ(m)      = d(id) · H(m)                // G1 compressed 48B
verify    : e(σ, G2) == e(q(id)·H(m), P_pub)     // equivalent form; blspy avoids GT exponentiation
```

- **The same seed, different domain label** as 256k1's `user_master` (`xchain-bls-master-v1|`); a leak on either side does not directly give the other. When `blspy` is missing, `bls_master/bls_pub = None`, offline tickets are refused (`BLS_UNAVAILABLE`) and online is unaffected.
- `id` = userId (UTF-8) or a 65 B public key hex — both address forms can sign offline tickets.
- **Ticket number** `nonce = bts(6B)‖rand(10B)` (16 B): `bts` is a millisecond time (`0 < bts < 2^48`) and `rand` an 80-bit random (`0 < rand < 2^80`). The chain layer only parses the structure (length 16 B, both segments non-zero, otherwise `DECL_SEQ`) and deduplicates by `(addr, nonce)`; **the format and uniqueness responsibility are in [`OFFLINE-MODEL.md §6`](OFFLINE-MODEL.md)**.
- **Business limits**: per ticket `≤ offline_max_amount` (default 200) and `now < bts + N` (N from the issuer address) are **chain-layer** checks (`DECL_AMOUNT_CAP`); the balance threshold (`DECL_KEY_BALANCE`) and the daily issuance count (`DECL_KEY_QUOTA`, persisted in `<data_root>/offline_quota.json`) are issuing-software policy. x has only UTXOs and no negative balance ⇒ an overdraft model must stay in the offline system, and x only accepts the operator's online net settlement (see `OPS.md` "limits and settlement model for offline tickets").
- **Algorithm and mode are tightly bound**: online must be a secp256k1 / 64 B **whole-transaction** signature (verification key = UTXO owner); offline tickets must be BLS12-381, and **v2 is two 48 B signatures**: `b_sig` (B's quote, covering `to/amount/expiry/nonce/bts/H(remark)`) + `signature` (A's payment, covering only `chain‖H(quote)`). Verification keys = `P_pub` + the respective `b_id`/`from_id`. Crossing them over is always `BAD_PERMIT`; a missing `b_sig` defaults to `DECL_QUOTE_MISSING`.
- **The quote payload `B_payload` and the ticket number are two dimensions**: `B_payload` binds the business fields (amount/payee/expiry/number/time/memo), while `nonce` carries only "number uniqueness"; both enter the signature ⇒ A changing either one voids it.

## 11. Invariant list (check against this when troubleshooting)

1. `txid` = H(20 elements, last one `ts`), and `txid ∈ txroot` (point 9).
2. `utxo` leaf = `P(txid, idx, amount)`; spending = check presence + delete leaf; creation slot = `next_idx`.
3. Every transaction has `Σin == Σout`; every amount < 2^64; `balance ≥ 0`.
4. `xout`/`xin` keys are each inserted only once (empty-slot check); a cross-chain output has `dst == selfID`.
5. `z0.* == previous block's zn.*` (`xout`/`xin`/`utxo` roots + balance + next_idx).
6. With CCI ⇒ `mark == hash_y`; otherwise `mark == v`, and `mark_digest` is bound by the multisig.
7. y stores headers only: `b*.json` must contain no transaction fields such as `amount/pubkey/signature/remark`.
8. Shape gate: in-chain ≤2_in/≤2_out (payment + change); CCI/CCO strictly 1_in + 1_out, and the CCO amount == the input amount (change goes through in-chain transactions).
9. **≤1 UTXO per account (hard end-of-block invariant)**: `Σbalance == total_supply` and `accounts().single_utxo_all` is true. Two coins are allowed temporarily inside a block but **must converge within the same block** (`_close_multi_utxo` adds a `self 2→1`); still more than one at block end ⇒ that block must not be persisted.
10. **Declaration shape**: one transaction carries at most 1 declaration and it must be on `in[0]` (`SHAPE_INPUT_ORDER`/`MULTI_DECLARE`); a bare input (`sig=null`) may only belong to `to` (`BARE_NOT_RECIPIENT`), and without a declaration only same-account consolidation is allowed (`BARE_MIXED_OWNER`); `to` cannot be oneself (`SELF_DECLARE`); outputs align element-wise as `[B total, A change]` (`DECL_OUTPUT_MISMATCH`); `remark` must match the one inside the declaration (`REMARK_MISMATCH`).

## 12. Can proving continue after a restart (what ZK inputs depend on)

ZK continuity requires two things: **this block's z0 == the previous block's zn**, and `z[15]/z[16]/z[17]` (`block_hash` / `prev_height` / `prev_ts`) stringing the x header chain and ts together — in-circuit `height == prev_height + 1`, `zn.block_hash = H(chain,height,prev,txroot,ts)`, and y recomputes the same value from the block header and compares; `z[17]` `prev_ts` likewise succeeds the previous block's ts, with the block start enforcing this block's `ts > prev_ts`. z0 is **19 elements** (`STATE_NAMES`; 0-based; this block's `height` has been demoted to a witness), and every one of them is either **already on disk** or **fetched fresh each time** — none depends on history that exists "only in memory":

| z0 component | Source | Where it comes from after a restart |
|---|---|---|
| `xout_root` / `xin_root` | trees built from the `xout_seen` / `xin_seen` key sets | **replay `data/`+`header/`** to rebuild both sets |
| `utxo_root` | the current UTXO set + `utxo_slots` | **replay** rebuild (local outputs) + `sync_from_y` (imports) |
| `balance` / `next_idx` | on-chain cumulatives | **replay** (`_execute`; mint/burn included) |
| `v` | derived from `balance` (>0⇒2, =0⇒3) | derived, nothing to store |
| `txroot` | this block's txroot | computed on the fly |
| `tree_y` / `hash_y` / `height_y` | fetched once from y **at packing time** and snapshotted with the witness (`_gen_witness[h]["cci_anchor"]`, always 0 for non-CCI blocks) | with a snapshot ⇒ used directly; a block resubmitted after a restart has no snapshot ⇒ **fetched at proving time** (y must be reachable) |
| `chain_id` | this chain's id (config) | config |

> ★ **Replay must use the same conventions as live execution**: `is_mint`/`is_burn` are re-derived from "has auth and no input / no output", and `auth_seen` is re-collected from the block's authorization transactions via `auth_hash_of(tx.auth)`.

The witness's other inputs work the same way: Merkle paths are computed from the trees above; input amounts/ownership are read from `utxos`; of the two-level SPV, the "source block header ∈ `root_y`" path (`y_inclusion`) and the tree_y path **come as a pair** from the packing-time snapshot, while only the "source tx ∈ source block txroot" path comes from the local `ref/`: unspent ones from `imp_`, spent ones rebuilt from `r/s` (`_read_ref_pair`).

**Runtime state** (is it persisted / what happens if it is lost):

| Data | What happens if lost |
|---|---|
| `mempool` (unpacked transactions) | transactions disappear (not on chain, must be resubmitted after a restart) — lost together with the `xout_pending`/`xin_pending` reservation sets, so the state stays self-consistent |
| y's `pending` (accepted but unsealed) | **persisted on every acceptance** (`state.json` + `tmp/` written together: `tmp/` holds the entry itself, `state.json` holds the progress). At restart it first rebuilds `SRC/CHAINS` from the on-disk history, then re-registers leftover pending as "accepted" and re-seals ⇒ there is no "chain_seq falls back to an already-sealed height, all later x blocks are rejected and it never self-heals"; `SIGTERM` seals before exiting. When the snapshot is untrustworthy, pending is **rebuilt from `tmp/`** |
| x's `pending_y` (this height not yet accepted by y) | **only the height is recorded** (`data/<chain>/pending_y/h<height>.json`, contents just `{height, chain_id, note}`). ★ **The payload is not stored**: it contains a ~19 KB proof, and **since the block was not persisted the payload cannot be rebuilt to the same proof**; an unaccepted block was never persisted at all (transactions went back to the mempool), so the next block production **regenerates** the proof and resubmits ⇒ semantically equivalent to a resubmission, and it guarantees the proof y receives matches **exactly** the block that eventually lands |
| y's `TREE_Y_ROOTS` (per-height root table) | persisted in `data/y/tree_y_roots.jsonl` (one line "height root-hex") + `tree_y_roots.digest` (`{count rolling digest}`); **appended in O(1) when sealing**, read back and digest-verified at startup. The digest `d_h = H(d_{h-1}, root_h)` covers **every** intermediate root — looking only at the table's tail root cannot detect a modified intermediate entry, and one wrong intermediate root equals accepting a root y never produced. Missing table / digest mismatch ⇒ automatic fallback to "per-block rebuild" and a rewritten copy; `Y_VERIFY_TREE_Y=1` forces the per-block path for auditing |
| x's `state.json` (submission checkpoint) | if the digest / header binding / binding value mismatch in any way ⇒ **the whole file is ignored**; then it **reconciles with y** (`/state`'s `chains[this chain].last_height`) to correct `submitted_height` and persist it ⇒ no need to re-prove historical blocks (y only accepts `height == chain_seq+1`; when re-chasing from h0, y answers "this block was already submitted", x treats it as included, but each block wastes ~18s). If reconciliation is unavailable (y not started) ⇒ the submit thread retries each round and **proving does not start before reconciliation succeeds** (block production is unaffected). **x's ledger is not here anyway** (full replay every time) ⇒ losing the checkpoint does not affect ledger correctness |
| y's cumulatives (`utxo_root` etc.) | can be **rebuilt** from `public_inputs` in `data/s{yh}_{j}.json` ⇒ a corrupted snapshot does not zero them (zeroing ⇒ later blocks judged "cumulative root discontinuous" and permanently refused) |

**The two paths for rebuilding tree_y at startup** (after `load_from_disk()` has loaded `Y_BLOCKS`):

| Path | Approach | Cost |
|---|---|---|
| fast path (default) | `build_tree_sparse` **builds the tree in one shot** + read back the root table and its digest | 2.45 ms/block (tree) + 2.44 ms/block (digest) |
| fallback (table missing / digest mismatch / `Y_VERIFY_TREE_Y=1`) | start from an **empty tree** and append block by block, recording the root per height | 50 ms/block |

Why the fast path cannot compute the table along with the tree: `build_tree_sparse` only yields the **last** root and cannot produce the sequence of prefix roots; yet acceptance has to answer "did y ever produce `pub_ins.tree_y`", covering all historical heights ⇒ the table must come from a by-product of sealing. The fast path therefore saves "recomputation", not "the table". The fallback path **must not** use `_tree_y_rebuild()` — it builds from the full `Y_BLOCKS` and would record the last root for every height (degrading the table to "only the current root is recognised"), so it has to append block by block from an empty tree.

> These are the historical costs of the **removed pure-Python reference implementation**, kept for comparison only; real proving runs in `zk_binius` (Rust), the Python side no longer does 254-bit modular exponentiation and **no longer needs `gmpy2`**.

Startup also has two fixed, unavoidable costs: **recomputing every y header hash** (6.5 ms/block — it is the leaf of `tree_y`), and **recomputing every x header hash** (5.9 ms/entry — used for the `SRC` index and proof-package binding). Signatures verify the ECDSA of **only the chain tip** (3.4 ms, once): the y block-header hash commits `root_y`, and `root_y` is the Merkle root of all x entries in that block ⇒ one signature anchors the whole block, and the y header's `prev` chain then anchors the whole chain. So it does **not** re-verify the TEE multisig of every x entry (285 ms/entry, and it would only additionally prove "the TEE did verify it back then", with no increment to state correctness). `Y_VERIFY_TEE_ALL=1` reverts to the full mode (per-block y signature + per-entry signature) for auditing.
