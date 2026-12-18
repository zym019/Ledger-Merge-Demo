# Circuit and proving

> Circuit itself: `zkp/src/{circuit,gadget,chip,main}.rs`; witness and payload: `chain/zkcore/{step_xaddr,zkp,zk_binius,zk_export}.py`. The proof system is **binius64 (M4 sub-circuits + FRI)** and the application hash **BLAKE3-256** (full 256 bit, no truncation) — this project has only this one backend.
> Persistence and restart are in `DATA.md`, test entry points in `OPS.md`, the error envelope and HTTP mapping in `API.md §4`. The numbers in this document are the actual values of the current implementation.

## 1. Overview: one step = one transaction

- **A step is one transaction = one chip** (sub-circuit `build_m4`); the block-level circuit only strings chips together; **N transactions in a block = one proof** (sliced into chunks, §4).
- Circuit size is **independent of the transaction count** (O(1)) ⇒ it never hits the verifier's 63-bit wiring-address ceiling; the price is that proof memory ∝ instances per chunk, hence the `chunk` slicing that keeps the steps per chunk down.
- Public inputs = `z0 ‖ zn`, **19 elements** each (0-based `z[0..18]`), 4 u64 per element ⇒ **152 u64 = 304 32-bit words = 1216 bytes** in total (`log_public_words = 8`); a "value" = **32 bytes little-endian** = 4×u64 — no field elements, no curves, no pp/vk files (§5.5); a range check is just `assert words[1..3] == 0` (3 ANDs per value), and summing uses two 128-bit limbs with `hi == 0`.

### 1.1 Public state (arity = 19)

```text
z = [xout_root, xin_root, utxo_root, balance, v, txroot, tree_y, hash_y, height_y,
     chain_id, next_idx, tx_count, auth_acc, auth_mint_sum, auth_burn_sum,
     block_hash, prev_height, prev_ts, auth_root]          # 19 elements; the order is the z[] index
```

> ★ **This block's height `height` is not a public input** (it was z[15] and has been demoted to a **witness**): ① it enters the block-header hash `zn[block_hash] = H(chain, height, prev, txroot, ts)` (the verifier recomputes it from the block header); ② `height == z0[prev_height] + 1` (non-genesis); ③ the final state `zn[prev_height] = height` ⇒ **the value is still publicly visible** (as the final state of `prev_height`). The `expiry` criterion uses the same witness line.

`prove` writes the 19 state elements into `pub_ins` (hex big-endian / decimal audit view); `zn` and `pub_ins` are compared element by element at the end of `zkp._verify_rust` (a missing key is False), and the **semantic checks** are split across the three y-side layers (last column of the table).

| # | Field | Meaning | y-side criterion (function + semantics) |
|---|---|---|---|
| 0 | `xout_root` | accumulated root of cross-chain **output** keys (insert-only) | `_verify_zk_attest` ⑤c': `z0[0] == XOUT_ROOT[chain]` (previous block's final state) |
| 1 | `xin_root` | accumulated root of cross-chain **input** keys (insert-only; also serves as the **authorization uniqueness set**, §2.2) | ⑤c': `z0[1] == XIN_ROOT[chain]` |
| 2 | `utxo_root` | accumulated root of in-chain UTXOs (leaf deletion: one spent = one fewer) | ⑤c: `z0[2] == UTXO_ROOT[chain]` |
| 3 | `balance` | **commitment** to the accumulated balance `H(balance, salt)`, accumulated across steps | ⑤c'': `z0[3] == BALANCE[chain]`; the first block uses `genesis_bal_commit` |
| 4 | `v` | mode bit: `v=2 ⇒ balance>0`; `v=3 ⇒ balance=0` (derived from the balance, not self-reported) | `∈ {2,3}`; and serves as `mark`'s no-CCI branch (`mark = hash_y ? hash_y : v`) |
| 5 | `txroot` | **accumulator of the in-block tx tree**: initial value = empty tree root (enforced by y), one transaction inserted per step, final state = this block's txroot | `verify` ②: `pub_ins.txroot == header.txroot`; `z0[5] == EMPTY_TX_ROOT` |
| 6 | `tree_y` | accumulated root of the y block-header tree (the only public input on the y side) | ⑧: `tree_y_root_height(pub_ins.tree_y) >= 0` (must be a root y has produced) |
| 7 | `hash_y` | hash of the **highest** y block header referenced by this block's CCI (rolled to the maximum in-circuit) | ⑧: `hash_y ∈ Y_BLOCKS` (a real y header hash) |
| 8 | `height_y` | the same header's height | ⑧: `Y_BLOCKS[hash_y].height == height_y`, and `height_y <= tree_y anchor height` |
| 9 | `chain_id` | this chain's identifier `fq_str(chain_id)`, constant per step | `verify` ①: `pub_ins.chain_id == fq_to_hex(fq_str(header.chain_id))`; `z0[9]` likewise |
| 10 | `next_idx` | UTXO sequential slot counter (append-only) | ⑤c'': `z0[10] == NEXT_IDX[chain]` |
| 11 | `tx_count` | **in-block transaction counter** (0,1,2,…): point 9 uses it to nail "slot == step index" | ⑤c-0b: `z0[11] == 0`; `zn[11] == len(txs)` (= number of proof steps) |
| 12 | `auth_acc` | **authorization hash chain**: initial value 0 every block (enforced by y), advanced only on `auth_en=1` steps | ⑤: `z0[12] == 0`; `zn[12] == auth_acc_of(auths y verified)` |
| 13 | `auth_mint_sum` | block-cumulative issued amount (non-negative), accumulated only on mint steps by `auth_amt` | ④b-zk: `z0 == 0`; `zn == y's sum per op` (same as `auth_mint_total`) |
| 14 | `auth_burn_sum` | block-cumulative redeemed amount (non-negative), accumulated only on burn steps | same as above (burn/redeem) |
| 15 | `block_hash` | **x header-chain anchor**: in = previous block's header hash (0 at genesis), out = **this block's** header hash `H(chain,height,prev,txroot,ts)` (the circuit computes it) | ①c: `pub_ins == block_header_hash(header)`; ⑤c-0e: `z0[15] == header.prev`, and for non-first blocks `== previous block's x header hash` |
| 16 | `prev_height` | previous block's height: in = `height-1`, out = `height`; the circuit asserts `height == prev_height + 1` | ①c: `pub_ins == header.height`; ⑤c-0e: `z0[16] == prev_height-1` (0 at genesis) |
| 17 | `prev_ts` | previous block's ts: in = the previous block's ts (0 at genesis), out = **this block's ts**; the block start asserts `block_ts > z0.prev_ts` (strict), at genesis `z0.prev_ts == 0` | ①d: `pub_ins == header.ts`; ⑤c-0f: `z0[17] == previous x header's ts` (0 at genesis) |
| 18 | `auth_root` | uniqueness tree root (insert-only; the same root as `xout_root` / `xin_root`, bound by an in-circuit `assert_eq`) | ⑤c': `z0[18] == AUTH_ROOT[chain]`, and the three slots satisfy `z0[0]==z0[1]==z0[18]` |

Three cross-block invariants: `z0.{xout_root, xin_root, auth_root, utxo_root, balance, next_idx} == previous block's zn.*` (y checks continuity separately, `AUTH_ROOT` included — three slots share one root and every slot must be continuous); `z0.tx_count == 0`, `z0.txroot == empty tree root`, `z0.auth_acc == 0`, `z0.{auth_mint_sum, auth_burn_sum} == 0` and `z0.height == block height` are checked by y.

The starting-point constraints (`z0`'s `tx_count` / `txroot` / `auth_acc` / `auth_mint_sum` / `auth_burn_sum` / `block_hash` / `prev_height` / `prev_ts` / `auth_root`; **`height` has been demoted to a witness and is not among them**) are each nailed down once, **self-sufficiently**, by `zkp._verify_rust` and by the y-side `_verify_zk_attest` (a verification function cannot rely on the caller remembering to check); the final state's authorization set and net issued amount are folded/summed by the y-side `_verify_zk_attest` against the auths it verified itself ⇒ two layers, verification side plus y.

> `tree_y` may be a **historical root** (a prefix root): y may have sealed more blocks between x taking the root and y accepting the block, so the two roots differing is normal; as long as that root is in y's per-height root table and `height_y <= that root's height`, it is accepted.

**Initial value and rolling of `hash_y` / `height_y`** (z[7]/z[8], point 8):

* **The block start must be 0** (`hash_y.in0` / `height_y.in0` assertions gated by `at_first01`) — 0 is the **null sentinel** for "this block references no y block", not "y block number 0"; without nailing it a prover could pre-set a real y header hash to fake "this block referenced it".
* **Carried across steps within the block, rolled to the maximum**: each step reads `z[S_HASH_Y] / z[S_HEIGHT_Y]` (the state after the previous transaction) and overwrites it with this step's `y_hdr` / `yb_h` only when `gate = height_ge ∧ en_y`, otherwise **passing the old value through**; two 32-bit range assertions pin `height_ge` to a unique solution (`gate=1 ⇒ yb_h ≥ current value`; `gate=0 ⇒ yb_h ≤ current value`) ⇒ "take the maximum" is genuinely enforced, and in-block CCIs may come in any y-height order (not necessarily increasing).
* y derives the mark from it: `mark = (hash_y != 0) ? hash_y : v` (`y_node.submit_block` ②', the same formula as `tee_verify`) ⇒ `hash_y == 0` ⇔ this block has no CCI.

### 1.2 The x header chain and ts monotonicity close inside the proof (z[15]/z[16]/z[17])

These three are not "the block header copied again" but quantities **carried over from the previous block's state and recomputed by the circuit**:

```text
inside the block (each step):
    zn.block_hash   = H(chain, height, prev_block_hash, txroot_out, block_ts)
    zn.prev_height  = height
    zn.prev_ts      = block_ts            # handed to the next block as "the previous block's ts"
block start (only the tx_count == 0 step has these gated assertions with meaning):
    height == z0.prev_height + 1          # skipped for the first block
    block_ts > z0.prev_ts                 # strictly increasing; skipped for the first block
    range32(block_ts - z0.prev_ts - 1)    # a u64 underflow fails (equal/going back are both blocked)
    z0.prev_height == 0  and  z0.block_hash == 0  and  z0.prev_ts == 0   # genesis anchor
    prev_block_hash (witness) == z0.block_hash      # nails "the previous block's hash" into this block
```

* `prev_block_hash` / `block_ts` are **witnesses**, not public inputs: they only serve to compute `block_hash`, and changing them changes the computed header hash, which y recomputes from the block header ⇒ tampering is necessarily rejected.
* The cross-block direction relies on `z0 == previous block's zn`: this block's `zn.block_hash` is the next block's `z0.block_hash` ⇒ **swapping prev, skipping a height or changing ts all require recomputing the whole block proof**, no longer relying on y's bookkeeping.
* y checks three external bindings separately (`zkp.verify` ①c/①d + `_verify_zk_attest` ⑤c-0e/⑤c-0f): `pub_ins.block_hash == H(block header)`, `z0.block_hash == header.prev`, and for non-first blocks `z0.block_hash == previous x header hash` (y's own `SRC`).
* ts monotonicity likewise does not rely on y's bookkeeping: `z0.prev_ts` is carried from the previous block's `zn.prev_ts`, and the y-side `_verify_zk_attest` verifies it once more against the previous x header's ts as recorded by y itself; chain-layer block production takes `max(now, prev_ts+1)`, the same strict convention as y ③b and TEE point 0c.
* Scale: the circuit is **162,493 AND** (chip-mode circuit is a single copy, independent of step count) (`62/64/16/12/32`, 254 chains; `n_chip_inout=2,616`, `n_names=616`). At the same parameters, merging into one tree + naming `auth_root` separately saves about 12%, demoting `height` to a witness saves 8 public words, and carrying the accumulator across steps costs +1 AND. Measured on a 3-step block: prove ≈5.2 s, proof ≈355 KB (128-bit security, 4 vCPU / 8 GB, AVX2); cost details in §6.

## 2. Hashing and the three uniqueness key trees

### 2.1 How one hash is computed (both sides must agree byte for byte)

```text
H(x1..xn) = BLAKE3( concat( int(xi).to_bytes(32, "little") ) )
value = int.from_bytes(digest, "little")        # full 256 bit, no truncation
```

* The hash is **not truncated and not reduced mod anything**: `hashing.py` returns a plain int (`[0, 2^256)`), which is 4×u64 in the circuit; any modular/field arithmetic on a hash diverges from the circuit.
* A Merkle node = `H(left, right)` (64 B = 1 block); an empty leaf uses **0** (not a zero-subtree root).
* The off-chain reference implementation `gadget.rs::native_hash` and the in-circuit `blake3_fixed` must agree byte for byte; `zk_binius hash --inputs <hex,...>` cross-checks them standalone.

### 2.2 Uniqueness key trees (xout / xin / auth: one slot scheme, different tags)

All three key classes use "hash → leaf position → `gated_insert` empty-slot assertion" to decide uniqueness: slot = `low (K−k) bits of the key ++ tag bits`, and inserting the same leaf a second time ⇒ the empty-slot assertion fails ⇒ **failure at proving time**; the only differences are which tree it lands in and which tag is used.

| Partition | Key | tag | Lands in | Uniqueness | Depth |
|---|---|---|---|---|---|
| `xout` | `H(txid, dst)` | `XOUT_TAG = n = 254` | `xout_root` (merged tree) | no repeated cross-chain output | 62 |
| `xin` | `H(ref_txid, dst)` (the same function) | `tag(source chain 0..n−1)` | `xin_root` (merged tree) | no repeated cross-chain input | 62 |
| `auth` | `auth_hash` | `AUTH_TAG = n+1 = 255` | `auth_root` (merged tree) | no authorization replay | 62 |

`xout_root` / `xin_root` / `auth_root` are **three separately named state elements** (`S_XOUT=0` / `S_XIN=1` / `S_AUTH_ROOT=19`) that **hold the same root of the same merged tree**: the circuit's final state writes `uniq_root` into all three slots and binds the three copies of 4 words with `assert_eq` (any two being equal makes all equal). The three key classes are partitioned by `tag` (table above), with `k = ceil(log2(chains+2))` (n=254 ⇒ k=8, 256 partitions): `0..n−1` for source chains, number `n` (`XOUT_TAG`) for cross-chain outputs, number `n+1` (`AUTH_TAG`) for authorizations; 254+2 = 256 = 2^8, **exactly full** (adding a 255th chain makes k jump to 9, changing `circuit_id` / `vk_digest` and requiring every proof to be regenerated). `auth` does not get a tree of its own; it is simply the partition of the merged tree distinguished by `AUTH_TAG`.

In the circuit `tag_src = xin_en ? xin_src : chain`, and one one-hot pass generates `tag_bits` shared by xout / xin / auth; authorization steps and cross-chain steps are mutually exclusive (`auth*xin`), `key_m = auth_en ? auth_hash_c : xin_key`, `tag_bits_m = auth_en ? AUTH_TAG : tag_bits`, `en_m = xin_en ⊕ auth_en` ⇒ **auth and xin share the same `gated_insert`**, with key / tag switched by mux. `xout_root` / `xin_root` are both carried across blocks ⇒ the set covers all history.

Both keys are **2-element `BLAKE3(txid / ref, dst)`**: `dst` is the **target chain identifier** (entering the field as `fq_str`, and on export = the importing side's own chain), while `src` (the source chain) **does not enter the key** and only serves as the slot tag, and `index` does not enter the key either. On the importing side `dst` is pinned to this chain by the SPV gate ⇒ `xin_key(ref, dst)` and the source chain's `xout_key(txid, dst)` are identical (`model.xin_key` calls `xout_key` directly); the authorization key is the 5-element `auth_hash` (§2.3).

A slot takes only the low `K−k` bits of the key ⇒ different keys may hit the same leaf position (effective space `2^(K−k) = 2^54 ≈ 1.8×10^16`), by the formula `model.auth_slot(hash, KDEPTH) = AUTH_TAG·2^(K−k) + hash mod 2^(K−k)`. Three-layer division of labour: ① `auth_slot` locates → ② the circuit's `gated_insert` decides → ③ **the key's generator** dodges (auth switches nonce / xout switches ts / xin inherits), all by bit-identical conventions, see **§2.4**.

**Two-level SPV** (CCI step, gated by `xin_en`):

```text
tree_y root →(leaf = y header hash)→ y header →(commits)→ root_y →(path)→ source-chain x header →(leaf)→ source txid
```

L1: source txid ∈ source block `txroot` (depth 16); L2: source header ∈ `root_y` (depth 12); outer: y header ∈ `tree_y` (depth 32, slot = y height).

### 2.3 Authorization identity `auth_hash`

```text
auth_hash = BLAKE3(op, chain_id, amount, expiry_height, nonce)   # 5 elements; 0 when there is no authorization
```

(`model.auth_elems` / `auth_hash_of`; `op` encodes mint=1, burn/redeem=2)

* **Not included**: the ECDSA signature, the receiver `to`, `token`, the issuance time ts — y's ECDSA verification happens off-circuit at `submit_block ④b` / TEE point 9, and the circuit commits only `auth_hash` and `auth_acc`.
* **The sole replay criterion**, identical in four places:

  | Where | Form | Granularity |
  |---|---|---|
  | circuit | the authorization key is written into the merged tree's reserved `AUTH_TAG` partition and `gated_insert` forces an empty slot (§2.2) | a second use of the same authorization ⇒ same slot ⇒ **failure at the proving stage**; `auth_root` (≡ xout_root/xin_root, same root) carried across blocks = the all-history set |
  | chain layer x | `auth_seen` (already in a block) + `used_auth_leaves` (in-pool contention during submission) | `AUTH_REPLAY` / `DUP_AUTH` |
  | y | `SPENT_AUTHS` (occupied on acceptance, persisted with the entry / rebuilt at restart) | the only cross-block used-ledger |
  | TEE | `used_auths` (ledger held by the enclave, append-only over all history, enters `sd`) | point 9b |

* **The `expiry_height` window (a hard provability boundary, inclusive range)**: the business criterion is `expiry <= current block height + N`, with `N = params.auth_expiry_height` (default **86400**); when `/authorize` does not supply one, y uses `x chain's current height + N` (landing exactly on the inclusive upper bound: provable, and consistent with x's three identical bounds); the circuit's hard bound is `range32(auth_expiry - height - 1)` ⇒ `expiry - height <= 2^32`, so the effective cap is **`min(configured value, 2^32)`** — configuration may only tighten, never exceed the circuit. An out-of-bound authorization makes "the block that uses it" forever unprovable, and since the block is already on disk before execution and the chain does not roll back ⇒ **the whole chain halts at that height**. Three identical bounds: `y_node.authorize` (issuing side, refuses to sign), `chain.validate_tx` (pooling, `AUTH_EXPIRY_TOO_FAR`), `chain._assert_block_provable` (block-level backstop, before `_execute` / `_persist`). A common misuse is passing a millisecond timestamp where a height is expected.
* `auth_acc` (state z[12]) is **not** a replay quantity: it is the **in-block** authorization hash chain, initial value always 0 every block (y enforces `z0.auth_acc == 0`), and the final state = this block's `H(acc, auth_hash)` folded in transaction order; y folds its own signature-verified `auths` and compares ⇒ it prevents x from **under-reporting / over-reporting / reordering**, not from replaying across blocks.
* **`nonce` is not a replay credential**; it only lets the issuing side avoid collisions in §2.2's tree slots (leaf positions); the consuming side deduplicates by `auth_hash` only and maintains no set of used nonces. An authorization missing `nonce` is still refused (`AUTH_NONCE_MISSING`), but that is payload completeness (the nonce is the hash's 5th element), not deduplication.

### 2.4 How slot collisions are avoided: the **generator** of each key is responsible

A slot takes only the low `K−k` bits of the key ⇒ different keys may hit the same leaf position; on a hit
`gated_insert` fails and **the whole block cannot be proven** (fail-closed, never a silent overwrite). So the
design does not "eliminate collisions" but makes sure **a hit can be changed** — whoever generates the key is
responsible for making it not collide:

| Key | Generated by | Dodge | Implementation |
|---|---|---|---|
| `xout = H(txid, dst)` | x (the exporter) | change `ts` (+1 ms) ⇒ txid changes ⇒ key changes ⇒ slot changes | `XChain.grind_xout` (cap `params.xout_grind_max`, default 64) |
| `xin = H(ref_txid, dst)` | —— (inherited, no dodging needed) | see below | —— |
| `auth = auth_hash` | y (the issuer) | change `nonce` ⇒ hash changes ⇒ slot changes | `y_node.authorize` (at most 64 attempts; an explicitly supplied nonce is refused outright) |
| y's `root_y` authorization leaves | y (the sealer) | **leaf positions** are laid out from the top downwards by index (not hashed); the **leaf value** is still `auth_hash` | `SXA.auth_slot_index(j) = 2^YDEPTH−1−j`; `leaves[idx] = auth_hash_of(payload)` |

`ts` enters the txid but **not** the cross-chain key (`model.txid_elems`) ⇒ changing ts changes only the identity, not the semantics, which is the deliberately reserved degree of freedom for dodging collisions. `_tx_xout_keys` uses only `tx.txid` / `dst`, and `compute_txid` **excludes** `in[].permit` ⇒ signing does not change the txid. So dodging happens in **two stages**: first repeatedly change ts on the unsigned transaction until the txid does not collide, then, once `ts` is final, sign **only once** via the `grind_xout(..., finalize=...)` callback (`x_node.api_submit`'s `_finalize`) — no need to re-sign on every retry.

> **Note: there are two different trees here, with different sources for leaf positions — do not conflate them.** In both trees below the **leaf value is `auth_hash`** (so neither is forgeable); the only difference is "how the position is decided":

| | x's merged uniqueness tree | y's `root_y` |
|---|---|---|
| Depth / scope | `KDEPTH=62`; **globally accumulated** (across blocks, all history, carried by `xout_root`/`xin_root`/`auth_root`) | `YDEPTH=12`; **independent per block** (a fresh tree every block) |
| Authorization leaf position | **hash-derived**: `auth_slot(hash) = AUTH_TAG·2^54 + hash mod 2^54` | **index-derived**: `2^YDEPTH−1−j` (`j` = which authorization within this block) |
| Can it collide / retry? | yes (2^54 space); **yes**: y switches the nonce at issuance | no (the index is unique within the block and does not compete with x headers `0..n−1`); **no** |
| What it answers | "has this authorization **been used**" (replay protection, across blocks) | "on **which y block** did this authorization land" (so the SPV can take a path) |

> `root_y`'s positions are **deliberately not hashed**: ① landing by `hash mod 2^12` would compete for leaf positions with x headers (which occupy `0..n−1`), requiring conflict detection plus reordering; ② a collision could not be ground away at issuance anyway (at issuance it is unknown which y block this authorization will enter and which x headers will share the block); ③ the position needs neither secrecy nor collision resistance: the verifier recomputes `root_y` from `(leaf=auth_hash, index, merkle_path)`, and `root_y` is committed by the y header signature while the y header enters `tree_y` ⇒ the position cannot be changed (**the position is an index; identity comes from the leaf value**). Reusing the same leaf position across blocks is allowed (the 0th authorization of different y blocks all lands on `2^YDEPTH−1`): they are **different leaves in different `root_y`s**, each committed by its own y header, with no effect on each other.

**Why `xin` needs no dodging**: `model.xin_key` calls `xout_key` directly — it is **the same function**. On export the source chain's tag is `XOUT_TAG` while on the importing side the tag is the **source chain number** — but the low-order part of the slot, `H(ref_txid, dst) mod 2^(K−k)`, is **bit-identical**. Hence

```text
the low-order set of the destination chain's xin partition  ⊆  the low-order set of the source chain's xout partition
```

The source chain already guarantees that its `xout` partition is pairwise distinct ⇒ any subset is also pairwise distinct ⇒ **the importing side needs no check**. This is exactly the sentence in `step_xaddr.py`: "the non-collision conclusion the source chain ground out can be inherited by the destination chain".

**Capacity and failure probability** (current parameters `k62_d64_t16_y12_ty32_n254`):

| Item | Value |
|---|---|
| `K = KDEPTH` | 62 |
| `k = ceil(log2(n+2))`, n=254 | 8 |
| Effective slots per partition | `2^(62−8) = 2^54 ≈ 1.8×10^16` |
| Partition split | `0..253` source-chain xin / `254` xout / `255` auth, 256 **exactly full** |
| Birthday bound (50% chance of one colliding pair) | `2^27 ≈ 1.3×10^8` |
| 64 consecutive full collisions | `p^64` (p = occupancy): p=0.5 ⇒ `2^-64`; p=0.99 ⇒ `1.6×10^-3` |

**Conclusion: normal use does not collide.** Occupancy must exceed 0.999 before "64 consecutive failures" is even worth discussing, and a `2^54` partition is not a capacity that gets used up at that scale. Even then, a collision only means **this one transaction is retried**, or (in the extreme) **this one transaction is rejected** (`XOUT_GRIND_EXHAUSTED` / an authorization issuance refusal) — **it never produces a wrong proof**: collisions are an availability problem, not a security one. To grow capacity, deepen `KDEPTH`: +1 level costs about +53 constraints per step, but `circuit_id` / `vk_digest` change and every proof must be regenerated (§5.5).

## 3. Order of execution within one step and the constraint ledger

### 3.1 What happens, in order, inside one step (matching the segment names in `circuit.rs::step`)

| Point | Semantics | Implementation segment | Notes |
|---|---|---|---|
| 1 | shape gate (us≤2 / uc≤2 / xout≤1 / xin≤1; CCI/CCO/mint/burn strictly 1-1) | `shape.*` `cci.*` `cco.*` `mint.*` `burn.*` | pass-through is forbidden |
| 2 | txid self-proof (20 fixed-width elements: chain/n_in/n_out/in0..1/out0..1/xout/ts/auth) | `txid.self` | BLAKE3(640 B = 10 blocks) |
| 3 | point 9: txroot **accumulator** (recomputing the empty leaf == old root ⇒ slot not reused; inserting the txid gives the new root) | `txroot.cont` `txroot.first` | `slot == tx_count` |
| 4 | UTXO spend: check presence → delete leaf | `gs.key` | `gated_spend` |
| 5 | UTXO create: check empty → insert leaf; `uc_txid==txid_self`, sequential slots | `gi.empty` + `uc.*` | `gated_insert` |
| 6 | amounts: `< 2^64` (structural) + whole-step conservation | `conservation.*` | 128-bit accumulator + `hi==0` |
| 7 | two-level SPV | `spv.tx@txroot` `spv.root_y` `spv.tree_y` | slot bound `spv.slot==height` |
| 8 | `hash_y`/`height_y` rolled to the maximum (32-bit non-negative difference) | `roll.forward` `roll.backward` | no borrow mask |
| 9 | cross-chain key: `(txid,dst)` same key same slot; tag partition | `tag.onehot` / slot bits | one-hot + `Σsel==1` |
| 10 | balance: `balance' = balance + Σin − Σout`, commitment `H(balance, salt)` | `balance.in/out/nonneg` `bal_commit` | non-negativity via `icmp_uge` |
| 11 | mode `v = 2 + is_zero(balance)`, pinned on `z0[4]` only at the first step | `v.entry` | pinning every step would deadlock |
| 12 | authorization: 5-element commitment, `auth_el_amount==auth_amt`, `op==1+burn`, `expiry>height` | `auth.*` | expiry judged by a 32-bit difference |
| 13 | authorization hash chain `auth_acc` | `auth.hash` fold | one 2-element hash |
| 14 | Σmint / Σburn accumulators | `mint_out` `burn_out` | non-negative |
| **15** | **witnesses of unused slots must be 0** (`us_*` / `uc_*` / `xout_*` / `xin_*` / `yb_*` / `auth_*`) | `mz.*` | **see §3.3, do not miss it again** |
| **16** | **strict ts monotonicity** (`z[17]` `prev_ts`): block start `range32(block_ts - z0.prev_ts - 1)`, genesis `z0.prev_ts == 0`; final state `zn.prev_ts = block_ts` | `ts.mono` `prev_ts.genesis` | +5 AND |

The **path** siblings of unused slots (`*_sib_*`) are not zeroed (with en=0 they do not affect the output, and the gain is not worth the cost).

### 3.2 Constraint ledger

```text
circuit 162,493 AND (independent of step count) / 616 named witnesses / z0‖zn 304 words in total (19 elements × 8 words × 2 = 1216 bytes, log_public_words = 8)
(chip mode: the circuit is a single copy; step count does not affect the constraint count)
```

| Category | Detail | Scale |
|---|---|---|
| **A. Merkle path replay (17)** | xout 2 + xin 2 + us 4 + uc 4 + tree_y 1 + root_y 1 + L1 1 + txroot 2, each × depth | about 358 BLAKE3 compressions, **the bulk** |
| **B. n-element hashes (14)** | 2-element ×5 (keys/commitments/authorization fold), 3-element ×4 (UTXO leaf), 5-element ×3 (authorization/two headers), 20-element ×2 (txid, source txid) | the 20-element one is the most expensive (640 B = 10 blocks) |
| **C. range / summation** | 3 per u64 scalar (`hi1..hi3==0`); 128-bit accumulators + `hi==0` | far cheaper than `num2bits` |
| **D. boolean / gating / equality / zeroing** | 22 enable/bit booleans, 7 shape-gate assertions, 4 one-to-one equalities, 88 `mz.*` | the small part |

Measured ANDs per step at the same tier (62/64/16/12/32 + 254 chains): BLAKE3 **162,493** / SHA3-256 **440,796** / SHA-256 **648,115** (full table in §6.1).

### 3.3 Unused slots must be zeroed

`uc_amt_*` / `uc_pub_*` / `uc_dst_*` / `us_txid_*` / `us_idx_*` / `us_src_*` are elements that enter the txid
**unconditionally**, while `txid_self` is only constrained to "be self-consistent with its own 20-element
preimage", **with no external anchor**. Without `mz.us_*` / `mz.uc_*`:

* the same transaction would have several legal witnesses (a non-unique witness) ⇒ off-chain recomputation (TEE / audit / rebuild) and the prover would disagree;
* fill an unused slot with anything and change `txid_self` along with it ⇒ **the txid is no longer a function of the transaction content** (junk `uc_pub_1` + recomputed txid + recomputed utxo tree ⇒ without this constraint prove/verify still pass).

## 4. Proof structure and sharding

| Scheme | Approach | Cost | Status |
|---|---|---|---|
| **chip (the only mode)** | one step = one M4 sub-circuit; the main circuit does N `call_chip`s | circuit size O(1), memory ∝ instances per chunk | **production default** |
| **sharding** | each chunk ≤64 steps (≤16 for the SHA-256 variant), chunks chained by `zn[i] == z0[i+1]` | one proof per chunk, verified per chunk + first/last cross-check | **production default** |

A payload with `states` and `chip=true` ⇒ chip mode (one sub-circuit per step + sharding). `--chunk` takes
`dynamic` (default BLAKE3 64 / SHA-256 16 steps per chunk), `auto` (back-derived from the memory budget) or `N`
(fixed chunk length). The verifier verifies each chunk **and checks the inter-chunk chaining** (a chunk's `zn` ==
the next chunk's `z0`) ⇒ reordering / dropping / modifying a chunk is rejected; 1024 steps = **16 chunks**
(BLAKE3 64 steps per chunk; `chip_1024.py` measures memory and time); sharding negatives are in `chip_neg.py`
(256 steps = 4 chunks).

```text
x_node → zkp.prove
   ├─ _build_block      per-step witnesses (only steps[])
   ├─ export_block      payload {z0, zn, steps[], chip:true}
   ├─ cli_prove         zk_binius prove --chip (the `chip` field is explicit; old payloads without it fall back to "has states")
    └─ chip::eval_states **Rust evaluates the final state step by step using the circuit itself** (Python keeps no second state-transition implementation;
                        the payload may still carry states; if it does they are only checked/used, not evaluated)
   └─ prove_chip        slice by --chunk (default dynamic: BLAKE3 64 / SHA 16 steps, powers of two) → one M4 proof per chunk
y_node → zkp.verify → cli_verify (with mode/chunks/n_chips)
```

`proof.json` fields (the three extra fields are for sharding):

| Field | Single chunk | Sharded |
|---|---|---|
| `mode` | `"chip"` | `"chip-chunked"` |
| `proof_b64` | has a value | **empty** |
| `chunks[]` | empty | per chunk `{proof_b64, z0, zn, num_steps, n_chips, circuit_digest, vk_digest}` |
| `n_chips` | 1 | >1 when each chunk carries its own sub-circuit (used for the M4 instance cap) |

⚠ **M4 pads the instance count to a power of two**: 91 steps and 128 steps use exactly the same memory ⇒ chunk
lengths are powers of two (default BLAKE3 64 steps / SHA variants 16 steps; peak RSS per chunk ≈2.1–3.7 GB, see
§6.2). Do not set the chunk length small: for the same 10 transactions, chunk lengths 64/8/1 give 1/2/10 chunks,
and every chunk pays for a prove again (circuit building and setup are reused within one CLI call, but each chunk
is still an independent proof producing its own proof object).

## 5. Proving backend: calling the `zk_binius` CLI directly

> **Every prove / verify in the chain process `subprocess`-calls the hash-selected `zkp/bin/zk_binius.<hash>` directly** (e.g. `zk_binius.blake3`; one prebuilt binary per hash, no copy to `target` at runtime) — there is no resident proving service, no HTTP port, no `/setup` `/prove` `/verify` calls, and `run.sh start` starts no proving service and listens on no port.
> ★ **There are no pp / vk files**: the circuit is deterministically rebuilt by the binary from (depth parameters, step count), and the "vk" is the circuit shape itself; before each call the binary self-reports its hash variant and `chain/zkcore/zk_binius.py` throws outright on a mismatch. The circuit is rebuilt deterministically per `circuit_id`, taking ≈0.3–0.8 s the first time.

### 5.1 Tech stack and value encoding

| Component | Choice | Notes |
|---|---|---|
| Proof system | binius64 (`binius_core` / `binius_frontend` / `binius_circuits`) | vendored outside the demo tree at `../../binius64/`, buildable offline |
| Value domain | **32 bytes little-endian** (a "value" = 4×u64) | **no field elements, no curves** |
| Application hash | **BLAKE3-256** (full 256 bit, no truncation) | circuit side `gadget.rs::hash_parts`, off-chain `zkcore/hashing.py`, byte-identical |
| Fiat-Shamir | `binius_hash::sha256::Sha256HashSuite` | **an FS suite only**, unrelated to the in-circuit hash (do not be misled by the sha256 in the name) |
| Process call | `subprocess` one-shot CLI (prove / verify / hash / stats) | no resident process, no HTTP port; the chain process starts it on demand and it exits after producing the proof |
| Payload / proof | JSON (payload.json / proof.json) + base64 | the CLI and the chain process exchange files; the proof itself is base64-encoded |

The hash and value-encoding formulas are in §2.1 (not repeated); off-chain encoding goes through
`model.fq_bytes / fq_to_bytes / u256` (historical names; semantically "encoding/decoding of 256-bit values").

### 5.2 Build and run (common CLI parameters)

```bash
cd zkp && ./build.sh                                   # builds target/release/zk_binius, then copies + pins into bin/
ZK=bin/zk_binius.blake3                                # pick the variant (config.zkp.json.hash)
./$ZK stats-chip --steps 1                             # measure scale (builds the circuit, no proof)
./$ZK prove  --payload payload.json --out proof.json
./$ZK verify --proof proof.json --payload verify.json
./$ZK hash   --inputs <64B hex>                        # for debugging: inspect hashes/empty roots
```

Common parameters (the chain process calls the CLI directly; both sides **must be exactly identical**, otherwise
`params_fingerprint()` differs ⇒ the digest mismatches ⇒ refusal). The tiers have been merged into **one
parameter set** (formerly `prod`), with `demo` kept as an alias with the same values (for old command lines).

| Parameter | Meaning | Value |
|---|---|---|
| `--depths K,D,T,Y,TY` | cross-chain key tree depth / UTXO tree depth / tx tree depth / y inclusion tree depth / `tree_y` depth | `62,64,16,12,32` |
| `--chains a,b,c` | source-chain whitelist (decides the tag bits `k = ceil(log2(n+2))`) | `x1..x254` (k=8, 256 partitions full) |
| `--chip` | use M4 sub-circuits (one per step, needs `states`) | production default |
| `--chunk` | steps per chunk: `dynamic`=per variant, `auto`=back-derived from memory, `N`=fixed | `dynamic` |

> `tree_y` is clamped to **32** on the Python side (`step_xaddr._depth`), so writing `40` on the command line is rejected as "parameter mismatch".

### 5.3 Every parameter of `zkp.prove()` (authoritative)

> Based on the function signature of `chain/zkcore/zkp.py::prove`. Per-element semantics of the public state are in §1.1, and the on-disk form is in `DATA.md` §8.

```python
def prove(header, txs, witness, utxo_tree_in, slot_lookup=None,
          amount_lookup=None, addr_lookup=None,
          balance_in=0, tree_y=None, hash_y=0,
          in_spv=None, cci_refs=None,
          xout_tree_in=None, xin_tree_in=None, next_idx_in=None,
          bal_salt=0, auth_spv=None, prev_ts=0) -> dict
```

> `v` is **not** a parameter: the circuit derives it from the balance — `v_in = 2 + is_zero(balance_in)` for `z0[4]`, and the block-end `v = 2 + is_zero(balance_final)` for `zn[4]` / `pub_ins.v` (§1.1, §3.1 point 11). The `v=2` formal parameter still present in `chain/zkcore/zkp.py::prove` / `_build_block` is a legacy leftover and is never read.

| Parameter | Content | What enters the public inputs |
|---|---|---|
| `header` | block header `chain_id / height / prev / txroot / ts` | `chain_id`; `height` is now a **witness** (nailed down by `prev_height+1` and the header hash); the header hash does not enter the public inputs (both sides hold it and can recompute) |
| `txs` | transaction plaintext: inputs `(ref_txid, index, src)`, outputs `(amount, pubkey, dst)`, `auth`, `ts` | aggregates: `txroot`, `auth_acc`, `auth_mint_sum` / `auth_burn_sum`; `auth_mint_total` / `auth_burn_total` / `auth_nonces` are audit only |
| `witness` / `utxo_tree_in` | the accumulated UTXO sparse tree before this block + per-step witnesses | only the final `utxo_root` |
| `slot_lookup` / `amount_lookup` / `addr_lookup` | UTXO key → sequential slot / amount / owner public key. **If given they must cover every input of this block** (including in-block creations and CCI imports): a missing entry raises `WitnessLookupMissing` instead of silently reading 0 (`None` is the only self-consistent mode, with amount/owner always 0) | none (pure witness) |
| `xout_tree_in` / `xin_tree_in` | the **merged uniqueness tree** before this block (xout / xin / auth keys share one tree, §2.2) | the initial state `z0[0]` / `z0[1]` / `z0[18]` share one root; the final state holds the same value |
| `balance_in` / `bal_salt` | accumulated balance **plaintext** + commitment salt | only the commitment `H(balance, bal_salt)` |
| `tree_y` | accumulated root of the y block-header tree (the only y-side anchor) | yes |
| `hash_y` / `height_y` | **always 0 as arguments**: in-block rolling accumulators computed in-circuit as the cross-step maximum (§1.1) | final state (hash / height of the highest y header referenced by this block's CCI) |
| `in_spv` / `cci_refs` | cross-chain SPV witness: source header's 5 fields + source tx path + `root_y` path + `tree_y` path | only `tree_y` / `hash_y` / `height_y` |
| `auth_spv` | authorization-on-chain proof (y header + two Merkle paths), indexed by authorization hash; **not persisted, rebuilt at restart** | folded into `auth_acc` |
| `next_idx_in` / `prev_ts` | number of UTXOs cumulatively created before this block (sequential slot counter) / previous block's ts (the block start's `range32` enforces `ts > prev_ts`) | final `z[10]` / final `z[17]` |

> `tx_count` is **not** a parameter: the circuit counts from 0, +1 per step, and the final state enters the public inputs. `v` is likewise **not** a parameter (derived from the balance as above). Beyond the 18 parameters there is no hidden switch; `circuit_id` / depths / hash variant are decided by the configuration and the binary (§5.2, §5.6).

### 5.4 The public / private boundary

| Layer | Content | Document |
|---|---|---|
| **public inputs** | `z0 ‖ zn`, **19 elements** each (0-based `z[0..18]`; 4 u64 per element ⇒ 152 u64 = 1216 bytes) | §1.1 state list + per-element y-side criteria |
| **named witnesses** | 616 (`_wit_names()`), including Merkle paths, amounts, slots and per-step transaction fields | §3.2 / §3.3; `DATA.md` §12 |
| **circuit shape** | the 19 state names in order + the five depths + source-chain count + hash variant ⇒ `shape_digest` | `check.py` C6 cross-check on both sides |

The public-state list and the 16 constraint points **are not repeated here**: §1.1 / §1.2 (header chain and ts
closure), §3 (in-step order and segment names), §3.2 (constraint ledger), §3.3 (zeroing unused slots), §7.2
(visibility), §7.3 (y's two-stage acceptance).

### 5.5 The two digests (how to prevent a swapped binary without a vk file)

```text
VERSION_TAG   = "pocdemo/zk_binius/v1"
params_fingerprint()  = "k{kdepth}_d{depth}_t{txdepth}_y{ydepth}_ty{tree_y}_n{chain count}"

circuit_digest = sha256(VERSION_TAG ‖ "|cd|"      ‖ id ‖ "|" ‖ sig ‖ "|" ‖ n_steps)
vk_digest      = sha256(VERSION_TAG ‖ "|vk|"      ‖ id ‖ "|" ‖ sig ‖ "|" ‖ n_steps
                        ‖ "|" ‖ "and=A,imul=I,pub=P")
chip mode       = sha256(VERSION_TAG ‖ "|vk|chip|" ‖ id ‖ "|" ‖ sig ‖ "|" ‖ n
                        ‖ "|" ‖ "main=A,chip=C")
```

- Both digests are **recomputed by the verifying side with the same formula** and cannot be specified by the caller ⇒ they can only be "compared", never "replaced"; `circuit_digest` binds "which circuit", `vk_digest` additionally layers "the constraint scale" (`and/imul/pub` counts); **swapping the binary = swapping the trust root**: as soon as the constraint set changes the `and=` count changes ⇒ every old proof is invalidated (deliberate fail-closed).

### 5.6 Switching the application-layer hash (BLAKE3 / SHA-256 / SHA3-256)

The hash is **part of the circuit** (computed bit by bit inside the constraints), so it can only be chosen at
compile time, and **both sides must switch together**:

| Variant | Off-chain (`POC_HASH`) | Circuit (cargo feature) | Notes |
|---|---|---|---|
| BLAKE3 (default) | unset / `blake3` | none | fewest constraints |
| SHA-256 | `sha256` | runtime (256-bit binary) | 64 rounds per block |
| SHA3-256 | `sha3` | runtime (256-bit binary) | FIPS 202 (gadget shipped by upstream binius) |

```bash
unset POC_HASH;    cd zkp && cargo build --release                              # BLAKE3 (default)
# Within the 256-bit binary, set config.zkp.json.hash (blake3/sha256/sha3) and run.sh handles POC_HASH; no rebuild.
```

The three features are **mutually exclusive** (enabling two fails the build, avoiding any muddle about "two
circuit sets").

#### 5.6.1 Byte-order conventions (the most error-prone spot)

The off-chain convention is **identical for all three variants**: `H( concat( int(x).to_bytes(32, "little") ) )`,
with the digest interpreted as an integer **little-endian** (32 bytes externally). The difference lies only in
**how the circuit side feeds the byte stream into the wire**, which each hash specification itself dictates:

| Variant | gadget message | gadget digest | bswap needed? |
|---|---|---|---|
| BLAKE3 | little-endian 32-bit words | 8 little-endian 32-bit words | no |
| SHA-256 | **big-endian** 32-bit words | 8 **big-endian** 32-bit words | **yes** (`bswap32` per half-word) |
| SHA3-256 | **little-endian** 64-bit words | **4 little-endian 64-bit words** | no (the digest layout already equals `Val`) |

The consequence of not swapping byte order is not an error but **off-chain and circuit each computing a
self-consistent but different hash** — a silent fork.

#### 5.6.2 Three safeguards

1. `circuit_id` carries the variant suffix `_blake3` / `_sha256` / `_sha3` ⇒ the two proof sets and public inputs do not accept each other;
2. `zk_binius hash` (without `--inputs`) self-reports the compiled variant, and `zk_binius.py` compares it before `cli_prove` / `cli_verify`, **throwing outright** with a repair command on mismatch; the payload also carries a `hash` field, so feeding a hand-written payload to the wrong binary reports "variant mismatch" directly;
3. both digests (`circuit_digest` / `vk_digest`) are computed on each side, still an independent backstop (any of the three mismatching is fail-closed).

### 5.7 Changing the hash = changing the chain

Once the hash changes, txid / block headers / every tree root change ⇒ **the old chain on disk cannot be read and
genesis must be re-created**:

- `genesis_bal_commit = H(0, bal_salt)` depends on the hash ⇒ the old configuration's genesis value necessarily mismatches under the new variant (this is expected by design; `chain.py`'s startup self-check reports it explicitly);
- `circuit_id` carries the variant suffix ⇒ old proofs cannot impersonate new ones.

So the standard procedure for switching variants is: `POC_HASH=<variant>` + rebuild with the matching feature +
re-run `chain/init_anchors.py` (rebuilding salts and anchors).

### 5.8 Field scale

616 named witnesses; `z0‖zn` are 19 elements × 4 words = 152 words each. AND / memory / timing / proof size are
maintained in §6 only and not repeated here.

## 6. Cost and scale

### 6.1 Cost and memory (the single tier `k62_d64_t16_y12_ty32_n254`)

> Convention: security target **128 bit** (`SECURITY_BITS`, FRI query count **189**), `log_inv_rate = 2` (code rate 1/4), segment-context reuse enabled for both prove / verify (§6.3).

| | BLAKE3 | SHA-256 | SHA3-256 |
|---|---|---|---|
| AND per step | **162,493** | **648,115** | **440,796** |
| Relative to BLAKE3 | 1.0× | 3.99× | 2.71× |
| Circuit build time (`build_ms`) | 0.6 s | — | — |
| Circuit build peak memory (`VmHWM`) | 296 MB | — | — |
| Setup (fixed overhead, incl. circuit build) | **≈4.4 s** (0.6 s build + ≈3.8 s setup) | — | — |
| wiring address usage (63-bit cap) | 59 | **62** | 60 |
| **default chunk length** | **64 steps** | **16 steps** | **16 steps** |
| peak RSS per chunk | **3.7 GB** | — | — |
| time per chunk (standalone / 16-chunk steady state) | ≈21.5 s / ≈18.4 s | — | — |
| proof per chunk | 523 KB | — | — |

> 384/512 widths (one binary each, sha3-384 / sha3-512): **453,330 / 911,401** AND per step, wiring 60 / 62.
> **Convention**: every number in the table is measured on this machine (4 vCPU / 8 GB, AVX2). AND / `build_ms` / `VmHWM` / `chip_wiring_bits` come from `stats-chip --steps 1` (default `--depths 62,64,16,12,32` / 254 chains); RSS / time / proof were measured with `chip_1024.py <chunk> 1 <chunk>` to build a single-chunk payload and `time -v` for the peak.
> The timing column **has the witness self-check turned off** (the current default, §6.3); with `DEMO_ZK_WCHECK=1` a 64-step standalone run costs about +1 s (≈5%, within the run-to-run noise of this VM: 21.3 s vs 21.5 s median).
> `—` = switching to that hash variant requires rebuilding the binary (`POC_HASH=<variant>` + the matching feature), which was not measured on this machine, so no number is given.
>
> Step curve (medians of three runs on the 4 vCPU / 8 GB VM; single runs ranged 5.0–6.3 s for 3 steps and 19.4–21.8 s for 64 steps because the big.LITTLE P/E-core scheduling of this VM shifts between fast and slow cores; 16 steps measured 8.6 s and 32 steps 12.6 s): 3 steps prove **5.2 s**, a 64-step single chunk **21.5 s** (verify ≈1.5 s; proof 355 KB / 523 KB). The relation is `t ≈ setup + k·steps` (setup here is the whole fixed per-run overhead, including the 0.6 s circuit build) with setup dominating — fitting gives setup ≈ 4.4 s, k ≈ 0.27 s/step, which is why 3 steps are far faster than 64; judging "how much slower it got" must be decomposed with this model, never extrapolated from the step ratio.
>
> ⚠ Absolute values vary strongly with the CPU and its scheduling (this VM has big.LITTLE P/E cores); when quoting them externally, quote the machine model and measurement conditions too.

### 6.2 Memory model and chunk length

```text
peak RSS per chunk ≈ 1.2 GB + 256 B × AND per chunk × steps
```

(Two points define the line: BLAKE3 64 steps 3.7 GB, 128 steps 6.6 GB; 32 steps measured 2.1 GB.) Chunk lengths are powers of two; do not
back-solve arbitrary numbers.

⚠ **Memory requirement**: peak per chunk **2.1–3.7 GB** (BLAKE3 64 steps is the maximum), plus the resident set
(x1–x3 + y + 4 enclaves) ≈0.8 GB ⇒ **≥8 GB of memory is recommended**; a 4 GB machine can only run BLAKE3 with
≤32 steps. `run.sh`'s `DEMO_ZK_MEM_MB` defaults to **4096** (the `auto` tier uses it to pick 64 steps).

The chunk length is configured in one place in `run.sh`:

```bash
DEMO_ZK_CHUNK=dynamic   # default: 64 / 16 / 16 per variant
DEMO_ZK_CHUNK=auto      # back-derived from the ZK_MEM_MB budget and the actual AND count (rounded down to a power of two)
DEMO_ZK_CHUNK=32        # fixed chunk length (only a warning if above the variant's recommended value)
DEMO_ZK_MEM_MB=4096     # used only by auto (default 4096)
```

### 6.3 Segment-context reuse and the witness self-check

**Segment-context reuse (within one CLI call)**: `prove_chip` / `verify_chip` reuse "CircuitM4 +
ConstraintSystem + verifier + prover" per `(chunk length, sub-circuit count)` instead of rebuilding every chunk
(fixed per-chunk overhead = 0.65 s to build the circuit + 0.29 s of M4 setup). Measured for 1024 steps / 16
chunks:

| Configuration | prove | verify | peak RSS |
|---|---|---|---|
| reuse + skip self-check (**current default**) | **≈299 s** | **≈11.5 s** | **3.89 GB** |
| reuse + self-check on (`DEMO_ZK_WCHECK=1`) | ≈323 s | ≈12.5 s | 3.90 GB |

The 16-chunk peak (3.89–3.90 GB) stays close to a standalone chunk (3.70 GB) instead of growing with the chunk count: those objects already live alongside the working buffers during a single
prove, so reuse merely stops releasing them between chunks and saves the fragmentation of repeated
allocation/release. Measured resident increment: cs + circuit ≈150 MB, verifier 78 MB (discarded after prove),
prover 151 MB (including the NTT domain and shift keys). The proof bytes per chunk are unchanged. **No reuse
across processes**: the one-`subprocess`-per-block scenario (3-step block) does not get this benefit.

**Witness self-check (off by default)**: before proving, `w.verify(&cs)` used to walk **every constraint** again,
a purely development-time backstop — the SNARK itself proves the constraints hold, so the self-check does not
affect correctness, and turning it off leaves the proof **byte-identical**, only losing the friendly message for
errors such as "witness does not match the circuit". `run.sh` exports `ZK_SKIP_WCHECK=1` by default; to
troubleshoot use `DEMO_ZK_WCHECK=1 bash run.sh start`, and the error points straight at the assertion name (e.g.
`.mz.uc_pub_1[0]`); calling the CLI directly (tests / manual) **without** that variable keeps the self-check.

**Security bits and code rate** (`SECURITY_BITS` / `log_inv_rate`, neither of which **enters `vk_digest`**; a
mismatch between the two sides only fails at the verify stage, so a binary swap must be kept in sync):

| `log_inv_rate` | Code rate | Query count (128-bit) | 64-step proof | 64-step prove | Notes |
|---|---|---|---|---|---|
| 1 | 1/2 | 309 | 719 KB | ≈15 s | largest proof, cheapest prover |
| **2 (default)** | **1/4** | **189** | **523 KB** | **≈21.5 s** | the sweet spot |
| 3 | 1/8 | 155 | 478 KB | ≈32 s | time no longer buys size |

`ZK_LOG_INV_RATE` can temporarily change the code rate (unset = 2).

### 6.4 Circuit scale and the verifier's wiring-address ceiling

The binius verifier's wiring addresses have a **hard 63-bit cap** (`LOG_TERM_BITS 22 + log_segment_words +
log_constraint_point ≤ 63`). **In chip mode the circuit size is independent of the transaction count** ⇒ the cap
is decided mainly by the **hash variant** (measured at the current tier: BLAKE3 59 / SHA-256 **62** / SHA3-256 60
bits), all three within 63; but `log_segment_words` / `log_constraint_point` are both `log2_ceil`, so the bit
width is a **staircase** rather than a linear function of the AND count, and deeper trees also jump the witness
segment.

Measured boundary for the SHA-256 variant (in the SHA-256 build (`--features hash-sha256`), deepen with `--depths` step
by step and run `stats-chip --steps 1`):

| AND per step | `chip_wiring_bits` |
|---|---|
| **648,115** (the current single tier 62/64/16/12/32) | 62 |
| 802,238 | 62 |
| 836,482 (about 84 levels) | **63** |
| 1,033,400 | 63 |
| 1,053,952 | **64 ⇒ out of bounds, verifier refuses** |

The two jumps come from `log_segment_words` 20→21 (the witness segment's word count crossing 2²¹, at about 84
levels) and `log_constraint_point` 20→21 (AND crossing **2²⁰ = 1,048,576**). So **under the 63-bit cap the
per-step AND ceiling for SHA-256 is ≈ 2²⁰ ≈ 1,048,576**, and the current 648,115 still has about 400k (1.62×)
of headroom; but deepening by about 20 more levels jumps to 63 bits and runs right at the ceiling. BLAKE3 checks
out under the same convention: 162,493 → 59 bits, 269,502 crossing 2¹⁸=262,144 → 60 bits. Before deepening the
trees or changing the hash gadget you must re-run `stats-chip` to re-check `chip_wiring_bits`, otherwise the
verifier refuses outright on address overflow.

### 6.5 Self-check and timing

| Check | Command | Expected |
|---|---|---|
| single-step chip scale | `zk_binius stats-chip --steps 1` | `n_and_chip=162,493`, `n_chip_inout=2,616`, `n_names=616` |
| circuit shape digest | `zk_binius hash --digest` | `params=k62_d64_t16_y12_ty32_n254`, `z_len=19` |
| end to end (ICT / CCO / CCI) | `cd chain/test && python3 e2e_binius.py --tamper` | prove+verify pass, a tampered z0 is rejected. ICT = Intra-Chain Transaction: distinguished by the leg triggered in the circuit — CCO triggers `xout`+`us` on the source chain, CCI triggers `xin`+`uc` on the target chain, and ICT triggers only `us`/`uc` with no `xout`/`xin`; all three are submitted inside some chain, the difference being whether a cross-chain leg is carried |
| production path (via zkp.prove) | `cd chain/test && python3 prod_path_test.py` | passes (chip mode by default) |
| chip, three steps | `cd chain/test && python3 chip_test.py 3` | `mode=chip`, a single proof |
| sharding + negatives | `cd chain/test && python3 chip_neg.py` | 256 steps / 4 chunks (64 each); every tamper rejected |
| must-zero constraints | `cd chain/test && python3 test_mustzero.py` | baseline passes + 3 tamper cases rejected |

## 7. The verifier's view and the y-side contract

### 7.1 The public inputs in full (19 elements, who checks which one)

Per-element field semantics and y-side criteria are in **the table in §1.1** (the single place they are
maintained); only two things are added here:

- `pub_ins` is written as hex big-endian / a decimal audit view, and `zn` is compared with `pub_ins` element by element at the end of `zkp._verify_rust` (**a missing key is False**);
- the starting-point constraints (the paragraph in §1.1) are each nailed down once by `zkp._verify_rust` and by the y-side `_verify_zk_attest`, and the final state's authorization set and net issued amount are folded/summed by y against the auths it verified itself;

### 7.2 Which public inputs are plaintext and which are commitments

| Visibility | Fields | Notes |
|---|---|---|
| **plaintext (state-element commitments)** | `chain_id`, `txroot`, `utxo_root`, `xout_root` / `xin_root` / `auth_root` (three slots, one root), `tree_y`, `hash_y` / `height_y`, `next_idx`, `tx_count`, `v`, `block_hash` / `prev_height` / `prev_ts`, `auth_acc` | committed by the SNARK and compared element by element with `zn`; `height` has been demoted to a witness, nailed down by `prev_height+1` and the header hash |
| **commitment only** | `balance` | `H(balance_plain, bal_salt)`, and the salt exists only on this chain ⇒ y cannot open the amount; cross-block succession relies on `z0[3] == previous block's zn[3]` (`balance` = z[3]) |
| **audit data (not a security basis)** | `auth_nonces`, `auth_mint_total` / `auth_burn_total` | self-reported by x and not constrained by the SNARK; the money security binding relies on `zn[13]/zn[14]` (`auth_mint_sum` / `auth_burn_sum`) and on y summing **its own signature-verified** `auths` per op and comparing |
| **completely invisible** | every transaction's inputs / outputs / amounts / payees / target chains, the CCI source chain and source txid, the authorization signatures themselves, the UTXO owner pubkeys, the spend authorizations | only roots and hashes; spend authorization is gated exclusively by x's `validate_tx` |

> `tx_count` leaking the transaction count is a deliberate trade-off: point 9 needs "slot == step index" to nail `txroot` into a canonical commitment to the transaction sequence, and "slots start at 0" can only be nailed by the verifier (`z0[tx_count] == 0`). `auth_acc` is a **set-level** binding: y folds its own signature-verified `auths` in order with `H(acc, auth_hash)` and compares with the proof, so under-reporting / over-reporting / reordering all mismatch.

### 7.3 Two stages: full verification at submission, no re-verification at sealing (only an O(1) header fingerprint check)

After `x` sends the 5-field header + proof to y by POST, y's verification falls into three moments of **very different
strength**:

| Moment | Function | What is verified |
|---|---|---|
| **① submission (acceptance)** | `submit_block` | header field completeness; admission (chain already registered); `mark` consistent with the derived value; height strictly +1, `prev` linked block by block, `ts` strictly increasing + skew ≤3600s; the authorization ledger (leaf exists / 5-element fields consistent / `height < expiry` / not replayed); after the **tier split**, either `_verify_zk_attest` (SNARK + the 20 criteria in the §1.1 table) or `_verify_tee_attest` (multisig + state commitment chain); the proof evidence is persisted successfully; and only then are the cumulative roots updated, `SPENT_AUTHS` occupied, `tmp/` staged and `PENDING` appended |
| **② sealing (on chain)** | `pack_y_block` | **the proof is not re-verified**; only: the b/s files moved atomically from `tmp/` to `data/`; leaf-position conflict check (`_y_leaves`: x headers take `0..n-1`, authorizations take the top `2^YDEPTH-1-j`, an overlap throws); `root_y` recomputed; the y header signed. ★ **There is also an O(1) header-fingerprint check**: `block_header_hash(e.header) == SRC[chain,height].x_header_hash` (as recorded at acceptance), and a mismatch refuses the sealing — blocking "pending modified after acceptance" |
| **③ restart (load)** | `load_from_disk` | every y header signature re-verified (covering `root_y` ⇒ covering **all** x header entries and authorization leaves in that block); in the TEE tier every entry's multisig re-verified (`_check_entry_tee`); in the ZK tier the SNARK is **not** re-run (cost O(history), and already covered by the y header signature). If `state.json`'s `state_digest` (including the pending header fingerprints) or `state_binding` (bound to the chain tip hash) does not match ⇒ the whole file is discarded and the state rebuilt from disk |

Design trade-off: the y header signature's commitment to `root_y` plus the full verification at submission
together amount to "every entry was verified and cannot be replaced"; so re-running the SNARK at sealing adds no
security and only latency. **If stage ② should also become a full re-verification**, it should be a configurable
option (e.g. `params.reverify_on_seal`), accepting an added 0.3–0.5 s of verification per block.

### 7.4 How far a third party can verify independently

`zkp.verify(proof_obj, header)` depends on no y state, so **a third party other than y can verify too**:

| Level | Can verify | What is needed |
|---|---|---|
| single block | SNARK validity, header binding (5 fields), `txroot` anchoring, `z0[txroot] == empty tree root`, `z0[tx_count] == 0`, in-block conservation and the legality of UTXO transfers | the proof package + the block header (**no vk file**; the circuit is rebuilt by the binary from the shape, see §5.5) |
| whole chain | the above + cross-block double-spend protection (`utxo_root` continuity), accumulated balance continuity, slot counter continuity | the proof packages of every block |
| cross-chain blocks (CCI) | the above + "the referenced y header really exists" | **plus y's `tree_y` root table** |

The third one is a hard boundary: `tree_y` is only "the root of the accumulated y block-header tree", and a third
party holds no historical root table (`data/y/tree_y_roots.jsonl`) to decide "whether y ever produced this root".
So a pure third party can confirm **internal proof consistency + cross-block continuity** but not **the legality
of a cross-chain import** — that can only be supplied by y or by a party authorized to distribute the root table.
The same holds for the authorization ECDSA and UTXO ownership (the circuit does not verify them; transaction
plaintext is required).

### 7.5 Minimal verification code

```python
import json, sys
sys.path.insert(0, "<demo>/chain")
import zkcore.zkp as Z
from zkcore import step_xaddr as SXA

D = "<demo>/data/x1"
ST = SXA.STATE_NAMES
CARRY = [ST.index(n) for n in ("xout_root", "xin_root", "utxo_root",
                               "balance", "next_idx")]     # state elements that must carry across blocks
le = lambda h: int.from_bytes(bytes.fromhex(h), "little")  # the Rust side emits little-endian hex

prev = None
for h in range(4):
    hdr = json.load(open(f"{D}/header/h{h}.json", encoding="utf-8"))
    pf = json.load(open(f"{D}/proof/h{h}.json", encoding="utf-8"))["proof"]
    z0 = [le(x) for x in pf["snark"]["z0_hex"]]
    zn = [le(x) for x in pf["snark"]["zn"]]
    ok = Z.verify(pf, hdr)
    cont = prev is None or all(z0[i] == prev[i] for i in CARRY)
    print(f"h{h}: SNARK+header={ok}  continuity={cont}")
    prev = zn
```

> Verifying a single block is **not enough**: although `z0`'s `utxo_root` / `balance` / `next_idx` are committed by the SNARK, without an external comparison one can "start from a self-chosen state". Blocks must be chained and verified one by one (those five `CARRY` elements). Full runnable version: `python3 chain/test/third_party_verify.py <data/x1> [N]`.

## 8. Convention consistency across chain / circuit / TEE

> Goal: **any transaction/block the chain layer accepts, the circuit can certainly prove and the TEE can certainly sign.** Any fork where "the chain layer passes but the circuit cannot" does not error immediately; instead the block is persisted first and then **can never be proven**, halting the chain at that height. This section is the **single source of truth** for that invariant: when changing the circuit, change this table too.

### 8.1 Three principles

1. **chain ⊇ circuit**: chain-layer validation must be a superset of the circuit constraints (stricter is fine, looser is not) — stricter merely rejects transactions that could not have gone on chain anyway; looser = a dead block.
2. **Block-level hard bounds are centralised in `chain._assert_block_provable()`**, called **before** `_execute` / `_persist`.
3. **Changing the circuit = changing three parties**: if `step_xaddr`'s constraints grow or shrink, update `chain.py` (pooling/pre-check) and `tee_verify.py` in the same PR, and add a negative case under `test/`.

### 8.2 Comparison table

Legend: `✅` same convention; `➕` chain/TEE stricter (the safe direction); `—` not applicable.

| Circuit constraint (`zkcore/step_xaddr.py`) | Chain layer (`chain.py`) | TEE (`tee_verify.py`) |
|---|---|---|
| `tx.chain_id == z0.chain` | `validate_tx ①`; chain enters the txid | point 1b |
| the `en` booleans + shape gating (CCI/CCO/mint/burn) | `③b`: in-chain ≤2/2, cross-chain 1/1, mint/burn exactly one side, no pass-through, no mixing; **and "cross-chain leg" and "issuance/redemption" are mutually exclusive** (`cco.one_in` ⇒ having a CCO requires exactly 1 in-chain input; `cci.one_out` ⇒ having a CCI requires landing exactly 1 output of this chain) | point 4b |
| `us_src_j == chain` (a local input may not claim to be cross-chain) | input keys carry `src_chain`; cross-chain keys checked against `xin_seen/pending` | point 4 |
| `uc_dst_j == chain` / `xout_dst != chain` | local outputs have dst==this chain, cross-chain outputs dst≠this chain | point 4b |
| `uc_idx_j == j`, `uc_en_1 ⇒ uc_en_0` | outputs numbered 0..n−1; shape restricted | point 4b |
| `uc_txid_j == txid_self` / `xout_txid_0 == txid_self` | both the ledger key and the xout key use `tx.txid` | leaves recomputed from plaintext |
| `xin_idx_0 == n_out − 1` | **`import_cco`: `index == len(out)-1`** | point 7b0 |
| `xin_src_xo_dst == chain` | `import_cco` checks `out.dst`; `_verify_cci_witness` re-checks | point 7b0 |
| `xin_amt == xin_src_xo_amt` (over-minting defence) | `_verify_cci_witness` compares the import amount with the source output amount | point 7 |
| amount `assert_range64` (us/uc/auth/balance) | output/authorization amounts `0 < x < 2^64`; import amounts the same bound | point 5c |
| amount non-zero + `dst` non-empty | output/authorization `> 0`; `classify_recipient` rejects empty | point 5c |
| `Σin + auth_src == Σout + auth_sink` | in-chain `Σin==Σout`; cross-chain `in==out`; mint/burn 1:1 with the authorization amount | point 5 |
| `balance_out` recursion + `range64` | maintained by `_execute` + `_assert_balance_ok` | point 5/5c |
| `v==2 ⇒ balance>0` / `v==3 ⇒ balance==0` | computed by `zkp.prove` from the block-end balance | checks `v ∈ {2,3}` and the balance |
| `auth_op == 1 + auth_burn` | **`AUTH_OP`: the op must match the shape** (mint↔'mint', burn↔'burn'/'redeem') | point 9 (structural decision) |
| 6-element authorization commitment (including ts) + `auth_en` gating | with an auth ⇒ **ledger hit** (must already be on the y chain) + chain id + expiry + shape + amount + nonce | point 9 |
| `tx_idx == tx_count` (TXDEPTH bits) | **`MAX_TXS_PER_BLOCK = 2^TXDEPTH`** (pooling `BLOCK_FULL` + pre-check `BLOCK_TOO_LARGE`) | — |
| `uc_slot_j` (DEPTH bits) + `next_idx` recursion | sequential allocation in `_execute` + pre-check `UTXO_SLOT_EXHAUSTED` | — |
| `gated_insert` empty check (uc/xout/xin) | key-level dedup + **slot-level** dedup (`XOUT_SLOT_COLLISION`) + block-level dedup | point 2/3 |
| `gated_spend` presence check (us not double-spent) | `spent` / `utxos.pop` / mempool `reserved` / **block-level `DUP_INPUT`** (both the local key `i.key` **and** the cross-chain `xin_key` (without the source chain) are checked) | point 4 |
| spend authorization (**not** in circuit/TEE scope) | `validate_tx`: `in[].permit` has three forms — **online declaration** (secp256k1 64B, anchor = ref/txid) / **offline declaration (v2 two-way signature)** (BLS12-381, two 48B signatures: σ_B quote + σ_A payment; anchor = bts6‖rand10 (16B); σ_B covers to/amount/expiry/nonce/bts/H(remark) and `b_id` subject == payee; σ_A covers only chain‖H(σ_B payload) and `from_id` subject == UTXO owner; address form valid by expiry instant, date form not yet expired) / whole-transaction signature (verifies txid) / `null` bare input (crediting, signature-free, the amount must return in full to the same owner); outputs aligned element-wise and in order with the declaration (`DECL_OUTPUT_MISMATCH`) | — (spend authorization is not verified; see "ownership is outside the proof scope") |
| txroot accumulator | not mentioned (the circuit self-proves); on replay the recomputed transaction set == the block header's txroot | point 6 |
| CCI two-level SPV (source tx → txroot → root_y) + source chain number binding `w.c == src` | `import_cco` verifies in full; `_verify_cci_witness` re-verifies before proving (including `w.c == src`) | point 7 (same convention, including `w.c == src`) |
| `tree_y` membership + slot == y height | anchored **when the receiving chain packs** (`_cci_anchor_gate`; without it **CCI** is not packed, CCO/in-chain unaffected); `_verify_cci_witness` recomputes before proving; y re-checks against the root table | point 8 |
| `height_ge` / `hash_y` / `height_y` rolling | `_collect_cci_refs` uses the packing-time anchor snapshot (fetched live only when there is none); verified on the y side | point 6b/6c |

### 8.3 Error code list (chain-layer rejection reasons)

| code | Meaning | Corresponding circuit constraint |
|---|---|---|
| `DUP_INPUT` | repeated input within one transaction / repeated spend across transactions in a block (cross-chain inputs are deduplicated by the circuit's same key `xin_key`: **excluding the source chain**, preventing "the same source output claimed under different source chains") | `gated_spend` presence / `gated_insert` empty |
| `XOUT_SLOT_COLLISION` | **slot** collision of cross-chain output keys (two different keys in one batch landing on the same slot, or that slot already occupied) ⇒ the circuit's `gated_insert` is unsatisfiable, requiring a `dst` change / retry | `xout` uniqueness set |
| `BLOCK_FULL` / `BLOCK_TOO_LARGE` | mempool/in-block transaction count exceeds 2^TXDEPTH | `tx_idx == tx_count` |
| `UTXO_SLOT_EXHAUSTED` | `next_idx` exceeds `2^DEPTH` | `uc_slot`'s `num2bits(DEPTH)` |
| `AUTH_OP` | the authorization `op` does not match the transaction shape | `auth_op == 1 + auth_burn` |
| `AUTH_NOT_ON_Y` | the issuance/redemption authorization is **not yet on the y chain** (`/auth` reports a status other than confirmed) ⇒ no proof for now, retryable (503) | — (chain layer only) |
| `AMT_RANGE` | amount/balance ≥ 2^64 | `assert_range64` |
| `NOT_CONSERVED` | in-chain conservation violated | the whole-step conservation formula |
| `SHAPE_1IN` / `SHAPE_1OUT` | cross-chain transaction shape mismatch | `③b` shape gating |
| `CCO_NO_INPUT` | has a cross-chain output but **not exactly 1 in-chain input** (typically: issuance minting straight to another chain). The circuit's `cco.one_in` requires `xout_en=1 ⇒ us_en[0]=1` | `cco.one_in` / `cco.amt` |
| `CCI_NO_OUTPUT` | has a cross-chain input but **no output of this chain** (typically: recycling the imported UTXO in one step). The circuit's `cci.one_out` requires `xin_en=1 ⇒ uc_en[0]=1` | `cci.one_out` / `cci.amt` |
| `PERMIT_MISSING` | the input has neither a declaration nor a signature (for crediting use a `permit:null` bare input; an online spend must carry a whole-transaction signature) | — (chain layer only; the authorization form does not enter the circuit) |
| `BAD_PERMIT` | the declaration signature does not match the payload (wrong key / changed amount / changed time / changed memo / changed offline): for offline tickets = `chain‖H(B_payload)`. **An identity signature used online, or an ordinary signature used for an offline ticket**, lands here too (algorithm and mode are tightly bound) | — |
| `DECL_EXPIRED` | the offline ticket expired (`now ≥ bts + N`, N from the issuer address); online has no expiry field | — |
| `AUTH_SPV_UNAVAIL` | fetching the authorization SPV failed (y unreachable / leaf not found) ⇒ no proof for now, retryable (503) | — (chain layer only) |
| `DECL_EXPIRY_RANGE` | the pool-opening expiry date exceeds "pool-opening instant + N" (the address validity is set by X and may not span an N); or `expiry_height ≤ current height` | — (chain layer only) |
| `RENEW_BAD_HANDLE` | "renewal" is supported only for address-form offline pools (`main-off-YYYYMMDD-N`) and the handle is not of that form | — (chain layer only) |
| `SWEEP_TOO_EARLY` | at sweep time **the block time ≤ the `sweep` instant** (the sweep is early) ⇒ ledger execution refuses on replay | — (replay backstop) |
| `DECL_QUOTE_MISSING` / `DECL_QUOTE` | the offline ticket lacks B's quote signature (mandatory by default; can be disabled with `offline_require_b_sig=false`) / σ_B verification failed (any of to/amount/expiry/nonce/bts/remark changed, b_ts inconsistent with the bts inside the number, b_id expired) | — (chain layer only) |
| `DECL_REPLAY` | the offline ticket's `(payee addr, ticket number nonce)` pair has already been used (number = `bts6‖rand10`, 16B; the same number for the same payee redeems once, isolated per payee); the ticket-number set is rebuilt on replay, rolled back with block snapshots and pruned by expiry | — (chain layer only) |
| `DECL_KEY_FMT` / `DECL_KEY_EXPIRED` | `from_id` is an offline address (or the legacy form `subject-YYYYMMDD`); the date form is refused after 00:00 UTC the next day, while the address form's validity is decided by the UTC date inside the address | — (chain layer only) |
| `DECL_SEQ` | the offline ticket lacks `nonce` (or the decoded r is out of range) / online carries a `nonce` (an online declaration is rejected wholesale) | — |
| `DECL_IDENTITY` | the offline ticket lacks `from_id`, `from_id != UTXO owner` (impersonation), or online carries a `from_id` (an online declaration is rejected wholesale) | — (chain layer only; the BLS verification key is derived from `from_id`) |
| `BLS_UNAVAILABLE` | the node lacks blspy, so offline tickets are unavailable (online unaffected) | — |
| `SHAPE_INPUT_ORDER` | `in[0]` is not the transferor's signed input (a bare input was placed first) | shape gate (2in cap) |
| `REMARK_MISMATCH` | the transaction's remark differs from the memo signed inside the declaration | — |
| `DECLARE_AMOUNT` | the declared amount ≤0 or > the input amount | amount range (`>0`, `<2^64`) |
| `DECL_OUTPUT_MISMATCH` / `DECL_CROSS` | outputs disagree with the declaration **element by element, in order** / a declaration-style transaction contains a cross-chain output | conservation + output ownership |
| `MIXED_PERMIT` | one transaction mixes a **declaration** with a whole-transaction signature (a bare input may coexist with a whole-transaction signature: that is the payee's coin) | — |
| `MULTI_DECLARE` | one transaction carries several declarations (the payee should not declare) | — |
| `BARE_NOT_RECIPIENT` / `BARE_MIXED_OWNER` | `in[1].addr != out[0].addr` (the bare input is not the payee's) / consolidation mixed different accounts | — |
| `MUST_CREDIT_RECIPIENT` | the payee **already holds** a UTXO of this chain but it was not merged into this transaction as `in[1]` — an address may hold only one UTXO, and not merging would make two. **CCI landing is the exception**: it is strictly `1in/1out` and physically cannot merge (2in would be refused by `SHAPE_1IN`), so convergence is left to a `self 2→1` **in the same block** (`_pair_cci_consolidate`, set up by `/import` on automatic landing) | shape gate (A→B template) |
| `BARE_SINGLE` | without a declaration, only a **single local** bare input (= a meaningless balance shuffle: the UTXO identity changes and an `next_idx` slot is wasted). Two exceptions: a **cross-chain** single bare input (signature-free CCI landing); a **`1in/2out` self-split reserving coins for a CCO** (both outputs back to the same person with unchanged amounts ⇒ symmetric with consolidation, signature-free), but only allowed through the paired entry point (`/cco`) | shape gate |
| `SPLIT_SIGNED` | the `1in/2out` self-split reserving coins for a CCO **carries a signature** — it is symmetric with "consolidation" (both outputs back to the same person, amounts unchanged) and is signature-free by nature; anything signed is refused, to avoid confusion with a whole-transaction signed transfer | paired entry point |
| `IDENTITY_REFRESH` | "UTXO identity refresh": a whole-transaction-signature-form 1_in/1_out with **the same account and the same amount** (only the txid changes, the balance does not). No business scenario ⇒ both forms refused (the signature-free form hits `BARE_SINGLE`). Cross-chain transactions (CCI landing / CCO) are not affected | — |
| `SELF_DECLARE` | `out[0]` points at the sender themself (moving a balance should use a bare input / consolidation) | — |
| `NO_UTXO` / `INSUFFICIENT` | transfer: the account has no UTXO / insufficient balance | — |
| `NEED_CONSOLIDATE` / `NEED_CLAIM` | a single UTXO is not enough while the account holds several (consolidation already triggered) / the account holds only cross-chain imported UTXOs, which need a 1in/1out landing first | shape gate (2in cap) |
| `REF_NOT_FOUND` / `REF_TOO_SMALL` | the explicit `ref` does not point at a UTXO of this account / that UTXO's amount is insufficient | — |

> This table lists only rejection reasons **related to the circuit/shape**; general error codes (`BAD_REQUEST` / `BAD_QUERY` / `MEMPOOL_*` / `UTXO_SPENT` / `CHAIN_HALTED` etc.) and their HTTP status mapping are in [`API.md §4`](API.md#4-error-responses-unified-envelope). If the two ever conflict, `ChainError`'s `code`/`http_status` in the code wins.

### 8.4 Why some checks happen only "at the instant of proving"

**CCI's two-level SPV / tree_y membership** needs y's roots and paths, and the chain layer has no independent data
source for them when pooling. The current division of labour (three-layer recomputation; a failure at any layer
never becomes a "bad block occupying a height"):

1. `import_cco` verifies in full when persisting the import record (txid recomputation, 2-level SPV, x/y header hashes, y header signature, 1-level SPV to `root_y`, tree_y path length, source output dst/amount);
2. before proving, `_verify_cci_witness` recomputes L1/L2/L3 + slot + source output amount from the local record;
3. y verifies once more at `submit_block` against its own `TREE_Y_ROOTS`.

Conclusion: this is a difference in **timing**, not a logic hole — the record was already verified by the rules
above when it was persisted.

## 9. Checklist for changing the circuit / conventions

1. **Any change of depths / source-chain count / hash / constraints** ⇒ `circuit_id` or `vk_digest` changes (§5.5) ⇒ every old proof is invalid, and the blocks in `data/` must be re-proved or rebuilt (a hash change invalidates everything).
2. **Unused slots must be zeroed**: when adding slots, add the fields to `mz.*` as well (see §3.3).
3. **Gating must not use `band(en, x)`**: `band` is a bitwise AND and `en=1` only sets bit0 ⇒ the value is wiped to 0 and the conservation formula degenerates to `0==0`; use a two's-complement mask (`mux01`) or `assert_eq_cond`.
4. **carry/borrow are per-bit masks** (the second output of `isub_bin_bout` / `iadd_cin_cout`) and must not be used as 0/1; for "non-negative / no overflow" use `lo' < lo ⇒ carry` + `icmp_uge`.
5. Once the circuit shape changes, the verifier must use **the same `ZK_DEPTHS`**, otherwise it rebuilds a different circuit and the error looks like `ring switch error: invalid assertion`. It must be a **binius64 circuit** (`CircuitBuilder`'s AND / IMUL constraints), not R1CS/Plonk.
6. **Changing the Python witness computation** (`step_xaddr` / `hashing` / `merkle`) ⇒ `circuit_id` changes (AST digest: comment-only edits do not change it, logic edits always do); **changing the Rust circuit** ⇒ must run `bash zkp/build.sh` (which re-pins `zkp/bin/zk_binius.<hash>.pin` at the end; without a rebuild `check.py` C10 refuses to start), and old and new binaries cannot verify each other. Both invalidate old proofs, so `data/` must be reset; changing public inputs / state elements also requires syncing §1.1 and `check.py` C6. **Do not introduce field semantics**: there is no `Fq`, no modulus, and out-of-range values are rejected by circuit assertions.
7. **Sync the conventions across all three parties**: adding/removing circuit constraints ⇒ add the corresponding check in the chain layer's `validate_tx` or `_assert_block_provable` (§8.1 principles 1/2) ⇒ sync `tee_verify.py` ⇒ add a negative case under `test/`.
8. Express new hard bounds as constants (e.g. `MAX_TXS_PER_BLOCK = 1 << SXA.TXDEPTH`, which follows the depth automatically); changing the geometry/constraint set ⇒ `CIRCUIT_VARIANT` must be bumped ⇒ vk regenerated ⇒ old blocks and old sealed state are invalidated.
9. **Within one `circuit_id` the witness names must match the circuit**: a misspelt name is treated as "not supplied" ⇒ filled with 0 ⇒ usually tripping must-zero or the shape gate, with the error pointing straight at the assertion name (e.g. `.mz.uc_pub_1[0]`). Test entry points are in `OPS.md`.
