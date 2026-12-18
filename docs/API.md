# Service Interface

x and y are both plain HTTP services with no SDK: everything can be done with `curl` (examples are given with
each endpoint).
Ports come from `node.port` in `config.<node>.json`: in this stack y=8400, x1=8401, x2=8402, x3=8403.
Both nodes serve `GET /` (a built-in page: x can send transactions, y can inspect the ledger); the tables below
list business endpoints only.
Conventions: GET uses query parameters; POST sends JSON (`Content-Type: application/json`); on error the
response is `{"error": "..."}` (HTTP 4xx), and the chain layer's rejection reason is directly readable.

Terminology: an in-chain transaction means an ordinary transfer whose `dst` is this chain (`/transfer`), i.e.
neither CCO nor CCI; CCO is a cross-chain output transaction and CCI a cross-chain input transaction. Below we
use "in-chain transaction" consistently and no longer say "ordinary transaction" or "in-chain transfer".

**`amount` must be an integer**: `1.5`, `true` and `"abc"` are all rejected (`/transfer` → `400 BAD_AMOUNT`;
`/cco`, `/transfer/batch` → `400 BAD_JSON`), and **no float truncation** is performed (`1.5` is not treated as
1); a decimal string `"100"` is still accepted. Go and Python follow the same convention.

## 1. x node (x1/x2/x3)

| Method | Path | Parameters | Returns / notes |
|---|---|---|---|
| GET | `/state` | `?blocks_limit=&blocks_from=&utxos_limit=&utxos_from=&` | chain state: `chain_id / height / balance / blocks / utxos / imported / accounts / page / pending / submitted_height`. **Pagination**: `*_limit` (default 200 blocks / 1000 UTXOs, `0` = all) and `*_from` (default: the **tail/latest**); `page.{blocks,utxos}={total,from,count}`. `accounts[name]` contains `pub` and `amount` (the spendable balance the server aggregates per public key). `imported` holds **non-sensitive fields only** (`src/ref/index/amount/dst/pubkey/spv_height/imported_at/state_header_hash`); transaction plaintext and the two-level SPV go through `/ref` |
| GET | `/utxos` | `?pubkey=&from=&limit=` (optional) | this chain's UTXOs (filtered by owner, **paginated**, all by default) |
| GET | `/tx` | `?txid=` | plaintext transaction (anyone may download) |
| GET | `/spv` | `?txid=` | second-level SPV: source block header + this tx's Merkle path in txroot |
| GET | `/ref` | `?name=` (optional) | **x nodes only**: this node's `ref/` directory. `name` **only accepts** `r<height>_<index>.json` / `s<height>_<index>.json` / `imp_<source chain>_<txid16>_<index>.json`; parent directories and subdirectories are always refused |
| POST | `/import` | the package pushed by the sender (see below) | **cross-chain import (push)**: verify "y block-header signature (y node secp256k1) + 2-level SPV + 1-level SPV + source header hash" (the source block signature was already verified by y at submit) → persist `ref/imp_*.json` → spendable immediately. Failure ⇒ `{ok:false,error}` + HTTP 400; a repeated push is idempotent (**full verification first, deduplication after**): still in the ledger ⇒ `{ok:true,duplicate:true}`, already spent ⇒ `spent:true` is appended (**never credited twice**) |
| GET | `/headers` | `?from=&limit=` | this chain's block-header chain (**paginated**, all by default) |
| GET | `/blocks` | `?from=&limit=` | paginated block summaries (`height/hash/prev/remarks/txs`), default the last 200 blocks |
| GET | `/identity` | — | **public verification parameters**: `bls_pub` (96B hex, `P_pub=master·G2`), `bls_backend` (fixed `blspy`), `sig_modes` (online secp256k1/64B, offline bls12-381/48B), `offline_nonce` (16B three-part format), `offline_policy` (per-ticket/balance/daily/expiry limits), `offline_accounts` (offline pool view: the UTC expiry date parsed from the address / fallback instant / balance), `trust_anchor` (this machine's trust-root state: `pinned / fingerprint / enforced`). With this plus `from_id`, B can verify a ticket offline; it contains no secret |
| GET | `/healthz` | — | **self-check**: `pending / submitted_height / tip / mempool / **cci_pending** (cross-chain inputs in the pool waiting for y) / y_reachable / tee{t,members} / ledger_incomplete / stuck / **last_attest_error**` (reason for the most recent attestation failure, null once signed), with an `ok` summary |
| GET | `/y_block` | `?hash=` (proxied to y) | whether some y block exists and its height |
| GET | `/header_by_hash` | `?hash=` (proxied to y) | whether some source-chain block header was accepted by y |
| POST | `/register` | `{}` | register this chain's query address with y (registration = admission). Before registering, x first checks y's registry: if this chain already has blocks but is registered elsewhere ⇒ refuse and set `reg_blocked` (no further retries), requiring `run.sh reset` or `DEMO_X_FORCE_REGISTER=1` |
| POST | `/authorize` | `{op:"mint"\|"burn", chain_id, amount, to?, expiry_height?}` | forwards y's authorization issuance (signed by y's private key; x verifies **locally** with the public y key). **Kept open for the demo page** (the page fetches it directly). ⚠ Demo-grade simplification: y binds `127.0.0.1` only while x forwards from the local machine ⇒ origin isolation is borrowed, and an empty credential means anyone on the local network can obtain a y signature; a real deployment must add authentication (`auth_token` / an admin signature, with y authenticating per identity) |
| POST | `/submit` | see below | put a transaction into the mempool (**no immediate block production**; blocks are produced on the `block_interval` timer) |
| POST | `/transfer` | `{from,to/addr,amount,ref?,remark?,offline?}` or `{decls:[…]}` | **custodial signing / single transfer / offline ticket**: x builds `in[0] A's signed input + in[1] B's bare input (permit:null) → out[0] B's cumulative amount + out[1] A's change`; it picks UTXOs automatically and merges the payee's old UTXO automatically (B's first receipt is `1in/2out`, with an existing UTXO `2in/2out`), and consecutive calls chain one after another inside the same mempool. The online signature is secp256k1 64B (over the **whole** transaction; online declarations are disabled); `offline:true` uses a **BLS12-381 identity signature, 48B (G1 compressed; private key a 32B scalar)** (anchor `nonce = bts6‖rand10`, requiring `from_id` = the offline address `main-off-<YYYYMMDD>-<N>`). For offline tickets `ref` **may be omitted** (a ticket binds the payment account, and coins are picked automatically by `from_id`). See below |
| POST | `/quote` | `{to,amount,bts?,rand?,remark?}` (the old name `r` is still accepted) | **offline ticket step 1 (B issues the number + σ_B)**: returns `{nonce,b_id,b_sig,…}` for A to sign the payment. Ticket expiry = `bts + N` (N from the issuer address); **the user cannot choose the expiry time**. See below |
| POST | `/quote/verify` | `{quote,expect_addr?,expect_amount?,payer?,bls_pub?,pinned_bls_pub?}` | **A's "verify before signing"**: verify σ_B before signing σ_A, returning `checks/mismatches` item by item. **The verification key comes only from the local pin**: a supplied `bls_pub` is only cross-checked, and a mismatch is 403; unpinned is 409 (no fallback). See below |
| POST | `/offline/issue` | `{handle}` | **X derives `d(address)`**: `handle` = `main-time-N`, returning `key_id` (= the address) / `identity_priv` / `time` / `n_days`. See below |
| GET | `/offline/accounts` | `?account=` | offline pool view: UTC expiry time / fallback instant / `key_id` / balance / three-state |
| POST | `/offline/reclaim` | `{max_txs?}` | manually trigger the **expiry sweep** (normally `auto_reclaim` runs it after block production; idempotent) |
| POST | `/offline/renew` | `{account}` or `{tx,signature}` | **renewal = address change** (applied for online by the user): with just `account` ⇒ returns the unsigned 1in/1out transaction + `payload`; with `tx`+`signature` (BLS, `auth:"bls"`) ⇒ submit. X never signs on the user's behalf and never runs it automatically. See below |
| GET | `/accounts` | `?account=&history=` | **account balance system** snapshot: `balance / utxo_id("txid:index") / utxo / utxo_count / local_utxo_count / single / history[≤10]`; `single_utxo_all` says whether the whole chain has converged to "1 coin per account" |
| POST | `/consolidate` | `{max_txs?}` | manually trigger one **consolidation** (several coins of one account → each transaction merges 2 into 1). Normally already handled by **in-block closure at block production** (always 1 coin at block end); for ops/testing only |
| POST | `/transfer/batch` | `{from, to:[{addr,amount},…], remark?}` | **atomic batch**: one request generates N transactions in order (transaction i spends transaction i−1's change) and the whole batch completes inside a single lock ⇒ **either all enter the pool or none do**. No pair is registered; they may land in one block or across blocks. See below |
| POST | `/cco` | `{account,amount,dst,to?}` or `{split?,cco,signature,pair_id?}` | **cross-chain output** (two stages, see below): when the exported amount is smaller than that address's single UTXO, it first does a **signature-free split** to carve out the exact reserve and then has the CCO spend it, both transactions **in the same block**. **Only the cco needs a signature** |
| — | `/import`'s return | adds `cci_claim` | **automatic CCI landing**: after `/import` verifies the 2-level SPV, the node submits a `1in/1out` signature-free claim itself (no `/submit` needed). If the payee address already holds a UTXO of this chain, a `self 2→1` consolidation is pre-generated too and pooled as a pair (same block, landing first), returning `{ok, txid, paired_consolidate?}` |
| POST | `/mine` | `{}` | **wait for the block window, then pack** (`block_interval_sec`, 3s by default); an empty pool returns `{"mined": false}` immediately. **No longer "produce immediately"**: it shares `_miner_loop`'s cadence, so hammering `/mine` cannot pile blocks into the same `ts` (which would break time-based rules — expiry, offline-ticket per-day conversion — with a test fixture). **Local origin only**; if the background miner produced the block while this call waited, that block is reported (`note` says so). ★ **`mined` only means "this process produced a block"**, not "got endorsement" or "y recorded it": with too few TEE signatures or a failed zk proof the block still lands locally (`mined: true`). To judge on-chain status look at `y_accepted` (= `submitted_height >= height`) and `pending_y`; `note` is a human-readable version of the same conclusion. Block production **always submits to y** (the `submit` parameter is ignored) |
| POST | `/sync` | `{}` | sync only the "source-chain header chain" (pull headers + proofs from y and self-verify); cross-chain UTXOs are pushed by the sender's `/import` and are not discovered by this endpoint |
| POST | `/resync` | `{}` | **re-push to y** the blocks that "were produced but not recorded by y", in height order (the to-submit set is derived from `submitted_height`); returns `{retried,left,pending}` |

### `POST /submit`

```jsonc
{
  "signer": "alice",                 // a registered account name; or any userId (derived automatically)
  "remark": "cco-600",                // business label; does not enter txid
  "ins":  [{"ref": "<txid hex>", "index": 0, "src": "x1"}],
  "outs": [{"amount": 600, "addr": "<65B public key hex or userId>", "dst": "x2"}],
  "auth": { … /authorize's return value … } // needed only for issuance/redemption
}
```

- `src`: **the chain holding the spent UTXO**; `src == this chain` = an in-chain spend, `src != this chain` = a cross-chain input (CCI).
- `dst`: the target chain (never empty); `dst == this chain` = a local output, otherwise a cross-chain output (CCO).
  ★ This is the `out[].dst` convention of **`/submit`**. **`/cco`'s `dst` must be another chain**: `dst == this chain` is `400 BAD_JSON` outright (for in-chain transactions use `/transfer`).
- Shape gate (**enforced by the chain layer, same source as the circuit constants**):

| Transaction type | Inputs | Outputs |
|---|---|---|
| in-chain | ≤ `K_USPEND`(2) | ≤ `K_UCREATE`(2) |
| CCI (containing a cross-chain input) | = `K_IN`(1) | = `K_OUT`(1), and it must be an output of this chain (no one-step pass-through) |
| CCO (containing a cross-chain output) | = 1 | = 1, and the amount must equal the input amount (**change goes through an in-chain transaction; nothing is carried across chains**) |

Returns `{"ok": true, "txid": "…", "mempool": n, "tx": {…}}`; on rejection `{"error": "…"}`.

### `POST /transfer` (custodial signing / self-custody / offline tickets)

```jsonc
{ "from": "alice",                    // must be keyed by this node: a registered account name / userId / registered public key
  "addr": "<65B public key hex or userId>",  // the payee, who **has to do nothing** (`to` also works)
  "amount": 1000,
  "ref": "<txid hex of A's UTXO>",  // optional: explicitly say "spend from which UTXO"
  "remark": "a2b-1000",               // optional: enters the declaration signature, not the txid
  "offline": false }                  // true = offline ticket (anchor switches to nonce)
```

For offline tickets / third-party submission use `{decls:[…]}`, which accepts only **already-signed declarations** with `offline:true` (an online declaration is rejected with `DECL_ONLINE_FORBIDDEN`; a self-custody online transfer must assemble the whole transaction itself, sign `txid‖H(remark)` and go through `/submit`). Fields of each decl: `ref` / `input_index` / `src` (source UTXO), `ts` (signing time, ≠ transaction creation time), `addr` / `amount` (payee address and amount; `to`/`dst` also work), `remark`, `offline:true`, `nonce` (16B hex = `bts6‖rand10`, issued by B), `signature` (64B hex).

The resulting transaction (**at most 2in/2out**: when B already holds a UTXO of this chain, `_with_credit_inputs` adds it as `in[1]` bare input and merges it in full into `out[0]`; on B's first receipt slot 1 stays empty ⇒ `1in/2out`; change of 0 omits `out[1]`), amounts conserved:

```jsonc
{ "in": [
    { "ref": "<A utxo>", "index": 0, "src": "x1",
      "permit": { "ts": 1793688673000, "addr": "<B>", "amount": 1000, "remark": "order-1",
               "offline": true, "nonce": "0x…", "from_id": "alice", "signature": "<48B BLS>" } },
    { "ref": "<B utxo>", "index": 0, "src": "x1", "permit": null } ],   // B's bare input
  "out": [ { "amount": 1800, "pubkey": "<B>", "dst": "x1" },   // B's original 800 + 1000
           { "amount": 2000, "pubkey": "<A>", "dst": "x1" } ] } // A's change (omitted when 0)
```

> `from` takes an **account name**; its on-chain form (userId handle or 65B public key) is decided by **facts already on chain** (`resolve_owner`), so the same account name never has its balance split by form.

**Two kinds of spend authorization, two signing algorithms** (only offline tickets carry a declaration):

| | online (whole-transaction signature, no declaration) | offline ticket `offline:true` |
|---|---|---|
| Signature | secp256k1 **whole-transaction** 64B (signs `txid‖H(remark)`; verification key = UTXO owner) | BLS identity signature, **two 48B signatures** (σ_B quote + σ_A payment, verifying with `bls_pub` + `from_id`) |
| Anchor / binding | the spent UTXO's `txid` (signing the txid covers ref/index, and spending invalidates it; a new UTXO needs a new signature) | payment account `from_id` + ticket number `nonce` (`ref` **does not enter the signature**, so switching coins does not void it) |
| Replay protection | a UTXO can be spent only once | the **`(addr, nonce)` pair** is unique (`DECL_REPLAY`) |
| Validity | — | `from_id`'s expiry instant (`time + N`); ticket expiry = `bts + N` |

The full comparison and field definitions are in [`OFFLINE-MODEL.md §3/§6`](OFFLINE-MODEL.md). `nonce` (16B = `bts6‖rand10`) is issued by B and **its format and uniqueness rules are in [`OFFLINE-MODEL.md §6`](OFFLINE-MODEL.md)**; on the interface side just remember: the online signature **has no time field** (an offline ticket carries only `b_ts`, issued by B), and the chain layer deduplicates by `(addr, nonce)` (`DECL_REPLAY`).

- **Field-name conventions**: the HTTP parameter is called `to` (`{to, amount, …}`), while in the declaration, the signed payload and the dedup key it is uniformly called `addr` — the same byte string, just the on-chain field name.
- **The declaration lives in `in[].permit`** (the authorization payload) and does not enter txid. The **online signing message** (whole transaction, no declaration) = `txid ‖ sha256(remark)` (always 64B; `index` is not written — with the shape fixed the slot is a constant).
- **Offline ticket (v2): two signatures, two payloads**:
  ```text
  B_payload = "xchain-quote-v1|"      ‖ chain ‖ addr ‖ amount ‖ expiry ‖ nonce ‖ bts ‖ H(remark)
  σ_B       = BLS.sign(d(b_id), B_payload)
  A_payload = "xchain-declare-v2|"    ‖ chain ‖ H(B_payload)
  σ_A       = BLS.sign(d(from_id), A_payload)
  ```
  σ_B pins `addr/amount/expiry/nonce/bts/H(remark)`; σ_A binds only the quote digest — **A has no ts of its own and no field it can write**. Both must verify before pooling (missing σ_B ⇒ `DECL_QUOTE_MISSING`).
- **Declarations belong to offline tickets only** (submitting one online ⇒ `DECL_ONLINE_FORBIDDEN`); crediting goes through a bare input with `permit:null`.
- **Algorithm and mode are tightly bound**: online **must** be a secp256k1 whole-transaction signature (the only exception: an offline pool "renewal" uses a whole-transaction BLS signature, `auth:"bls"`, see `OFFLINE-MODEL.md` §5); offline tickets **must** be BLS12-381 48B; swapping them (identity signature online, ordinary signature offline) is always `BAD_PERMIT` / `BAD_AUTH_KIND`.
- **At most 1 declaration per transaction** (`MULTI_DECLARE`): the payee does not declare.
- **Fixed shape**: `in[0]` must be the transferor's signed input (`SHAPE_INPUT_ORDER`) and `in[1]` the payee's bare input (may be absent); `out = [to ← sent amount + payee credit] + [change → transferor (only if >0)]`, compared element by element in order. **Address binding**: `in[1].addr` must equal `out[0].addr` (a bare input is the payee's own UTXO, `BARE_NOT_RECIPIENT`), `out[1].addr` must equal `in[0].addr` (`CHANGE_NOT_SENDER`), without a declaration only same-account consolidation is allowed (`BARE_MIXED_OWNER`), and `to` cannot be oneself (`SELF_DECLARE`) — two exceptions: **the `1in/2out` self-split that reserves coins for a CCO** (`/cco`'s paired entry point) and **a CCI landing on oneself** (`1in/1out`, cross-chain input, outputs back to the same person).
- **remark enters the signature**: the transaction's `remark` must match the one in the declaration (`REMARK_MISMATCH`). **ts is the signing time**, unrelated to transaction creation time; the two do not constrain each other.

Returns `{ok, txid, shape, decls:[{ref,input_index,src,ts,to,amount,remark,offline,nonce,seq,ticket_time,from_id,b_id,b_ts,b_sig,signature_kind,signature,signed}], replay_keys, from{…}, to{…}}` (`seq` = the decoded `r`, `ticket_time` = the decoded `bts`, for human inspection/audit only).
Error codes: `NO_UTXO`(409) / `INSUFFICIENT`(409) / `NEED_CONSOLIDATE`(409, retryable) / `REF_NOT_FOUND`(404) / `REF_TOO_SMALL`(409) / `NEED_CLAIM`(409) / `SELF_TRANSFER` / `PERMIT_MISSING` / `BAD_PERMIT` / `DECLARE_AMOUNT` / `DECL_EXPIRED` / `DECL_REPLAY`(409) / `DECL_SEQ` / `DECL_IDENTITY`(403) / `DECL_QUOTE_MISSING` / `DECL_QUOTE`(403) / `DECL_KEY_FMT` / `DECL_KEY_EXPIRED`(409) / `DECL_KEY_STALE`(403) / `DECL_TS` / `BLS_UNAVAILABLE`(503) / `DECL_AMOUNT_CAP`(403) / `DECL_KEY_BALANCE`(403) / `DECL_KEY_QUOTA`(403) / `DECL_OUTPUT_MISMATCH` / `SHAPE_INPUT_ORDER` / `BARE_NOT_RECIPIENT` / `BARE_MIXED_OWNER` / `BARE_SINGLE` / `IDENTITY_REFRESH` / `SELF_DECLARE` / `MULTI_DECLARE` / `MIXED_PERMIT` / `REMARK_MISMATCH`.

### `POST /transfer` — transferring to one or several addresses in one go (consecutive submits)

A transaction can have only one payee (`out[0]` = payee, `out[1]` = change). To transfer to B and C at once,
**call `/transfer` twice in a row**; no dedicated chained endpoint is needed:

```json
POST /transfer  {"from":"alice","addr":"bob","amount":300,"remark":"ui-multi"}
POST /transfer  {"from":"alice","addr":"carol","amount":200,"remark":"ui-multi"}
```

- **Each transaction automatically merges the payee's old UTXO**: `_with_credit_inputs` adds it as `in[1]` bare input and `out[0]` becomes the cumulative amount; "the payee already has a balance" never fails, and only failing to merge would leave two coins at the same address. B's first receipt is `1in/2out`, an existing UTXO gives `2in/2out`.
- **No need to wait for block production; they can complete in the same block**: the change UTXO's `txid` is finalised when the previous transaction is built (`txid` excludes signatures), and the node derives the next transaction's input from the pool's earlier output; at validation that output is temporarily injected into the ledger — this only advances "the ledger state at the instant of validation", and not one `validate_tx` rule is relaxed.
- **In-block order** is guaranteed by `_order_by_inputs` placing producers before consumers; a transaction whose input is not available in this block is deferred on its own to the next block and never fail-stops the chain.
- An online transfer from a self-custody public-key address does not go through `/transfer` (`api_transfer`'s `self` form explicitly requires `/submit` with a self-assembled, self-signed whole transaction).

### `POST /transfer/batch` — atomic batch (recommended for multiple payees)

Calling `/transfer` N times in a row can complete in one block but **cannot be atomic**: if transaction k fails, the first k−1 are already in the pool; two clients submitting at once can also interleave the two chains. The batch endpoint puts the whole batch under **one lock**:

```json
POST /transfer/batch
{"from": "alice", "remark": "ui-batch",
 "to": [{"addr": "bob", "amount": 300}, {"addr": "carol", "amount": 200}, {"addr": "dave", "amount": 150}]}
```

Returns `{ok:true, mode:"batch", count:3, total:650, txs:[{addr,amount,txid,shape},…]}`.

| Item | Notes |
|---|---|
| Submit atomicity | if any transaction throws while building ⇒ `_restore_state` rolls the whole thing back, restoring mempool / pending keys / pair registrations; **nothing is left half-done** |
| Concurrency | the whole batch completes inside a single `self._lock`. If the account's **ledger UTXOs are already occupied by user transactions in the pool** ⇒ `MEMPOOL_CONFLICT`, so wait for a block and resubmit; being occupied only by a **consolidation** (`consolidate:`) does not count — `_submit` makes way for it, and the criterion only looks at "whether anyone originates a transaction from this account" |
| Input chaining | transaction i spends transaction i−1's change; the txid is finalised during construction, and the node derives a virtual UTXO from the pool's earlier output and injects it into the ledger for validation |
| Payee's old UTXO | each transaction still has it merged into `in[1]` by `_with_credit_inputs`; if that old UTXO is an in-block output of an earlier transaction of this batch (not yet in a block), two coins exist temporarily in the block and block-end closure converges them |
| **No pair registration** | pairs are used only for CCI landing / CCO splitting (to prevent "an address temporarily holding two coins"). Batch transactions never enter `_tx_group_of` |
| **Same block not enforced** | only pooling together is guaranteed. `_order_by_inputs` sorts by input availability, and later transactions whose input this block cannot supply are deferred on their own to the next block ⇒ **completion may span several blocks** |
| Pre-check | total > balance ⇒ `INSUFFICIENT` (refused before construction, no side effects); `to` not an array / an amount not a positive integer ⇒ `BAD_JSON` / `BAD_AMOUNT` |
| Account form | **custodial accounts only** (the node holds the key and x signs on the user's behalf). A self-custody public-key address (65B `04…`) ⇒ `NO_KEY`(403); use `/transfer`'s two-stage unsigned flow + `/submit` instead; for offline addresses use the `/quote` offline-ticket flow |

Error codes: `BAD_JSON`(400) / `BAD_AMOUNT`(400) / `NO_UTXO`(409) / `INSUFFICIENT`(409) / `MEMPOOL_CONFLICT`(409, retryable) / `SELF_TRANSFER`(400).

### `POST /quote` (offline ticket step 1: B issues the number + signs the quote)

B signs "this number, to this person, for this much money, valid until this height" into `σ_B`, and only then
can A sign the payment against it.

```json
// request (remark/bts/rand are all optional; the old name r is still accepted)
{"to": "bob", "amount": 100, "remark": "order-1"}
// response
{"ok": true, "chain_id": "x1", "to": "bob", "amount": 100, "bts": 1793903789814, "rand": 8888,
 "nonce": "019a…(32 hex)", "b_id": "bob-20271231", "b_sig": "8f3c…",
 "b_payload_digest": "…", "signature_kind": "bls12-381"}
```

- `bts` is the **issuance time**, `rand` an 80-bit random unique for the same payee within the same millisecond; `nonce = bts6‖rand10` (16B) is no longer bound to the payee address; `b_sig` covers `to/amount/expiry/nonce/bts/H(remark)`, so changing any of them fails verification.
- The node signing on B's behalf is only a demo convenience (the node holds `bls_master`); in production B's own wallet should sign and the node only verify — or replace the KGC with a CA/PKI certificate chain outright.

> Old tickets without the two-way signature (carrying only A's `signature`) are rejected by default: `DECL_QUOTE_MISSING`. For historical data compatibility set `offline_require_b_sig: false` in `params`.

### `POST /quote/verify` (A's "verify before signing")

**Before signing σ_A**, A verifies σ_B with the **locally pinned `P_pub`**. The chain layer only guarantees
"both signatures are present and correct" and cannot see whether A verified first — sign without verifying and
B can hand over a fake quote, with A discovering only after delivery that the ticket is worthless paper.

```json
// request: quote is /quote's response (same field names); expect_* / payer are optional
{"quote": {"to": "bob", "amount": 100, "nonce": "019a…", "bts": 1793903789814, "remark": "order-1",
           "b_id": "bob-20271231", "b_sig": "8f3c…", "chain_id": "x1"},
 "expect_addr": "bob", "expect_amount": 100, "payer": "alice-off"}
// response
{"ok": true, "verified": true,
 "checks": {"chain": true, "sig": true, "owner": true, "key": true, "nonce": true, "bts": true,
            "amount": true, "expiry": true, "policy": true, "payer": true},
 "mismatches": [], "pub_source": "pin", "payer_cap": 2592000,
 "trust_anchor": {"fingerprint": "sha256:1a2b…", "source": "cli", …}, "chain_id": "x1", "quote_digest": "…", "height": 41}
```

- **The verification key can only come from the local pin** (`<data_root>/trust_anchor.json`, written by A from the key-issuance slip with `python3 trust_pin.py --data <dir> set <96B P_pub>`): a `bls_pub` (or `pinned_bls_pub`) in the request is only **cross-checked**, and a mismatch with the pin ⇒ **403 `TRUST_ANCHOR_MISMATCH`**; nothing pinned locally ⇒ **409 `TRUST_ANCHOR_MISSING`**, with **no fallback** to the node's own `bls_pub` (otherwise B could forge its own `(master', b_id')` and sign a fake quote that "verifies").
- `checks` item by item: `chain` (against cross-chain replay) / `sig` (σ_B) / `owner` (`b_id` subject == payee, character for character, no prefix matching) / `key` (not expired) / `nonce` (16B) / `bts` (matches the time inside the number) / `amount` (0<x<2^64) / `expiry` (not expired) / `policy` (per-ticket and expiry ceilings) / `payer` (payment-pool self-check: the ticket will not outlive this period's pool; `payer_cap` is the currently allowed expiry ceiling).
- A failed verification returns **200 + `ok:false`** (with `mismatches` naming the item); only malformed fields give 400 — A needs item-by-item diagnosis, not a single exception.
- Changing any field (amount/payee/expiry/number/memo) ⇒ `sig:false`; `bts` inconsistent with the time inside the number ⇒ `bts:false`.

### `POST /offline/issue` (X issues a key for the offline pool / renews it)

**The address is the rule**: `handle` looks like `alice-off-<YYYYMMDD>-<N>`, whose tail is the **concrete UTC
expiry time** X set when opening the pool (default today + 90 days, and ≤ pool-opening instant + N). The chain
layer parses `main`, the expiry time and the key (= the address) out of the address;
`params.offline_accounts` only overrides, and leaving it empty is effective.

Account-opening flow: A signs a request with its own `userId` UTXO to transfer out some amount, X executes the
transfer to the offline address, and the expiry date inside the address is filled in by X (A cannot self-report
it — changing it changes `d(address)`, for which A has no matching private key).

```json
// open / renew: X generates the expiry date
{"handle": "alice~20270204~90"}
{"handle": "alice~20270505~90"}
// response
{"ok": true, "account": "alice~20270505~90", "main": "alice", "time_ymd": "20270505",
 "expiry_ms": 1804867200000, "sweep_ms": 1812643200000, "key_id": "alice~20270505~90",
 "identity_priv": "8b1f…(32B scalar, handed only to the account holder)",
 "config_entry": {"alice~20270505~90": {"main": "alice", "expired": "20270505", "key_id": "alice~20270505~90"}}}
```

- `identity_priv = d(address)`: **the address is the IBE id**, with no date suffix and no separate key serial. A and B each read the expiry date inside the address with their own clocks and can then decide whether this key is valid.
- `time` (expiry) **stops issuing** new tickets; `time + N` (fallback) voids the tickets and `auto_reclaim` sweeps them back to `main`. `GET /offline/accounts` reports the three states `frozen` / `tickets_alive` / `sweepable`.
- **A ticket has only one time, `bts`** (issued by B and covered by σ_B/σ_A; A's `ts` has been removed); `bts ≤ time`, and expiry = `bts + N`. N is decided by the issuer side and is irrelevant to the receiver.
- Lineage is derived from expiry instants: an old address's tickets can be redeemed from a same-`main` address with a later expiry. Issuing twice for the same address is not allowed (`OFFLINE_ACCT_EXISTS`); damage control for a leaked ticket key is switching to a new expiry date (move the balance to a new address, the old pool empties, at the cost of voiding the genuine tickets in B's hands too).

### `POST /offline/renew` (renewal = re-hanging onto the next period's address)

Before the offline pool expires, **the user themself** moves the whole balance to the next period's address: one
`1in/1out` transaction, no change produced, `main` never touched. X **never signs on the user's behalf and never
runs it on a timer** — the BLS identity private key `d(address)` is only in the user's hands. Two stages
(`build_offline_renew` / `submit_offline_renew`):

```bash
# (1) account only ⇒ returns the unsigned transaction + payload (the node never touches the private key)
curl -s -X POST localhost:8401/offline/renew -d '{"account":"alice~20270204~90"}'
# → {"ok":true,"tx":{…},"payload":"<hex>","from_id":"…","to_addr":"alice~20270505~90"}
# (2) the user signs txid‖H(remark) with d(address) using BLS (48B) and submits it together with tx
curl -s -X POST localhost:8401/offline/renew -d '{"tx":{…},"signature":"<96B hex>"}'
```

- **Shape**: `in[0]` = this period's UTXO (`auth:"bls"`), `out[0]` = the next period's address (**full amount**, no change).
- **The target is derived deterministically from this period's address**: same `main`, `N` unchanged, strictly later period number, advancing in whole periods (`(E_new − E_old) % N == 0`) ⇒ an arbitrary self-declared expiry date is impossible. The criterion **reads only on-chain data** and consults neither the `offline_accounts` override table nor the local issuance ledger (otherwise node verdicts would fork).
- **Timing**: it must happen before this period's `time + N` (sweep); past that `auto_reclaim` sweeps back to `main`. **Lineage succession**: after the renewal, tickets signed by the old address still redeem from the next-period address as long as they are within `bts + N`.
- Error codes: `RENEW_BAD_HANDLE` (the handle is not address-form) / `RENEW_BAD` (period number or advance amount wrong) / `OFFLINE_RENEW_BAD` (state does not allow it within the period) / `BAD_AUTH_KIND` (BLS used for a non-renewal shape) / `SWEEP_TOO_EARLY` (the sweep instant has passed). Full semantics (including the criteria table and risks) are in [`OFFLINE-MODEL.md §5`](OFFLINE-MODEL.md).

### Offline ticket full flow (B issues the number → A signs → B submits)

> **Demo page ⑤ "simulated offline transaction"** splits this chain into steps: ① `POST /quote` (in the demo the node signs σ_B on B's behalf) → ② `POST /quote/verify` (A verifies before signing with the **locally pinned `P_pub`**; unpinned ⇒ `409 TRUST_ANCHOR_MISSING`, with **no fallback**) → ③ `POST /transfer {offline:true}` (in the demo the node signs σ_A on A's behalf and **pools it directly**, returning the transferable `decls` ticket text) → ④ the block is produced and B is credited → ⑤ resubmitting the same `decls` ⇒ `DECL_REPLAY`. There are also the `/offline/accounts` view, `/offline/issue` for key issuance and `/offline/reclaim` for the expiry sweep.
> ★ The demo's "sign on the user's behalf + pool directly" is a convenience implementation: in production A should sign the declaration **offline** and B / a third party submits it with `POST /transfer {decls:[…]}`, with the node never touching A's signing key; and `/quote/verify`'s trust root must be pinned by A from the key-issuance slip, never fetched live from the node or from the quote.

```text
① B signs the quote first (the number is issued by B; the chain layer only deduplicates):
     bts = B's issuance time (ms); rand = an 80-bit random/counter unique for the same payee within the same ms
     nonce = bts(6B) ‖ rand(10B)
     B_payload = quote(chain, to, amount, expiry, nonce, bts, H(remark))
     σ_B = BLS.sign(d(b_id), B_payload)          # b_id = "bob-20271231"
   → POST /quote lets the node sign on B's behalf (demo), returning {nonce, bts, r, b_id, b_sig}
② A then signs the payment (may be done fully offline):
     A_payload = "xchain-declare-v2|" ‖ chain ‖ H(B_payload)
     σ_A = BLS.sign(d(from_id), A_payload)       # from_id = "alice-20271231"
   ticket JSON: {ref?, input_index?, src?, to, amount, b_ts, remark, offline: true, nonce, from_id, b_id, b_ts, b_sig, signature}
   —— A only confirms "B's quote"; it cannot change amount/payee/validity/number/memo.
   **`ref` may be omitted**: the ticket binds the **payment account** (from_id subject = A's off-addr), not a particular
   UTXO (σ_A's payload has no ref); when omitted the node picks coins by from_id, and when given but already spent or
   too small it reselects automatically.
③ B (or a third party) POST /transfer {decls:[…]}; `ref` may be omitted. Supplying only rand/r/seq (+ bts) also
   works: the server converts them to a nonce with the same parameters, and it **must match the bts inside σ_B**.
④ chain layer: format·subject·validity of the ids on both A and B sides → decode the nonce structure and check b_ts
   matches → verify σ_B → verify σ_A → check the ticket number is unused ⇒ pooled
⑤ submitting the same ticket again ⇒ `DECL_REPLAY`; A having changed UTXOs does not matter (the anchor excludes txid);
   the same rand with a different bts is **another ticket** (B issues a number again) and redeems normally
```

B-side self-verification (doable when receiving the ticket, no need to trust the node):

```python
import identity_bls as IB
assert (bts.to_bytes(6, "big") + rand.to_bytes(10, "big")) == nonce_from_ticket
assert IB.key_id_deadline_ms(ticket["from_id"])[1] > now_ms   # A's key has not expired
assert ticket["b_id"] == my_key_id                            # the quote really is addressed to me
q = quote_payload(chain, to_bytes, amount, expiry, nonce, bts, remark)
ok_b = IB.verify(bls_pub_96B, ticket["b_id"], q, ticket["b_sig"])
ok_a = IB.verify(bls_pub_96B, ticket["from_id"], a_payload, ticket["signature"])
```

> Online is the opposite: A signs the **whole transaction** (secp256k1, message = `txid‖H(remark)`), and `txid` contains the spent UTXO's `ref/index` ⇒ spending invalidates it and a new UTXO needs a new signature; online has **no declaration**, and `in[].permit` is simply a 64B signature string.

#### Custodial vs self-custody

The chain layer **only verifies signatures**: whether the private key sits with the user or with the node is of no
concern to the protocol layer. Self-custody keys go through `POST /submit` (the client assembles the whole
transaction and signs `txid‖H(remark)`); `{decls:[…]}` is now an **offline-ticket-only** entry point (an online
declaration is already rejected by the consensus layer with `DECL_ONLINE_FORBIDDEN`). In the demo the node can sign
on the user's behalf only because `config.accounts` additionally stores private keys and because **userId-form**
public keys are derived from the chain master key; switch to a **65B public-key account** and the node, holding no
private key, can only verify and never sign (with no protocol change needed).

| Account form | online (secp256k1 whole transaction) | offline ticket (BLS identity signature) |
|---|---|---|
| **65B public key** (the address is the public key) | user self-custody → self-sign → submit `decls` ✅ **the node can never sign** | likewise BLS: identity = the account handle (public key hex), the KGC hands over `d(handle)` once and the user self-custodies ✅ |
| **userId** (the chain derives the public key from the chain master key) | the node signs on the user's behalf (the demo's current state) | the node signs on the user's behalf; or the KGC hands over `d(userId)` and the user self-custodies ✅ |

> There are only two algorithms and one kind of offline signature: **no third system**. For self-custody use a public-key-form address (the chain only verifies, no binding system needed); the userId form is a derivation convention, so the chain can derive the public key and therefore sign on the user's behalf.
> **There are only two roads to identity binding** (pick one when insisting on userId addresses while wanting self-custody): **BLS identity signatures** (implemented in the demo; offline tickets use them: the KGC hands over `d(userId)` once, and both the chain and B verify with the public `bls_pub` + `userId`) or **CA certificates** (an on-chain `identity→pubkey` registry + a CA signature, requiring an independent PKI, which the demo does not build).

#### Identity binding: why B can confirm "this ticket was issued by A"

An offline ticket carries `from_id` (**the offline address `main-off-<YYYYMMDD>-<N>`**) + a 48B BLS signature, and
the verification key is derived from `Q(from_id)` ⇒ **swapping `from_id` fails verification** (the verification key
changed), the date being part of the id as well (expiry enforced by cryptography, not by client discipline); the
**chain layer additionally checks `from_id == UTXO owner`** (`DECL_IDENTITY`) to prevent signing alice's coins with
bob's identity (under X's custody both private keys can be derived, so this rule is mandatory). B's trust root is
**`bls_pub` (a public parameter)**, not the node, not a directory, not a CA.

Construction (`identity_bls.py`):

```text
q(id)   = hash_to_scalar(id)      # scalar, publicly computable
d(id)   = master · q(id) mod r    # 32B scalar; only X, holding master, can derive it
P_pub   = master · G2             # 96B public parameter
H(m)    = hash_to_G1(m)           # message → G1 point
σ(m)    = d(id) · H(m)            # 48B, deterministic
verify  : e(σ, G2) == e(q(id)·H(m), P_pub)
```

- A needs only `d(id)` (a 32B scalar) to sign, and **cannot recover `master`** from it (that would need solving a discrete log in the scalar field); ★ it **must not** be written as `σ = h(m)·d(id)`: the signature would be linearly related to `h(m)` and forgeable by keyless scaling.
- `secp256k1` cannot do this: additive/multiplicative derivation lets `master` be recovered in one step, while hash derivation leaves B unable to compute the public key — only pairing gets both (see [`THREAT-MODEL.md`](THREAT-MODEL.md)).
- The implementation uses **blspy** uniformly (native; verification about 1.9ms, signing ~10ms): it does not expose pairing ⇒ scalar multiplication is done with `G1Element.pair(G2Element)` + `__add__` by double-and-add, and verification is written as `e(σ,G2)==e(h(m)·Q(id),P_pub)` to avoid GT exponentiation.

> X custodies `master` ⇒ the node can derive anybody's 256k1 private key and BLS private key; that is the accepted trade-off of the custodial model. To eliminate custody, have users self-custody `d(id)` (offline) and their account private key (online).

### `POST /cco` — cross-chain output (two stages)

Export this chain's balance to another chain. **A CCO is strictly `1in/1out` with equal amounts and accepts no
change**, so when the exported amount is smaller than that address's single UTXO, the exact reserve must first be
split out — both steps are orchestrated by X and complete **inside the same block**.

**Stage 1 (request the unsigned form)**

```json
POST /cco
{"account": "alice", "amount": 600, "dst": "x2", "to": "bob"}   // omitting to = send to yourself
```

Returns (with `amount < balance` the `mode="pair"`). Below is the unsigned shape for a "self-custody" account (65B
public key); when `account` is a custodial handle the node signs and pools it directly, returning stage 2's 7 keys:

```json
{
  "mode": "pair", "pair_id": "7d83bb512178e69a",
  "split": {"tx": {...}, "unsigned": true, "payload": null},
  "cco":   {"tx": {...}, "payload": "<64B hex>"},
  "amount": 600, "change": 400, "dst": "x2",
  "note": "only the cco needs signing; split is a signature-free split, submitted together in the package"
}
```

- **`split` needs no signature**: both outputs return to the same person with not a single unit changed, so no value is transferred — exactly symmetric with "consolidate 2→1" (which is signature-free anyway). **`cco` must be signed**: the money is leaving this chain, so `payload = txid‖H(remark)` (64B) is signed with that address's private key as a secp256k1 whole-transaction signature. With `amount == balance` it returns `mode="single"` (no split, a single `1in/1out`).
- **`dst == this chain` ⇒ `400 BAD_JSON`**: `{"code":"BAD_JSON","error":"dst is this chain ⇒ this is an in-chain transaction, use /transfer"}`. This criterion comes **before account/amount/UTXO validation** (Python `chain.build_cco_plan` and Go `cmd/xchain/cco.go::buildCCOPlan` in the same order) ⇒ `dst=this chain` + `amount=0` still reports `BAD_JSON` rather than `INSUFFICIENT` / `NO_UTXO` first. Both x engines must produce the same (status, code) pair.
- **Encoding convention for `to` (the target chain's payee address)**: the same rule as `TxOut.addr` — if it parses as a **65-byte 256k1 public key hex** it is stored as a public key (`04…`, 130 hex); otherwise it is stored as a **userId plaintext** (UTF-8 bytes). Omitting `to` ⇒ the **sender's own `addr` bytes** are used (i.e. "send to my same-named account on the target chain"). ★ Both chains must use **the same encoding**: if the source chain uses userId while the target chain accounts by public key, the two do not line up and the target chain sees a "new address" on arrival. So cross-chain payees are best given explicitly as `to` (the public-key form is the most robust).
- When **`account` is a custodial handle** (a userId address whose private key the node can derive), X signs directly and returns the pooling result; the caller need not sign again.

**Stage 2 (submit the signature)**: `{"split": {...}, "cco": {...}, "signature": "<hex>", "pair_id": "…"}`, where `split` / `cco` are the **`tx` objects themselves** from stage 1's response (a bare `Transaction.to_json()`), **not** the `{tx, payload}` wrapper — the server rebuilds them with `Transaction.from_json()` and verifies. Returns `{ok, mode, pair_id, split: "<txid>", cco: "<txid>", amount, dst}` (7 keys, identical across both engines; in `single` mode `split == cco`).

**Semantic guarantees**

| Item | Notes |
|---|---|
| Atomicity | the two transactions **enter the pool as a pair**; if one is missing the whole group is deferred (an isolated split is never produced) |
| Packing priority | in-block execution order = **CCO pair > CCI landing > in-chain transaction** (`_prioritize`): the pair goes first, guaranteeing that `split` always precedes `cco` with nothing in between |
| Same block | `pack_block` takes a pair as a whole group, **`split` ordered before `cco`** (`_execute` runs sequentially) |
| End-of-block invariant | after cco spends `split.out[0]`, the address is left with only the `change` coin ⇒ "one UTXO per address" holds |
| Signature-free split only for the paired entry point | submitting a `1in/2out` self-split alone ⇒ `BARE_SINGLE`; a signed self-split ⇒ `BAD_PERMIT` |
| Amount check | `cco.outputs[0].amount` must == `split.outputs[0].amount`; otherwise `DECL_AMOUNT` |
| Reference check | the `cco`'s input must be exactly `(split.txid, 0)`; otherwise `REF_NOT_FOUND` |

Error codes: `NO_UTXO`(409) / `INSUFFICIENT`(409) / `NEED_CONSOLIDATE`(409, retryable) / `BARE_SINGLE`(400) / `SPLIT_SIGNED`(400) / `DECL_AMOUNT`(400) / `REF_NOT_FOUND`(400) / `SHAPE_1IN`(400) / `SHAPE_1OUT`(400) / `MEMPOOL_CONFLICT`(409, retryable).

> **CCI landing is already automated**: once this endpoint has verified the 2-level SPV + y block signature and written the cross-chain output as a UTXO, the node **immediately** submits a `1in/1out` signature-free claim turning it into a native UTXO of this chain (a cross-chain input cannot share a transaction with an in-chain input, so this step is unavoidable; but it is equal-amount, signature-free and takes no user input). The response appends `cci_claim: {ok, txid, paired_consolidate?}`; if the payee address already holds a UTXO of this chain, the claim is executed in the same block as a pre-generated `self 2→1` pair, leaving exactly 1 coin at block end.
> **A lost claim is healed by the receiving chain**: the mempool is not persisted, so a restart loses claims still in the pool while the ledger entry remains in "import form" (it counts towards the balance but can only be spent as an equal-amount 1in/1out CCI, i.e. it is temporarily unusable). After startup a background thread sweeps every 20s to finish them (`sweep_pending_claims`), and `/healthz.cci_unclaimed` exposes the backlog; `cci_claim.ok=false` only means "this catch-up attempt did not succeed", not that the import failed.
> The sender writes `pushed.idx` and stops as soon as `/import` answers `ok:true`, **never re-pushing** — it cannot see this chain's ledger and should not be responsible for the receiving chain's local state. A duplicate delivery (the duplicate branch) **is purely idempotent**: it answers only `{ok:true, duplicate:true}` and does no catch-up. **Deduplication comes after all verification**: even the same package resubmitted must run the full 2-level SPV / source-header hash / 1-level SPV + y signature before answering `duplicate` — otherwise that branch would become a verification-free probe for "which transactions has this chain received".

## 2. Cross-chain import package (`POST /import`, sender → receiver)

After y records its CCO block the sender **pushes automatically** (a background thread scans on-chain blocks
every 5s and retries idempotently; addresses come from `peer_urls` in `config.x*.json`, falling back to the
`chain_url` registered with y; y itself never pushes):

```json
{
  "src": "x1", "txid": "<CCO txid>", "index": 0, "amount": 600,
  "pubkey": "<receiver: 65B public key hex or userId plaintext (e.g. bob)>", "dst": "x2",
  "src_tx": { ... CCO transaction plaintext ... },
  "x_header": {"chain_id":"x1","height":3,"prev":"…","txroot":"…","hash":"…","mark":"…"},
  "tx_spv": {"out_index":0,"tx_index":0,"siblings":[…16],"txroot":"…"},
  "y_header": {"chain_id":"y","height":2,"prev":"…","root_y":"…","hash":"…"},
  "y_tee":  {"sig": "…", "alg": "secp256k1", "pubkey": "…"},
  "y_inclusion": {"y_height":2,"index":0,"included_root":"…","siblings":[…10]}
}
```

> The paths store **leaf indices only** (`tx_spv.tx_index` / `y_inclusion.index`); `bits` (left/right direction bits) are derived from the index as `bits[d] = (idx >> d) & 1` and never persisted. **The package contains no `tree_y`**: the root the sender supplies is necessarily a stale snapshot and the receiver has no y root history to check it against; the receiver fetches the anchor from y **itself** at packing time.

All four checks on the receiving side must pass before it persists (**fully offline**, never calling back to y or
the source chain):

1. `txid` is recomputed from the `src_tx` plaintext; the 2-level SPV lands on `x_header.txroot`;
2. `x_header.hash` recomputes consistently (the source block's multisig was already verified by **y at submit** against the registry, and the import does not re-verify — the trust root is y);
3. `y_header.hash` recomputes + the **`y_tee` node signature** (y signs with its own private key and verification uses `y.pubkey`) + the source header recomputed along the path == `root_y`;
4. `dst` is this chain, every `in.src` equals `src`, and the amounts/public keys match the plaintext.

Persists `ref/imp_<src>_<txid16>_<idx>.json` (including the two-level SPV, for audit/comparison) and credits the
UTXO immediately so it is spendable. **`imp_` means only "an import not yet spent by a CCI"**: once that UTXO is
consumed cross-chain and the CCI block containing it lands (`r{h}_{j}.json` / `s{h}_{j}.json` written in the same
directory), `imp_` is deleted ⇒ the count is naturally bounded by unspent imports. At restart: unspent ones are
loaded back from `imp_`, spent ones are restored from `r{h}_{j}.json` while replaying up to that block
(`chain._load_block_imports`), so replay depends neither on y nor on `imp_`.

> **Packing needs y to be reachable**: for a block containing CCI, at **the instant of packing** the node fetches "the `tree_y` root + the one-level SPV path of that source header" from y and carries that snapshot with the witness (`_gen_witness[h]["cci_anchor"]`); proving then uses the snapshot and **never fetches live** (fetching live would turn "y is down" into "the block cannot be proven ⇒ the chain stalls"). If y is unreachable ⇒ CCI stays in the mempool for the next round while **CCO and in-chain transactions keep producing blocks** (their proofs have `tree_y=0`; only the "submit to y" step needs y). Why move it earlier: a persisted block cannot be undone, and submission is strictly ordered (`submitted_height` increments per block) ⇒ one unprovable CCI block halts the whole chain. Only "historical blocks resubmitted after a restart" (no snapshot) fetch live at proving time, where an unreachable y prints `cross-chain block submission paused: cross-chain settlement needs y to be reachable (this block has no packing-time anchor snapshot)…` and it is resubmitted automatically once y recovers.

## 3. y node

y does only three things: merge block headers, attach proofs, issue authorizations. **It stores no transaction
plaintext and judges no ownership.**
Every inclusion record is persisted as two files: `data/b{yh}_{j}.json` (the x block header + mark) and
`data/s{yh}_{j}.json` (**the full ZK proof + multisig**); the header does not inline the proof.

| Method | Path | Parameters | Returns / notes |
|---|---|---|---|
| GET | `/state` | — | `pubkey`, `chains` (registered source chains), `headers` (accepted source headers), `y_blocks`, `tree_y` (current root), `pending`, `storage` (**full**; use `/healthz` when it gets large) |
| GET | `/healthz` | — | `ok`, `y_blocks`, `pending`, `tree_y`, `chains`, `headers`, `last_sealed` (lightweight) |
| GET | `/headers` | — | every accepted source-chain block header (with `x_header_hash` and `chain_url`) |
| GET | `/header` | `?chain_id=&height=` | fetch a header by (chain, height) |
| GET | `/header_by_hash` | `?hash=` | fetch a header by hash (x uses it to confirm "y accepted it") |
| GET | `/y_headers` | `?from=&to=` | **fetch y block headers + y signatures by height range** (`[[height, header, sig], …]`, ≤4096 per call). x uses it to supply `y_chain_new` to the enclave: the TEE requires a consecutive segment and refuses to sign if given a single header |
| GET | `/spv_by_hash` | `?hash=` | a header's SPV record, whose **`tee` section contains the multisig and signers** |
| GET | `/proof_by_hash` | `?hash=` | fetch a proof package by hash |
| GET | `/proof` | `?chain_id=&height=` | fetch the full proof package by (chain, height) (`s{yh}_{j}.json`) |
| GET | `/y_block` | `?hash=` | whether that y block exists, its height / number of entries |
| GET | `/inclusion` | `?chain_id=&height=` | **the key one for CCI**: which y block the source header landed in, its path in root_y, that y block's path in tree_y, and `y_tee` (**the y block header's node signature** `{alg,pubkey,sig}`, which the receiving chain verifies offline with `y.pubkey`) |
| GET | `/auth` | — | y's 256k1 public key (a public parameter) |
| POST | `/register` | `{chain_id, url, force?}` | source-chain registration (initiated by x's `/register` proxy). **Once the chain has blocks (`last_height>=0`) its address may not be changed**: a URL different from the registered one ⇒ `409 CHAIN_URL_CONFLICT`, unless `force:true` is given (an operator confirming the takeover; on success the response's `replaced` gives the old URL). Reason: `url` decides where the source chain pushes CCI `import` to, and pointing it at a dead address makes the cross-chain leg silently dangle |
| POST | `/authorize` | `{op, chain_id, amount, expiry_height?}` | issue an issuance/redemption authorization. **`expiry_height` need not be filled**: the default is `x chain's current height + params.auth_expiry_height` (default 86400, an inclusive upper bound); an explicit value may not exceed it. When `params.auth_token` is configured, `X-Auth-Token` must be supplied |
| POST | `/submit_block` | called automatically when x produces a block | takes (header + mark + proof/multisig; **the TEE tier carries no proof**) → item-by-item checks → multisig |
| POST | `/seal` | `{}` | **wait for the sealing window, then seal** (`block_interval_sec`, same cadence as `_sealer_loop`); returns immediately when nothing is pending |

## 4. Error responses (unified envelope)

All failure responses share one shape (`/import`, `/sync` included):

```json
{"ok": false, "error": "cross-chain transactions must be 1_out (CCI/CCO strictly one-to-one; actual 2)",
 "code": "SHAPE_1OUT", "type": "ChainError", "retryable": false}
```

`error` is a human-readable explanation; **scripts should test `code` /
HTTP status, never match the message text**.

| HTTP | Meaning | Typical `code` |
|---|---|---|
| 400 | request or business validation failed (fix the request and retry) | `SHAPE_1IN` `SHAPE_1OUT` `BAD_SIGNATURE` `NOT_CONSERVED` `BAD_QUERY` `BAD_JSON` `IMPORT_REJECTED` `DUP_INPUT` `XOUT_SLOT_COLLISION` `AUTH_OP` `AMT_RANGE` `BLOCK_TOO_LARGE` `UTXO_SLOT_EXHAUSTED`; declaration class: `PERMIT_MISSING` `DECLARE_AMOUNT` `BAD_PERMIT` `DECL_EXPIRED` `DECL_SEQ` `DECL_IDENTITY` `SHAPE_INPUT_ORDER` `BARE_NOT_RECIPIENT` `BARE_MIXED_OWNER` `SELF_DECLARE` `MULTI_DECLARE` `MIXED_PERMIT` `DECL_OUTPUT_MISMATCH` `DECL_CROSS` `REMARK_MISMATCH`; transfer class: `UNKNOWN_SIGNER`; parameter class: `BAD_AMOUNT` (a transfer amount must be a positive integer) `BAD_TXID` (txid is not 64 hex) `MISSING_TXID` (the `txid` parameter is missing); **deterministic** conflicts preceding packing/proving: `BARE_SINGLE` (a single **local** bare input without a declaration) `IDENTITY_REFRESH` (1_in/1_out, same account and amount, only the txid changed); `AUTH_REPLAY` (the same authorization reused) `DUP_AUTH` (two transactions in one block carrying the same authorization) `UNIQ_COLLISION` (slot collision in any of the three uniqueness sets: cross-chain output / cross-chain input / authorization) |
| 403 | authentication failed (`params.auth_token`) / the sender has no private key | `LOOPBACK_ONLY` (non-local access to a privileged endpoint) `NO_KEY` (`from` is a registered account but the node has no private key for it, so it cannot sign the declaration on the user's behalf) |
| 404 | no such route / referenced target does not exist | `NOT_FOUND` `REF_NOT_FOUND` `ACCOUNT_NOT_FOUND` (the account named in `/txs?account=` has never appeared on chain) |
| 503 | dependency not enabled (e.g. offline tickets unavailable without blspy) | `BLS_UNAVAILABLE` |
| 409 | **state conflict** (refresh state and retry; do not retry blindly) | `UTXO_SPENT` `UTXO_NOT_FOUND` `CCO_CONSUMED` `DUPLICATE_TX` `MEMPOOL_CONFLICT` `CCI_MISSING`; transfer class: `DECL_REPLAY` `NO_UTXO` `INSUFFICIENT` `NEED_CONSOLIDATE` (retryable) `NEED_CLAIM` |
| 413 | request body exceeds 8 MB | `BODY_TOO_LARGE` |
| 503 | dependency unreachable / capacity full / chain halted | retryable: `UPSTREAM_UNREACHABLE` (y unreachable / a cross-chain block waiting for y's `tree_y` and one-level SPV), `MEMPOOL_FULL` (mempool reached `mempool_max`), `BLOCK_FULL` (mempool reached the in-block **circuit hard cap** `2^TXDEPTH`). **Not retryable**: `CHAIN_HALTED` (the chain has fail-stopped on a permanent proof failure, `retryable:false`) |
| 500 | server-side fault (check the node logs) | `INTERNAL` |

## 5. Queries, resource bounds and ops endpoints

- **`GET /txs?account=<name|pubkey>&remark=<tag>&limit=&from=`** (x nodes): query this chain's transactions by account or label (newest first). `account` takes an account name (alice) or a public key hex; `remark` matches exactly (e.g. `cco-600`). Returns `{"ok":true,"txs":[{"height","index","txid","remark","outs":[(amount,dst)]}],"page":{from,limit,returned}}`.
- **`GET /state`**: `accounts[].amount` (server-aggregated balance), `pending`, `submitted_height`, `imported_count`; pagination via `?blocks_limit=&utxos_limit=`. Sibling queries `GET /utxos`, `GET /blocks`, `GET /headers` (all `from/limit`), plus `GET /healthz` (y_reachable / submitted_height / tip_height / pending / **cci_pending** / ledger_incomplete / **stuck**).
  `stuck` being `null` means normal; a non-null value looks like `{"height":0,"error":"…","tries":3,"at":…}` ⇒ proving at that height **fails deterministically** (the same height and error repeating, unrelated to backend availability) ⇒ judged an **implementation-level bug**. The node then **fail-stops**: stops re-proving / stops producing blocks / `/submit` refuses (`CHAIN_HALTED`), with the `data/` scene preserved. The remedy is **fixing the code (or the circuit) and redeploying** — the chain does not support rollback. Note: a failed or timed-out `zk_binius` subprocess call is an **infrastructure fault**, retried only and never triggering `stuck`. The other class that goes **straight** to `stuck` is a missing witness entry (internal code `WIT_LOOKUP`): the chain layer looks up `amount_lookup` per input before proving and, on a missing entry, names `(src, txid, index)` and judges a deterministic failure — no longer leaving it to the circuit to report `.cco.amt[0] 0 != N` (which takes ~20s of proving to fail and points at the circuit).
- **`POST /submit`'s response** contains `auto_mine_in`: when `block_interval_sec>0` it is "seconds left until automatic block production", and when `<=0` (only an explicit local `/mine` produces blocks) it is `null`.
- **Resource bounds** (config `params`): `mempool_max` (>0 ⇒ refuse with `MEMPOOL_FULL`/503 once reached). `ref/` is **never pruned**: `r/s` are CCI dependency data (replay needs them to restore import amounts and the SPV), and deleting them makes historical CCI blocks unreplayable; unspent imports (`imp_`) are deleted as soon as the block lands, so directory growth is decided by "the number of historical CCI transactions", not by "import count × retention window".
- **An external dependency being offline ⇒ always retry indefinitely** (no attempt cap, only a 60s backoff cap):

  | Dependency | Called by | Behaviour while offline |
  |---|---|---|
  | zk_binius (proving) | x `zkp.prove` | a one-shot CLI subprocess; unavailable ⇒ recorded as "proving backend temporarily unavailable", **not counted towards stuck**, block production continues |
  | TEE (multisig/recomputation) | x `attest_block` / `verify_block` | this round's submission fails and is retried with exponential backoff; too few shares / unreachable members both fall in this class |
  | zk_binius (verification) | y `zkp.verify` | a one-shot CLI subprocess; unavailable ⇒ returns `{accepted:false, retryable:true, reason:"y-side verification backend temporarily unavailable…"}` and x retries |

  Only "the same height, the same deterministic error, three times in a row" is judged `stuck` (an implementation-level bug) and fail-stopped.
- **A block on disk is final**: there is no endpoint to delete a block or roll back the ledger. `stuck` means this chain is already dead under the current code; the only remedy is fixing the code and redeploying, never "rolling back to before the problem".
- **`/v1` prefix alias**: every route is also registered as `/v1<path>`, for a uniform version prefix. **Log rotation**: before starting each node, `run.sh` rolls its log automatically when it exceeds 5MB (keeping `.1/.2/.3`).

## 6. A cross-chain call sequence (copy-pasteable as curl)

```text
# 0) both sides register
POST x1/register   POST x2/register

# 1) x1 issues and produces a block (y records it)
POST x1/authorize  {op:"mint", chain_id:"x1", amount:1000}
POST x1/submit     {signer:"alice", ins:[], auth:<authorization>, outs:[{amount:1000,to:alice,dst:"x1"}]}
POST x1/mine       {}                        → {"mined": true, "height": 0, "hash": "…"}
GET  y/header_by_hash?hash=<the hash above>  → {"exists": true}

# 2) x1 exports to x2 (1-in-1-out, full amount)
POST x1/submit     {signer:"alice", ins:[{ref:…,index:0,src:"x1"}],
                    outs:[{amount:600, to:<x2's bob public key>, dst:"x2"}]}
POST x1/mine       {}

# 3) wait for the sender to push (background thread, one round every 5s, no manual intervention); a manual replay also works
sleep 10
GET  x2/ref                                  → {"ref": ["imp_x1_…_0.json", …]}

# 4) wait for y to seal (delay window), then spend
GET  y/inclusion?chain_id=x1&height=<source block height>    → {"exists": true, "y_height": 0, …}
POST x2/submit     {signer:"bob", ins:[{ref:<source txid>, index:0, src:"x1"}],
                    outs:[{amount:600, to:bob2, dst:"x2"}]}
POST x2/mine       {}
```

> If y has not sealed yet at step 4, x polls for `y_seal_wait_sec` (default 10s); alternatively force a seal with `POST y/seal` first.

## 7. Tips

- **x's `/mine` and y's `/seal` are open to the local machine only, and both wait for their window**: the cadence is decided by each process's internal timer (`block_interval`), so even local scripts can only "wait for the next block" — there is no immediate-production path. For a demo across the local network, open the origin filter temporarily with `DEMO_INTERNAL_GUARD=0` (the wait still applies).
- The `POST x1/mine` / `POST x2/mine` in the examples above assume the script runs on the **same machine** as the nodes. `chain.py`'s `pack_block(submit_to_y=False)` can produce a block without submitting (not exposed externally).

---

## 8. Consistency of the two x engines (Python / Go)

> There is only one contract (this document's §1 / §3). This section is an implementation-side supplement: **how to prove the two engines are equivalent**, which mechanisms are unique to the Go side, and the pitfalls hit along the way. Go's build, its offline check tools and the Fabric chaincode changes are in [`FABRIC.md`](FABRIC.md); the byte-level specification is in [`SPEC.md`](SPEC.md).

### 8.1 Criterion: align "computation" first, then "storage"

| | Python x | Go x |
|---|---|---|
| On disk | `header/h*.json` + `data/tx*.json` | `common.Block` (protobuf, LevelDB / `go-keydb`) |
| Committed values | `H(160B five-slot header)`, sparse Merkle txroot | **the same** (`SPEC.md` §2/§3) |
| Conversion | — | `blockfmt` (88B↔160B), `pybridge` (JSON↔`chainpb.Tx`) |

The same block decodes to **the same txid / txroot / header hash** on both sides; storing JSON or protobuf does
not affect on-chain semantics.

### 8.2 How it is verified

| Means | Coverage | Result |
|---|---|---|
| `verify/api_contract.py` | error branches (status code + top-level keys) | 32/32 |
| `verify/api_success_shape.py` | success branches (top-level keys) | 20/20 |
| `verify/code_matrix.py` | the `code` of 39 negative cases | 0 differences |
| twin run | Python loads **Go-written** `data/` directly | height/utxo/supply all equal |
| offline tools | `cmd/txidcheck` / `packcheck` / `replay` / `verifychain` | see `FABRIC.md` |
| end to end | `verify/cross_chain.py` (both directions), `chain/test/e2e_ui_flow.py` (75 page items) | all pass |

> Every route is implemented and computed by Go itself (no reverse proxy: unimplemented routes answer 501 directly).

### 8.3 Mechanisms unique to the Go side

**Routes**: 63 = 32 + 31 `/v1` aliases; **0 unimplemented**.

**CCO pairs**: `SubmitPair` pools consecutively inside one lock (any failure rolls back the whole pair) and registers them as a group (`groupNeed=2`); `Pack` takes the group as a whole, and a missing transaction means **the whole group moves down** (a lone `split` in a block ⇒ an extra coin at block end; a lone `cco` ⇒ a nonexistent input).

**Cross-chain output key + ts retry**: the key = `H(txid, dst)`, and the same key twice ⇒ the circuit's uniqueness constraint is unsatisfiable. `ts` enters the txid but **not** the key ⇒ changing ts (+1ms) is the only degree of freedom to dodge collisions (`xout_grind_max` default 64 / cap 4096, exhaustion gives `XOUT_GRIND_EXHAUSTED`). `TxID` excludes `in[].permit`, so an unsigned transaction can be probed first and signing happens only once `ts` is final.

**CCI pairs**: if the address the import lands on already holds a UTXO of this chain, a `self 2→1` is paired immediately (`cci-claim` + `consolidate:cci`) and the two go into one block as a group; block-end closure is the additional backstop.

**Cross-chain push**: the sender scans the unpushed set every 5s → `src_tx + tx_spv(16) + x_header + y_header + y_inclusion(12) + y_tee`; the receiver recomputes each link (transaction integrity / 2-level SPV / x header / y header / y signature / 1-level SPV) and rejects on any mismatch, then claims automatically after crediting.

**Offline tickets: verifying both signatures is not enough** (Go `chainlogic/declcheck.go`):

| Check | Attack blocked |
|---|---|
| `out[0].addr == decl.addr` | the ticket's money paid to a third party |
| `sent amount == decl.amount` | a ticket written for 100 but draining 900 |
| `out[1]` (change) returns to the sender | change diverted elsewhere |
| `from_id` subject == payment account | spending A's money with C's ticket |
| `b_id` subject == payee | writing a quote addressed to B from C |
| `b_id` not expired | an unlimited window after a key leak |
| ticket number `chain\|nonce` deduplication | the same ticket redeemed twice (a ticket does not bind a UTXO, so txid deduplication cannot stop it) |

**Everything derived from `node.salt`** (`chainlogic/saltderive.go` ↔ `keyfile.tagged`, byte for byte): `bal_salt` / node private key (only y uses it) / `user_master` / account private keys (no-TEE tier) / BLS master key. The salt is used as binary rather than `salt.encode()` (`"4d8f…"`, `"0x4d8f…"` and case differences are invisible in the config); x nodes have no secp256k1 identity (block production relies on the TEE multisig and `node_priv` is always `None`, by design).

**Error codes**: this document's §4 + `code_matrix.py` are authoritative. `AUTH_NOT_ON_Y` is **fail-closed** on both sides (an authorization not on y ⇒ 503 at the pooling stage); Go has no fail-stop (`CHAIN_HALTED`) and lacks the two purely defensive codes.

**Tier capability**: Go passes all three tiers `tee` / `zk` / `both` — witness fields are generated by Rust's `gensteps` (616 field pairs cross-checked), and Go only does "transaction → semantic JSON" plus payload assembly. It cannot "derive proving inputs from a block": `_gen_witness`, `amount_lookup` and `cci_anchor` are all execution-time artifacts.
