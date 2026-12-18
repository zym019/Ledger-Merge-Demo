# Threat Model (demo grade)

This file states what this POC **can prove and cannot prove**. How the paper's abstract assumptions land in
this demo, and what must be completed before an external demo, are both written down here.

Every conclusion presupposes **a commitment already in a block header**: only transactions inside `txroot`
(x) / `root_y` (y) are within the ledger's scope. An unpacked transaction is in no header and therefore not
part of the ledger — that is the definition of a ledger on any chain, not a boundary of this system.

## 1. Roles and trust roots

| Role | Responsibility | Trust assumption in this demo |
|---|---|---|
| x1/x2/x3 | block production, validation and cross-chain import/export | trusts only the `chain/` code; a cross-chain input must pass **two-level SPV** (source tx ∈ source block txroot; source block header ∈ y header `root_y`) and is backed by a **proof** — `zk` tier = SNARK (`tree_y` commitment chain, anchored at y header hash ∈ tree_y), `tee` tier = y header signature + enclave recomputation + multisig (the signature is the anchor, `tree_y` not needed); a deployment enables only one |
| y | records source-chain headers, verifies multisig, issues authorizations | trusts y's admission policy (whoever is registered may submit); y never touches transaction plaintext |
| TEE members (t1-t4) | independently recompute `(chain,height,prev,txroot,ts,mark)` and then sign (field order follows the block-header order) | `gramine-direct` (LibOS) is **not** SGX hardware isolation, see §5 |
| TEE multisig | signatures from any 3 of the 4 registered members suffice to aggregate | **tolerates 1 member offline/malicious**; member keys are independent of each other (not shares, see §3) |
| zk_binius (direct call) | generates/verifies ZK proofs | no resident service, no network port; the chain process calls it directly via `subprocess`; pure computation, reproducible, the "vk" is just the circuit shape (no vk file) |

## 2. What cryptography already protects

- **Cross-chain address uniqueness**: the `xout_seen` / `xin_seen` accumulators are in the circuit, so a
  repeated cross-chain output/input address cannot pass the proof.
- **In-chain double spend**: UTXO leaf deletion + the slot counter `next_idx` enter the public state and are
  continuous across blocks, so replays/misbinding are rejected.
- **Amount conservation / no over-issuance**: the issued amount must equal y's ECDSA-authorized amount
  (`auth_amt` enters the circuit's conservation; **`auth_acc` (the authorization hash chain) enters the public
  state and is committed by the SNARK**, and y folds `auths` once and compares ⇒ x cannot omit, over-report or
  reorder authorizations); redemption follows the same convention.
- **Amounts also enter the public state**: **`auth_mint_sum` / `auth_burn_sum`** (state elements 14/15) accumulate `auth_amt` entry by entry, split by mint/burn ⇒ **Σmint / Σburn are public quantities
  committed by the SNARK** (not self-reported by x), and y **sums its own signature-verified auths per op** and
  compares ⇒ the net amount is equally unforgeable / not under-reportable; both values are non-negative and
  **net = difference**, so an audit reads it directly with no sign ambiguity.
  ⚠ **The circuit itself does not verify signatures** — it only guarantees "the amount entering conservation
  == the amount inside the committed payload"; signature authenticity is guaranteed by y online ⇒ a pure ZK
  verifier cannot independently confirm the coin-supply cap, see the "in-circuit authorization for
  issuance/redemption" row in §3.
- **Issuance/redemption authorizations cannot be replayed**: the only criterion is `auth_hash`
  (= H(op,chain,amount,expiry,nonce)), usable once in all history. x's `state.json` stores only the submission
  checkpoint and **contains no `auth_seen`**, so that set must be **rebuilt by replaying blocks** (collected
  via `auth_hash_of(tx.auth)`) — otherwise an old authorization is usable again after a restart = unlimited
  inflation. y's `SPENT_AUTHS`, the circuit's `AUTH_TAG` partition and the TEE's `used_auths` share one source;
  the nonce only keeps `auth_hash` from colliding in a slot and plays no part in deduplication.
- **Balance continuity across restarts**: `_execute` maintains `balance` for mint/burn in lockstep (the same
  convention as the circuit's `balance_out = balance_in + ΣCCI − ΣCCO + auth_src − auth_sink`), and on replay
  re-derives `is_mint/is_burn` from "has an auth and no input/no output" ⇒ `balance` is identical before and
  after a restart and the next block's `bal_in` aligns with the circuit's final state.
- **Block commitment chain**: `tree_y → y header → root_y → source-chain x header → source tx`; tampering with
  any link makes a signature/verification fail.
- **The two proofs are independent of each other**: ZK (each chain self-verifies) + BLS multisig (verified by
  y), neither consuming the other's output; a deployment enables only one of them (the demo turns both on,
  purely to show "both are supported"); the security boundary of a single one is in `TEE.md`.
- **y never touches transaction bodies (data minimisation)**: `submit_block` carries only the **5-field block
  header + the tier's proof or multisig**, and y stores only **header + identifier + multisig + proof** (plus
  the authorization records it issued/verified itself; proofs can be fetched via `/proof_by_hash`); verification
  does not depend on transaction content at all ⇒ x's transaction details are **not exposed to the y operator**.
  Conversely, **if y held transaction bodies that would be an x privacy leak** — so "we do not collect them" is
  by design, not a gap (`DATA.md §11` invariant 7: `b*.json` on the y side must not contain
  `amount/pubkey/signature/remark`).
- **Cross-chain witness recomputed in two places**: the two-level SPV + tree_y commitment chain assembled from
  `ref/` (unspent `imp_` + imported `r/s`) is computed once by `chain._verify_cci_witness()` (when generating
  the witness) and once by the enclave's `verify_block()` (before signing) ⇒ a tampered record fails right there
  on the x side, never "only once the block is already on disk".
- **TEE-side block-level hardening** (aligned with chain/circuit): cross-chain shape strictly 1-in-1-out, no
  pass-through/mixing, amounts positive integers and < 2^64, authorization leaf `auth_hash` deduplicated over
  all history (`used_auths`, same source as the circuit's `AUTH_TAG` / y's `SPENT_AUTHS`; **the nonce only
  prevents `auth_hash` tree-slot collisions and plays no part in deduplication**, see `CIRCUIT.md` §3).
- **Spend authorization ("who may spend")**: `in[].permit` has two forms, and **the two algorithms divide the
  work between online and offline**:
  · **Online**: secp256k1 **whole-transaction signature**, 64B, message `txid‖H(remark)`
    (`model.permit_payload`), verification key = the UTXO owner (pk taken directly / userId derived from the
    chain master key). `txid` already covers each input's `ref/index` and each output's `amount/addr/dst` ⇒
    changing any one of them fails verification, and the signature cannot be moved to another transaction;
    **online has no declaration** (submitting one ⇒ `DECL_ONLINE_FORBIDDEN`), and no `ts/nonce/from_id` to
    self-report. A signature can only redeem that one coin: a UTXO can be spent only once (replaying it
    verbatim ⇒ `UTXO_NOT_FOUND`); once A spends/consolidates it the signature is void naturally — just re-sign
    for the new UTXO;
  · **Offline ticket**: **BLS12-381 identity signature, 48B (G1 compressed; the private key `d(id)` is a 32B
    scalar)**, verification key = the public `bls_pub` + `from_id`.
    `anchor = nonce` (16B ticket number, always issued by the payee B; format in `OFFLINE-MODEL.md` §6.2) ⇒
    unrelated to txid, so a ticket still redeems if A changed UTXOs in the meantime; one number redeems only
    once (the on-chain ticket-number set `used_decl_nonce`, rebuilt on replay, rolled back with block
    snapshots, pruned by expiry).
    **The payee address is no longer mixed in**: the number is merely a "one-time serial" and σ_B already pins
    `to`; the same `rand` under a different `bts` is a different ticket. A theoretical collision between
    different payees is of order 2^-80 and is the responsibility of B, the issuer.
    `from_id` must carry `-YYYYMMDD`: the date is part of the key id, so an old key cannot sign a ticket for a
    new date. The chain layer additionally requires `from_id == UTXO owner` (`DECL_IDENTITY`): X custodies all
    keys, and a node can derive anybody's BLS private key ⇒ without this rule a node/attacker could spend
    alice's coins using bob's identity.
  Changing any of `to/nonce/from_id/amount/ts/offline/remark` invalidates the signature (for an offline ticket,
  swapping `from_id` = swapping the verification key, which necessarily fails).
- **Known risks of offline tickets**:
  the attack surface is **entirely blocked** (change amount/to/expiry/ts/remark ⇒ `BAD_PERMIT`; cross-chain
  replay ⇒ same; impersonation / missing `from_id` / switching offline to online ⇒ `DECL_IDENTITY`; wrong
  nonce length or bts/r=0 ⇒ `DECL_SEQ`; amount > input ⇒ `DECLARE_AMOUNT`, > per-ticket cap ⇒
  `DECL_AMOUNT_CAP`; missing signature ⇒ `PERMIT_MISSING`; redeeming twice ⇒ `DECL_REPLAY`).
  But there are **three scheme-level risks** (not something cryptography can stop):
  1. **A ticket does not lock funds** — after signing, A moves the assets out of the account ⇒ B gets
     `INSUFFICIENT` on redemption (**B does not get paid**). The ticket binds the **payment account** (the
     `from_id` subject), not a particular UTXO (`ref` is not in the signature) ⇒ what B carries is "does the
     account still have money". Mitigation: **short `expiry` + fast redemption**; in production use an
     **offline pool** (cold-stored `alice` / `alice-off` issues tickets), loss cap = pool balance — the coins in
     the pool are still A's, which **does not eliminate reneging**; the complete fix is a script constraint
     (only offline tickets may spend the pool).
  2. **The declaration signature only reaches the chain layer** — it is not in the circuit (the circuit commits
     only the 20 elements of `txid`), nor in y's verification scope (y verifies issuance/redemption
     authorizations) ⇒ a compromised chain layer can forge declarations. Self-custody accounts do not hold;
     custodial accounts (the demo) add no attack surface (the node already has the private keys). The same is
     true of online whole-transaction signatures; to "prevent forged user transfers even with an untrusted chain
     layer" one must bring signatures into the circuit or register BLS verification keys on chain — the current
     architecture cannot.
  3. **Full KGC power in IBE** — the KGC can derive any `d(id)` ⇒ it can later forge anybody's offline ticket.
     In the demo the KGC is the node; a self-custody deployment should separate the KGC from the node, hand over
     `d(id)` once and then destroy it, and pair that with a short `expiry`.
  A few more points are "usage notes" rather than vulnerabilities:
  · **A choosing its own number / changing the payee is closed off by the two-way signature (v2)**: σ_B covers
    `to/amount/expiry/nonce/bts/H(remark)`, so changing any of them fails verification;
    changing `to` first hits "`b_id` subject == payee" (`DECL_IDENTITY`). **Both signatures are verified** on
    chain, and a missing σ_B is rejected by default (`DECL_QUOTE_MISSING`).
  · Generating the ticket number `(bts, rand)` is the **payee B's** responsibility: `bts` is a millisecond
    timestamp plus an 80-bit random. B only has to ensure "no repeated rand for the same payee in the same
    millisecond" (80 random bits suffice) and need not store the full nonce set (the set is only for
    reconciliation/alerts).
  · **A over-signing is limited by software only**: while offline A may sign tickets beyond its balance. The
    chain layer can enforce "per ticket ≤ `offline_max_amount`" and "expiry ≤ 90 days", but "how many were
    signed in total" is known only to the issuer (unredeemed tickets are not on chain). Hence the balance
    threshold + the per-UTC-day count are kept on disk by the issuing service/wallet; production should also set
    a cumulative credit cap per key.
  · Only `ts` (the signing time of the old single-signature ticket) is subject to the 180 days ~ +5 minutes
    window; **v2's A signature contains no time field at all**, so ticket age is decided entirely by `bts` in
    the quote and N in the address; that is also why an offline ticket's declaration carries **only one time,
    `bts`** (A's ts has been removed).
- **Crediting (bare input, `permit:null`) and the boundary of "signature-free"**: a bare input **does not
  spend and does not sign**; the chain layer relies on **shape alignment** to guarantee it cannot move anyone
  else's money — the amount must **return in full to a new UTXO of the same owner** (with a declaration that
  owner = the declaration's `to`; without one, every bare input of the transaction must belong to the same
  account).
  · **A cross-chain input (CCI) may land signature-free with `permit:null`** (cross-chain b→b): the chain layer
    forces its outputs **back to the original owner of that UTXO** ⇒ signature-free cannot take anyone else's
    money; and "this cross-chain output really exists" is backed by **two-level SPV** (source tx ∈ source block
    txroot, source block header ∈ y header `root_y`) ⇒ no signature needed. This is the complete landing form
    of "A transfers cross-chain to B and B does nothing".
  · A bare input **cannot** be paired with a cross-chain output (`DECL_CROSS`); a cross-chain input also
    **cannot** share a transaction with local inputs (`SHAPE_1IN`, not even for the same account) ⇒
    **cross-chain landing and local consolidation must be two transactions** (atomicity can only be guaranteed
    "in the same block", not "in one transaction").

- **Block-initial range of the accumulated balance**: `balance` is the commitment `H(bal_plain, bal_salt)`,
  not plaintext. The circuit uses `ctx.scalar("bal_plain")` to assert that the top three words of the 256-bit
  witness slot are 0 (i.e. `bal_plain < 2^64`, +3 AND), then binds the commitment to the starting plaintext via
  `bal_commit == z[S_BAL]`; each step's income/spending goes through a 128-bit accumulator +
  `assert_no_overflow(balance.in/out)` + `balance.nonneg`, and the final state is written back to the
  commitment; y's ⑤c'' checks `z0.balance == the previous block's zn.balance`. ⇒ `(z0, proof)` alone fixes the
  range, and the starting point cannot be fabricated (no "negative wrap inside the field, let `v=3` through").
- **Transaction slot canonicality**: point 9 uses the `tx_count` counter to constrain "Merkle path bits == step
  index" ⇒ `txroot` is the **canonical** commitment to the transaction sequence (the same set of transactions
  no longer corresponds to `2^TXDEPTH` legal roots). The circuit handles "increment by one per step", and the
  starting point is nailed down by y checking `z0[tx_count] == 0`.
- **`hash_y` for non-CCI blocks**: `hash_y/height_y` are public state elements whose values are nailed down by
  the circuit rather than by convention — at block start `hash_y.in0`/`height_y.in0` are set to 0 (null
  sentinel); when `tree_y == 0`, `hash_y.zero`/`height_y.zero` assert both elements are 0; `no_cci=>0` forbids
  "having CCI while `tree_y=0`". Without CCI ⇒ `mark = v`; y uses the **SNARK-committed** `pub_ins.hash_y` to
  decide whether this block contains CCI and checks that this hash is a y header it produced itself ⇒
  pre-setting `z0[7]/z0[8]` to fake "this block referenced some y header" is infeasible.
- **The block's transaction set (`txroot`)**: point 9 **inserts** `txid` into the tx-tree accumulator (initial
  value = empty tree root, each step inserts into an empty slot, final state = this block's `txroot`); the
  circuit's `at_first01` (`tx_count==0`) gate forces the starting point to be the empty tree root, and y checks
  `z0[tx_count] == 0` ⇒ "in the tree" ⟺ "was executed", so a txid that was never executed cannot be smuggled
  in (the road "forged leaf + legal Merkle path ⇒ mint out of thin air on the target chain" is closed).
- **State snapshots cannot be forged**: `state.json` carries a content digest + **a binding to the block-header
  hash**, and the whole file is discarded if the check fails ⇒ an attacker cannot change the block-header hash
  (pinned by the prev chain and by the proof commitments) and therefore cannot produce a snapshot that is both
  self-consistent and chain-matching. x's `state.json` is **only a submission checkpoint** (the ledger fully
  replays from `data/`+`header/` on every start); tampering with or deleting it only costs a re-sync against y
  (availability) and does not affect ledger correctness.

## 3. Demo-only issues and real boundaries

This section divides into two classes, **neither of which is an "unknown vulnerability"**:

- **3.1 Issues only a demo has** — they hold only under the deployment assumption "single machine / trusted LAN / single node". The demo **does not address them, and does not intend to** (adding them only adds demo complexity); in production just fill them in per the "Impact" column, which **changes none of this document's conclusions**;
- **3.2 Real boundaries** — architectural boundaries independent of the tier (consensus / cryptography / trust model): either change the design, or accept them explicitly.

Constraints already **fully closed** by the circuit or the verifier are not listed here; see §2.

### 3.1 Issues only a demo has (not addressed; closing them only adds complexity)

| Item | Current state | Impact |
|---|---|---|
| API authentication | `auth_token` is empty. **The whole y process binds `127.0.0.1` only** (`node.host` in `config.y.json`), and y's `/authorize` `/submit_block` `/register` `/seal` plus x's `/import` `/mine` `/resync` `/ref` have a further origin filter (non-local ⇒ `403 LOOPBACK_ONLY`, switchable off with `DEMO_INTERNAL_GUARD=0`) | the demo deployment assumption = **single machine / trusted LAN**: **every** y-side endpoint (read-only included) stays off the machine ⇒ nothing on the same subnet can see y's blocks/inclusion roots, nor force block production. ★ **Known exception: x's `/authorize` stays open** (the demo page fetches it to issue mint/burn). This is a demo-grade simplification: y binds locally while x forwards from the local machine ⇒ what y sees is always loopback, and origin isolation is **borrowed**; an empty credential means "anyone on the LAN can obtain a y signature ⇒ unlimited minting". **A real deployment must add**: `auth_token` / an admin signature, and y's "sign whatever is asked" must become per-identity authentication. ★ **`/mine` is locked to the local machine, and even loopback calls wait for the window**: cadence is decided only by `_miner_loop`; `/mine` can only "wait for the next block" — there is no immediate-production path. Remaining exposure = the `/authorize` above + x's `/submit` (custodial signing) + `/sync` `/register` (idempotent, the background already does them every 5s) + read-only endpoints and the demo page |
| Custodial signing | the node holds every chain account key (computed on the fly from `salt:node:account`), and the `signer` of `POST /submit` is only an **account name** | any process on the machine can sign as any account name and spend its UTXOs (= a custodial wallet). A real deployment has the client hold the key and the node only verify |
| Transport encryption | plaintext HTTP | a man in the middle can read transaction plaintext (`GET /tx` is public anyway) |
| Remote attestation | **none** (no Gramine quote / RA-TLS) | a verifier cannot prove "the other side runs the expected enclave" and can only compare the measurement out of band |
| Member keys | each enclave **randomly** generates one independent private key inside itself and seals it; public keys are registered with y (`y.tee_bls_pubkeys`), quorum=3/4 | **tolerates 1 signer offline/malicious**; losing 2 makes block production refuse (`not enough signatures: 2 < quorum=3`). ⚠ Sealing in the simulation tier provides no confidentiality ⇒ whoever can read `tee/data/tee_sealed/` can recover the private keys (see §5); that fault tolerance holds only under real hardware sealing |
| Key distribution / identity | the host only moves "public key + sealed ciphertext", **with no authentication** (the registry is written back to config by keygen) | the host can **block** signing (DoS); in the simulation tier it can also recover the private keys (see §5) and tamper with the registry — so the registry must be trusted together with the enclave measurement (this demo relies on out-of-band comparison of the `/health` public keys) |
| Key self-proof | unseal the private key → derive the public key, which must equal this member's entry in the registry, otherwise the enclave refuses to start | if the ciphertext and the registry are not the same key pair it **exits on the spot** and never signs a dead signature later. ★ It only closes "key ↔ registry" self-consistency and **does not prevent the host from rewriting the registry** (see the "key distribution / identity" row; it must be trusted together with the measurement) |
| Key salt `node.salt` | **`node.salt` in `config.<n>.json`** (32B hex, independent per node); `bal_salt` is derived from it by domain separation (never written to disk) | leaking it ⇒ every account private key of that chain can be derived (for y, the issuance-authorization private key) **and** the balance commitment salt ⇒ balances can be enumerated. So config and backups are protected at the same level as private keys (same for older versions that wrote it to a 0600 file) |
| y as a single point | y down ⇒ **x keeps producing blocks and writing them to disk** (block production and submission to y are already decoupled: the chain path is autonomous and not blocked by y; blocks not accepted by y are **already on disk**, and the background submit thread keeps resubmitting); **CCI (cross-chain inputs) stop being packed** — packing needs y for the `tree_y` root plus the source header's one-level SPV, and without them CCI is simply not included (CCO / in-chain transactions keep producing blocks) and those transactions wait in the mempool until y recovers; CCI blocks that already carry a snapshot keep proving as usual and submission is retried in the background; **but x cannot issue new coins** (issuance authorization needs y's private-key signature) | after y recovers, the next packing round automatically includes CCI and the submit thread catches up on its own. See README "consistency and self-healing" |
| Transaction privacy | **x side**: `/tx` is downloadable in plaintext (readable on the machine / LAN); an offline ticket's `nonce` (`bts6‖rand10`) is equally plaintext and reveals "which device, which millisecond" issued a ticket of what size. **y stores no transaction bodies** (by design, see §2) | **the demo does no privacy layer** (a capability boundary, not a defect): it only claims "verifiable", never "confidential"; mint/burn amounts are no secret to y (y signs the authorizations). **y receiving transaction data would be the leak**, and today it does not. Production wanting amount/relationship privacy adds a privacy layer, which does not affect this document's conclusions |
| **Transaction remark** | not in the txid (changing the note does not change the identity), yet **included in both signing paths**: whole-transaction signature `txid‖H(remark)`; declaration signature `…‖anchor‖H(remark)`, and the chain layer requires the transaction's `remark` to match the signed one **character for character** (`REMARK_MISMATCH`) | changing the remark ⇒ verification fails; the txid is unchanged ⇒ deduplication/references/cross-chain keys/SPV are all unaffected, and **no funds are involved**. What remains is **privacy**: the note travels publicly in plaintext with the transaction (see the "transaction privacy" row in §3.1) |
| **The daily count is only a software counter** | `offline_daily_limit` is counted by the issuing node/wallet (`<data_root>/offline_quota.json`) and not checked on chain | switching to another node/wallet yields another counter ⇒ multiple devices can exceed 10/day; the counter file can be deleted/rolled back by an operator. Production must converge issuance into **one audited service** (or count inside hardware per key) for the quota to mean anything |
| **The expiry ceiling is converted from nominal block time** | `offline_max_expiry_days` is converted into a block height using `block_time_sec`, not actual on-chain time | with 1s real block time a 90-day height covers only ~30 days; with 10s it covers ~300 days. A deployment must calibrate against the real average block time; the on-chain timestamp can be nudged by the block producer and cannot serve as a hard constraint |
| **The per-ticket cap is a global parameter** | `offline_max_amount` is identical for every account on the chain and the chain layer does not distinguish user tier/credit | "VIP 500 / ordinary 200" requires account-level policy (off-chain admission + issuance control) or splitting into several chains; the chain layer only provides the fallback cap |
| **Offline ticket quota and window** | the chain layer enforces: per ticket ≤ `offline_max_amount` (default 200) and `now < bts + N` (N taken from the issuer address); the balance threshold (`offline_min_balance`) and the daily count (`offline_daily_limit`) are counted by the issuing software and written to disk | B may submit late after A's single offline authorisation ⇒ the chain layer's per-ticket cap + short window limit the loss; "how many were signed in total" is invisible on chain (unredeemed tickets are not on chain) ⇒ the daily count/cumulative credit can only be controlled by the wallet/issuing service. ★ After a key expires, the unredeemed tickets in B's hands are voided as well ⇒ pick the expiry date from "expected redemption time + margin" when issuing |

### 3.2 Real boundaries (architectural; they do not disappear when the tier changes)

| Item | Current state | Impact |
|---|---|---|
| **"In-circuit authorization" for issuance/redemption** | the circuit does only three things: `auth_el_amount == auth_amt` (the amount entering conservation ≡ the amount in the committed payload), `H(5 elements) == auth_hash`, `auth_op == 1 + auth_burn`. **It does not verify signatures** — authenticity relies on y verifying ECDSA offline + `SPENT_AUTHS` (`auth_hash`) against replay (§2) | **the coin-supply cap holds while y is online; it does not hold for pure ZK verification (bypassing y)**: anyone can build a step with `auth_en=1` and mint any amount, because an independent verifier holds no y authorization set. Putting secp256k1 verification into the circuit is infeasible at this order of magnitude, so this is a **design boundary**, not a defect; any external statement must read "coin-supply safety is guaranteed by y's online authorization", never "the circuit guarantees it" |
| **Spend authorization ("who may spend") is outside the proof scope** (a responsibility boundary, not a cost problem) | `in[].permit` (online secp256k1 whole-transaction / offline ticket BLS dual signature / bare input `permit:null`) and UTXO ownership are judged only by x's `validate_tx`; the UTXO leaf = `P(txid,idx,amt)` **contains no pubkey** ⇒ the circuit and the TEE simply have no input saying "who should sign". **It is not that they cannot verify**: verifying one secp/BLS signature inside the TEE takes milliseconds. It is not done because verification first needs X's business convention — ① bare inputs / CCI have no signature at all (`permit:null` is legal); ② the algorithm changes with `flags` (online secp / offline BLS); ③ `userId` accounts are derived from the chain master key, so letting the enclave verify would mean handing it the deriving master key — i.e. moving the custodial private keys into the TEE; ④ a declaration also binds `addr/amount/anchor/H(remark)`, equivalent to moving the whole `validate_tx` rule set into the verifier. The signed message = `txid‖H(remark)` (64B), covering the whole structure (changing amount/payee/target chain/ts/authorization invalidates it), and once intercepted it cannot be moved into another transaction | **the proof only guarantees the ledger layer** (conservation/double spend/range/issuance authorization/shape/two-level SPV/block continuity, see the responsibility-boundary table in `TEE.md`); "who may spend" is guaranteed by x's account system — **x is the trust root for this part**; if the gate is bypassed or buggy, neither proof will notice ⇒ in production put the gate in x: the client holds keys, x only verifies, and the `userId` handle is demo-only. Contrast: **issuance/redemption authorization** likewise does not enter the circuit (only `auth_hash`/`auth_acc` are committed), yet y verifies ECDSA at `submit_block ④b` + deduplicates via `SPENT_AUTHS` + checks `auth_acc`, so the pure ZK path holds (see the "in-circuit authorization for issuance/redemption" row) |
| **Public-key ownership / identity binding** | **already wired into offline tickets**: `chain/identity_bls.py`'s `q(id)=hash_to_scalar(id)` (scalar), `d(id)=master·q(id) mod r` (32B scalar), `P_pub=master·G2`, `H(m)=hash_to_G1(m)`, `σ=d(id)·H(m)`, `e(σ,G2)==e(q(id)H(m),P_pub)` (V2). The ticket carries `from_id` + a 48B signature, and B can **verify it alone** with the public `bls_pub` from `/identity` + `from_id` (no directory/CA/node needed). The implementation uses blspy uniformly (~1.9ms) | **on-chain safety does not depend on it**: at submission the chain layer verifies by UTXO owner (online) or checks `from_id == owner` (offline), so impersonation necessarily hits `DECL_IDENTITY`/`BAD_PERMIT`. **Off-chain business does depend on it**: B verifies the issuer by pairing. ⚠ Additive/multiplicative derivation on secp256k1 would let A recover `master` in one step, while hash derivation leaves B unable to compute the public key — only pairing gets both. **Custodial vs self-custody**: the chain layer only verifies signatures and the protocol does not mandate custody. **For self-custody use public-key-form addresses** (the address is the public key, the chain can never sign for it, no CA/registry/extra scheme needed); the userId form is a derivation convention (the chain derives the public key from the chain master key ⇒ it can sign on the user's behalf), which the demo uses for custodial accounts. **Offline tickets are uniformly BLS** (identity = account handle: userId or public-key hex), and the KGC can hand over `d(handle)` once for the user to self-custody; the residual cost is that the KGC can still derive any `d(id)` (inherent to IBE — removing it needs a CA or a self-held random private key). **There are only two roads to identity binding**: **BLS identity signatures** (implemented; offline tickets use them) or **CA certificates** (on-chain registry + CA signature, needing an independent PKI, which the demo does not build) |
| **Offline overdraft model** | x is a UTXO ledger with **no negative balance**: on direct redemption `amount ≤ input amount` is enforced by the chain layer; if the business needs overdraft it must live in a separate offline system, and x only accepts the operator's online net settlement (a settlement account with insufficient balance fails) | overdraft limits, daily counts and bad debt all live in the offline system; x does not vouch for credit. Never let x accept tickets that "will be topped up later" — that stuffs credit risk into the consensus layer |
| **The balance threshold is a snapshot at issue time** | `offline_min_balance` checks the balance only at the moment of issuing/custodial signing | right after signing, A can move the balance away ⇒ B gets `INSUFFICIENT` on redemption (a ticket does not lock funds). The threshold only screens "solvency at key-issuance time", it does not guarantee redemption; the per-ticket cap of 200 caps the loss per ticket |
| **The offline pool isolates exposure to the pool** | A signs tickets with the offline address `alice-off-<YYYYMMDD>-<N>`; the rules are parsed from the address (the tail = the UTC expiry X set, the key = the address), and the address is the UTXO's `addr` ⇒ **the rule travels with the money on chain, no registry needed**. The chain layer enforces the one-way valve: online transfer out `OFFLINE_ONLY`, current-period address only (`DECL_KEY_STALE`), two-stage expiry (`time` stops signing, `time+N` falls back and sweeps to `main`); lineage is derived from expiry instants | the loss cap = pool balance, and the money in the pool **can only issue tickets**, so A cannot escape by an online transfer. Ledger safety has no residual; **reneging is still not eliminated**: A can over-sign so that B hits `INSUFFICIENT` — the daily count/balance threshold are software counters, and production needs a hardware ticket holder with a cumulative cap |
| **The offline ticket number is issued by B** | `nonce = bts6‖rand10` (16B): `bts`/`rand` are both issued by B, and σ_B pins the number (a number A chose itself does not redeem); the chain layer only parses the structure and deduplicates **chain-wide** | uniqueness is B's responsibility: no repeated `rand` for the same payee in the same millisecond (80 random bits). Number ranges are no longer partitioned per payee ⇒ a theoretical collision between different people is 2^-80, borne by B; A can no longer choose the number or change the payee (v2). |
| **Identity key validity** | `from_id` = the offline address `main-off-<YYYYMMDD>-<N>`, the date being part of the key id (`d(id)` changes with the id). The chain layer checks: format → subject → validity (date form: the expiry date; address form: the UTC expiry date) | after an old key leaks it is usable at most until this period ends; changing to a future date or the next-period address changes the key, so verification necessarily fails (enforced by cryptography, not by client discipline). Damage control is **changing period** (moving the balance to a new address). The cost: the KGC can still derive any `d(id)` (inherent to IBE) |
| Member misbehaviour | no slashing, no identity system | **3** colluding members can forge a multisig (the inherent assumption of quorum: 2f+1 with f=1, hence 3 must collude) |
| **TEE handling of the x header's prev/height** | **implemented** (point 0b): the enclave keeps its own three-element cursor `_cursor`(hash) / `_cursor_h`(height) / `_cursor_ts`(ts), **written after signing and never taken from the host**; it requires `prev == cursor hash` **and** `height == cursor height + 1` **and** `ts > cursor ts` (point 0c, strict), and an already-signed block is only re-signed idempotently for the same hash. The ledger additionally has a `state_commit` commitment chain anchored per block to the x header (see `TEE.md`) | a fork/skipped height is rejected at the TEE layer already, and y ③ is the second line. ★ Comparing prev alone cannot catch a height jump, and the height is an input to point 9's expiry decision ⇒ the two fields must travel as a pair (the cursor is sealed to disk with the WAL/snapshot; for old-format records without `height` it degrades to comparing prev only and warns). **After a restart the cursor is empty ⇒ each chain's first block is a TOFU window** |
| **A y chain in an independently deployed TEE** | **implemented** (point 6b + y-chain prefix): the y header carries **y's own secp256k1 signature** ⇒ a single block proves itself; the enclave verifies with `y.pubkey` (already in the measurement) and checks "the signed header == the header witnessed at this step". `tree_y` is **always rejected** (supplied by x = a root handed over by the party being verified); instead the enclave keeps its own y-chain prefix: x must supply the y headers **consecutive** from the last confirmed height + 1, each verified for signature + prev link, and a missing segment means refusal to sign. **Assumes y's private key does not leak** (single node, no consensus backing) | the prefix **cannot** prove "this is all of the y chain" (x can supply up to some height only, at the cost of being unable to use later blocks), so it only provides "membership within the confirmed prefix" and "same-height double-header detection", and **does not replace the signature anchor** |
| **State-root coverage** | the x header only has `{chain,height,prev,txroot,ts}`; `utxo_root/next_idx/balance` belong to the **enclave-internal ledger** and do not go into the header | the current implementation still takes a host snapshot per block ⇒ cross-block accumulators fall back to pub_ins/y; **the goal is for the enclave to hold the ledger itself and replay from the header**, at which point nothing needs to be added to the header (to be implemented) |
| **Block-header timestamp `ts`** | x/y headers both carry `ts` (unix seconds). **Four layers uniformly enforce a strict `>`**: circuit `ts.mono` (`z[17]` `prev_ts` rolling anchor), TEE point 0c, y ③b, chain-layer block production `max(now, prev_ts+1)`; y additionally requires `\|ts − local now\| ≤ 3600` (`model.TS_MAX_SKEW`) | **still not consensus time**: x self-reports, with no clock synchronisation and no median rule. A block off by >1h is rejected ⇒ an x clock drift >1h stops the chain; a pending block that was offline >1h is also rejected on late submission (it must be re-produced). Strict monotonicity only guarantees "no going back / not equal" and carries no safety |

## 4. Cryptographic conventions (two curves coexist)

| Purpose | Curve / hash | Implementation |
|---|---|---|
| User account signatures (spend credentials) | **secp256k1** | `chain/secp256k1.py` (`coincurve` / libsecp256k1) |
| y's issuance/redemption authorization signatures | **secp256k1** | y signs with its private key, x verifies locally with the public `y.pubkey` |
| **TEE multisig** | **BLS12-381 Aug (blspy)** | `chain/bls_multisig.py` (member signature 48 B G1, member public key 96 B G2; min-sig variant) |
| **Offline ticket signature (identity key)** | **BLS12-381 identity signature (blspy)** | `chain/identity_bls.py` (σ 48 B G1, `P_pub` 96 B G2, `d(id)` 48 B G1) |
| Block hash / circuit commitments | **BLAKE3-256** (full 256 bit) | `chain/zkcore/hashing.py` (`anemoi_hash` is a historical alias) |

These are **code constants, not configuration items** (the config has no `curve`/`hash` field).

**Single asset**: there is no notion of "asset kind" — the `token` slot has been removed entirely from the
circuit and from the authorization payload (`auth_elems` in `chain/model.py`), so `params.token` was removed
too; the remaining `auth_token` means the **API authentication key** (nothing to do with assets).

## 5. TEE tiers and hardware root trust

- The `http` tier: 4 `gramine-direct` processes that **simulate the enclave boundary with a LibOS**, with no
  SGX hardware isolation; private keys are generated/used inside the enclave and the sealed ciphertext is
  written to disk by the host (`share_source=sealed-from-host`).
  What it verifies is "signing/verification run the same code and the key only enters and leaves through the
  sealing interface", **not** "resistant to physical attack", and **not** "the host cannot get the private key
  plaintext".
- ⚠ **Sealing is a simulated implementation and provides no confidentiality**: the sealing key is derived only
  from a `measurement` computed out of public config ⇒ anyone who can read `tee/data/tee_sealed/*.bin` can
  recover the member private keys offline and forge any 3-of-4 multisig, and the WAL's HMAC key is equally
  recomputable ⇒ ledger ciphertext can be forged too. The full formula and the replacement points are in
  [`TEE.md`](TEE.md) "sealing is simulated" (the three functions `seal_share` / `unseal_share`, upper layers
  unchanged). **This is a known boundary of the simulation tier**: this PoC examines the **mechanism
  correctness** of verification/multisig/state machine, not the TEE's security boundary; a real deployment
  switching to `gramine-sgx` + Gramine sealed file (CPU Seal Key) closes it.
- Switching to `gramine-sgx` only means swapping the manifest loader; only then are there CPU-derived sealing
  keys and remote attestation.
- Changing tier or keygen changes the member keys ⇒ historical block multisigs fail to verify, and audit mode
  with `Y_VERIFY_TEE_ALL=1` errors out directly (`DEMO_SKIP_TEE_LOADCHECK=1` skips it).
- **The verification anchor at load time is the y block-header signature** (secp256k1, signed by y's private
  key): the y header hash commits `root_y`, and `root_y` is the Merkle root of all x entries in that block ⇒
  one ECDSA anchors the whole block's entries; the y header also has a `prev` chain ⇒ verifying just the chain
  tip anchors the whole chain. Loading therefore **does not re-verify** the TEE multisig of every x entry
  (285 ms per entry, and it would only additionally prove "the TEE verified it back then").
- The **supply-chain baseline trust** that remains: CPU/firmware/microcode are outside the auditable scope
  (true of any purchased chip).

## 6. Pre-demo checklist

1. `params.auth_token` (or `DEMO_AUTH_TOKEN`) is set, and when going through a reverse proxy it is exposed to
   the internal network only.
2. Do not put the demo in `/tmp` (Gramine's tmpfs mount shadows the directory).
3. One demo machine maps to one data directory: clear `data/` before changing tier or keygen.
4. When it must be proven externally that "the expected code is running", add remote attestation first;
   otherwise the measurement can only be stated verbally.
