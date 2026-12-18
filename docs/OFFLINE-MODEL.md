# Offline Ticket Model

> The final technical design of x-chain offline tickets. Implementation: `chain/model.py` (payload and
> ticket numbers), `chain/chain.py` (validation and execution), `chain/x_node.py` (HTTP entry points).
> Interfaces: [`API.md`](API.md). Parameters: [`OPS.md`](OPS.md). Threat analysis:
> [`THREAT-MODEL.md`](THREAT-MODEL.md). Test list: [`OPS.md`](OPS.md).

---

## 1. Positioning

x is a UTXO ledger with no negative balances and no overdraft. An offline transaction splits one transfer into
two legs: payer A signs a deferred-settlement spend authorization (a ticket) while **offline** and hands it to
payee B; B submits it on-chain at any time and receives a real UTXO. At signing time the chain knows nothing and
locks nothing; at settlement it validates like any ordinary spend. An offline ticket is **not a second ledger**.

A ticket is only valid with both **σ_B (B's quote)** and **σ_A (A's payment)**; missing σ_B yields
`DECL_QUOTE_MISSING` by default (`offline_require_b_sig=true`). Things x inherently does not do — do not look
for consensus-level solutions:

- **Overdraft / credit**: x is UTXO-only; credit is a separate system and x accepts only its net settlement.
- **Fund locking / reservation**: it would introduce unsettled states and timeout releases, i.e. a state
  machine inside consensus.
- **Guaranteeing B gets paid**: tickets lock no funds; only per-ticket caps, pool-balance ceilings and fast
  redemption apply.

---

## 2. Three address kinds and the global constant N

A user has at most three address kinds (`recipient_to_json` distinguishes by length: 65B = pk, otherwise
userId):

| Kind | Example | First char / length | On-chain control key (secp256k1) | Ticket key (BLS) |
|---|---|---|---|---|
| `pk` | `0479…` | **digit `0`** / fixed 130 chars (65B 256k1 pubkey hex, starts `04…`) | **held by the user**; the node cannot derive it | — |
| `userId` | `alice` | **not a digit** / **unbounded** (UTF-8 plaintext) | custodial: `derive_user_priv(user_master, id)` | — |
| `userId-off` | `alice~20270204~90` (= `main-off-YYYYMMDD-N`) | not a digit / unbounded | custodial, derived from the address | `d(address)`, derived by X and handed to the owner |

**The two payee kinds are unambiguous by first character** (`model.recipient_to_json` /
`recipient_from_json`): a leading digit is always pk, a non-digit is always userId; a string that starts with a
digit but is not a valid pubkey hex is rejected outright. Balances aggregate by `addr` (in-block closure at
block end, so each address ends with exactly one UTXO); a user holds at most three UTXOs.

### The address is the rule

```
alice~20270204~90
└──┬──┘ └─┬─┘ └────┬────┘
   │      │        └─ expiry (UTC date; X sets it when opening the pool = today + 90 days)
   │      └────────── offline-pool marker (middle segment -off-)
   └───────────────── owner main (= the online address); key = Q(whole address), the IBE id IS the address
```

Readable straight from the address: whether it is an offline pool (`-off-`), whose it is / where to sweep back
(prefix `main`), when new tickets stop (trailing date) and when fallback happens (`+ N`), which key is used
(the address is the IBE id), and the key's validity (UTC date, each side uses its own clock).

The address is the UTXO `addr` field ⇒ **the rule travels with the money on-chain**, so the chain needs no
registry; `params.offline_accounts` is **operational override only**, empty means pure address rules. The two
timestamps allow **opposite** directions — the most easily missed point of this section:

| Timestamp | Field | Allowed direction | Lower / upper bound |
|---|---|---|---|
| Stop signing `expiry` | `expired` (`YYYYMMDD`) | **tighten only** (disable early / shorten) | must not be later than the address's own `time` |
| Fallback `sweep` | `grace_days` (days) | **extend only** (push later) | must not be earlier than the address's own `time + N` |

Consequence: B verifying offline can read `time` and `N` only from `from_id`, and `time + N` is B's **only
trustworthy** fallback moment. Moving the sweep earlier would let A drain the pool while tickets are still
valid, turning B's genuine ticket into a worthless one ⇒ the hard lower bound of `sweep_ms` is always the
address's `time + N`; operations may only push it later. Stopping signing early does not harm already-signed
tickets (they live on their own `b_ts + N`, and `b_ts` is covered by σ_B/σ_A).

★ The override table is **node-local configuration, not on-chain consensus data**: multi-node deployments must
distribute it identically, otherwise one sweep event yields different verdicts on different nodes (quorum never
assembles ⇒ visible failure, never a silent fork).

`main` must be a userId address: expiry sweeps need a custodial key to sign, while a pk address's key lives with
the user and the node's derived key cannot control it. `parse_offline_addr` refuses a pk-shaped `main`.

### N lives in the address (`bob-off-time-N`)

`N` is **part of the issuer address** (90 days by default), not a runtime parameter:

- ticket expiry = `bts + N` (`bts` is B's issuance time, covered by σ_B/σ_A, immutable); address fallback =
  `time + N`;
- verifying offline, B reads time and N straight from `from_id`, depending on no global configuration and
  **independent of the receiver's own N** — N belongs to the issuer;
- because the address carries N, pools may use different N, and both sides necessarily compute the same expiry.

`offline_cycle_blocks` is only X's default source for N when generating addresses (anchored into
`<data_root>/offline_cycle.json`; changing it refuses startup); **on-chain checks always use the N inside the
address**. `bts ≤ time` (a ticket may not outlive its issuer address) is enforced by the chain layer.

---

## 3. Two kinds of spend authorization

| | Online (whole-transaction signature, no declaration) | Offline ticket `offline:true` |
|---|---|---|
| Algorithm / count | secp256k1 **whole transaction** 64B (message `txid‖H(remark)`), ×1 (A) | BLS12-381 identity keys, **two 48B signatures**: σ_B + σ_A |
| Signer | UTXO owner | A: `from_id` = **offline address**; B: `b_id` = `subject-YYYYMMDD` |
| Anchor / binding | the spent UTXO's `ref` ⇒ bound to one UTXO | `nonce = bts6‖rand10` (16B, issued by B); bound to the **payer account off-addr**, `ref` is not signed, so switching coins does not void it |
| Replay protection | UTXO is single-use | the pair `(payee addr, nonce)` is unique |
| Validity | — | **no expiry field in the ticket**: expiry = `bts + N` (N from the issuer address) |
| Submitter | A itself | B or any third party (the ticket is self-contained) |

Both kinds share one declaration structure, differing only in `flags.bit0`.

> A's ticket key id is **the address itself** (new period ⇒ new address ⇒ new key); B's quote key remains
> `subject-YYYYMMDD` (B is an ordinary userId, not part of the offline pool). The two shapes differ and are
> validated separately.

---

## 4. Signatures and immutability

```
B: σ_B = BLS(d(b_id), QUOTE     ‖ chain ‖ addr ‖ amount ‖ expiry ‖ nonce ‖ bts ‖ H(remark))
A: σ_A = BLS(d(from_id), DECLARE_V2 ‖ chain ‖ H(σ_B payload))
```

- σ_B pins payee, amount, expiry, number, issuance time and remark digest; **σ_A has no free field**: A can
  only confirm the whole quote verbatim, and any byte change yields `DECL_QUOTE`.
- Domain separation (`xchain-quote-v1|` / `xchain-declare-v2|`) prevents signature-position reuse; BLS is
  deterministic, so re-signing yields the same ticket with no extra effect.

Why B must sign: the chain cannot tell who issued a number. With σ_B included, A cannot pick the number or
change the payee to steal it; if B issues the same number twice, both tickets share `(addr, nonce)` and only one
redeems, with clear accountability.

`ref` is not in σ_A's payload ⇒ A may spend or replace the UTXO and the ticket stays valid; B bears the
"is the account balance sufficient" risk, which is a solvency matter handled by per-ticket caps and pool-balance
ceilings.

**Ticket number**: `nonce = bts(6B)‖rand(10B)` = 16B, issued by B (A cannot choose it); width, constraints and
dedup conventions are in §6.2.

---

## 5. The offline pool: one-way valve and two-stage expiry

```
alice (online addr, cold storage) ── top-up ─▶ alice~20270204~90 (pool, expiry date set by X)
                 ├─ ticket ─▶ bob                change automatically returns to the pool
                 ├─ time ───── expiry: stop signing new tickets (issued tickets still redeem)
                 ├─ time + N ─ fallback: tickets void + automatic sweep back to alice (X's scheduled job)
                 └─ renewal ─────▶ alice~20270505~90 (new expiry = new key)
```

`validate_tx` parses address rules; the two timestamps produce this table:

| Exit | before time | time ≤ now < time+N (buffer) | now ≥ time+N |
|---|---|---|---|
| Offline ticket | ✅ the only exit | ✅ **already-issued tickets still redeem** | ❌ `OFFLINE_ACCT_EXPIRED` |
| Issue a new ticket | ✅ with the current-period address | ❌ `OFFLINE_ACCT_EXPIRED` | ❌ same |
| Internal movement (bare input / consolidate) | ✅ output stays in the account | ✅ | ✅ |
| **Renewal (BLS signature re-attaches to the next period)** | ✅ user applies online | ✅ | ❌ past fallback ⇒ sweep |
| Online transfer out (to a third party) | ❌ `OFFLINE_ONLY` | ❌ `OFFLINE_ONLY` | ❌ `OFFLINE_ONLY` |
| Transfer back to `main` (sweep) | ❌ `OFFLINE_ONLY` | ❌ **still refused** | ✅ allowed |

- Inside the buffer even a transfer back to `main` is refused: otherwise A could drain the pool the instant it
  expires and B's ticket would be worthless.
- The sweep is an **online transfer out**, so it obeys "no declaration signature online": `reclaim_expired()`
  signs the whole transaction with the current-period account key (`txid‖H(remark)`), carrying no declaration.
  The one-way valve therefore splits `decl=None` inputs into two classes: **bare inputs** (`permit` empty) only
  allow consolidation whose balance returns to the same account; **whole-transaction signatures** (`permit`
  non-empty) pass only when "past `time+N` and every output returns to `main`". `auto_reclaim()` runs at most
  once per block and sweeps everything back to `main` only when `now ≥ time + N`; the enumeration source is the
  UTXO set (`_live_offline_addrs`), so swept accounts disappear and the operation is naturally idempotent.
- The ticket clock (expiry = `bts + N`) and the pool fallback (`time + N`) are **two independent clocks of the
  same length N**: an early ticket may expire before the buffer ends — the inevitable consequence of "a ticket
  lives at most N"; to cover the buffer you must sign close to E.
- The expiry date is set by X (today + 90 days by default, and ≤ pool-opening time + N); A cannot self-report
  it (changing it changes `d(address)`, whose key A lacks); a new expiry is a new address is a new key, and the
  old key cannot sign a redeemable new ticket (`DECL_KEY_STALE`).

**Lineage succession is computed from expiry**: tickets signed by an older address may still be redeemed before
`time+N` from a same-`main` address with a **later** expiry; `_offline_acct_ancestor` decides by "same `main` and
old expiry ≤ new expiry", and `_offline_acct_successors` enumerates later-expiring same-`main` addresses from
the UTXO set. The reverse does not hold: a later-expiry key cannot dominate an earlier-expiry balance.

### Renewal = an address change (one transaction, applied for online by the user)

Renewal is **not** "transferring the balance into a new pool", and not the two-step "sweep back to `main` and
top up again": it is **a single `1in/1out` transaction that rewrites the `addr` of this period's UTXO to the
next period's address**, and the balance moves along with the address. The UTXO at the old address is spent,
the new address receives the full amount; no change is produced and `main` is never touched.

```
bob~20270204~90 (500)  ──[in0: BLS signs the whole tx]──▶  bob~20270505~90 (500)
                            out0 = next-period address (full amount)
```

- **The signature belongs to the user**: `in[0]` is signed with that period's BLS identity private key
  `d(address)` over `txid‖H(remark)` (`auth="bls"`). Renewal is **applied for online by the user** — X does not
  sign on their behalf and does not run it on a timer; on chain only the public `P_pub` + the UTXO address are
  used to verify, the master key is never touched, and the transaction carries no self-declarable `from_id`.
  Two-stage interface: `POST /offline/renew` with just `account` ⇒ returns the unsigned transaction + `payload`;
  with `tx` + `signature` ⇒ submits it (`build_offline_renew` / `submit_offline_renew`).
- **The next-period address is derived deterministically from this one**: `E(k+1) = E(k) + N`, by default
  exactly +1 period; `_offline_acct_renew_target` reads only on-chain data (the old address string + the
  outputs): **same userId** (identical `main` prefix, no moving an address across subjects), **N unchanged**,
  **strictly later period number** (no going back to an earlier or the same period), **advancing in whole
  periods** (`(E_new − E_old) % N == 0`; skipping periods is allowed, an arbitrary self-declared expiry date is
  not). It consults neither the `offline_accounts` override table nor the `_issued_load()` issuance ledger — the
  latter is a node-local ops record, not consensus state, and deciding by it would split the nodes.
- **Timing**: it must happen before this period's `time+N` (`sweep`); past that it is swept back to `main`.
  Execution decides by the **block-header ts** (with `RENEW_BAD` in `_execute` as the backstop), symmetric with
  the sweep, so replaying the same block on any node reaches the same verdict. `auth` sits at the same level as
  `permit` and **does not enter the txid**; a whole-transaction BLS signature is **only** allowed for the
  renewal shape — using it for an ordinary transfer hits `OFFLINE_RENEW_BAD` / `BAD_AUTH_KIND`.

**Lineage succession needs no extra rule**: after a renewal, offline tickets signed by the old address still
redeem from the next-period address as long as they are within `b_ts + N` — `_subject_in_lineage` decides by
"same `main` and old-period expiry ≤ new period", and `_offline_acct_successors` widens coin selection to "this
period + all descendant periods"; the reverse does not hold. See section D of `test_offline_renew.py`.

**Damage control for a leaked ticket key**: there is no revocation list. Moving the balance to the next-period
address (new address = new key) empties the old pool, and the old tickets simply stop redeeming. The cost is
that **the genuine tickets in B's hands are voided as well** and must be reissued; otherwise wait for this
period to end naturally (at most N, 90 days).

---

## 6. Data structures

### 6.1 Payloads

```
QUOTE_DOMAIN      = "xchain-quote-v1|"
DECLARE_DOMAIN_V2 = "xchain-declare-v2|"

B_payload = QUOTE_DOMAIN ‖ lp(chain) ‖ lp(addr) ‖ u64(amount) ‖ lp(nonce) ‖ u64(bts) ‖ H(remark)
A_payload = DECLARE_DOMAIN_V2 ‖ lp(chain) ‖ H(B_payload)      # lp(x) = 4-byte length prefix + raw bytes
```

### 6.2 Declaration fields

```json
{
  "addr": "bob",                      // payee (covered by σ_B)
  "amount": 200,                      // covered by σ_B
  "remark": "order-1",                // covered by σ_B (H(remark))
  "offline": true,
  "nonce": "019a...",                 // 16B hex (covered by σ_B)
  "from_id": "alice~20270204~90",     // A's ticket key = offline address (includes the expiry date)
  "b_id": "bob-20271231",             // B's quote key
  "b_ts": 1793903789814,              // the ticket's only timestamp = B's issuance time; must equal bts in nonce
  "b_sig": "8f3c...",                 // σ_B, 48B hex
  "signature": "a1b2..."              // σ_A, 48B hex
}
```

`ref` / `input_index` / `src` are location hints added **at submission time** by the submitter; they are not in
the ticket and not signed. **The declaration has no expiry field and no A `ts`**: the only timestamp is `b_ts`,
and expiry is computed as `b_ts + N` (N taken from the `from_id` address) — A, B and the chain share one
convention.

**Ticket number** `nonce = bts(6B)‖rand(10B)` (16B, defined here and nowhere else):

| Field | Width | Constraint |
|---|---|---|
| `bts` | 48 bit | millisecond timestamp, `0 < bts < 2^48`; ticket expiry = `bts + N` (N from the issuer address) |
| `rand` | 80 bit | `0 < rand < 2^80`; no repeat within the same payee and the same millisecond (random or counter) |

The chain only decodes the structure (16 B long, both halves non-zero, else `DECL_SEQ`) and dedups by
`(addr, nonce)`; the number does not embed the payee address (σ_B already pins `to`, and a cross-payee collision
at 2^-80 is harmless); the number is covered by σ_B/σ_A ⇒ changing it fails signature verification.

---

## 7. Validation pipeline

The order is deliberate: "who first, then the number, then both signatures, and only then whether it was used".

| # | Check | Failure code |
|---|---|---|
| 1 | `from_id` / `b_id` format (address form or `subject-YYYYMMDD`) | `DECL_KEY_FMT` |
| 2 | subject == UTXO owner (within the lineage), `b_id` subject == payee | `DECL_IDENTITY` |
| 3 | ticket key valid (`bts ≤ address expiry time`) | `DECL_KEY_STALE` / `DECL_KEY_EXPIRED` |
| 4 | nonce 16B long, structurally valid (bts/r non-zero), `b_ts` == bts inside the number | `DECL_SEQ` |
| 5 | verify σ_B (`quote_payload`) | `DECL_QUOTE` / `DECL_QUOTE_MISSING` |
| 6 | verify σ_A (v2 payload) | `BAD_PERMIT` / `PERMIT_MISSING` |
| 7 | ticket number `(addr, nonce)` unused (mined + mempool + current block) | `DECL_REPLAY` |
| 8 | `now < bts + N` (N from the issuer `from_id`), `bts ≤ time` | `DECL_EXPIRED` / `DECL_TS` |
| 9 | `amount ≤ per-ticket cap`, `> 0` | `DECL_AMOUNT_CAP` / `DECLARE_AMOUNT` |
| 10 | one-way valve (decided by the UTXO address's expiry moment, see §5) | `OFFLINE_ONLY` / `OFFLINE_ACCT_EXPIRED` |

v2 tickets skip the `DECL_TS` time window (A's `ts` is untrusted); only legacy single-signature tickets are
checked against it.

---

## 8. Submission and coin selection

Minimal submission by B: `POST /transfer {"decls":[{addr, amount, offline:true, nonce, from_id, b_id, b_ts, b_sig, signature}]}`
— **no `ref` needed**; envelope, fields and return values are in [`API.md`](API.md) ("offline ticket full flow"
and `POST /transfer`).

The node locates the payer account by the `from_id` expiry and picks coins among same-`main` addresses with a
later expiry:

| Situation | Behaviour | Response |
|---|---|---|
| one coin ≥ face value | take **the smallest one** (fewer fragments) | `ok` |
| no single coin suffices, total does | trigger one `auto_consolidate`, B retries | `NEED_CONSOLIDATE` (409, retryable) |
| total insufficient | ticket valid, account underfunded | `INSUFFICIENT` (409) |
| account has no UTXO on this chain | — | `NO_UTXO` (409) |
| `ref` supplied but spent / too small | reselect automatically (tickets do not bind UTXOs) | `ok` |

Online (whole-transaction) signing may **not** omit `ref` (the signature covers `txid`, which contains it) ⇒
`BAD_JSON`.

---

## 9. Sequence and A-side procedure

```
① B ── payment request (amount) ──▶ A (A is offline)
② B ── POST /quote ──▶ chain: generates (bts, rand), signs σ_B
③ chain ── quote {nonce,b_id,b_ts,σ_B,amount,expiry} ──▶ B ──▶ A
④ A verifies σ_B locally (pinned P_pub)
⑤ A: σ_A = sign(d(from_id), chain‖H(B_payload))
⑥ A ── delivers the ticket (QR / NFC / paper) ──▶ B
⑦ B ── POST /transfer {decls} ──▶ chain
⑧ chain: validate → select coins → produce block
```

② is the only step requiring B to be online, and quotes can be pre-generated in batches (print N quotes as
vouchers); A is fully offline afterwards.

**A verifies before signing and never re-signs** (the chain cannot see whether A verified — only the client
procedure enforces it):

| # | Action | What it blocks |
|---|---|---|
| ① | Verify σ_B with the **locally pinned** `P_pub` + `b_id` (`POST /quote/verify`) | B forging its own `(master', b_id')` |
| ② | Check `chain` / `addr` / `amount` / `nonce` is 16B / `b_ts` == bts inside the ticket number | Cross-chain replay, changed amount, changed payee |
| ③ | Check the `b_id` subject == `addr` (**character for character**) | Passing off somebody else's quote |
| ④ | Check `b_id` not expired, ticket not expired, amount within limits | A ticket that is worthless the moment it arrives |
| ⑤ | **Only then sign σ_A**; **never re-sign once signed** | Signing the wrong content; "B says it does not verify, sign another one" |

> **`P_pub` can only be pinned by A itself: it must not come from B, nor from the party being verified (the node).**
> `P_pub = master·G2` is the only public parameter in the whole system:
> - There are only two ways to pin it, both on the A side — the local CLI `trust_pin.py set <96B>`, or `params.offline_trust_pub` (it refuses to start if this does not match the node's actual `P_pub`);
> - `POST /quote/verify` **has no parameter that can set the verification key**: a `bls_pub` in the request is only cross-checked, a mismatch gives `403 TRUST_ANCHOR_MISMATCH`; with nothing pinned locally it is `409 TRUST_ANCHOR_MISSING`, and it **never falls back** to the node's own `bls_pub`; the file records a `sha256(P_pub)[:16]` fingerprint for character-by-character checking, and rotating it needs `--force` with the old fingerprint kept on record.

The inputs to `/quote/verify` (`{quote, expect_addr?, expect_amount?, payer?}`), the per-item `checks` it returns (`chain/sig/owner/key/nonce/bts/amount/expiry/policy/payer`) and `mismatches` are in [`API.md`](API.md); when `payer` is the payment pool, it additionally checks that the ticket will not outlive the current period (deferred when a successor period exists).

---

## 10. Limit model

```
max loss per ticket   = offline_max_amount (default 200)
max loss per incident = min(200 × unredeemed tickets, pool balance)
```

Every ticket ultimately spends the same set of UTXOs ⇒ the loss is essentially **A reneging so that B never gets paid**, not minting out of thin air; the ledger total always balances.

| Constraint | Default | Enforced by | Error code |
|---|---|---|---|
| Amount per ticket | 200 | **chain layer** | `DECL_AMOUNT_CAP` |
| Ticket expiry | `bts + N` (N in the issuer address) | **chain layer** (the ticket has no expiry field) | `DECL_EXPIRED` |
| Tickets per UTC day | 10 | issuing software (counter on disk) | `DECL_KEY_QUOTA` |
| Account balance threshold | 500 | issuing software (snapshot at issue time) | `DECL_KEY_BALANCE` |

The first two are static properties of a single ticket and the chain layer can decide them on its own; the latter two depend on "how many were issued historically / what the balance was then" — unredeemed tickets are not on chain, so the chain layer has no way of knowing.

---

## 11. Parameters

| Parameter | Default | Purpose |
|---|---|---|
| `offline_cycle_blocks` | 90 days converted | default source of N when X generates an address (immutable once anchored); **every decision uses the N that sits in the address** |
| `offline_max_expiry_days` / `block_time_sec` | 90 / 3 | days of N converted via `block_time_sec` when N is not given explicitly; nominal block interval (used to convert block counts) |
| `offline_max_amount` | 200 | amount cap per ticket (0 = unlimited) |
| `offline_min_balance` | 500 | minimum account balance for issuing an offline key |
| `offline_daily_limit` | 10 | max tickets signed per subject per UTC day (0 = unlimited) |
| `offline_require_b_sig` / `offline_key_days` / `offline_key_expiry` | `true` / 365 / empty | whether σ_B is mandatory; expiry date of B's quote key (legacy form `subject-YYYYMMDD`) |
| `offline_accounts` | `{}` | **ops override table** (optional): `expired` retires an account early, `grace_days` rolls back a renewal; both axes may only be more conservative, leave empty to follow the address rule |
| `offline_trust_pub` / `offline_trust_pin` | `""` / `<data_root>/trust_anchor.json` | the `P_pub` A pins itself (96B hex, refuses to start on mismatch); trust-root file (written by the CLI, 0600) |

See [`OPS.md`](OPS.md) for details.

---

## 12. Residual risks

| Risk | Current state | Way out |
|---|---|---|
| **How many tickets A can sign / how much of the pool balance it can spend** | the chain layer only sees a single ticket ≤200; the daily count and the balance threshold are software counters, resettable by switching nodes / deleting files | **hardware ticket holder with a cumulative cap (SE/TEE)**; consensus cannot govern "signed but never redeemed" |
| KGC collocated with the block-producing node | the node holds `bls_master` and can derive **anybody's ticket key** (B's quote key included) | in production separate KGC from block production (HSM / threshold / CA); otherwise two-way signatures only stop external parties, not the node |
| N consistency across deployments (**not a protocol risk**) | N is already anchored locally, so only "different N configured on each node at first deployment" remains. A decision that depends on N cannot reach a quorum when verdicts disagree ⇒ **the transaction/block never makes it on chain**, exposed at the very first block; this is an overt failure and does not create a hidden fork | just distribute one genesis config, no protocol change needed. If the B side uses a wrong N (too large, so it accepts an over-expired ticket), the chain layer judges `DECL_EXPIRED` by its own anchored N at submission, and the loss falls only on that one ticket of B's |
| Two clocks + the pool sits idle during the buffer | a ticket signed early may expire naturally before the buffer ends; during `time..time+N` neither new tickets nor sweeps are possible | to cover the buffer, sign right up against E; if cash is needed soon, plan the renewal ahead (this lockout exists to protect the tickets in B's hands) |
| Old keys still redeemable within the ticket window | the price of lineage takeover, impact period = N | change period (move the balance to a new address, the old pool empties); the cost is that genuine tickets are voided too |
| Renewal target self-declared | already blocked by `_offline_acct_renew_target`: same userId, same N, a strictly later period number advancing in whole periods | the criterion reads only on-chain data and does not consult the local issuance ledger (see §5) |
| **Renewal requires the user to be online** | the BLS identity private key is only in the user's hands and the node does not sign on their behalf; if the user is unreachable, this period's balance is swept back to `main` after `time+N` — not lost, but the pool has to be opened again | the business layer reminds users to renew; in production `d(id)` can live in an SE/TEE for offline pre-authorisation (key management, no chain-layer rule change) |
| The override table is local config | if `offline_accounts` differs between nodes, sweep verdicts differ | distribute one genesis config; in production make opening / closing an account an on-chain transaction (see §9) |
| Expiry is set by X | the UTC date in the address is filled in by X when opening the pool (default today + 90 days, and ≤ pool-opening instant + N), **not self-declared by the user**: changing it changes `d(address)`, for which A has no matching private key | no extra origin check needed in the chain layer; `issue_offline_key` already rejects dates beyond "pool-opening instant + N" |
| Amounts / relationships are observable, and swept pools are out of view | `amount` and `nonce` are in clear text; `_live_offline_addrs` enumerates from the UTXO set | add a privacy layer when needed; keep a separate historical pool index for audits |

Ledger security (double spend / inflation / forgery / tampering) has **no residual** within the limits above:
ticket numbers are deduplicated on chain, two-way signatures cannot be tampered with, and the one-way valve locks the pool's exit.

---

## 13. Code index

| Location | Contents |
|---|---|
| `chain/model.py::ticket_nonce` / `ticket_nonce_parts` | ticket-number generation and parsing |
| `chain/model.py::quote_payload` / `declaration_payload_v2` / `TxIn.sign_full_bls` / `verify_full_bls` | σ_B / σ_A payloads; whole-transaction BLS signing (`auth="bls"`) |
| `chain/chain.py::parse_offline_addr` / `offline_addr_of` / `_expiry_ms_of_ymd` / `offline_rule` / `_live_offline_addrs` | address parsing (UTC expiry date → ms), generation, rule criteria, enumerating the pool from the UTXO set |
| `chain/chain.py::_anchor_cycle_blocks` / `now_ms` / `offline_cycle_ms` | N anchoring, injectable clock, N expressed in milliseconds |
| `chain/chain.py::validate_tx` / `_pick_ticket_input` | validation pipeline + one-way valve (§7, §5); coin selection by `from_id` expiry instant (§8) |
| `chain/chain.py::_offline_acct_ancestor` / `_offline_acct_successors` / `_subject_in_lineage` | lineage (derived from expiry instants, ticket takeover criteria) |
| `chain/chain.py::_offline_acct_renew_target` / `build_offline_renew` / `submit_offline_renew` | renewal (address change, applied for online by the user with BLS) |
| `chain/chain.py::reclaim_expired` / `auto_reclaim` / `_offline_acct_sweep_ok` | two-stage expiry and sweeping back |
| `chain/chain.py::issue_offline_key` / `verify_quote` | X derives `d(address)` + issuance ledger; A-side verify-then-sign (§9) |
| `chain/trust_pin.py` / `chain/x_node.py::/quote` `/quote/verify` `/offline/*` `/identity` | trust-root pin file + CLI; HTTP entry points |
