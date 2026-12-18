# Configuration reference (`config.*.json`)

> This file was split out of `OPS.md`. **Section numbers keep the `§2.x` numbering from `OPS.md`**, so older
> cross-references (e.g. `§2.7`) still resolve. `OPS.md` keeps only operational actions (self-checks / test
> entry points / stuck-chain triage / cheat sheet).

## §2 Node parameters

### §2.1 `config.<node>.json` top level

```jsonc
{ "_comment": "node description (no behavioural effect)",
  "node": {…this process…},   "params": {…global parameters (identical on every node)…},   "storage": {…persistence root…},
  "y": {…y's public parameters (x nodes use them to verify authorizations locally)…},   "peers": {"x1":1,"x2":2,"x3":3,"y":4} }
```

### §2.2 `node`

| Field | Meaning | Notes |
|---|---|---|
| `id` | chain identifier (string, e.g. `x1`) | **enters txid and the block header**: `fq_str(id)`, not a number |
| `num` | numeric index | ordering/display only; enters no commitment |
| `host` / `port` | bind address / port of this process. With `host=0.0.0.0` the LAN can connect directly; `self_url` (the address registered with y) falls back to `127.0.0.1` so an unreachable address is never advertised | **shipped values: `y` = `127.0.0.1` (y never listens externally), `x1/x2/x3` = `0.0.0.0` (the x demo page is opened from the LAN)**; write endpoints have a separate origin filter (§2.4), the two layers are independent |
| `data_root` | data directory of this node | **relative to the demo root** (absolute also allowed); below it live `header/ data/ ref/(x only) tmp/(y only) state.json`. **x's `state.json` is only a submission checkpoint** (`submitted_height`+z0); the ledger is rebuilt by replaying `data/`+`header/` (`DATA.md` §1.3) |
| `accounts` | demo account names | private keys are never persisted: derived on demand from `node.salt : node : account` |
| `tee_port` | enclave port of this member | TEE signer configs only (t1-t4: 9401-9404) |

> Top-level `genesis_bal_commit` (x: single value; y: a `{"x1","x2","x3"}` map): the **public anchor** of the
> balance commitment, `H(0, bal_salt)`. x/y use it at start-up to check that the `bal_salt` / y public key
> derived from `node.salt` match this deployment; a mismatch refuses to start. Generated/written back by
> `chain/init_anchors.py` (first start, and automatically by `run.sh start` after clearing data).

### §2.3 `params` — every field

| Field | Meaning | Current value / default |
|---|---|---|
| `block_interval_sec` | **delayed block/seal window (seconds)**. x: wait this long after the mempool goes from empty to non-empty before packing; y: wait this long after the first pending entry arrives before sealing. Entries arriving inside the window merge into one block ⇒ no one-transaction blocks. `0` = immediate (test/automation) | `3` |
| `y_seal_wait_sec` | when x produces a CCI block, how long to wait for y to seal the source header into a y block (polls `/inclusion`) | default `10` (not written to config) |
| `mempool_max` | mempool size limit (`>0` active; reaching it rejects with `MEMPOOL_FULL`/503). A soft limit; `0` (unlimited) still does not mean unbounded packing — the circuit's `tx_idx` has only `TXDEPTH` bits, so transactions per block have a **hard cap of `2^TXDEPTH` (TXDEPTH=16 ⇒ 65,536)**; beyond that admission fails with `BLOCK_FULL` (503, retryable) and the pre-pack check fails with `BLOCK_TOO_LARGE` (400) | not written (`0`) |
| `submit_interval_sec` | submission polling interval (seconds); failures back off exponentially (2×) up to 60 s | `2` |
| `zkp_backend` | proof backend: `binius64` (real SNARK) / `python-noproof` (**produces no SNARK**, only states and public inputs) | `binius64`. `python-noproof` is **test-only**: requires `POC_ALLOW_NOPROOF=1`; `run.sh` exposes no entry point for it |
| `proof_mode` | proof mode: `zk` (verify SNARK only) / `tee` (verify multisig only) | write `zk` or `tee` explicitly (`run.sh start <mode>` passes it via `DEMO_PROOF_MODE`). **The default is `both`**, demo only — deployments must not rely on the default |
| `tee_enabled` | whether TEE multisig is enabled (one of the two proofs). **No default**: omitting it is a start-up error; in `zk` mode the chain disables it (`self.tee = None`), but the field must still exist (account master-key derivation shares this branch) | `true` (explicit in all 8 configs) |
| `tee_backend` | `http` = deployment mode (4 enclaves) / `sim` = **test only** (no gramine, needs `POC_ALLOW_SIM=1`) | `http` |
| `tee_sim_keyfile` | overrides `sim_keyfile` in `config.tee.json` (sim-mode key file path; rarely written) | default `tee/data/sim_key.json` |
| `threshold:{t,n,members}` | multisig quorum and members | **t=3 (=2f+1), n=4, members=[t1,t2,t3,t4]** (BFT: n=4 ⇒ f=1) |
| `xout_grind_max` | how many times `grind_xout` retries with a **new ts** after a slot collision when x builds a cross-chain transaction. Slot space is `2^54`; at <0.999 occupancy 64 tries suffice (all-collide probability `2^-64` at p=0.5). Exhaustion raises `XOUT_GRIND_EXHAUSTED` (fail-closed: reject the order rather than produce a bad proof) | default `64` (clamped 1..4096) |
| `auth_expiry_height` | authorization validity **window/default** (in blocks, **closed interval**: `expiry_height <= current height + N`). `/authorize` need not pass `expiry_height`: the default is `x chain current height + N` (exactly the upper bound), and a supplied value may not exceed it. Three places share the bound: y issuance, x admission (`validate_tx`), x block-level fallback (`_assert_block_provable`). The config may **only tighten** it: the effective bound = `min(config value, 2^32)` (the circuit's `range32(expiry−height−1)` hard bound); an out-of-range authorization makes any block using it unprovable ⇒ the chain halts at that height. Note it is a **block height**, not a timestamp | `86400` |
| `offline_require_b_sig` | whether offline tickets must carry B's quote signature (v2). `true` ⇒ single-signature tickets are rejected (`DECL_QUOTE_MISSING`); switch it off only for legacy data | default `true` |
| `offline_key_days` | when the node co-signs an offline ticket, the identity key expiry = today (UTC) + N days. Tickets signed on the same day share one key (`from_id` does not drift with milliseconds). After expiry: `DECL_KEY_EXPIRED` | default `365` |
| `offline_key_expiry` | fixed expiry date (`YYYYMMDD`); when set it takes precedence over `offline_key_days` (useful for rehearsal/rotation). Once expired, `/transfer {offline:true}` returns `DECL_KEY_EXPIRED` | empty (follows `offline_key_days`) |
| `offline_max_amount` | **max amount per offline ticket**. Enforced on-chain in `validate_tx` (`DECL_AMOUNT_CAP`): a modified client still cannot issue a larger ticket. `0` = unlimited | `200` |
| `offline_min_balance` | **balance threshold for issuing an offline key / signing an offline ticket**. Payer balance below it ⇒ `DECL_KEY_BALANCE` (node co-signing path; in production the issuing authority checks before issuing). `0` = unlimited | `500` |
| `offline_daily_limit` | max tickets per subject per **UTC calendar day** (`DECL_KEY_QUOTA`). The counter persists in `<data_root>/offline_quota.json` and survives restarts. `0` = unlimited | `10` |
| `offline_max_expiry_days` | the day-based N converted into blocks as an anchor constant. Ticket expiry is decided by `bts + N` from the address; tickets carry no expiry field | `90` (about 3 months) |
| `block_time_sec` | **nominal block time** (seconds), used only to convert days into block heights (does not change the packing window `block_interval_sec`) | `3` |
| `offline_cycle_blocks` | 90 days converted = **N**: a global consensus constant (max ticket lifetime / pool cycle / expiry buffer share one number). Anchored into `<data_root>/offline_cycle.json` on first start; a later mismatch **refuses to start** (`OFFLINE_CYCLE_CHANGED`). Empty means `offline_max_expiry_days` ÷ `block_time_sec` | — |
| `offline_accounts` | **override table (optional)**: rules are parsed from the address `main-off-<YYYYMMDD>-<N>`, no registration needed. This table only disables/shortens early and **may only tighten**; an entry whose `main` is not a prefix of the handle **refuses to start** (`OFFLINE_ACCT_CFG`) | empty |
| `offline_acct_max_days` | upper bound of the offline pool lifetime (days). Only used to suggest a value at key-issuing time; not enforced on-chain | `365` |
| `offline_trust_pub` | **A's own pinned system `P_pub`** (96B hex). When set, start-up compares it with the node's derived `bls_pub` and refuses on mismatch; on first run it is persisted as the trust-root file. This is how "the verifying key must not come from the party being verified" is enforced | empty (use `trust_pin.py` to write the file) |
| `offline_trust_pin` | trust-root file path (0600, written by `trust_pin.py`). `/quote/verify` trusts only this | `<data_root>/trust_anchor.json` |
| `auth_token` | shared secret for `/authorize` (also `DEMO_AUTH_TOKEN`). **Unset = no check** | empty (demo) |

> `root_y` capacity = `MAX_ENTRIES = 1 << YDEPTH`. Authorization leaves reserve `AUTH_RESERVE = 16` slots
> first (`y_node.py`, reserving `min(len(AUTH_PENDING), 16)`); when x headers need more, all remaining empty
> slots are backfilled to authorizations (can exceed 16). **Demo-level risk of `auth_token`**: y's
> `/authorize` is already locked to loopback by the origin filter (§2.4), but x's `/authorize` is a forwarding
> entry point kept open for the demo page — x forwards from its own host, so y always sees loopback and the
> origin isolation is **borrowed**. ⇒ With the default configuration, "anyone on the LAN can obtain y's
> signature and mint" **holds**. A real deployment must set `auth_token` (or switch to administrator
> signatures with y doing identity-based authorization); it must not be "issuance happens whenever x asks".

### §2.4 Internal-endpoint origin filter (`DEMO_INTERNAL_GUARD`)

`model.serve(..., internal_only=...)` restricts the listed paths to **loopback origins** (`127.0.0.1`/`::1`);
anything else gets `403 + code=LOOPBACK_ONLY`, and the `/v1` prefix alias is equally restricted. The shipped
policy **blocks write surfaces only, not pages**; `DEMO_INTERNAL_GUARD=0` disables the filter (used when x is
deployed on another machine).

| Chain | `internal_only` paths | Still open (LAN / demo page) |
|---|---|---|
| **y** | `/authorize` (issue authorizations), `/submit_block` (accept headers), `/register` (admission), `/seal` (manual seal) — the four x↔y write paths | read-only surfaces only (subject to `host`). y **serves no page**: y blocks / `root_y` / inclusion counts / registered source chains appear in the monitor's "y chain" panel (`:8500`, read-only). The shipped `config.y.json` sets `node.host` = `127.0.0.1`, so even read-only endpoints stay local; the origin filter is the **second** layer |
| **x** | `/import` (cross-chain push), `/resync` (catch up to y), `/ref` (local records), **`/mine` (pack when the window elapses)**, `/y_block`, `/header_by_hash` (proxying y) | `/state` `/authorize` (forwarding) `/submit` `/sync` `/register` `/transfer` `/transfer/batch` `/cco` `/quote` `/quote/verify` `/offline/accounts` `/offline/issue` `/offline/reclaim` `/consolidate` `/accounts` plus read-only audit surfaces (the demo page `GET /` relies on these; `/authorize` stays open for the mint/burn buttons) |

> ★ **Block production is paced only by the chain's own `_miner_loop` and `block_interval`**: even a loopback
> `POST /mine` (x) or `POST /seal` (y) only *waits* for the window — there is no immediate-production path,
> and non-local callers get `403 LOOPBACK_ONLY` on top of that. (Previously immediate-block calls (`POST /mine` on x,
> `POST /seal` on y) get `403 LOOPBACK_ONLY` — deliberate, so nobody can force blocks at an arbitrary rate
> (each block costs ≈14 s of proving).
> ★ The page uses `/transfer` (single), `/transfer/batch` (atomic multi-recipient), `/cco` (two-stage
> cross-chain output) and `/accounts` (balance view); none of them is in `internal_only`. `/cco` stage-2
> self-signatures are produced by an external tool and pasted in; CCI landing happens automatically via
> `/import`, so the page needs no entry point for it.
> ★ ⑤ Offline-ticket simulation: `/quote` → `/quote/verify` → `/transfer {offline:true}` → replay `decls`.
> `/quote/verify` needs a locally pinned `P_pub` (`trust_pin.py`); without a pin it returns
> `TRUST_ANCHOR_MISSING` by design (the demo may skip this step). The `identity_priv` returned by
> `/offline/issue` is delivered only to the account owner; the page merely displays it for demonstration.

### §2.5 Start-up vs. y, and block pacing

x's **start-up never touches y** (no probing, no syncing, no waiting). y matters in exactly three places:
① block submission/merge (a background thread retries); ② cross-chain import (a background thread re-pulls);
③ **cross-chain packing** (a block containing CCI fetches, **at packing time**, the `tree_y` root and the
first-level SPV of that source header; the snapshot travels with the witness, so proving never re-connects to
y; if unavailable, the block carries no CCI, stays in the mempool for the next round — CCO/intra-chain
transactions are unaffected). If history contains cross-chain inputs while y was unreachable, x still starts
but **pauses block production** (to avoid blocks with wrong balances); the import thread retries every 5 s,
and once y is reachable the ledger is **rebuilt automatically** and production resumes without a restart.
`block_interval_sec` only counts **when there is data**; an empty pool/queue never produces a block, empty
blocks do not exist.

> **Optional top-level `submit` section (x nodes only)**: controls the lag between "produce a block (path A)"
> and "submit to y (path B)". `"submit": { "lag_m": 0 }` — the submission thread advances at most to
> tip − lag_m; default `0` (= submit the newest block immediately). `lag_m > 0` lets x keep m blocks of buffer
> before submitting (to batch more blocks into one proving cycle, or to confirm locally first). The code has a
> fallback for a missing value (`lag_m` defaults to 0), so omitting it works.

### §2.6 Curves / hashes (code constants — these fields do not exist in configs)

"Which stage uses which curve / hash, and what each protects" is maintained in one place: the algorithm table
in [`THREAT-MODEL.md`](THREAT-MODEL.md) §4. This section records only **the configuration-relevant part**
(two paragraphs below).

**Single asset**: there is no "asset type" concept; the `token` slot was removed from the circuit and from
authorization payloads (`auth_elems` in `chain/model.py`), so configs have no token field either.

> **Two derived fields (in no configuration file)**: when `params.tee_enabled` is true, `config.load()`
> additionally produces `bls_master` (the BLS12-381 identity master key, an int, used by the KGC) and
> `bls_pub` (96 B G2 compressed hex, the public verification parameter). The seed equals secp256k1's
> `user_master` but uses a different domain tag (`xchain-bls-master-v1|`) ⇒ leaking one side does not directly
> yield the other. `bls_pub` is published by `GET /identity`; payee B can verify tickets offline with it plus
> `from_id`. `bls_master` lives only in node memory: **never persisted, never in config, never returned by any
> endpoint**. Without `blspy` both are `None`, offline tickets are rejected (`BLS_UNAVAILABLE`) and online
> operation is unaffected.

### §2.7 Circuit profile and source-chain allowlist (`zk_profile` / `zk_depths` / `src_chains`)

These three are **compiled into the circuit** (they determine `circuit_id`); changing any of them requires
regenerating vk and invalidates old blocks and old TEE sealed state.

| Key | Effect | Values |
|---|---|---|
| `params.zk_profile` | selects a preset | **only one parameter set** (the former prod profile): `62,64,16,12,32` + 254 chains; `demo` is kept as a **same-value alias** (for old command lines), no separate parameters |
| `params.zk_depths` | supplies the five depths directly `[K,D,TX,Y,TY]` | overrides `zk_profile`; for stress tests / special deployments |
| `params.src_chains` | source-chain allowlist, **order = tag numbering** | ≤ **254** (8-bit tag: 254 chains + xout + auth = 256, **exactly full**); default `x1..x254` |

The single profile: depths `62 / 64 / 16 / 12 / 32`, **162,493 AND** (total circuit size, independent of step
count), UTXO 2⁶⁴, 254 chains ⇒ effective depth per partition **2⁵⁴ ≈ 1.8×10^16** slots. **Conversion**:
`KDEPTH − ceil(log2(chains+2))` (+2 = xout partition + auth partition); 254 chains consume all 8 tag bits, and
a 255th chain bumps k to 9 ⇒ 2⁵³, with `circuit_id` / `vk_digest` all changing and every proof regenerated.

**Measure the size before changing anything** (binius64 convention):
`./zkp/bin/zk_binius.<hash> stats-chip --steps 1` (prints `n_and_chip` / `build_ms` /
`chip_wiring_bits`). The current profile measures **162,493 AND**, `chip_wiring_bits=59` (limit 63); in chip
mode the circuit size is independent of transaction count, and these two numbers are the criterion. Full cost
and per-chunk memory for the three hash variants are in [`CIRCUIT.md`](CIRCUIT.md) §6.1; width tiers and the
63-bit SHA-256 ceiling in §6.4.

> ⚠ `demo` / `prod` in `ZK_PROFILES` are **same-value aliases**; `run.sh` explicitly exports
> `ZK_DEPTHS=62,64,16,12,32` for prod, while demo follows the same defaults.
> ⚠ **`TREE_Y` is clamped to 32**: in `step_xaddr._depths()`, `if vals[4] > 32: vals[4] = 32` (y height is a
> 32-bit quantity). So even if you write `…,40`, the Python circuit uses `ty=32`, while Rust `--depths` copies
> the value verbatim ⇒ the command line **must** say 32, otherwise it rejects with
> "parameter mismatch: payload.tree_y=32, local=40". ⇒ **the only profile is `ZK_DEPTHS=62,64,16,12,32`**
> (162,493 AND, independent of steps; 254 chains ⇒ k=8).
> ⚠ Changing the profile changes the circuit: `circuit_id` changes ⇒ proofs and digests all change (there is no
> vk file, but old blocks in `data/` never verify under the new circuit) — you must `bash run.sh reset` and
> rebuild (same for switching modes/engines, see `OPS.md` §8).

### §2.8 `storage` / `y` / `peers` / `peer_urls`

| Section | Field | Meaning |
|---|---|---|
| `storage` | `root` / `encoding` | data root directory, on-disk encoding (hex) |
| (persistence convention, not a config item) | — | write order is **data first, header second** (the header is the submission marker); ownership relies on **the height embedded in the file name**; `state.json` carries `state_digest` + `state_binding` (bound to the header hash) |
| `y` | `id/num/host/port` | y's address (x uses it to submit headers) |
| `y` | `pubkey` | y's 256k1 public key — x verifies issue/burn authorizations **locally** with it, never asking y |
| `y` | `tee_bls_pubkeys` | multisig **member public-key registry**: `{t1: 96 hex, …, t4: 96 hex}` (G2 compressed, 96 bytes). Verification trusts only listed members; the signature is a G1 point, 48 bytes |
| `y` | ~~`vss_commitments`~~ | multisig has no polynomial commitments: `keygen` deletes this field from the config |
| `peers` | `{id: num}` | member numbering table (same values as `node.num`) |
| `peer_urls` | `{chain_id: url}` | **push targets (x only)**: where cross-chain outputs are pushed. Deliberately not looked up from y — y cannot see transactions and should not broker "who paid whom"; missing entries fall back to the `chain_url` registered with y |

### §2.9 Offline-ticket limits and settlement model

**Layering**: per-ticket amount ≤ `offline_max_amount` (on-chain `validate_tx`; a modified client still cannot
bypass it, large amounts must use online whole-transaction signing) and `now < bts + N` (on-chain, N from the
issuer address, 90 days by default, preventing a ticket serial set from being occupied long-term) are enforced
by the chain; balance ≥ `offline_min_balance` to issue an offline key, and ≤ `offline_daily_limit` tickets per
UTC day, are enforced by the key-issuing / co-signing software (the chain only sees redeemed tickets and cannot
police "signed but never redeemed"; the counter is persisted). For defaults see §2.3.

**Two settlement models** (x is UTXO-only and **never allows a negative balance**):

| Model | How | Risk ownership |
|---|---|---|
| **Direct redemption** (this PoC's default) | every offline ticket goes on-chain as a declaration transaction spending A's UTXO; x checks `amount ≤ input` ⇒ overdraft is impossible. Limits are enforced jointly by the chain layer and the issuing software | same source as the x ledger |
| **Standalone overdraft system** (optional in production) | the offline system maintains credit lines, overdrafts and daily counts itself; tickets **never reach x**; x accepts only the operator's **online net settlement** (an ordinary transfer from the operator's pre-funded x account to payees/clearing accounts). If the settlement account lacks funds the transaction fails, so x never goes negative | entirely inside the offline system, decoupled from x's UTXO ledger |
