# Block header / txroot hash specification — **canonical binary structure**

> Goal: a **machine-readable, cross-language reproducible** byte-level spec. Python (reference
> implementation), Go (Fabric side) and the production chain (this demo) must compute a
> **byte-for-byte identical** digest for the same input.
>
> **This spec is the convention the production chain actually uses** (v2): an element is the
> field's 32 B slot **read as a little-endian integer**, and digests are used as-is.
>
> ★ One-line mnemonic: **a slot holds the field itself in its natural byte order** — strings start
> at the first byte, a u64 goes into the first 8 bytes of the slot in little-endian, and 32 B
> values are stored verbatim.
>
> ★ **Authority**: this file is the **single cross-language authority** (Python reference / Go /
> ZK circuit / TEE share one convention). Go-side build, offline tooling and chaincode changes are
> in [`FABRIC.md`](FABRIC.md) — that is "how to implement it", not "what the bytes look like".

---

## 1. Digest function H

Selected by the `POC_HASH` environment variable; exactly one of three (mutually exclusive):

| `POC_HASH` | H | Output |
|---|---|---|
| unset / `blake3` | BLAKE3-256 | 32 B |
| `sha256` | SHA-256 | 32 B |
| `sha3` | SHA3-256 | 32 B |

**Digests are used verbatim; no byte reversal anywhere.**

---

## 2. Block header: 160 bytes (5 slots × 32 B)

**Each field occupies exactly one 32 B slot, which maps 1:1 to one field element of the circuit** —
fields never straddle slots, so there is no "tail padding" to reason about.

| Slot | Offset | Field | Slot content | Element (= that slot read little-endian) |
|---|---|---|---|---|
| 0 | 0 | `chain_id` | UTF-8 bytes **left-aligned**, right-padded with `0x00` (**≤ 8 B**, see below) | `int.from_bytes(name, "little")`, e.g. `"x1"` → `0x3178` |
| 1 | 32 | `height` | **u64 little-endian in the first 8 B**, remaining 24 B `0x00` | `height` itself |
| 2 | 64 | `prev` | 32 B verbatim | the 32 B read little-endian |
| 3 | 96 | `txroot` | 32 B verbatim | same as above |
| 4 | 128 | `ts` | **u64 little-endian in the first 8 B**, remaining 24 B `0x00` | `ts` itself |

```
header = cid32 ‖ u64slot(height) ‖ prev ‖ txroot ‖ u64slot(ts)      # 160B
hash   = H(header)                                                   # 32B, verbatim
u64slot(u)  = u.to_bytes(8, "little") + b"\x00" * 24                  # little-endian at the slot head
```

- Fixed 160 B = 5 × 32 B ⇒ exactly the circuit gadget's "5 elements × 32 B" shape, so
  **`circuit_id` never changes** (BLAKE3 still 3 blocks).
- `chain_id` is a string: UTF-8 verbatim, **left-aligned**, zero-padded on the right; no integer
  conversion. ★ **≤ 8 bytes is a hard boundary**: the circuit only compares `word0` of slot 0
  (the low 64 bits), so two 9-byte names (e.g. Fabric's `mychannel`) that share their first 8 bytes
  collide into the same chain identity. The 32 B slot width only means "a field does not straddle
  slots"; it does not license 32-byte chain names.
- `height` / `ts` are u64 **little-endian at the slot head** (24 trailing zero bytes), so that
  "element == the number itself": `u64_elem(v) = v`, and the circuit's `u64val(v)` zero-extension
  lands in exactly the same place.

---

## 2b. Storage form: compact header (hash ⟂ storage; 88 B on the Fabric side / JSON on the Python side)

> The on-chain header hash is **always** computed over the 160 B (5 × 32 B slots) of §2; the 88 B
> form is only a compact representation for storage/exchange. The two correspond one-to-one through
> the expansion below, so how the storage layer arranges fields never affects the hash.

| Offset | Length | Field | Notes |
|---|---|---|---|
| 0 | 8 | `chain_id` | UTF-8, left-aligned, right-padded `0x00` (≤ 8 B) |
| 8 | 8 | `height` | u64 **little-endian** |
| 16 | 32 | `prev` | 32 B verbatim |
| 48 | 32 | `txroot` | 32 B verbatim |
| 80 | 8 | `ts` | u64 **little-endian** (unix seconds) |

**Total is always 88 B**; field order matches the Python slot order (`chain, height, prev, txroot, ts`).

```
expand88(b) = b[0:8]  + 24×0        # slot0 chain
            + b[8:16] + 24×0        # slot1 height
            + b[16:48]              # slot2 prev
            + b[48:80]              # slot3 txroot
            + b[80:88]+ 24×0        # slot4 ts
header_hash = H(expand88(compact88))   # identical to §2
```

This section only fixes the **criterion**: any compact form must satisfy
`H(expand(b)) == H(160B five-slot header)`, with field order equal to slot order. The concrete Go
implementation (`blockfmt`'s 88 B, golden-vector unit tests) and the executable criterion
(`cmd/pybridge` whole-chain round-trip) are in [`FABRIC.md`](FABRIC.md) "offline verification tools".

Transactions are protobuf on the binary side (`proto/chain.proto`) and structurally identical JSON
on the Python side — the criterion for the two storage forms being interchangeable is that **the
txid list / txroot / header hash** are all unchanged.

---

## 3. txroot: sparse Merkle (canonical binary)

- Depth `TXDEPTH = 16` (matches the chain layer); slot = **transaction index within the block**.
- **Leaf = the 32 bytes of a txid, verbatim** (no re-hashing, no byte reversal).
- Internal node: `node(l, r) = H(l ‖ r)`, with `l`/`r` 32 B verbatim.
- Empty leaf = 32 `0x00` bytes; empty-subtree roots by recursion: `zero[0] = 0…0`,
  `zero[k] = node(zero[k-1], zero[k-1])`.

```python
def txroot(txids, depth=16):
    zero = [b"\x00" * 32]
    for _ in range(depth):
        zero.append(node(zero[-1], zero[-1]))
    leaves = {i: t for i, t in enumerate(txids)}      # index == slot
    def build(level, idx):
        if level == 0:
            return leaves.get(idx, zero[0])
        l, r = build(level-1, idx << 1), build(level-1, (idx << 1) | 1)
        return zero[level] if (l == zero[level-1] and r == zero[level-1]) else node(l, r)
    return build(depth, 0)
```

- `len(txids) == 0` ⇒ **error** (the chain layer produces no block from an empty pool; empty blocks
  do not exist).
- `len(txids) > 2^depth` ⇒ error.

---

## 4. Inclusion proof (SPV)

`tx_path(txids, index, depth)` → `(sibs, bits)`:

- `sibs[d]`: sibling at level `d`, 32 B verbatim (hex-encoded);
- `bits[d]`: `1` = current node is on the right (sibling on the left), `0` = current node on the left.

Verification:

```python
cur = leaf
for sib, b in zip(sibs, bits):
    cur = node(sib, cur) if b else node(cur, sib)
assert cur == txroot
```

- Path length is always `depth` ⇒ proof size is a fixed `16 × 32 = 512 B`, independent of the
  number of transactions in the block;
- Verification needs only `txid + path + header`, never the whole block.

---

## 5. Test vectors

`fabric/vectors/header.json` (6 cases), `fabric/vectors/txroot.json` (6 cases),
`fabric/vectors/path.json` (4 cases); each case has three variants (blake3 / sha256 / sha3).

Verification entry points (all inside this repo): Go side `cd fabric/src && go test ./...`
(`headerhash` / `blockfmt` read `../vectors/*.json` and compare bit for bit); Python side is
cross-checked against real chain data by `verify/verify_all.sh`. Generation is deterministic: the
same input always yields the same digest.

---

## 6. Error handling (must be identical on both sides)

| Situation | Behaviour |
|---|---|
| `chain_id` > **8** bytes | error (never truncate; the 32 B slot width is not a length limit) |
| `prev` / `txroot` length ≠ 32 | error |
| `height` beyond u64 / `ts` < 0 or ≥ 2^63 | error |
| `txids` empty | error (`ErrEmptyBlock`) |
| `len(txids) > 2^depth` | error |
| `depth <= 0` | error |

**Silent truncation, modular reduction or default padding is forbidden**; if the two sides disagree
on error handling, boundary inputs will produce different digests.

---

## 7. Layers that must change when the convention changes

Why the 5 × 32 B (160 B) shape must be preserved:

- The chain's ZK circuit constrains the header hash as a hash over **5 field elements** (the gadget
  absorbs each element as 32 B **little-endian** and reads the digest back little-endian) ⇒ 160 B has
  exactly that shape, so the circuit's hash lines up directly (§2 slot convention) and `circuit_id`
  stays the same. ★ It cannot be squeezed to 96 B/112 B: that becomes 3 / 3.5 elements ⇒ different
  block count ⇒ the circuit must be rebuilt.
- The TEE side (`enclave_core.py`'s y-header recomputation, `tee_verify.py`'s comparison) must use
  the same convention; the "same-shape 5-tuples" such as `y_included_leaf` / `mark_digest` must
  change together, otherwise the proof computes one value and the verifier another (a past incident:
  changing only the header hash ⇒ cross-chain leaves no longer matched).
- The Go side (Fabric adapter) change list is in [`FABRIC.md`](FABRIC.md) "what to change on the Go
  side"; any single byte-order mismatch produces "the block is on chain but the hash does not match".

Layers to touch when changing the convention (miss one ⇒ the proof computes one value, the verifier
another):

| Layer | Location |
|---|---|
| Header | `model.header_elems` / `block_header_hash` / `y_block_header_hash_hex` |
| y leaf / signed surface | `model.y_included_leaf` / `mark_digest` / `y_block_digest` |
| Transactions / authorizations | `model.txid_elems` / `auth_elems` (`chain_elem`) |
| Trees | `model.tx_tree_root_sparse` / `tx_path_sparse`, and the same implementation in `zkcore/step_xaddr` |
| Witness | `zkcore/zkp.py`'s `xin_pre` / `uspend_pre` / `tx_chain` / `z0[9]` / `pub_ins.chain_id` |
| TEE / y | `enclave_core.py` (y-header recomputation), `tee_verify.py`, `y_node.py` (`z0[9]`) |
| Chain / config | `chain.py`'s `y_c` and the source-chain allowlist, anchor recomputation in `init_anchors.py` |

After changing anything: `bash run.sh reset` + regression across all three modes; if enclave sources
changed ⇒ `tee/keygen.py --force` (the measurement changes).
