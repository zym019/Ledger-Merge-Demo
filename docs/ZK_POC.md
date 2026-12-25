# M4 zero-knowledge (PoC) extension

This revision adds a proof-of-concept zero-knowledge wrapper for the Binius M4
composite prover/verifier and a chip-call linkage relation. It is a research
prototype: it has **not** been externally audited and it is not a production
zero-knowledge system.

## What is in this revision

- `zkp/bin/zk_binius.{blake3,sha256,sha3,sha3-384,sha3-512}` (+ `.pin`) are rebuilt
  with the M4-ZK wrapper. `VERSION_TAG` is `pocdemo/zk_binius/v2-zk`; old proofs
  from the SNARK revision are intentionally rejected (run `bash run.sh reset` after
  switching).
- `zkp/src/{main.rs,chip.rs}`:
  - prove/verify use `ZKProverM4`/`ZKVerifierM4` (Spartan outer wrapper + masked
    BaseFold channel, mirroring the upstream `ZKProver`/`ZKVerifier` construction);
  - fresh 32-byte RNG seed per proof (`/dev/urandom`; `ZK_RNG_SEED` is a test-only
    hook that disables zero-knowledge);
  - `build_block_chip_n` appends a chip-call linkage segment at the tail of main's
    private segment; the verifier binds it to each chip's committed inout rows via
    a random weighted linear relation (`alpha^j`, Fiat-Shamir challenge sampled
    after all oracles are committed).
- `chain/zkcore/zk_binius.py`, `fabric/src/chainlogic/{dist.go,zkverify.go}`:
  version tag and digest constants updated to `pocdemo/zk_binius/v2-zk`.
- `docs/patches/binius64-m4-zk.patch`: the M4 side of the change (11 files in the
  external binius64 tree at commit `19b8f6f`: `m4-verifier/src/zk_config.rs`,
  `m4-prover/src/zk_config.rs`, composite chip-link relations, trace-handle
  accessors). The external binius64 checkout is not vendored here; apply the patch
  there before rebuilding the binaries.

## Rebuild

```sh
# in the external binius64 checkout (commit 19b8f6f)
git apply /path/to/docs/patches/binius64-m4-zk.patch

# in this demo
cd zkp
RUSTFLAGS="-C target-cpu=x86-64-v3" bash build.sh all   # rewrites zkp/bin/*.pin
```

## Measured parameters (BLAKE3-256, k62_d64_t16_y12_ty32_n254)

| | SNARK (previous revision, commit 22bf026) | M4-ZK PoC (this revision) |
|---|---|---|
| 3-step proof | 355 KB | 459 KB |
| 3-step prove (pure / CLI cold) | 5.2 s | ~7.4 s / ~9.5 s |
| 3-step verify (pure / CLI cold) | 1.5 s | ~1.9 s / ~3.6 s |
| 64-step single-piece proof | 523 KB | 601 KB |
| 64-step prove / verify (CLI) | — | ~49 s / ~4.2 s |
| 64-step peak memory | ~2.9 GB | ~11.0 GiB (needs a >=16 GB host, or 2x32 shards) |

Circuit invariants are unchanged from the SNARK revision: 162,493 AND per step,
616 named witnesses, address width 59 bits, 19x32x2-byte public state.

## Scope and limitations

- The linkage relation checks that the arguments of every chip call (including
  padding instances, which repeat the last active call) equal the chip's committed
  inout rows for the current block layout. It is not a general cross-chip copy
  constraint. Its soundness error is bounded by `n_elems / 2^128` (~2^-112 for a
  64-step block).
- Public inputs (`tx_count`, `auth_nonces`, roots, etc.) remain public by design.
- The ZK wrapper relies on the upstream BaseFold-ZK + Spartan construction; only
  the M4 adaptation is new here.
