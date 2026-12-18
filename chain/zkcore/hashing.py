
import hashlib as _hashlib
import os as _os

_BITS = {}
_BITS["sha3-384"] = 384
_BITS["sha3-512"] = 512
_HASH_NAME = (_os.environ.get("POC_HASH") or "blake3").strip().lower()
HASH_BITS = _BITS.get(_HASH_NAME, 256)
HASH_BYTES = HASH_BITS // 8
HASH_MASK = (1 << HASH_BITS) - 1

HASH_TAG = (_os.environ.get("POC_HASH") or "blake3").strip().lower()
if HASH_TAG not in ("blake3", "sha256", "sha3", "sha3-384", "sha3-512"):
    raise RuntimeError(
        f"unsupported POC_HASH={HASH_TAG!r}: blake3 (default) / sha256 / sha3 (256-bit), "
        f"sha3-384 (384-bit), or sha3-512 (512-bit)")

HASH_VARIANT = HASH_TAG


if HASH_TAG == "blake3":
    import blake3 as _blake3

    def _digest(data: bytes) -> bytes:
        return _blake3.blake3(data).digest()

elif HASH_TAG == "sha256":
    def _digest(data: bytes) -> bytes:
        return _hashlib.sha256(data).digest()

elif HASH_TAG == "sha3":
    def _digest(data: bytes) -> bytes:
        return _hashlib.sha3_256(data).digest()

elif HASH_TAG == "sha3-384":
    def _digest(data: bytes) -> bytes:
        return _hashlib.sha3_384(data).digest()

elif HASH_TAG == "sha3-512":
    def _digest(data: bytes) -> bytes:
        return _hashlib.sha3_512(data).digest()


else:
    raise RuntimeError(f"no digest implementation for HASH_TAG={HASH_TAG!r}")


def hash_bytes(data: bytes) -> int:
    d = _digest(bytes(data))
    assert len(d) == HASH_BYTES, f"a hash digest must be {HASH_BYTES} bytes, got {len(d)}"
    return int.from_bytes(d, "little")


def hash_elems(elems) -> int:
    elems = [int(x) for x in elems]
    if not elems:
        return hash_bytes(b"")
    return hash_bytes(b"".join(x.to_bytes(HASH_BYTES, "little") for x in elems))


def hash2(a, b) -> int:
    return hash_elems([a, b])


def hash3(a, b, c) -> int:
    return hash_elems([a, b, c])


blake3_val = hash_bytes
blake3_hash = hash_elems
blake3_compress = hash2
blake3_hash3 = hash3
