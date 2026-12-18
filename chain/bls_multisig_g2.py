
import os

try:
    from blspy import AugSchemeMPL as _Aug, G1Element, G2Element, PrivateKey
    AVAILABLE = True
except Exception:
    AVAILABLE = False

_R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

PK_LEN = 48
SIG_LEN = 96


def _require():
    if not AVAILABLE:
        raise RuntimeError(
            "BLS multisig needs blspy (pip install blspy); without it TEE multisig cannot be enabled")


def is_pk48(v) -> bool:
    try:
        b = bytes.fromhex(str(v))
    except (ValueError, TypeError):
        return False
    if len(b) != PK_LEN:
        return False
    if not AVAILABLE:
        return True
    try:
        k = G1Element.from_bytes(b)
        return k != G1Element()
    except Exception:
        return False


def keygen():
    _require()
    while True:
        raw = os.urandom(32)
        v = int.from_bytes(raw, "big")
        if 1 <= v < _R:
            sk = PrivateKey.from_bytes(raw)
            return raw, bytes(sk.get_g1())


def pk_from_sk(sk32: bytes) -> bytes:
    _require()
    return bytes(PrivateKey.from_bytes(bytes(sk32)).get_g1())


def sign(sk32: bytes, msg: bytes) -> bytes:
    _require()
    return bytes(_Aug.sign(PrivateKey.from_bytes(bytes(sk32)), msg))


def aggregate(sigs) -> bytes:
    _require()
    items = [G2Element.from_bytes(bytes(s)) for s in sigs]
    if not items:
        raise ValueError("aggregate: empty signature list")
    return bytes(_Aug.aggregate(items))


def aggregate_pks(pks) -> bytes:
    _require()
    items = [G1Element.from_bytes(bytes(p)) for p in pks]
    acc = items[0]
    for it in items[1:]:
        acc = acc + it
    return bytes(acc)


def bft_params(n_total: int):
    if n_total < 1:
        raise ValueError("n_total must be >= 1")
    f = (n_total - 1) // 3
    return f, 2 * f + 1


def verify(pks, msg: bytes, agg_sig: bytes, threshold: int = 1) -> bool:
    _require()
    try:
        pks = [bytes(p) for p in pks]
        if not pks or len(pks) < int(threshold):
            return False
        if len(set(pks)) != len(pks):
            return False
        keys = [G1Element.from_bytes(p) for p in pks]
        if any(k == G1Element() for k in keys):
            return False
        sig = G2Element.from_bytes(bytes(agg_sig))
        if sig == G2Element():
            return False
        return bool(_Aug.aggregate_verify(keys, [msg] * len(keys), sig))
    except Exception:
        return False


def verify_registered(registry, signers, msg: bytes, agg_sig: bytes,
                      quorum: int) -> bool:
    try:
        if not signers:
            return False
        pks = []
        for m in signers:
            p = registry.get(str(m))
            if not p:
                return False
            pks.append(bytes.fromhex(p) if isinstance(p, str) else bytes(p))
        return verify(pks, msg, agg_sig, quorum)
    except Exception:
        return False


def _selftest():
    print("BLS multisig (Aug) self-check")
    sks, pks = [], []
    for i in range(4):
        sk, pk = keygen()
        sks.append(sk)
        pks.append(pk)
    msg = b"x1-h7-blockhash"

    sigs = [sign(sk, msg) for sk in sks]
    print("  single signature =", len(sigs[0]), "B; pubkey =", len(pks[0]), "B")

    agg3 = aggregate(sigs[:3])
    print("  after aggregating 3 =", len(agg3), "B (still one G2 point, same length as a single sig)")

    cases = [
        ("3-of-4 normal (members 0,1,2)", pks[:3], msg, agg3, 3, True),
        ("2-of-4 (not enough signers)", pks[:2], msg, aggregate(sigs[:2]), 3, False),
        ("the same member three times", [pks[0]] * 3, msg, agg3, 3, False),
        ("verify signatures 0,1,2 against keys 1,2,3", pks[1:4], msg, agg3, 3, False),
        ("message tampered", pks[:3], b"x1-h8-blockhash", agg3, 3, False),
        ("signature tampered", pks[:3], msg, agg3[:-1] + bytes([agg3[-1] ^ 1]), 3, False),
        ("all 4 signed, verified with 3", pks[:3], msg, aggregate(sigs), 3, False),
        ("all 4 signed, verified with 4 (>=quorum)", pks, msg, aggregate(sigs), 3, True),
    ]
    ok_all = True
    for name, keys, m, s, t, expect in cases:
        got = verify(keys, m, s, t)
        ok = (got == expect)
        ok_all &= ok
        print("  [%s] %-36s expect=%s got=%s" % ("OK" if ok else "x", name, expect, got))

    revoked = pks[3]
    registry = [p for p in pks if p != revoked]
    print("  [%s] after disqualifying member 3, the remaining 3 still pass 3-of-4: %s"
          % ("OK" if verify(registry, msg, agg3, 3) else "×", verify(registry, msg, agg3, 3)))
    f1, q1 = bft_params(4)
    print("  BFT parameters: n=4 => f=%d, quorum=%d (3-of-4 is 2f+1)" % (f1, q1))
    print("  after disqualification 3 members remain, quorum stays %d => all 3 must sign (the bar is not lowered)" % q1)
    print("  aggregated pubkey length =", len(aggregate_pks(pks)), "B")
    print("\nall passed" if ok_all else "\n* some cases did not meet expectations")
    return ok_all


if __name__ == "__main__":
    raise SystemExit(0 if _selftest() else 1)
