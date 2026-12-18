#!/usr/bin/env python3

import os
import secrets

try:
    from blspy import G1Element, G2Element, GTElement
    AVAILABLE = True
except Exception:
    AVAILABLE = False

R = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001

VARIANT = "minsig"

PK_LEN = 96
SIG_LEN = 48

DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_AUG_"
SK_LEN = 32

_G1_ZERO = G1Element() if AVAILABLE else None
_G2_ZERO = G2Element() if AVAILABLE else None
_G2_GEN = G2Element.generator() if AVAILABLE else None


def is_pk48(v) -> bool:
    return is_pk(v)


def _require():
    if not AVAILABLE:
        raise RuntimeError("BLS min-sig needs blspy (pip install blspy)")


def _mul(point, k: int):
    k = int(k) % R
    r = _G1_ZERO if isinstance(point, G1Element) else _G2_ZERO
    a = point
    while k:
        if k & 1:
            r = r + a
        a = a + a
        k >>= 1
    return r


def _h_g1(pk_bytes: bytes, msg: bytes) -> "G1Element":
    return G1Element.from_message(bytes(pk_bytes) + bytes(msg), DST)


def is_pk(v) -> bool:
    try:
        b = bytes.fromhex(str(v)) if isinstance(v, str) else bytes(v)
    except (ValueError, TypeError):
        return False
    if len(b) != PK_LEN:
        return False
    if not AVAILABLE:
        return False
    try:
        p = G2Element.from_bytes(b)
    except Exception:
        return False
    return p != _G2_ZERO


def keygen():
    _require()
    sk = secrets.randbelow(R - 1) + 1
    return sk.to_bytes(SK_LEN, "big"), bytes(_mul(_G2_GEN, sk))


def pk_from_sk(sk32: bytes) -> bytes:
    _require()
    b = bytes(sk32)
    if len(b) != SK_LEN:
        raise ValueError(f"the private key must be a {SK_LEN}B scalar")
    k = int.from_bytes(b, "big") % R
    if k == 0:
        raise ValueError("the private key must not be 0")
    return bytes(_mul(_G2_GEN, k))


def sign(sk32: bytes, msg: bytes, pk: bytes = None) -> bytes:
    _require()
    b = bytes(sk32)
    if len(b) != SK_LEN:
        raise ValueError(f"the private key must be a {SK_LEN}B scalar")
    k = int.from_bytes(b, "big") % R
    if k == 0:
        raise ValueError("the private key must not be 0")
    pkb = bytes(pk) if pk is not None else pk_from_sk(b)
    if len(pkb) != PK_LEN:
        raise ValueError(f"the public key must be a {PK_LEN}B G2 point")
    return bytes(_mul(_h_g1(pkb, msg), k))


def aggregate(sigs) -> bytes:
    _require()
    items = [bytes(s) for s in sigs]
    if not items:
        raise ValueError("the aggregate input is empty")
    acc = None
    for s in items:
        if len(s) != SIG_LEN:
            raise ValueError(f"a single signature must be a {SIG_LEN}B G1 point")
        p = G1Element.from_bytes(s)
        if p == _G1_ZERO:
            raise ValueError("the single signature is the point at infinity")
        acc = p if acc is None else acc + p
    return bytes(acc)


def verify(pks, msg: bytes, agg_sig: bytes, threshold: int = 1) -> bool:
    _require()
    try:
        keys = [bytes(p) for p in pks]
        if not keys or len(keys) < int(threshold):
            return False
        if len(set(keys)) != len(keys):
            return False
        if len(bytes(agg_sig)) != SIG_LEN:
            return False
        sig = G1Element.from_bytes(bytes(agg_sig))
        if sig == _G1_ZERO:
            return False
        lhs = sig.pair(_G2_GEN)
        rhs = None
        for k in keys:
            if len(k) != PK_LEN:
                return False
            pk = G2Element.from_bytes(k)
            if pk == _G2_ZERO:
                return False
            t = _h_g1(k, msg).pair(pk)
            rhs = t if rhs is None else rhs * t
        return bytes(lhs) == bytes(rhs)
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


def _selftest() -> bool:
    sk, pk = keygen()
    assert len(sk) == SK_LEN and len(pk) == PK_LEN, (len(sk), len(pk))
    msg = b"selftest" * 4
    sig = sign(sk, msg)
    assert len(sig) == SIG_LEN, len(sig)
    assert verify([pk], msg, sig, 1), "single-signature self-check failed"
    assert not verify([pk], msg + b"x", sig, 1), "a wrong message was accepted"
    assert aggregate([sig, sig]) != sig, "aggregation had no effect"
    return True
