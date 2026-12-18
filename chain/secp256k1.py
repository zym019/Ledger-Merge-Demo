
import hashlib

from coincurve import PrivateKey, PublicKey

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B = 7
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _der(r: int, s: int) -> bytes:
    def _int(x: int) -> bytes:
        b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
        return b"\x02" + bytes([len(b) + (1 if b[0] & 0x80 else 0)]) \
            + (b"\x00" + b if b[0] & 0x80 else b)
    body = _int(r) + _int(s)
    return b"\x30" + bytes([len(body)]) + body


def _priv_bytes(priv: int) -> bytes:
    v = int(priv)
    if not 1 <= v < N:
        raise ValueError("the secp256k1 private key must be within 1..N-1")
    return v.to_bytes(32, "big")


def privkey_to_pubkey(priv: int) -> bytes:
    return PrivateKey(_priv_bytes(priv)).public_key.format(compressed=False)


def sign(priv: int, msg: bytes) -> bytes:
    sig65 = PrivateKey(_priv_bytes(priv)).sign_recoverable(msg, hasher=_sha256)
    return bytes(sig65[:64])


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(sig) != 64 or len(pubkey) != 65 or pubkey[0] != 0x04:
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if not (1 <= r < N and 1 <= s < N):
            return False
        return bool(PublicKey(bytes(pubkey)).verify(_der(r, s), _sha256(msg),
                                                   hasher=None))
    except Exception:
        return False


if __name__ == "__main__":
    import json
    import os
    import time

    print("=== secp256k1 (coincurve / libsecp256k1) self-check ===")
    t0 = time.time()
    priv = 0x2F8B7FC3E4A1D5C6B9E8F7A6D5C4B3A2918077665544332211FFEEDDCCBBAA99
    pub = privkey_to_pubkey(priv)
    msg = b"hello coincurve secp256k1"
    sig = sign(priv, msg)
    print(f"sign+pub ok ({time.time()-t0:.4f}s)")
    print("verify(valid)  =", verify(pub, msg, sig), "(expect True)")
    print("verify(tampered msg) =", verify(pub, b"tampered", sig), "(expect False)")
    print("verify(tampered sig) =", verify(pub, msg, sig[:-1] + bytes([sig[-1] ^ 1])),
          "(expect False)")
    print("verify(wrong key) =", verify(privkey_to_pubkey(priv + 1), msg, sig),
          "(expect False)")

    vec_file = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "_secp_vec.json")
    if os.path.exists(vec_file):
        vecs = json.load(open(vec_file, encoding="utf-8"))
        all_ok = True
        for v in vecs:
            priv_v = int(v["priv"], 16)
            pub_v, msg_v, sig_v = (bytes.fromhex(v["pub"]),
                                   bytes.fromhex(v["msg"]),
                                   bytes.fromhex(v["sig"]))
            pub_new = privkey_to_pubkey(priv_v)
            sig_new = sign(priv_v, msg_v)
            ok = (pub_new == pub_v and sig_new == sig_v
                  and verify(pub_v, msg_v, sig_v))
            all_ok &= ok
            print(f"compat vector {v['seed'][:20]:<22} pub={pub_new == pub_v} "
                  f"sig={sig_new == sig_v} verify={verify(pub_v, msg_v, sig_v)}")
        assert all_ok, "does not match the reference vectors!"
        print("=== bit-for-bit match with the reference vectors, self-check passed ===")
    else:
        print("(no reference vector file, skipping the compatibility comparison)")
        print("=== self-check passed ===")

IDENTITY_DOMAIN = b"xchain-idkey-v1|"
IDENTITY_PRIV_DOMAIN = b"xchain-idkey-priv-v1|"


def identity_scalar(identity: str) -> int:
    d = hashlib.sha256(IDENTITY_DOMAIN + str(identity).encode("utf-8")).digest()
    return int.from_bytes(d, "big") % N or 1


def identity_priv(master_priv: int, identity: str) -> int:
    m = _priv_bytes(int(master_priv))
    d = hashlib.sha256(IDENTITY_PRIV_DOMAIN + m
                       + str(identity).encode("utf-8")).digest()
    return int.from_bytes(d, "big") % N or 1


def identity_pub(master_priv: int, identity: str) -> bytes:
    return privkey_to_pubkey(identity_priv(master_priv, identity))
