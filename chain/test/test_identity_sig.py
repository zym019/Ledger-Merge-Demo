import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
sys.path.insert(0, CHAIN_DIR)

import identity_bls as IB

IDENT = "alice~20270204~90"
M1 = b'{"to":"bob","amount":100,"nonce":"0000000000000001"}'
M2 = b'{"to":"attacker","amount":999999,"nonce":"0000000000000002"}'
PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name + (("  ← " + detail) if detail else ""))
    return ok


def main():
    master = IB.master_from_seed(b"\x11" * 32)
    other = IB.master_from_seed(b"\x22" * 32)
    p_pub = IB.master_pub(master)
    p_pub2 = IB.master_pub(other)

    print("\nA shape")
    sk = IB.identity_priv(master, IDENT)
    check("A1 sk(id) is a 32B scalar (V2)", len(sk) == IB.ID_PRIV_LEN == 32, f"{len(sk)}B")
    sig = IB.sign(master, IDENT, M1)
    check("A2 a signature is a 48B G1 point", len(sig) == IB.SIG_LEN == 48, f"{len(sig)}B")
    try:
        IB.sign_with_identity_priv(b"\x00" * 48, M1)
        check("A3 a V1 48B point-format input must be explicitly rejected", False)
    except ValueError:
        check("A3 a V1 48B point-format input must be explicitly rejected", True)

    print("\nB positive cases")
    check("B1 a valid signature verifies (B only has P_pub + identity)",
          IB.verify(p_pub, IDENT, M1, sig))
    check("B2 sk(id) signing == direct KGC signing (the same key)",
          IB.sign_with_identity_priv(sk, M1) == sig)

    print("\nC negative cases")
    check("C1 a different message => verification fails", not IB.verify(p_pub, IDENT, M2, sig))
    sig_bad = bytearray(sig)
    sig_bad[10] ^= 1
    check("C2 flipping one signature bit => verification fails", not IB.verify(p_pub, IDENT, M1, bytes(sig_bad)))
    check("C3 a different identity => verification fails",
          not IB.verify(p_pub, "alice~20270204~91", M1, sig))
    check("C4 a different master pubkey => verification fails", not IB.verify(p_pub2, IDENT, M1, sig))

    print("\nD malleability regression (the fatal flaw of V1)")
    h1 = int.from_bytes(hashlib.sha256(IB.H2_DOMAIN + M1).digest(), "big") % IB.R
    h2 = int.from_bytes(hashlib.sha256(IB.H2_DOMAIN + M2).digest(), "big") % IB.R
    ratio = h2 * pow(h1, -1, IB.R) % IB.R
    from blspy import G1Element
    forged = bytes(IB._scalar_mul(G1Element.from_bytes(sig), ratio))
    check("D1 a rescaled forged signature must fail on M2 (V2 is non-malleable)",
          not IB.verify(p_pub, IDENT, M2, forged),
          "if this fails the signature is still the old sigma=h(m)*sk construction")
    check("D2 a rescaled signature also fails on the original message",
          not IB.verify(p_pub, IDENT, M1, forged))

    print("\nE degenerate group elements")
    check("E1 an all-zero signature (point at infinity) => verification fails",
          not IB.verify(p_pub, IDENT, M1, b"\x00" * 48))
    check("E2 an all-zero pubkey => verification fails", not IB.verify(b"\x00" * 96, IDENT, M1, sig))

    print("\nF determinism")
    check("F1 signing the same message twice gives the same signature", IB.sign(master, IDENT, M1) == sig)

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
