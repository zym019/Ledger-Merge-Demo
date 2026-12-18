#!/usr/bin/env python3
import hashlib
import hmac
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import pagestore as PS
import smt

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def rejects(fn, name, exc=PS.PageError):
    try:
        fn()
    except exc as e:
        check(name, True)
        return e
    except Exception as e:
        check(name, False, f"raised a different exception {type(e).__name__}: {e}")
        return None
    check(name, False, "* it passed anyway")
    return None


def make_seal(key=b"measurement-00"):
    def seal(payload: bytes) -> bytes:
        body = bytes(b ^ 0x5A for b in payload)
        mac = hmac.new(key, body, hashlib.sha256).digest()
        return mac + body

    def unseal(blob: bytes) -> bytes:
        if len(blob) <= 32:
            raise ValueError("too short")
        mac, body = blob[:32], blob[32:]
        if not hmac.compare_digest(mac, hmac.new(key, body, hashlib.sha256).digest()):
            raise ValueError("HMAC mismatch")
        return bytes(b ^ 0x5A for b in body)

    return seal, unseal


def main():
    tmp = tempfile.mkdtemp(prefix="pagestore_")
    try:
        seal, unseal = make_seal()
        st = PS.PageStore(os.path.join(tmp, "pages"), seal, unseal, height=1)

        print("\n[1] round trip: write a page, read the same record back")
        tree = smt.Tree()
        for i in range(3):
            tree.put(f"k{i}", f"v{i}")
        nodes = tree.nodes()
        h0, rec0 = sorted(nodes.items())[0]
        st.put_node(h0, rec0)
        back = st.get_node(h0)
        check("1a the record read back matches what was written", back == rec0, back)
        sz = os.path.getsize(st.page_path(h0))
        check("1b the page is at most 4KB", sz <= PS.PAGE_BYTES, f"{sz}B")
        check("1c no plaintext key appears in the page (ciphertext)",
              b'"k0"' not in open(st.page_path(h0), "rb").read(),
              "plaintext showed up in the ciphertext")

        print("\n[2] content addressing: the page name must equal the record hash")
        rejects(lambda: st.put_node("00" * 32, rec0), "2a a page name that does not match the content => write refused")

        print("\n[3] tampering / a different measurement")
        p = st.page_path(h0)
        raw = bytearray(open(p, "rb").read())
        raw[40] ^= 0x01
        open(p, "wb").write(bytes(raw))
        rejects(lambda: st.get_node(h0), "3a flipping one bit of ciphertext => unseal fails / hash mismatch")
        bad_seal, bad_unseal = make_seal(b"another-measurement")
        st2 = PS.PageStore(os.path.join(tmp, "pages2"), bad_seal, bad_unseal)
        st2.put_node(h0, rec0)
        check("3b control: the same sealing key reads back the page it wrote",
              st2.get_node(h0) == rec0)
        st3 = PS.PageStore(os.path.join(tmp, "pages2"), seal, unseal)
        rejects(lambda: st3.get_node(h0), "3c the original measurement cannot read a page written under another")

        print("\n[4] future pages (forged / from another store)")
        st.put_node(h0, rec0, height=5)
        st.height = 5
        check("4a at height 5 a page labelled 5 is readable", st.get_node(h0) == rec0)
        st.height = 4
        rejects(lambda: st.get_node(h0), "4b at height 4 a page labelled 5 => FuturePage",
                exc=PS.FuturePage)
        st.height = 9
        check("4c an old page is still readable at a higher height (unchanged subtrees are reused)",
              st.get_node(h0) == rec0)

        print("\n[5] proving from the page store plus the root alone")
        root = os.path.join(tmp, "p3")
        seal3, unseal3 = make_seal(b"m3")
        s3 = PS.PageStore(root, seal3, unseal3)
        t3 = smt.Tree()
        keys = [(f"acct/{i:04d}", f"amt-{i}") for i in range(200)]
        for k, v in keys:
            t3.put(k, v)
        wrote = s3.sync(t3)
        check("5a sync writes more than 0 nodes", wrote > 0, wrote)
        check("5b a second sync writes nothing new", s3.sync(t3) == 0)
        r3 = t3.root_hex
        ok = 0
        for k in ("acct/0000", "acct/0042", "acct/0199", "acct/9999"):
            pf = s3.prove(r3, k)
            got = smt.verify(r3, pf)
            want = t3.get(k)
            if (got["value"] == want):
                ok += 1
        check("5c proofs for 4 keys (one of them absent) all check out", ok == 4, f"{ok}/4")
        pf = s3.prove(r3, "acct/0042")
        pf["levels"][0]["kids"][0] = "ff" * 32
        rejects(lambda: smt.verify(r3, pf), "5d tampering with a sibling in the proof => root mismatch",
                exc=smt.SmtError)
        victim = t3.prove("acct/0007")["levels"][3]["kids"]
        h_victim = next(x for x in victim if x)
        os.unlink(s3.page_path(h_victim))
        rejects(lambda: s3.prove(r3, "acct/0007"), "5e the host withholding a page => PageError")

        print("\n[6] after a tree change: replay + sync, the new root proves")
        for k, _v in keys[:20]:
            t3.delete(k)
        for i in range(20):
            t3.put(f"new/{i}", f"n{i}")
        s3.sync(t3, height=2)
        r4 = t3.root_hex
        ok = 0
        for k in ("new/0000", "acct/0100", "acct/0000"):
            got = smt.verify(r4, s3.prove(r4, k))
            if got["value"] == t3.get(k):
                ok += 1
        check("6a the new root proves (the deleted key proves absent)", ok == 3, f"{ok}/3")
        check("6b the root really changed", r4 != r3)

        print("\n[7] directory digest (diagnoses a host that touched the page store)")
        d1 = PS.digest_dir(root)
        hh, rr = sorted(t3.nodes().items())[0]
        s3.put_node(hh, rr)
        check("7a rewriting any page => the digest changes", PS.digest_dir(root) != d1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
