import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

import config as C
from chain import ChainError, XChain
from model import quote_payload, ticket_nonce, recipient_to_json
import identity_bls as IB
from trust_pin import TrustPinStore, TrustPinError, fingerprint_of

A = b"alice"
B = b"bob"
KEY_EXPIRY = IB.default_key_expiry(3650)
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def build_config(tmp, **params):
    os.makedirs(tmp, exist_ok=True)
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": 0, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0, "offline_min_balance": 0,
                          "offline_daily_limit": 0})
    cfg["params"].update(params)
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return C.load(path)


def make_chain(tmp, **params):
    cfg = build_config(tmp, **params)
    return XChain(cfg, cfg["chain_cfg"], log=lambda *_a: None)


def seed(chain, pubs_amounts):
    from model import Transaction, TxOut
    txs = []
    for pub, amount in pubs_amounts:
        auth = {"payload": {"op": "mint", "chain_id": chain.chain_id,
                            "amount": int(amount), "expiry_height": 80_000,
                            "nonce": os.urandom(8).hex()}}
        tx = Transaction([], [TxOut(int(amount), bytes(pub), chain.chain_id)],
                         "seed", auth, chain_id=chain.chain_id,
                         ts=int(time.time() * 1000))
        tx.is_mint = True
        txs.append(tx)
    with chain._lock:
        return chain._pack_block(txs, None)


def quote_of(chain, to, amount, exp=None, bts=None, r=None,
             b_id=None, remark="", master=None):
    _exp = int(exp if exp is not None else len(chain.blocks) + 500)
    _bts = int(bts if bts is not None else time.time() * 1000)
    _r = int(r if r is not None else (int.from_bytes(os.urandom(10), "big") | 1))
    _nonce = ticket_nonce(_r, _bts)
    _bid = str(b_id or f"{recipient_to_json(bytes(to))}-{KEY_EXPIRY}")
    _pl = quote_payload(chain.chain_id, bytes(to), int(amount), _nonce,
                        _bts, remark)
    _m = int(master if master is not None else chain.bls_master)
    return {"chain_id": chain.chain_id, "addr": bytes(to), "amount": int(amount),
            "nonce": _nonce, "bts": _bts,
            "b_id": _bid, "b_sig": IB.sign(_m, _bid, _pl), "remark": remark}


def expect_code(fn, code, name):
    try:
        fn()
        check(name, False, "* no error was raised")
        return None
    except ChainError as e:
        check(name, e.code == code, f"{e.code}: {str(e)[:70]}")
        return e


def main():
    if not hasattr(IB, "sign"):
        print("blspy is missing, skipping"); return 0
    root = tempfile.mkdtemp(prefix="trust_anchor_")
    failed = 0
    try:
        failed = _run(root)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: ", FAIL)
    return 1 if (FAIL or failed) else 0


def _run(root):
    chain = make_chain(os.path.join(root, "c1"))
    _pin_path = chain.trust_pin.path
    assert chain.bls_pub, "this test needs the BLS backend"
    PIN = bytes(chain.bls_pub)

    print("\nA trust-anchor file (pin once / rotation leaves a trace / shape checks)")
    st = chain.trust_pin.status()
    check("A1 initially unpinned (pinned=false)", st.get("pinned") is False)
    check("A2 while unpinned pub() is None (callers must refuse to continue)",
          chain.trust_pin.pub() is None)
    check("A3 fingerprint = the first 16 hex of sha256(P_pub)",
          fingerprint_of(PIN) == "sha256:" + __import__("hashlib")
          .sha256(PIN).hexdigest()[:16])
    r = chain.trust_pin.set(PIN, source="cli")
    check("A4 set succeeds and is persisted", r.get("changed") is True
          and os.path.isfile(_pin_path))
    check("A5 file mode 0600 (the pin is a trust root and is not shared for writing)",
          (os.stat(_pin_path).st_mode & 0o777) == 0o600,
          oct(os.stat(_pin_path).st_mode & 0o777))
    st = json.load(open(_pin_path, encoding="utf-8"))
    check("A6 the record has bls_pub / fingerprint / pinned_at / source",
          st.get("bls_pub") == PIN.hex() and st.get("fingerprint") == fingerprint_of(PIN)
          and st.get("pinned_at") and st.get("source") == "cli")
    r2 = chain.trust_pin.set(PIN, source="cli")
    check("A7 re-pinning the same key => idempotent (changed=false, pinned_at unchanged)",
          r2.get("changed") is False
          and json.load(open(_pin_path, encoding="utf-8"))["pinned_at"] == st["pinned_at"])
    try:
        chain.trust_pin.set(IB.master_pub(IB.master_from_seed(b"another-pin")),
                            force=False)
        check("A8 pinning another key without --force => rejected", False)
    except TrustPinError as e:
        check("A8 pinning another key without --force => rejected", e.code == "TRUST_ANCHOR_PINNED")
    for _bad, _tag in ((b"\x00" * 96, "all zeros"), (os.urandom(48), "wrong length")):
        try:
            chain.trust_pin.set(_bad, force=True)
            check(f"A9 an invalid P_pub ({_tag}) => rejected", False)
        except TrustPinError as e:
            check(f"A9 an invalid P_pub ({_tag}) => rejected", e.code == "TRUST_ANCHOR_FMT")
    _other = IB.master_pub(IB.master_from_seed(b"rotate-me"))
    rr = chain.trust_pin.set(_other, force=True, source="cli")
    check("A10 --force rotation: rotated_from records the old fingerprint (audit trail)",
          rr.get("changed") is True and rr.get("rotated_from") == fingerprint_of(PIN))
    chain.trust_pin.set(PIN, force=True)

    print("\nB unpinned / pinned: how the verify entry point behaves")
    c2 = make_chain(os.path.join(root, "c2"))
    q_ok = quote_of(c2, B, 100)
    expect_code(lambda: c2.verify_quote(q_ok), "TRUST_ANCHOR_MISSING",
                "B1 unpinned => 409 straight away (**no fallback** to the node's own bls_pub)")
    c2.trust_pin.set(c2.bls_pub, source="test")
    seed(c2, [(A, 10)])
    res = c2.verify_quote(q_ok)
    check("B2 after pinning, a normal quote => ok=true with every field passing",
          res["ok"] is True and not res["mismatches"], str(res["mismatches"]))
    check("B3 the verification key always comes from the pin (pub_source=pin)",
          res["pub_source"] == "pin"
          and res["trust_anchor"]["fingerprint"] == fingerprint_of(bytes(c2.bls_pub)))
    check("B4 the result carries owner (subject == payee) and key (the key is valid)",
          res["checks"]["owner"] is True and res["checks"]["key"] is True)

    print("\nC attack: B supplies its own public key (the core regression for this hole)")
    _fake_m = IB.master_from_seed(b"attacker-master")
    _fake_pub = IB.master_pub(_fake_m)
    q_fake = quote_of(c2, B, 100, master=_fake_m)
    _pl = quote_payload(c2.chain_id, B, 100,
                        q_fake["nonce"], q_fake["bts"], "")
    check("C0 premise: the fake signature does verify under the fake pub (the attack is real)",
          IB.verify(_fake_pub, q_fake["b_id"], _pl, q_fake["b_sig"]))
    expect_code(lambda: c2.verify_quote(q_fake, claim_pub=_fake_pub.hex()),
                "TRUST_ANCHOR_MISMATCH",
                "C1 a quote/request carrying bls_pub => 403 (a public key is only checked, never set)")
    expect_code(lambda: c2.verify_quote(q_fake, pinned=_fake_pub.hex()),
                "TRUST_ANCHOR_MISMATCH",
                "C2 a fake pinned_bls_pub => 403 as well")
    res = c2.verify_quote(q_fake)
    check("C3 no pub but the signature comes from a fake master => sig=false (it cannot self-certify)",
          res["ok"] is False and res["checks"]["sig"] is False)
    res = c2.verify_quote(q_ok, claim_pub=bytes(c2.bls_pub).hex())
    check("C4 echoing the **correct** pin => allowed, and the pin is still what verifies",
          res["ok"] is True and res["pub_source"] == "pin")

    print("\nD subject binding: the b_id subject must **equal** the payee")
    q_c = quote_of(c2, B, 100, b_id=f"carol-{KEY_EXPIRY}")
    res = c2.verify_quote(q_c)
    check("D1 issuing against carol's quote for bob => sig true but owner=false",
          res["checks"]["sig"] is True and res["checks"]["owner"] is False
          and res["ok"] is False, str(res["mismatches"]))
    q_p = quote_of(c2, b"alice~20271001~90", 100, b_id=f"alice~20270501~90-{KEY_EXPIRY}")
    res = c2.verify_quote(q_p)
    check("D2 prefix confusion (alice~20270501~90 signing alice~20271001~90) => owner=false (no prefix matching)",
          res["checks"]["owner"] is False)
    q_m = quote_of(c2, B, 100, b_id=f"{recipient_to_json(B)}-{KEY_EXPIRY}-{KEY_EXPIRY}")
    res = c2.verify_quote(q_m)
    check("D3 double date suffix (bob-d1-d2) => owner=false (only the tail counts as the subject)",
          res["checks"]["owner"] is False)
    q_n = quote_of(c2, B, 100, b_id=recipient_to_json(B))
    res = c2.verify_quote(q_n)
    check("D4 b_id without an expiry suffix => owner=false / key=false",
          res["checks"]["owner"] is False and res["checks"]["key"] is False)

    print("\nE keys and ticket fields: expiry / tampering / limits")
    _old = time.strftime("%Y%m%d", time.gmtime(time.time() - 86400 * 3))
    q_e = quote_of(c2, B, 100, b_id=f"bob-{_old}")
    res = c2.verify_quote(q_e)
    check("E1 B's identity key has expired => key=false",
          res["checks"]["key"] is False and res["ok"] is False)
    check("E2 there is no revocation list (revocation means a new period, not a list)",
          not hasattr(c2, "revoked_offline_keys"))
    for _f, _v, _tag in (("amount", 101, "amount"), ("chain_id", "x9", "chain id"),
                         ("remark", "tampered", "remark")):
        _q = dict(q_ok); _q[_f] = _v
        res = c2.verify_quote(_q)
        check(f"E3 tampering with the {_tag} => sig=false (covered by sigma_B)",
              res["checks"]["sig"] is False and res["ok"] is False)
    _q = dict(q_ok); _q["bts"] = int(q_ok["bts"]) + 1
    res = c2.verify_quote(_q)
    check("E4 changing bts (inconsistent with the time in the id) => bts=false",
          res["checks"]["bts"] is False and res["ok"] is False)
    q_x = quote_of(c2, B, 100, bts=int(time.time() * 1000) - 400 * 86400 * 1000)
    res = c2.verify_quote(q_x)
    check("E5 the quote is too old (now >= bts + N) => expiry=false",
          res["checks"]["expiry"] is False)
    c3 = make_chain(os.path.join(root, "c3"), offline_max_amount=100)
    c3.trust_pin.set(c3.bls_pub, source="test")
    q_big = quote_of(c3, B, 150)
    res = c3.verify_quote(q_big)
    check("E6 the amount is above the per-ticket cap => policy=false (A learns early that signing would not redeem)",
          res["checks"]["policy"] is False and res["checks"]["sig"] is True)
    res = c2.verify_quote(q_ok, expect_addr=recipient_to_json(A),
                          expect_amount=100)
    check("E7 an expect_addr mismatch => reported per field (the others stay true)",
          res["checks"]["expect_addr"] is False and res["checks"]["sig"] is True)
    res = c2.verify_quote(q_ok, expect_addr=recipient_to_json(B),
                          expect_amount=100)
    check("E8 all expect_* correct => ok=true", res["ok"] is True)
    _q = dict(q_ok); _q["chain_id"] = "x9"
    res = c2.verify_quote(_q)
    check("E9 cross-chain replay (chain_id mismatch) => chain=false / sig=false",
          res["checks"]["chain"] is False and res["checks"]["sig"] is False)

    print("\nF config self-check: offline_trust_pub (the value A writes itself)")
    _d4 = os.path.join(root, "c4")
    c4a = make_chain(_d4)
    _real4 = bytes(c4a.bls_pub)
    c4 = make_chain(_d4, offline_trust_pub=_real4.hex())
    check("F1 the config value matches the node's real P_pub => it is pinned automatically",
          c4.trust_pin.pub() == _real4 and c4.trust_anchor_status()["enforced"])
    _wrong4 = IB.master_pub(IB.master_from_seed(b"someone-else"))
    try:
        make_chain(os.path.join(root, "c5"), offline_trust_pub=_wrong4.hex())
        check("F2 the config value does not match the real P_pub => refuses to start (the master key changed)", False)
    except (ChainError, TrustPinError) as e:
        check("F2 the config value does not match the real P_pub => refuses to start (the master key changed)",
              getattr(e, "code", "") == "TRUST_ANCHOR_MISMATCH",
              str(e)[:70])
    check("F3 trust_anchor_status exposes the fingerprint/source/enforcement so ops can cross-check",
          {"fingerprint", "source", "enforced", "pinned"} <= set(
              c2.trust_anchor_status()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
