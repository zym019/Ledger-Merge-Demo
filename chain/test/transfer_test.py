import json
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(HERE)
ROOT = os.path.dirname(CHAIN_DIR)
sys.path.insert(0, CHAIN_DIR)

import config as C
from chain import (ChainError, XChain, derive_user_priv,
                   derive_user_pub)
import identity_bls as IB
from model import (Transaction, TxIn, TxOut, declaration_payload,
                   declaration_payload_v2, quote_payload, ticket_nonce,
                   recipient_to_json)
from secp256k1 import sign as _sign

_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print(f"  ✓ {name}")
    else:
        _FAIL += 1
        print(f"  ✗ {name}" + (f"\n      {detail}" if detail else ""))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def build_config(tmp, port):
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({
        "id": "x1", "port": port, "host": "127.0.0.1", "bind_host": "127.0.0.1",
        "data_root": os.path.join(tmp, "data", "x1"),
    })
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["block_interval_sec"] = 1
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"offline_max_amount": 0,
                          "offline_min_balance": 0,
                          "offline_daily_limit": 0})
    cfg.pop("genesis_bal_commit", None)
    path = os.path.join(tmp, "config.test.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    return C.load(path), path


def seed(chain, pubs_amounts):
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


def utxos_of(chain, pub):
    return [u for u in chain.utxos.values() if bytes(u.addr) == bytes(pub)]


def phase_ledger(cfg):
    print("\n== A. chain layer: declarative authorization / crediting without a signature / signed spending ==")
    chain = XChain(cfg, cfg["chain_cfg"], log=lambda *_a: None)
    A, B, Cc, D = b"alice", b"bob", b"carol", b"dave"
    a_priv = cfg["accounts"]["alice"]["priv"]

    seed(chain, [(A, 2000), (B, 500), (Cc, 100), (Cc, 100), (Cc, 100), (D, 1000)])
    check("seed block persisted (h0)", len(chain.blocks) == 1)
    check("alice starts with 1 coin of 2000 / carol is consolidated into 1 coin of 300 by the end of the block",
          [u.amount for u in utxos_of(chain, A)] == [2000]
          and [u.amount for u in utxos_of(chain, Cc)] == [300],
          f"carol={[u.amount for u in utxos_of(chain, Cc)]}")

    _b0 = chain.blocks[-1]
    _merge = [t for t in _b0.txs
              if str(getattr(t, "remark", "")).startswith("consolidate:")]
    check("the seed block already contains 2 closed-loop txs (3 coins -> two 2->1 txs, all in the same block)",
          len(_merge) == 2, [t.remark for t in _b0.txs])
    _m = _merge[0]
    check("both inputs of the closed-loop txs are **bare inputs** (no declaration, no signature)",
          all(i.decl is None and i.permit == b"" for i in _m.inputs)
          and len(_m.outputs) == 1 and int(_m.outputs[0].amount) == 200,
          str([i.to_json() for i in _m.inputs])
          + f" out={[o.amount for o in _m.outputs]}")
    _r = chain.auto_consolidate()
    check("auto_consolidate has nothing to do (every account ends a block with exactly 1 coin)",
          not _r.get("scheduled"), _r)

    r = chain.transfer(a_priv, A, B, 300, "a2b-300")
    tx = chain.mempool[-1]
    check("transfer accepted (2in/2out: in[0]=A signed, in[1]=B credited; out[0]=B, out[1]=change)",
          r["shape"] == "2in/2out", r["shape"])
    check("slot 0 carries A's whole-tx signature (64B), slot 1 is B's bare input",
          tx.inputs[0].decl is None and len(tx.inputs[0].permit) == 64
          and tx.inputs[1].decl is None and tx.inputs[1].permit == b"",
          str([i.to_json() for i in tx.inputs]))
    check("permit_kind=full-tx, decls empty",
          r.get("permit_kind") == "full-tx" and r["decls"] == [],
          str((r.get("permit_kind"), r["decls"])))
    _a_pk = derive_user_pub(chain.user_master, "alice")
    _b_pk = derive_user_pub(chain.user_master, "bob")
    check("the whole-tx signature verifies on its own (it does not under someone else's public key)",
          tx.inputs[0].verify(_a_pk, tx) and not tx.inputs[0].verify(_b_pk, tx))
    _j = json.loads(json.dumps(tx.to_json()))
    _j["in"][0]["permit"] = "00" * 64
    check("changing the permit does not change the txid (authorization is not part of the tx id)",
          Transaction.from_json(_j).txid == tx.txid)
    check("outputs = B 800 + A change 1700",
          sorted((o.amount, recipient_to_json(o.addr)) for o in tx.outputs)
          == sorted([(800, recipient_to_json(B)), (1700, recipient_to_json(A))]))
    chain.pack_block()
    check("after the transfer alice=1700 (1 coin) / bob=800 (1 coin)",
          [u.amount for u in utxos_of(chain, A)] == [1700]
          and [u.amount for u in utxos_of(chain, B)] == [800])

    r2 = chain.transfer(a_priv, A, B, 1300, "a2b-1300")
    tx2 = chain.mempool[-1]
    check("2in/2out (B credited + A signed; change 400 still there)",
          r2["shape"] == "2in/2out", r2["shape"])
    check("outputs = B 2100 + A 400",
          sorted(o.amount for o in tx2.outputs) == [400, 2100],
          str([o.amount for o in tx2.outputs]))
    chain.pack_block()
    check("alice 400 / bob 2100 (1 coin each)",
          [u.amount for u in utxos_of(chain, A)] == [400]
          and [u.amount for u in utxos_of(chain, B)] == [2100])

    _u = utxos_of(chain, B)[0]
    _bad = Transaction(
        [TxIn(_u.txid, _u.index, chain.chain_id, B,
              decl={"ts": int(time.time() * 1000), "addr": A, "amount": 100,
                    "remark": "", "offline": False})],
        [TxOut(100, A, chain.chain_id), TxOut(2000, B, chain.chain_id)],
        "decl-online", None, chain_id=chain.chain_id,
        ts=int(time.time() * 1000))
    _bad.inputs[0].sign_declaration(cfg["accounts"]["bob"]["priv"], chain.chain_id)
    try:
        chain._submit(_bad)
        check("online declaration rejected by the consensus layer", False, "it was accepted anyway")
    except ChainError as e:
        check("online declaration rejected by the consensus layer (DECL_ONLINE_FORBIDDEN)",
              e.code == "DECL_ONLINE_FORBIDDEN", f"{e.code}: {e}")
    chain.mempool.clear()
    chain.mempool_since = None
    chain.xout_pending.clear()
    chain.xin_pending.clear()

    _u1 = utxos_of(chain, B)[0]
    _u2 = utxos_of(chain, Cc)[0]
    _bad2 = Transaction(
        [TxIn(_u1.txid, _u1.index, chain.chain_id, B),
         TxIn(_u2.txid, _u2.index, chain.chain_id, Cc)],
        [TxOut(int(_u1.amount) + int(_u2.amount), B, chain.chain_id)],
        "bare-mixed", None, chain_id=chain.chain_id,
        ts=int(time.time() * 1000))
    try:
        chain._submit(_bad2)
        check("bare inputs from different owners rejected", False, "it was accepted anyway")
    except ChainError as e:
        check("bare inputs from different owners rejected (value can only return to each owner)", True, f"{e.code}: {e}")
    chain.mempool.clear()
    chain.mempool_since = None

    for _ in range(5):
        if len(utxos_of(chain, Cc)) <= 1:
            break
        chain.auto_consolidate()
        chain.pack_block()
    check("carol multiple coins converge into 1 coin of 300",
          [u.amount for u in utxos_of(chain, Cc)] == [300],
          str([u.amount for u in utxos_of(chain, Cc)]))
    snap = chain.accounts()
    check("accounts():single_utxo_all=True", snap["single_utxo_all"] is True,
          str([(r["account"][:8], r["utxo_count"]) for r in snap["accounts"]]))
    check("per-account history keeps <=10 entries in descending height",
          all(len(r["history"]) <= 10 for r in snap["accounts"])
          and all([h["height"] for h in r["history"]]
                  == sorted([h["height"] for h in r["history"]], reverse=True)
                  for r in snap["accounts"]))
    bob_row = [r for r in snap["accounts"] if r["account"] == recipient_to_json(B)][0]
    check("bob history contains transfer_in and a consolidation",
          any(h["kind"] == "transfer_in" for h in bob_row["history"]),
          str([h["kind"] for h in bob_row["history"]]))
    chain.transfer(a_priv, A, B, 400, "drain-alice")
    chain.pack_block()
    check("wrap-up: alice is drained (used by the HTTP section)", utxos_of(chain, A) == [],
          str([u.amount for u in utxos_of(chain, A)]))
    check("dave's UTXO is ready (used by the HTTP section)",
          [u.amount for u in utxos_of(chain, D)] == [1000])

    import copy
    _c2 = copy.deepcopy(cfg)
    _root = os.path.join(cfg["chain_cfg"]["data_root"], "offline_ticket")
    os.makedirs(_root, exist_ok=True)
    _c2["chain_cfg"]["data_root"] = _root
    c2 = XChain(_c2, _c2["chain_cfg"], log=lambda *_a: None)
    seed(c2, [(A, 1000)])
    _a0 = utxos_of(c2, A)[0]
    _ticket = c2._decl_item(_a0, B, 200, a_priv, offline=True,
                            remark="offline-ticket")
    check("the offline ticket carries a nonce (= bts6||rand10, 16B, issued by B)",
          isinstance(_ticket.get("nonce"), str) and len(_ticket["nonce"]) == 32
          and 0 < int(_ticket.get("seq") or 0) < (1 << 80),
          f"nonce={str(_ticket.get('nonce'))[:16]}… seq={_ticket.get('seq')}")

    _amt0 = int(_a0.amount)
    c2.transfer(a_priv, A, B, 1, remark="roll")
    c2.pack_block()
    _a1 = utxos_of(c2, A)
    check("A's UTXO was rolled over (the txid differs from when the ticket was signed; the balance drops by exactly 1)",
          _a1 and all(u.txid.hex() != _a0.txid.hex() for u in _a1)
          and sum(int(u.amount) for u in _a1) == _amt0 - 1,
          f"{_a0.txid.hex()[:10]} -> {[u.txid.hex()[:10] for u in _a1]}")

    _reuse = dict(_ticket, ref=_a1[0].txid.hex(), input_index=_a1[0].index)
    _r2 = c2.submit_declarations([_reuse], "offline-ticket")
    _t2 = _r2.get("tx") or {}
    check("the offline ticket has the same shape: in[0]=A declaration, in[1]=B bare input; out[0]=B, out[1]=change",
          _r2.get("shape") == "2in/2out"
          and [x.get("permit") is None for x in _t2.get("in") or []] == [False, True]
          and [_t2["out"][0]["amount"], _t2["out"][1]["amount"]] == [201, 799]
          and str(_t2["out"][0]["addr"]) == "bob",
          str(_t2))
    check("the offline ticket still redeems after A's txid changed (not bound to the txid)",
          _r2.get("ok") is True and _r2["decls"][0]["offline"] is True,
          f"{_r2.get('shape')} {_r2.get('decls')}")
    c2.pack_block()

    _a2 = utxos_of(c2, A)
    _replay = dict(_ticket, ref=_a2[0].txid.hex(), input_index=_a2[0].index)
    try:
        c2.submit_declarations([_replay])
        check("replaying the offline ticket => DECL_REPLAY (the ticket number is unique)", False, "it was accepted anyway")
    except ChainError as e:
        check("replaying the offline ticket => DECL_REPLAY (the ticket number is unique)", e.code == "DECL_REPLAY",
              f"{e.code}: {e}")

    _no_seq = c2._decl_item(utxos_of(c2, A)[0], B, 50, a_priv, offline=True)
    _no_seq["nonce"] = None
    try:
        c2.submit_declarations([_no_seq])
        check("offline ticket without a nonce => DECL_SEQ", False, "it was accepted anyway")
    except ChainError as e:
        check("offline ticket without a nonce => DECL_SEQ", e.code == "DECL_SEQ",
              f"{e.code}: {e}")

    _on = c2._decl_item(utxos_of(c2, A)[0], B, 50, a_priv)
    _on2 = dict(_on, offline=True, nonce=ticket_nonce(1).hex())
    try:
        c2.submit_declarations([_on2])
        check("an online ticket switched to offline/nonce => DECL_IDENTITY (missing from_id)", False, "it was accepted anyway")
    except ChainError as e:
        check("an online ticket switched to offline/nonce => DECL_IDENTITY (missing from_id)",
              e.code in ("DECL_IDENTITY", "BAD_PERMIT", "DECL_SEQ"),
              f"{e.code}: {e}")

    _t_b2 = c2._decl_item(utxos_of(c2, A)[0], B, 30, a_priv, offline=True, seq=2)
    c2.submit_declarations([_t_b2])
    c2.pack_block()
    _t_c1 = c2._decl_item(utxos_of(c2, A)[0], Cc, 30, a_priv, offline=True, seq=1)
    _rc = c2.submit_declarations([_t_c1])
    check("C's seq=1 does not clash with B's used seq=1 (the ticket number includes to)",
          _rc.get("ok") is True, str(_rc.get("decls")))


def _http(port, method, path, body=None, timeout=8):
    url = f"http://127.0.0.1:{port}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode())
        except Exception:
            return e.code, {}


def _wait_up(port, timeout=40):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            st, _ = _http(port, "GET", "/healthz", timeout=2)
            if st == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def _wait_account(port, acct, pred, timeout=25):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        st, js = _http(port, "GET", f"/accounts?account={acct}")
        if st == 200:
            last = (js.get("accounts") or [None])[0]
            if last and pred(last):
                return last
        time.sleep(0.4)
    return last


def phase_http(cfg, cfg_path, port):
    print("\n== B. HTTP: /transfer (auto-signing + client-signed declarations) ==")
    env = dict(os.environ)
    env.update({"DEMO_CONFIG": cfg_path, "DEMO_PROOF_MODE": "zk",
                "PYTHONUNBUFFERED": "1", "POC_ALLOW_SIM": "1"})
    log = open(os.path.join(os.path.dirname(cfg_path), "x_node.log"), "w",
               encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "x_node.py"], cwd=CHAIN_DIR,
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        up = _wait_up(port)
        check("x_node starts and replays the data directory (/healthz 200)", up)
        if not up:
            log.flush()
            with open(log.name, encoding="utf-8", errors="replace") as f:
                print(f.read()[-2000:])
            return
        st, js = _http(port, "GET", "/identity")
        check("GET /identity exposes the verification parameters (bls_pub 96B / two algorithms)",
              st == 200 and js.get("bls_pub")
              and len(js["bls_pub"]) == 192
              and (js.get("sig_modes") or {}).get("offline", {}).get("sig_len") == 48,
              f"{st} {str(js)[:120]}")

        st, js = _http(port, "GET", "/accounts")
        check("GET /accounts is consistent after replay (one UTXO per chain account)",
              st == 200 and js.get("single_utxo_all") is True
              and js.get("count", 0) >= 3, f"{st} {js}")

        dave = "dave"
        alice = "alice"
        st, js = _http(port, "GET", "/accounts?account=" + dave)
        _ref = ((js.get("accounts") or [{}])[0].get("utxo") or {}).get("txid")
        check("fetched dave's single UTXO (to reference in the declaration)", bool(_ref), str(js))

        st, js = _http(port, "POST", "/transfer",
                       {"from": "dave", "to": alice, "amount": 400, "ref": _ref,
                        "remark": "http-d2a-400"})
        check("POST /transfer (dave->alice 400, txid given explicitly)",
              st == 200 and js.get("ok") is True and js.get("shape") == "1in/2out",
              f"{st} {js}")
        check("online no longer returns a declaration: permit_kind=full-tx, no decls",
              js.get("permit_kind") == "full-tx" and not js.get("decls"),
              str(js.get("permit_kind")))
        check("the input is a whole-tx signature (128 hex), not a declaration",
              isinstance((js.get("tx") or {}).get("in", [{}])[0].get("permit"), str)
              and len(js["tx"]["in"][0]["permit"]) == 128,
              str((js.get("tx") or {}).get("in")))
        row = _wait_account(port, alice, lambda r: r.get("balance") == 400)
        check("alice received 400 and holds exactly 1 UTXO",
              row and row.get("utxo_count") == 1 and row.get("balance") == 400, str(row))

        st, js = _http(port, "POST", "/transfer",
                       {"from": "alice", "to": "bob",
                        "amount": 400})
        check("alice sends everything (2in/1out: B credited + A signed, no change)",
              st == 200 and js.get("shape") == "2in/1out", f"{st} {js}")
        check("with zero change out[1] is not created at all (no 0-value UTXO exists)",
              len(js.get("tx", {}).get("out") or []) == 1
              and all(o.get("amount", 0) > 0 for o in js["tx"]["out"]),
              str(js.get("tx", {}).get("out")))
        check("in[0]=A's whole-tx signature, in[1]=B's bare input (permit null)",
              [i.get("permit") is None for i in (js.get("tx", {}).get("in") or [])]
              == [False, True] and js.get("decls") == [],
              str(js.get("tx", {}).get("in")))
        row = _wait_account(port, alice, lambda r: r.get("balance") == 0)
        check("alice still appears in the account view after being drained (0 UTXOs)",
              row and row.get("utxo_count") == 0, str(row))

        st, js = _http(port, "GET", "/accounts?account=" + dave)
        _u = ((js.get("accounts") or [{}])[0].get("utxo") or {})
        _amt = 100
        _dts = int(time.time() * 1000)
        _dexp = 1000000
        _seq = 1
        _bts = int(time.time() * 1000)
        _anc = ticket_nonce(_seq, _bts)
        _fid = f"{dave}-{IB.default_key_expiry(3650)}"
        _bid = f"alice-{IB.default_key_expiry(3650)}"
        _bpl = quote_payload("x1", b"alice", _amt, _anc, _bts,
                             "offline-ticket")
        _bsig = IB.sign(int(cfg["bls_master"]), _bid, _bpl).hex()
        _pl = declaration_payload_v2("x1", hashlib.sha256(_bpl).digest())
        _sig = IB.sign(int(cfg["bls_master"]), _fid, _pl).hex()
        st, js = _http(port, "POST", "/transfer", {"decls": [{
            "ref": _u["txid"], "input_index": _u["index"], "src": "x1",
            "ts": _dts, "addr": alice, "amount": _amt,
            "remark": "offline-ticket", "offline": True, "nonce": _anc.hex(),
            "from_id": _fid, "b_id": _bid, "b_ts": _bts, "b_sig": _bsig,
            "signature": _sig}]})
        check("A signs offline, B submits on its behalf (1in/2out)",
              st == 200 and js.get("ok") is True and js.get("shape") == "1in/2out",
              f"{st} {js}")
        check("client-side BLS offline ticket: offline flag + 48B signature + from_id",
              (js.get("decls") or [{}])[0].get("offline") is True
              and len((js.get("decls") or [{}])[0].get("signature") or "") == 96
              and (js.get("decls") or [{}])[0].get("signature_kind") == "bls12-381"
              and (js.get("decls") or [{}])[0].get("from_id") == _fid,
              str(js.get("decls")))
        row = _wait_account(port, alice, lambda r: r.get("balance") == _amt)
        check("alice received the 100 declared by the client", row and row.get("balance") == _amt, str(row))

        st, js = _http(port, "POST", "/transfer", {"decls": [{
            "ref": _u["txid"], "input_index": _u["index"], "src": "x1",
            "ts": _dts, "addr": alice, "amount": _amt + 1,
            "remark": "offline-ticket", "offline": True, "nonce": _anc.hex(),
            "from_id": _fid, "b_id": _bid, "b_ts": _bts, "b_sig": _bsig,
            "signature": _sig}]})
        check("changed declaration amount => DECL_QUOTE (sigma_B pins the amount; even a spent UTXO hits this first)",
              st >= 400 and js.get("code") in ("DECL_QUOTE", "UTXO_NOT_FOUND"),
              f"{st} {js}")

        st, js = _http(port, "POST", "/transfer",
                       {"from": "nobody", "to": alice, "amount": 1})
        check("a transfer from an unknown account is rejected (NO_UTXO/UNKNOWN_SIGNER)",
              st >= 400 and js.get("ok") is False, f"{st} {js}")
        st, js = _http(port, "POST", "/consolidate", {})
        check("POST /consolidate works", st == 200 and js.get("ok") is True, f"{st} {js}")
        st, js = _http(port, "GET", "/accounts?history=1")
        check("the history parameter takes effect (<=1 entry per account)",
              st == 200 and all(len(r.get("history") or []) <= 1
                                for r in js.get("accounts") or []))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
        log.close()


def main():
    keep = "--keep" in sys.argv
    tmp = tempfile.mkdtemp(prefix="xfer_test_")
    port = _free_port()
    try:
        cfg, cfg_path = build_config(tmp, port)
        print(f"[test] temp directory {tmp}  port {port}")
        phase_ledger(cfg)
        phase_http(cfg, cfg_path, port)
    finally:
        if keep:
            print(f"[test] keeping the temp directory: {tmp}")
        else:
            shutil.rmtree(tmp, ignore_errors=True)
    print(f"\n== result: {_PASS} passed / {_FAIL} failed ==")
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
