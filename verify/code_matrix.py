#!/usr/bin/env python3
import json
import os
import sys
import urllib.error
import urllib.request

GO = os.environ.get("GO_URL", "http://127.0.0.1:8401")
PY = os.environ.get("PY_URL", "http://127.0.0.1:8402")

_PH = {"{{FUNDED}}": "funded", "{{FUNDED_USER}}": "funded_user"}

PUB65 = "04" + "11" * 64
OFF = "alice~20270204~90"
REF = "11" * 32

CASES = [
    ("transfer empty body",            "/transfer", {}, "BAD_REQUEST"),
    ("transfer missing amount",       "/transfer", {"from": "alice", "addr": "bob"}, "BAD_REQUEST"),
    ("transfer missing to",           "/transfer", {"from": "alice", "amount": 1}, "BAD_REQUEST"),
    ("transfer missing from",         "/transfer", {"addr": "bob", "amount": 1}, "BAD_REQUEST"),
    ("transfer amount=0",        "/transfer", {"from": "alice", "addr": "bob", "amount": 0}, "BAD_AMOUNT"),
    ("transfer amount<0",        "/transfer", {"from": "alice", "addr": "bob", "amount": -5}, "BAD_AMOUNT"),
    ("transfer public-key from",       "/transfer", {"from": PUB65, "addr": "bob", "amount": 1},
     "DECL_ONLINE_FORBIDDEN"),
    ("transfer offline from without a ticket",   "/transfer", {"from": OFF, "addr": "bob", "amount": 1},
     "DECL_REQUIRED"),
    ("transfer decls with an online ticket",    "/transfer",
     {"decls": [{"offline": False, "from": "alice", "addr": "bob", "amount": 1}]},
     "DECL_ONLINE_FORBIDDEN"),
    ("cco empty body",                 "/cco", {}, None),
    ("cco missing dst",               "/cco", {"account": "alice"}, None),
    ("cco missing account",           "/cco", {"dst": "{{DST}}", "amount": 1}, None),
    ("cco amount=0",             "/cco", {"account": "{{FUNDED}}", "dst": "{{DST}}", "amount": 0},
     "INSUFFICIENT"),
    ("cco unknown account",             "/cco", {"account": "no_such_acct", "dst": "{{DST}}", "amount": 1},
     "NO_UTXO"),
    ("cco dst=this chain",             "/cco", {"account": "alice", "dst": "{{SELF}}", "amount": 1}, "BAD_JSON"),
    ("cco dst=this chain amount=0",    "/cco", {"account": "alice", "dst": "{{SELF}}", "amount": 0}, "BAD_JSON"),
    ("authorize empty body",           "/authorize", {}, None),
    ("authorize zero amount",           "/authorize", {"op": "mint", "amount": 0}, None),
    ("authorize unknown op",        "/authorize", {"op": "bogus", "amount": 1}, None),
    ("offline/issue empty body",       "/offline/issue", {}, "BAD_REQUEST"),
    ("offline/renew empty body",       "/offline/renew", {}, "RENEW_BAD_HANDLE"),
    ("offline/reclaim empty body",     "/offline/reclaim", {}, None),
    ("consolidate empty body",         "/consolidate", {}, None),
    ("consolidate unknown address",      "/consolidate", {"addr": "no_such_acct"}, None),
    ("submit empty body",              "/submit", {}, None),
    ("submit empty tx",             "/submit", {"tx": {}}, None),
    ("submit bad reference",            "/submit",
     {"chain_id": "x1", "in": [{"ref": REF, "index": 0, "src": "x1", "permit": None}],
      "out": [{"amount": 10, "addr": "bob", "dst": "x1"}], "remark": "t", "ts": 1}, None),
    ("quote empty body",               "/quote", {}, None),
    ("quote/verify empty body",        "/quote/verify", {}, None),
    ("mint zero amount (no such route)",      "/mint", {"to": "alice", "amount": 0}, "NOT_FOUND"),
    ("transfer amount as a string",    "/transfer", {"from": "alice", "addr": "bob", "amount": "abc"}, "BAD_AMOUNT"),
    ("transfer amount as a decimal",      "/transfer", {"from": "{{FUNDED_USER}}", "addr": "zz_rcpt", "amount": 1.5},
     "BAD_AMOUNT"),
    ("transfer over balance",           "/transfer", {"from": "{{FUNDED_USER}}", "addr": "zz_rcpt", "amount": 10 ** 12},
     "INSUFFICIENT"),
    ("transfer huge (>2^63)",      "/transfer", {"from": "{{FUNDED_USER}}", "addr": "zz_rcpt", "amount": 2 ** 63 + 1},
     "INSUFFICIENT"),
    ("import empty body",              "/import", {}, None),
    ("sync empty body",                "/sync", {}, None),
    ("register empty body",            "/register", {}, None),
    ("submit missing chain_id",       "/submit",
     {"in": [], "out": [], "remark": "t", "ts": 1}, None),
    ("unknown route",                 "/no_such_route", {}, "NOT_FOUND"),
]



def call(base, path, body, timeout=30):
    data = json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data,
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read() or b"{}"
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"_raw": raw.decode("utf-8", "replace")[:160]}
    except Exception as e:
        return 0, {"error": f"{type(e).__name__}: {e}"}


def _get_json(base, path, timeout=5):
    try:
        with urllib.request.urlopen(base + path, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except Exception:
        return {}


def chain_id_of(base):
    cid = str(_get_json(base, "/healthz").get("chain_id") or "")
    if cid:
        return cid
    return {"8401": "x1", "8402": "x2", "8403": "x3"}.get(base.rsplit(":", 1)[-1], "")


def foreign_of(cid):
    for c in ("x1", "x2", "x3"):
        if c != cid:
            return c
    return "x1"


def resolve(body, ctx):
    if isinstance(body, dict):
        return {k: resolve(v, ctx) for k, v in body.items()}
    if isinstance(body, list):
        return [resolve(v, ctx) for v in body]
    if body == "{{SELF}}":
        return ctx["self"]
    if body == "{{DST}}":
        return foreign_of(ctx["self"])
    if body == "{{FUNDED}}":
        return ctx["funded"]
    if body == "{{FUNDED_USER}}":
        return ctx["funded_user"]
    return body


def _local_utxo_counts(base, cid):
    counts = {}
    for u in (_get_json(base, "/utxos").get("utxos") or []):
        if str(u.get("chain_id") or cid) != cid:
            continue
        a = str(u.get("addr") or "")
        if a:
            counts[a] = counts.get(a, 0) + 1
    return counts


def _is_pub_hex(a):
    h = a[2:] if a.lower().startswith("0x") else a
    if len(h) != 130:
        return False
    try:
        bytes.fromhex(h)
        return True
    except ValueError:
        return False


def pick_funded(base, cid, user_only=False):
    cands = [a for a, n in _local_utxo_counts(base, cid).items() if n == 1]
    if user_only:
        cands = [a for a in cands if not _is_pub_hex(a)]
    return sorted(cands)[0] if cands else ""


def _uses(body, ph):
    if isinstance(body, dict):
        return any(_uses(v, ph) for v in body.values())
    if isinstance(body, list):
        return any(_uses(v, ph) for v in body)
    return body == ph


def main():
    verbose = "-v" in sys.argv
    out_path = None
    if "--json" in sys.argv:
        out_path = sys.argv[sys.argv.index("--json") + 1]

    rows, bad, skipped = [], 0, 0
    print("=" * 104)
    print(f"{'case':<26}{'expect':<24}{'go':<26}{'py':<26}{'verdict'}")
    print("=" * 104)
    go_id, py_id = chain_id_of(GO), chain_id_of(PY)
    print(f"GO={GO} chain_id={go_id}   PY={PY} chain_id={py_id}")
    ctx_g = {"self": go_id, "funded": pick_funded(GO, go_id),
             "funded_user": pick_funded(GO, go_id, user_only=True)}
    ctx_p = {"self": py_id, "funded": pick_funded(PY, py_id),
             "funded_user": pick_funded(PY, py_id, user_only=True)}
    for _k in ("funded", "funded_user"):
        print(f"auto account {_k}: go={ctx_g[_k] or '(none)'}  py={ctx_p[_k] or '(none)'}")

    for name, path, body, expect in CASES:
        missing = [ph for ph, k in _PH.items()
                   if _uses(body, ph) and (not ctx_g[k] or not ctx_p[k])]
        if missing:
            skipped += 1
            print(f"{name:<26}{expect:<24}{'SKIP':<26}{'SKIP':<26}"
                  f"SKIP (missing {'/'.join(missing)})")
            rows.append({"case": name, "path": path, "expect": expect,
                         "go": None, "py": None, "verdict": "SKIP"})
            continue
        gs, g = call(GO, path, resolve(body, ctx_g))
        ps, p = call(PY, path, resolve(body, ctx_p))
        gc, pc = g.get("code"), p.get("code")
        problems = []
        if expect is not None and gc != expect:
            problems.append("EXPECT")
        if gc != pc:
            problems.append("CODE")
        if gs != ps:
            problems.append("STATUS")
        verdict = "OK" if not problems else "✗ " + "+".join(problems)
        if problems:
            bad += 1
        go_s = f"{gs}/{gc}"
        py_s = f"{ps}/{pc}"
        exp_s = "-" if expect is None else expect
        print(f"{name:<26}{exp_s:<24}{go_s:<26}{py_s:<26}{verdict}")
        if verbose or problems:
            gm = str(g.get("msg") or g.get("error") or "")[:70]
            pm = str(p.get("msg") or p.get("error") or "")[:70]
            if gm or pm:
                print(f"{'':26}go.msg={gm}")
                print(f"{'':26}py.msg={pm}")
        rows.append({"case": name, "path": path, "expect": expect,
                     "go": {"status": gs, "code": gc, "msg": g.get("msg")},
                     "py": {"status": ps, "code": pc, "msg": p.get("msg")},
                     "verdict": verdict})

    print("=" * 104)
    print(f"{len(CASES)} cases, {bad} differences" + (f", {skipped} skipped" if skipped else ""))
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, ensure_ascii=False, indent=1)
        print("details written to", out_path)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
