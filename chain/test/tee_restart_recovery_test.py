import argparse
import glob
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name
          + (("   " + str(extra)[:180]) if extra else ""))


def get(url, timeout=10):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def post(url, body, timeout=180):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {"ok": False, "error": f"HTTP {e.code}"}


def wait_http(url, timeout=90):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if get(url, timeout=3).get("ok"):
                return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def wait_exists(url, timeout=60):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            if get(url, timeout=3).get("exists"):
                return True
        except Exception:
            pass
        time.sleep(0.4)
    return False


def run_sh(demo, *args, timeout=300):
    r = subprocess.run(["bash", "run.sh"] + list(args), cwd=demo,
                       capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr)[-1200:]


def do_mint(x1, y, pub, amount, remark):
    a = post(x1 + "/authorize", {"op": "mint", "chain_id": "x1",
                                 "to": pub, "amount": amount})
    if not a.get("ok"):
        return None, f"authorize failed: {a}"
    leaf = a.get("leaf") or (a.get("auth") or {}).get("leaf") or ""
    if leaf and not wait_exists(f"{x1}/auth?hash={leaf}"):
        return None, "the authorization is not on chain"
    r = post(x1 + "/submit", {"signer": "alice", "remark": remark, "ins": [],
                              "auth": a,
                              "outs": [{"amount": amount, "to": pub, "dst": "x1"}]})
    if not r.get("ok"):
        return None, f"submit failed: {r}"
    m = post(x1 + "/mine", {})
    if not m.get("mined"):
        return None, f"mine failed: {m}"
    if not wait_exists(f"{y}/header_by_hash?hash={m.get('hash', '')}", timeout=120):
        hz = get(x1 + "/healthz")
        return None, (f"y has not recorded h{m.get('height')};healthz="
                      f"stuck={hz.get('stuck')} tee_lag={hz.get('tee_lag')}")
    return m, "ok"


def _cursor_at_tip(x1, cur, min_h):
    if not cur or len(set(cur.values())) != 1:
        return False
    h = next(iter(cur.values()))
    blks = {str(b.get("hash", "")).lower(): int(b.get("height", -1))
            for b in (get(x1 + "/blocks?from=0&limit=999").get("blocks") or [])}
    return h in blks and blks[h] >= int(min_h)


def member_cursors(chain="x1"):
    out = {}
    for i in range(1, 5):
        try:
            out[f"t{i}"] = str(
                get(f"http://127.0.0.1:{9400 + i}/verified?chain={chain}")
                .get("verified_hash") or "")
        except Exception:
            out[f"t{i}"] = ""
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--demo", default=os.environ.get("DEMO_ROOT") or "..")
    args = ap.parse_args()
    demo = os.path.abspath(args.demo)
    ports = {c: json.load(open(os.path.join(demo, f"config.{c}.json")))
             ["node"]["port"] for c in ("y", "x1", "x2", "x3")}
    y = f"http://127.0.0.1:{ports['y']}"
    x1 = f"http://127.0.0.1:{ports['x1']}"

    rc, out = run_sh(demo, "reset")
    check("reset succeeded", rc == 0, out[-200:])
    rc, out = run_sh(demo, "start", "tee")
    check("the tee profile starts", rc == 0 and wait_http(x1 + "/healthz"), out[-300:])
    if FAIL:
        run_sh(demo, "stop")
        return 1

    st = get(x1 + "/state")
    check("starts from an empty chain", int(st.get("height", -1)) == 0, f"height={st.get('height')}")
    pub = st["accounts"]["alice"]["pub"]
    for cid, u in (("x1", x1), ("x2", f"http://127.0.0.1:{ports['x2']}"),
                   ("x3", f"http://127.0.0.1:{ports['x3']}")):
        post(u + "/register", {})

    m1, why = do_mint(x1, y, pub, 1000, "before-restart")
    check("before the restart the mint block is recorded by y (TEE 3-of-4 works)", m1 is not None, why)

    wals = glob.glob(os.path.join(demo, "tee", "data", "state_*.wal"))
    check("enclave WALs are on disk (>=4 members)", len(wals) >= 4, f"{len(wals)} files")
    pre = member_cursors()
    check("before the restart every member cursor equals the signed block",
          _cursor_at_tip(x1, pre, int((m1 or {}).get("height", 0))), pre)

    rc, out = run_sh(demo, "stop")
    check("stop succeeded (WALs preserved)", rc == 0, out[-200:])
    rc, out = run_sh(demo, "start", "tee")
    check("restarting the tee profile", rc == 0 and wait_http(x1 + "/healthz"), out[-300:])

    m2, why = do_mint(x1, y, pub, 1000, "after-restart")
    check("after the restart the mint block is recorded by y (WAL restored the member cursors)", m2 is not None, why)
    post_cur = member_cursors()
    check("after the restart every member cursor advanced to the new block",
          m2 is not None
          and _cursor_at_tip(x1, post_cur, int(m2.get("height", 0))), post_cur)

    print("\nresult: %d passed / %d failed" % (len(PASS), len(FAIL)))
    run_sh(demo, "stop")
    if not FAIL:
        run_sh(demo, "reset")
        print("stopped + reset; the environment is clean again")
    else:
        print("stopped; the data is left in place for diagnosis (run bash run.sh reset if needed)")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
