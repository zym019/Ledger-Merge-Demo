import json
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
PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name + (("   " + extra) if extra else ""))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _http(port, method, path, body=None, timeout=8):
    url = f"http://127.0.0.1:{port}{path}"
    data = None
    headers = {}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw.decode("utf-8", "replace")}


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


def main():
    tmp = tempfile.mkdtemp(prefix="offline_http_")
    port = _free_port()
    with open(os.path.join(ROOT, "config.x1.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    cfg["node"].update({"id": "x1", "port": port, "host": "127.0.0.1",
                        "bind_host": "127.0.0.1",
                        "data_root": os.path.join(tmp, "data", "x1")})
    cfg["storage"]["root"] = os.path.join(tmp, "data")
    cfg["params"]["proof_mode"] = "zk"
    cfg["params"].update({"block_interval_sec": 0, "offline_max_amount": 0,
                          "offline_min_balance": 0, "offline_daily_limit": 0})
    cfg.pop("genesis_bal_commit", None)
    cfg_path = os.path.join(tmp, "config.test.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)

    env = dict(os.environ)
    env.update({"DEMO_CONFIG": cfg_path, "DEMO_PROOF_MODE": "zk",
                "PYTHONUNBUFFERED": "1", "POC_ALLOW_SIM": "1"})
    log = open(os.path.join(tmp, "x_node.log"), "w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "x_node.py"], cwd=CHAIN_DIR,
                            env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        up = _wait_up(port)
        check("x_node starts (/healthz 200)", up)
        if not up:
            log.flush()
            print(open(log.name, encoding="utf-8", errors="replace").read()[-2000:])
            return 1

        st, js = _http(port, "GET", "/identity")
        ta = js.get("trust_anchor") or {}
        check("GET /identity carries trust_anchor (not pinned => enforced=false)",
              st == 200 and ta.get("pinned") is False
              and ta.get("enforced") is False, str(ta)[:120])
        check("GET /identity carries offline_accounts (an empty table still returns the structure)",
              isinstance(js.get("offline_accounts"), dict)
              and js["offline_accounts"].get("count") == 0)

        st, js = _http(port, "GET", "/offline/accounts")
        check("GET /offline/accounts => 200 with an empty table", st == 200 and js.get("count") == 0,
              f"{st} {str(js)[:100]}")

        st, q = _http(port, "POST", "/quote",
                      {"to": "bob", "amount": 50})
        check("POST /quote => 200 (B issues a number + sigma_B)", st == 200 and q.get("b_sig"),
              f"{st} {str(q)[:100]}")

        st, js = _http(port, "POST", "/quote/verify", {"quote": q})
        check("not pinned => POST /quote/verify 409 TRUST_ANCHOR_MISSING",
              st == 409 and (js.get("code") or "").startswith("TRUST_ANCHOR"),
              f"{st} {js.get('code')}")

        st, ident = _http(port, "GET", "/identity")
        _data = os.path.join(tmp, "data", "x1")
        r = subprocess.run([sys.executable, os.path.join(CHAIN_DIR, "trust_pin.py"),
                            "--data", _data, "set", ident["bls_pub"]],
                           capture_output=True, text=True)
        check("trust_pin.py pins P_pub locally", r.returncode == 0, r.stdout.strip()[:80])

        st, js = _http(port, "POST", "/quote/verify", {"quote": q})
        check("after pinning, the same quote => 200 ok=true, pub_source=pin",
              st == 200 and js.get("ok") is True and js.get("pub_source") == "pin",
              f"{st} {js.get('mismatches')}")

        st, js = _http(port, "POST", "/quote/verify",
                       {"quote": q, "bls_pub": "aa" * 96})
        check("a fake bls_pub in the request => 403 TRUST_ANCHOR_MISMATCH",
              st == 403 and js.get("code") == "TRUST_ANCHOR_MISMATCH",
              f"{st} {js.get('code')}")

        st, js = _http(port, "POST", "/offline/issue",
                       {"handle": "alice~20270210~90", "main": "alice",
                        "expiry_height": 5000})
        check("POST /offline/issue ⇒ key_id / identity_priv / config_entry",
              st == 200 and str(js.get("key_id", "")) == "alice~20270210~90"
              and len(str(js.get("identity_priv") or "")) == 64
              and js["config_entry"]["alice~20270210~90"]["main"] == "alice",
              f"{st} {str(js)[:120]}")
        st, js = _http(port, "POST", "/offline/issue",
                       {"handle": "alice~20270210~90", "main": "alice",
                        "expiry_height": 5000})
        check("issuing a key twice for the same handle => 409 OFFLINE_ACCT_EXISTS",
              st == 409 and js.get("code") == "OFFLINE_ACCT_EXISTS",
              f"{st} {js.get('code')}")
        st, js = _http(port, "POST", "/offline/reclaim", {"max_txs": 4})
        check("POST /offline/reclaim => 200 (an empty sweep is not an error)", st == 200,
              f"{st} {str(js)[:100]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:
            proc.kill()
        log.close()
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures:", FAIL)
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
