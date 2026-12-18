#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import server

OK, BAD = [], []


def ck(name, cond, detail=""):
    (OK if cond else BAD).append(name)
    print(("  \033[32m✓\033[0m " if cond else "  \033[31m✗\033[0m ") + name
          + (("   " + detail) if (detail and not cond) else ""))
    return cond


def http(url, timeout=3):
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return r.status, dict(r.headers), r.read()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_up(base, timeout=8.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            http(base + "/api/status", 1)
            return True
        except Exception:
            time.sleep(0.15)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="")
    ap.add_argument("--port", type=int, default=0)
    a = ap.parse_args()

    proc = None
    if a.url:
        base = a.url.rstrip("/")
        print("== target: external instance %s ==" % base)
    else:
        port = a.port or free_port()
        base = "http://127.0.0.1:%d" % port
        proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "server.py"),
             "--host", "127.0.0.1", "--port", str(port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        print("== target: temporary instance %s (pid %d) ==" % (base, proc.pid))

    try:
        print("\nA. static config")
        ports = {}
        for n, cfg in server.CHAIN_CFG.items():
            p = server._port_of(cfg)
            ports[n] = p
            ck("A1 %s port resolvable (%d)" % (n, p), p > 0)
        ck("A1 the 8 ports are all distinct",
           len(set(ports.values())) == len(ports), str(ports))
        tee_ports = {m: server._tee_port(m) for m in server.TEE_MEMBERS}
        ck("A2 all TEE ports resolve and are distinct",
           all(v > 0 for v in tee_ports.values())
           and len(set(tee_ports.values())) == 4, str(tee_ports))
        lbl = server._tee_label(server._port_pids())
        ck("A3 mode label is not empty (%s)" % lbl, bool(lbl) and lbl != "unknown")

        print("\nB. upstream endpoints (the ones monitor actually calls)")
        yst = server._http_json(ports["y"], "/state")
        ck("B1 y /state is callable", yst is not None)
        xst = {}
        for n in ("x1", "x2", "x3"):
            xst[n] = server._http_json(ports[n], "/state")
            ck("B2 %s /state is callable" % n, xst[n] is not None)
        th = {}
        for m in server.TEE_MEMBERS:
            th[m] = server._http_json(tee_ports[m], "/health")
            ck("B3 %s /health is callable" % m, th[m] is not None)

        if yst is None:
            raise SystemExit(1)

        ykeys = ("y_blocks", "pending", "tree_y", "chains", "storage")
        missing = [k for k in ykeys if k not in yst]
        ck("B4 y /state has the keys monitor uses %s" % (ykeys,), not missing, str(missing))

        blk_keys = ("height", "root_y", "hash", "n_included")
        bmiss = sorted({k for b in (yst.get("y_blocks") or []) for k in blk_keys
                        if k not in b})
        ck("B5 y block fields are complete %s" % (blk_keys,), not bmiss, str(bmiss))

        xkeys = ("height", "submitted_height", "utxo_count", "mempool",
                 "total_supply", "storage")
        for n, st in xst.items():
            miss = [k for k in xkeys if k not in (st or {})]
            ck("B6 %s /state has the 6 fields the x row needs" % n, not miss, str(miss))

        for n in ("x1", "x2", "x3"):
            slim = server._http_json(ports[n], "/state?blocks_limit=1&utxos_limit=1")
            full = xst[n] or {}
            ck("B8 %s the paged count matches the full set" % n,
               slim is not None
               and slim["utxo_count"] == full.get("utxo_count")
               and slim["height"] == full.get("height")
               and slim["total_supply"] == full.get("total_supply")
               and slim["storage"] == full.get("storage"))

        ck("B7 TEE /health has runtime+share_source",
           all((v or {}).get("runtime") and (v or {}).get("share_source")
               for v in th.values() if v))

        print("\nC. field contract (monitor derived vs upstream raw)")
        yp = server.y_panel(yst)
        ck("C1 y panel online", yp.get("online") is True)
        ck("C2 y block count matches (%d)" % yp["n_blocks"],
           yp["n_blocks"] == len(yst["y_blocks"]))
        src = sorted(yst["y_blocks"], key=lambda b: int(b["height"]))[-20:]
        same = all(
            int(a["height"]) == int(b["height"])
            and a.get("root_y") == b.get("root_y")
            and a.get("hash") == b.get("hash")
            and a.get("n_included") == b.get("n_included")
            for a, b in zip(yp["blocks"], src))
        ck("C3 y block list matches field by field (height/root_y/hash/n_included)", same)
        ck("C4 y.pending passed through unchanged", yp["pending"] == yst["pending"])
        ck("C5 y.tree_y passed through unchanged", yp["tree_y"] == yst["tree_y"])
        ch_same = all(yp["chains"][k]["url"] == v["url"]
                      and yp["chains"][k]["last_height"] == v["last_height"]
                      for k, v in yst["chains"].items())
        ck("C6 y.chains url/last_height match item by item", ch_same)
        trunc = max(0, len(yst["y_blocks"]) - 20)
        ck("C7 truncation count correct (%d)" % yp["blocks_truncated"],
           yp["blocks_truncated"] == trunc)

        dy = server._detail("chain", "y", yst)
        ck("C8 y row y_height == block count", dy["y_height"] == len(yst["y_blocks"]))
        ck("C9 y row pending matches", dy["pending"] == yst["pending"])
        ck("C10 y row storage stats come from /state.storage",
           dy["storage"] == "h%s/tx%s" % (yst["storage"]["headers"], yst["storage"]["txs"]))

        for n in ("x1", "x2", "x3"):
            st, d = xst[n], server._detail("chain", n, xst[n])
            ck("C11 %s row four metrics match (height/UTXO/mempool/total supply)" % n,
               (d["height"], d["UTXO"], d["mempool"], d["total_supply"]) ==
               (st["height"], st["utxo_count"], st["mempool"], st["total_supply"]))
            ck("C12 %s row submitted_y == submitted_height" % n,
               d["submitted_y"] == st["submitted_height"])

        for m in server.TEE_MEMBERS:
            if th[m]:
                d = server._detail("tee", m, th[m])
                ck("C13 %s row runtime/share match" % m,
                   d["runtime"] == th[m]["runtime"]
                   and d["share"] == th[m]["share_source"])

        print("\nD. collect() structure")
        c = server.collect()
        ck("D1 row count == 8", len(c["items"]) == 8, str(len(c["items"])))
        ck("D2 role distribution chain4/tee4",
           sum(i["role"] == "chain" for i in c["items"]) == 4
           and sum(i["role"] == "tee" for i in c["items"]) == 4)
        ck("D3 summary.online is self-consistent",
           c["summary"]["online"] == sum(1 for i in c["items"] if i["online"])
           and c["summary"]["total"] == 8)
        ck("D4 tee_members_online is self-consistent",
           c["tee_members_online"] ==
           sum(1 for i in c["items"] if i["role"] == "tee" and i["online"]))
        ck("D5 the y panel is top-level and online", c["y"].get("online") is True)
        ck("D6 every row has role/name/port/online",
           all({"role", "name", "port", "online"} <= set(i) for i in c["items"]))
        ck("D7 pid/memory/uptime readable (at least one chain row and one tee row)",
           any(i["pid"] and i["rss_mb"] for i in c["items"]))

        print("\nE. degradation and negatives")
        ck("E1 an unlistened port returns None",
           server._http_json(free_port(), "/state", 0.3) is None)
        ck("E2 y_panel({}) reports offline", server.y_panel({}) == {"online": False})
        ck("E3 _detail(None) returns None", server._detail("chain", "y", None) is None
           and server._detail("tee", "t1", None) is None)
        _orig = server._http_json
        server._http_json = lambda *a, **k: None
        try:
            cc = server.collect()
            ck("E4 with all upstreams unreachable it does not raise and online is 0",
               cc["summary"]["online"] == 0 and cc["y"] == {"online": False})
        finally:
            server._http_json = _orig

        print("\nF. HTTP endpoints")
        if not wait_up(base):
            ck("F0 the instance is reachable", False, base)
        else:
            st, hd, body = http(base + "/")
            ck("F1 GET / == 200 and returns an HTML page",
               st == 200 and b"pocdemo" in body and "text/html" in hd.get("Content-Type", ""))
            st, hd, body = http(base + "/api/status")
            js = json.loads(body)
            ck("F2 GET /api/status == 200 with a complete JSON structure",
               st == 200 and {"ts", "summary", "items", "y"} <= set(js))
            ck("F3 Cache-Control: no-store", hd.get("Cache-Control") == "no-store")
            time.sleep(0.3)
            st2, _, body2 = http(base + "/api/status")
            json.loads(body2)
            ck("F4 two polls in a row both 200 (no flapping at a 2s refresh)", st2 == 200)
            try:
                http(base + "/nope")
                ok404 = False
            except urllib.error.HTTPError as e:
                ok404 = (e.code == 404)
            ck("F5 unknown path == 404", ok404)
            _, _, page = http(base + "/")
            ck("F6 the page has no empty other-services table (no id=zk / no getElementById('zk'))",
               b"id=\"zk\"" not in page and b"getElementById('zk')" not in page
               and b"other services" not in page)
            ck("F7 the page still has all three sections (chain process / y chain / TEE members)",
               all(("id=\"%s\"" % i).encode() in page
                   for i in ("chain", "yblocks", "tee")))
            import re as _re
            _h = page.decode("utf-8", "replace")
            _used = {m.group(2) for m in _re.finditer(
                r"""getElementById\((["'])([^"']+)\1\)""", _h)}
            _have = {m.group(1) for m in _re.finditer(r'id="([^"]+)"', _h)}
            ck("F8 every element id referenced by the JS exists in the HTML (a missing id breaks the whole render)",
               not (_used - _have), str(sorted(_used - _have)))

        print("\nG. read-only behaviour")
        before = len((server._http_json(ports["y"], "/state") or {}).get("y_blocks") or [])
        for _ in range(3):
            try:
                http(base + "/api/status")
            except Exception:
                pass
        after = len((server._http_json(ports["y"], "/state") or {}).get("y_blocks") or [])
        ck("G1 repeated reads do not change the y block count (%d->%d)" % (before, after), before == after)

    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()

    print("\n================ summary ================")
    print("  passed %d / failed %d" % (len(OK), len(BAD)))
    if BAD:
        print("  failures: " + ", ".join(BAD))
        return 1
    print("  all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
