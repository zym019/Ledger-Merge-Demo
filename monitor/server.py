#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO = os.path.dirname(HERE)
INDEX = os.path.join(HERE, "index.html")
HZ = os.sysconf("SC_CLK_TCK")

CHAIN_CFG = {"y": "config.y.json", "x1": "config.x1.json",
             "x2": "config.x2.json", "x3": "config.x3.json"}
TEE_MEMBERS = ("t1", "t2", "t3", "t4")

_CPU = {}
_CPU_LOCK = threading.Lock()


def _load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _port_of(cfg_name):
    d = _load(os.path.join(DEMO, cfg_name))
    return int((d.get("node") or {}).get("port") or 0)


def _tee_label(pids):
    backend = ""
    for cfg in CHAIN_CFG.values():
        pid = pids.get(_port_of(cfg))
        if not pid:
            continue
        try:
            with open(f"/proc/{pid}/environ", "rb") as f:
                env = f.read().split(b"\0")
        except OSError:
            continue
        for kv in env:
            if kv.startswith(b"DEMO_TEE_BACKEND="):
                backend = kv.split(b"=", 1)[1].decode("utf-8", "replace")
                break
        if backend:
            break
    if not backend:
        backend = str(_load(os.path.join(DEMO, "config.tee.json")).get("backend") or "")
    backend = backend.strip().lower()
    if backend == "http":
        return "enclave"
    if backend == "sim":
        return "sim"
    return backend or "unknown"


def _tee_port(member):
    d = _load(os.path.join(DEMO, f"config.{member}.json"))
    node = (d.get("nodes") or {}).get(member) or d.get("node") or {}
    return int(node.get("tee_port") or 0)


def _port_pids():
    out = {}
    try:
        txt = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True,
                             timeout=3).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in txt.splitlines():
        pm = re.search(r":(\d+)\s", line)
        pp = re.search(r"pid=(\d+)", line)
        if pm and pp:
            out.setdefault(int(pm.group(1)), int(pp.group(1)))
    return out


def _http_json(port, path, timeout=1.2):
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}{path}", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def y_panel(state: dict, limit_blocks=20):
    if not state:
        return {"online": False}
    blocks = list(state.get("y_blocks") or [])
    blocks.sort(key=lambda b: int(b.get("height", 0)))
    return {
        "online": True,
        "tree_y": state.get("tree_y"),
        "pending": state.get("pending"),
        "n_blocks": len(blocks),
        "storage": state.get("storage") or {},
        "chains": state.get("chains") or {},
        "blocks": [{"height": int(b.get("height", 0)),
                    "n_included": b.get("n_included"),
                    "root_y": b.get("root_y"),
                    "hash": b.get("hash")} for b in blocks[-limit_blocks:]],
        "blocks_truncated": max(0, len(blocks) - limit_blocks),
    }


def _proc(pid):
    info = {"cmdline": "", "rss_mb": None, "cpu": None, "uptime_s": None}
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            info["cmdline"] = " ".join(
                x.decode("utf-8", "replace") for x in f.read().split(b"\0") if x)
        with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
            raw = f.read()
    except OSError:
        return info
    try:
        rest = raw[raw.rfind(")") + 2:].split()
        ticks = int(rest[11]) + int(rest[12])
        start = int(rest[19])
        now = time.time()
        with _CPU_LOCK:
            prev = _CPU.get(pid)
            _CPU[pid] = (ticks, now)
        if prev and now > prev[1]:
            info["cpu"] = round((ticks - prev[0]) / HZ / (now - prev[1]) * 100, 1)
        with open("/proc/uptime", encoding="utf-8") as f:
            up = float(f.read().split()[0])
        info["uptime_s"] = max(0, int(up - start / HZ))
        with open(f"/proc/{pid}/status", encoding="utf-8") as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    info["rss_mb"] = round(int(line.split()[1]) / 1024, 1)
                    break
    except (OSError, ValueError, IndexError):
        pass
    return info


def _detail(role, name, data):
    if data is None:
        return None
    if role == "tee":
        return {"runtime": data.get("runtime") or "-",
                "share": data.get("share_source") or "-"}
    if role == "zk":
        return {"status": data.get("msg") or ("ok" if data.get("ok") else "?")}
    st = data.get("storage") or {}
    if name == "y":
        return {"y_height": len(data.get("y_blocks") or []),
                "pending": data.get("pending"),
                "source_chains": " ".join(f"{k}:{v.get('last_height')}"
                                 for k, v in (data.get("chains") or {}).items()),
                "tree_y": str(data.get("tree_y") or "")[:10] + "…",
                "storage": f"h{st.get('headers', 0)}/tx{st.get('txs', 0)}"}
    return {"height": data.get("height"),
            "submitted_y": data.get("submitted_height"),
            "UTXO": data.get("utxo_count"),
            "mempool": data.get("mempool"),
            "total_supply": data.get("total_supply"),
            "storage": f"h{st.get('headers', 0)}/tx{st.get('txs', 0)}"}


def collect():
    pids = _port_pids()
    targets = []
    for n, cfg in CHAIN_CFG.items():
        q = "/state" if n == "y" else "/state?blocks_limit=1&utxos_limit=1"
        targets.append(("chain", n, _port_of(cfg), q))
    for m in TEE_MEMBERS:
        targets.append(("tee", m, _tee_port(m), "/health"))

    live = [(r, n, p, path) for r, n, p, path in targets if p]
    data = {}
    if live:
        with ThreadPoolExecutor(max_workers=len(live)) as ex:
            futs = {ex.submit(_http_json, p, path): (r, n, p)
                    for r, n, p, path in live}
            for fut, key in futs.items():
                data[key] = fut.result()

    items = []
    for role, name, port, _path in targets:
        d = data.get((role, name, port))
        pid = pids.get(port)
        item = {"role": role, "name": name, "port": port, "pid": pid,
                "online": d is not None, "detail": _detail(role, name, d),
                "cmdline": "", "cpu": None, "rss_mb": None, "uptime_s": None}
        if pid:
            item.update(_proc(pid))
        items.append(item)

    return {
        "ts": time.time(),
        "tee_backend": _tee_label(pids),
        "tee_members_online": sum(1 for i in items
                                  if i["role"] == "tee" and i["online"]),
        "summary": {"online": sum(1 for i in items if i["online"]),
                    "total": len(items)},
        "items": items,
        "y": y_panel(data.get(("chain", "y", _port_of(CHAIN_CFG["y"])))),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "pocdemo-monitor/1.0"

    def do_GET(self):
        path = self.path.split("?")[0]
        if path in ("/", "/index.html"):
            try:
                with open(INDEX, "rb") as f:
                    body = f.read()
            except OSError:
                body = b"index.html missing"
            self._send(200, "text/html; charset=utf-8", body)
        elif path == "/api/status":
            body = json.dumps(collect(), ensure_ascii=False).encode()
            self._send(200, "application/json; charset=utf-8", body)
        else:
            self._send(404, "text/plain; charset=utf-8", b"not found")

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("MONITOR_PORT") or 8500))
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"[monitor] http://{a.host}:{a.port}/  (DEMO={DEMO})", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
