
import atexit
import json
import os
import shutil
import socket
import subprocess
import time

DEMO = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
PY = "python3"
BASE_PORT = 9411
MEMBERS = ("t1", "t2", "t3", "t4")


def _wait_port(port, timeout=40.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        with socket.socket() as s:
            s.settimeout(0.4)
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


def start(state_dir, y_pubkey=None):
    os.makedirs(state_dir, exist_ok=True)
    _kill_port_holders()
    procs, endpoints = [], {}
    for i, m in enumerate(MEMBERS):
        port = BASE_PORT + i
        src = os.path.join(DEMO, f"config.{m}.json")
        _cfgdir = os.path.join(DEMO, "data", "tee", "tee_test")
        os.makedirs(_cfgdir, exist_ok=True)
        dst = os.path.join(_cfgdir, f"config.{m}.json")
        cfg = json.load(open(src, encoding="utf-8"))
        cfg["node"]["tee_port"] = port
        if y_pubkey:
            cfg.setdefault("y", {})["pubkey"] = y_pubkey
        json.dump(cfg, open(dst, "w", encoding="utf-8"), ensure_ascii=False)
        env = dict(os.environ)
        env["DEMO_CONFIG"] = dst
        env["DEMO_TEE_CFG"] = dst
        env["DEMO_TEE_MEMBER"] = m
        env["POC_TEE_STATE_DIR"] = state_dir
        log = open(os.path.join(state_dir, f"{m}.log"), "w")
        p = subprocess.Popen([PY, os.path.join(DEMO, "tee", "run.py"), m],
                             cwd=os.path.join(DEMO, "tee"),
                             env=env, stdout=log, stderr=subprocess.STDOUT,
                             start_new_session=True)
        procs.append(p)
        endpoints[m] = f"http://127.0.0.1:{port}"
    atexit.register(stop, procs)
    for i, m in enumerate(MEMBERS):
        if not _wait_port(BASE_PORT + i):
            raise RuntimeError(f"{m} did not come up within 40s, see {state_dir}/{m}.log")
    return endpoints, procs


def _kill_port_holders():
    for i, _m in enumerate(MEMBERS):
        port = BASE_PORT + i
        out = subprocess.run(["ss", "-lntpH", f"sport = :{port}"],
                             capture_output=True, text=True).stdout
        for tok in out.split("pid=")[1:]:
            pid = int(tok.split(",")[0])
            for sig in (15, 9):
                try:
                    os.kill(pid, sig)
                except ProcessLookupError:
                    break
                time.sleep(0.3)
    time.sleep(0.5)


def stop(procs):
    for p in procs:
        try:
            os.killpg(os.getpgid(p.pid), 15)
        except Exception:
            pass
    time.sleep(0.5)
    for p in procs:
        try:
            os.killpg(os.getpgid(p.pid), 9)
        except Exception:
            pass


def cleanup(state_dir):
    shutil.rmtree(state_dir, ignore_errors=True)
