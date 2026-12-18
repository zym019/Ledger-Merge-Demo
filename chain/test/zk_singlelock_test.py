import os
import signal
import subprocess
import sys
import tempfile
import time

os.environ["DEMO_SIM_KEYFILE"] = os.path.join(tempfile.mkdtemp(prefix="poc_sim_"), "sim_key.json")

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(HERE, "demo_crosschain.py")
LOCK = os.path.join(tempfile.gettempdir(), "demo_test", "crosschain.lock")
PY = sys.executable
ENV = dict(os.environ, DEMO_TEE_BACKEND="sim", DEMO_ZKP_BACKEND="python-noproof",
           POC_ALLOW_NOPROOF="1", POC_ALLOW_SIM="1")
ENV.pop("ZK_DEPTHS", None)


def read_lock():
    try:
        return (open(LOCK, encoding="utf-8").read() or "").strip()
    except OSError:
        return ""


def spawn():
    return subprocess.Popen([PY, DEMO], cwd=HERE, env=ENV,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def wait_lock(pid, timeout=90.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if read_lock() == str(pid):
            return True
        time.sleep(0.2)
    return False


def kill9(p):
    try:
        os.kill(p.pid, signal.SIGKILL)
    except OSError:
        pass
    try:
        p.wait(timeout=20)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


def main() -> int:
    try:
        import fcntl
    except ImportError:
        print("SKIP: this demo targets Linux/POSIX only (fcntl.flock), current platform = %s" % os.name)
        return 0

    ok = True
    p = spawn()

    print("A. the first instance should take the lock (the pid in the lock file is its own)")
    if not wait_lock(p.pid):
        print("   FAIL the lock was never taken; the process is alive=%s" % (p.poll() is None))
        if p.poll() is not None:
            print("   output: %s" % ((p.stdout.read() if p.stdout else "")[-600:]))
        return 1
    print("   lock contents=%r -> OK" % read_lock())

    print("\nB. with a live instance => the second one must exit 9")
    r = subprocess.run([PY, DEMO], cwd=HERE, env=ENV,
                       capture_output=True, text=True, timeout=180)
    msg = (r.stdout or "") + (r.stderr or "")
    good = r.returncode == 9
    ok = ok and good
    print("   rc=%d (expected 9) -> %s" % (r.returncode, "OK" if good else "FAIL"))
    if not good:
        print("   output: %s" % msg[-600:])
    elif "another instance is already running" not in msg:
        print("   WARN the exit code is right but no reason was printed: %s" % msg[-300:])

    print("\nC. kill -9 => the kernel releases the lock and the next start must take over")
    kill9(p)
    time.sleep(0.5)
    print("   after the kill the lock file holds=%r (stale pid text is fine; what matters is re-acquiring)" % read_lock())
    p2 = spawn()
    took = wait_lock(p2.pid)
    ok = ok and took
    print("   restart alive=%s, lock contents=%r (should be=%d) -> %s"
          % (p2.poll() is None, read_lock(), p2.pid, "took over" if took else "was blocked"))
    if not took:
        if p2.poll() is not None:
            print("   output: %s" % ((p2.stdout.read() if p2.stdout else "")[-600:]))
    else:
        kill9(p2)

    print("\nRESULT:", "PASS single-instance gate works (including automatic release after kill -9)" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
