#!/usr/bin/env python3
import os
import sys
import time
import urllib.error
from types import SimpleNamespace

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import chain as CH

PASS, FAIL = [], []


def check(name, cond, extra=""):
    (PASS if cond else FAIL).append(name)
    print(("  [OK] " if cond else "  [XX] ") + name
          + (("   " + extra) if extra else ""))


def bare(**kw):
    x = CH.XChain.__new__(CH.XChain)
    x.chain_id = "x1"
    x.y_url = "http://127.0.0.1:1"
    x.submit_interval = 0.05
    x._submit_fail = 0
    x._last_submit_net = False
    x.log = lambda *a, **k: None
    for k, v in kw.items():
        setattr(x, k, v)
    return x


def case_cap():
    print("\n[1] backoff cap and early wake-up")
    check("the cap is 10s (the old 60s made downstream wait two minutes)",
          CH.XChain.SUBMIT_BACKOFF_MAX == 10.0, str(CH.XChain.SUBMIT_BACKOFF_MAX))
    x = bare(submit_interval=2.0, _submit_fail=5, _last_submit_net=True)
    x._y_ping = lambda: True
    t0 = time.time()
    x._submit_backoff_wait()
    dt = time.time() - t0
    check("y reachable at delay=10s => early return", dt < 3.0, f"{dt:.2f}s")
    check("the failure count is reset after an early return", x._submit_fail == 0, str(x._submit_fail))


def case_reject_no_wake():
    print("\n[2] explicit rejection: no early wake-up")
    x = bare(submit_interval=0.05, _submit_fail=1, _last_submit_net=False)
    x._y_ping = lambda: True
    t0 = time.time()
    x._submit_backoff_wait()
    dt = time.time() - t0
    check("sleeps the full backoff window (0.1s)", dt >= 0.09, f"{dt:.3f}s")
    check("the failure count is kept", x._submit_fail == 1, str(x._submit_fail))


def case_unreachable():
    print("\n[3] y truly unreachable: sleep the full window")
    x = bare(submit_interval=0.05, _submit_fail=1, _last_submit_net=True)
    t0 = time.time()
    x._submit_backoff_wait()
    dt = time.time() - t0
    check("unreachable => no early return", dt >= 0.09, f"{dt:.3f}s")
    check("the failure count is kept", x._submit_fail == 1, str(x._submit_fail))


def _blk():
    return SimpleNamespace(height=1, prev_hex="00" * 32, txroot="00" * 32,
                           ts=0, proof=None, mark=1, tee=None, auths=[])


def case_submit_kind():
    print("\n[4] submit_to_y failure classification")

    x = bare(registered=True, self_url="")
    x._tee_only = lambda: True

    def _boom(body):
        raise urllib.error.URLError("connection refused")
    x.submit_payload_to_y = _boom
    check("a network error => returns False", x.submit_to_y(_blk()) is False)
    check("a network error => net=True", x._last_submit_net is True)

    x2 = bare(registered=True, self_url="")
    x2._tee_only = lambda: True

    def _reject(body):
        raise CH.ChainError("verification failed", code="BAD", http_status=400)
    x2.submit_payload_to_y = _reject
    check("4xx => returns False", x2.submit_to_y(_blk()) is False)
    check("4xx ⇒ net=False", x2._last_submit_net is False)

    x3 = bare(registered=True, self_url="")
    x3._tee_only = lambda: True

    def _unavail(body):
        raise CH.ChainError("backend unavailable", code="BUSY", http_status=503)
    x3.submit_payload_to_y = _unavail
    x3.submit_to_y(_blk())
    check("5xx => net=True (the server is temporarily unavailable and can be interrupted by recovery)",
          x3._last_submit_net is True)

    x4 = bare(registered=True, self_url="")
    x4._tee_only = lambda: True
    x4._y_accepted = lambda res, blk=None: False
    x4.submit_payload_to_y = lambda body: {"ok": False, "error": "verification failed"}
    check("y replies ok:false => returns False", x4.submit_to_y(_blk()) is False)
    check("y replies ok:false => net=False (no early retry)",
          x4._last_submit_net is False)


def main():
    case_cap()
    case_reject_no_wake()
    case_unreachable()
    case_submit_kind()
    print(f"\n== result: {len(PASS)} passed / {len(FAIL)} failed ==")
    if FAIL:
        print("failures: " + ";".join(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
