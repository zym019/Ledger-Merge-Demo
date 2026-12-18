import base64
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN_DIR = os.path.dirname(_HERE)
sys.path.insert(0, CHAIN_DIR)

from enclave_core import ChunkAssembler, TeeError
from tee_http import MultisigTEE

PASS, FAIL = [], []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("  [ ok ] " if ok else "  [FAIL] ") + name
          + (("  ← " + detail) if detail else ""))
    return ok


class FakeEnclave:

    def __init__(self, max_bytes=64 * 1024 * 1024):
        self.asm = ChunkAssembler(max_bytes)
        self.single = None
        self.blob = None
        self.deltas = []
        self.requests = []

    def handle(self, body):
        self.requests.append(body)
        ch = body.get("chain") or ""
        if body.get("snapshot_reset"):
            self.asm.reset(ch)
        snap_b64 = body.get("snapshot")
        chunk = body.get("snapshot_chunk")
        if snap_b64:
            self.single = base64.b64decode(snap_b64)
        if chunk is not None:
            st, n, msg = self.asm.push(ch, body.get("snapshot_offset", 0), chunk,
                                       body.get("snapshot_total", 0))
            if st == "error":
                return {"ok": False, "error": msg}
            if st == "continue":
                return {"ok": True, "pending": True, "received": n}
            self.blob = msg
        self.deltas.extend(body.get("deltas") or [])
        return {"ok": True, "cursor": "ff" * 32,
                "loaded": {"snapshot": bool(snap_b64 or chunk),
                           "deltas": len(body.get("deltas") or []),
                           "stopped": None}}


def _serve(fake):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0) or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            out = json.dumps(fake.handle(body)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, "http://127.0.0.1:%d" % srv.server_address[1]


def _tee(url):
    return MultisigTEE({
        "endpoints": {"t1": url}, "members": ["t1"], "t": 1,
        "bls_pubkeys": {"t1": "aa" * 48},
        "state_dir": os.path.join("/tmp", "poc_chunk_test")})


def main():
    print("\nA ChunkAssembler criteria")
    a = ChunkAssembler(1000)
    ok1 = a.push("x1", 0, base64.b64encode(b"AAAA").decode(), 12)
    ok2 = a.push("x1", 4, base64.b64encode(b"BBBB").decode(), 12)
    ok3 = a.push("x1", 8, base64.b64encode(b"CCCC").decode(), 12)
    check("A1 contiguous chunks: the first two continue, the last completes",
          ok1[0] == "continue" and ok2[0] == "continue"
          and ok3[0] == "complete" and ok3[2] == b"AAAABBBBCCCC",
          f"{ok1[0]}/{ok2[0]}/{ok3[0]}")

    a = ChunkAssembler(1000)
    a.push("x1", 0, base64.b64encode(b"AAAA").decode(), 12)
    st, _, msg = a.push("x1", 8, base64.b64encode(b"CCCC").decode(), 12)
    check("A2 an offset gap => rejected (and the buffer is discarded)",
          st == "error" and "chunk offset is not contiguous" in msg and a.received("x1") == 0, msg)

    a = ChunkAssembler(6)
    a.push("x1", 0, base64.b64encode(b"AAAA").decode(), 100)
    st, _, msg = a.push("x1", 4, base64.b64encode(b"BBBB").decode(), 100)
    check("A3 exceeding the limit => rejected (fail-closed, no memory growth)",
          st == "error" and "exceeds the limit" in msg, msg)

    a = ChunkAssembler(1000)
    st, _, msg = a.push("x1", 0, base64.b64encode(b"AAAABBBB").decode(), 4)
    check("A4 a single chunk beyond total => rejected", st == "error" and "out of range" in msg, msg)

    a = ChunkAssembler(1000)
    a.push("x1", 0, base64.b64encode(b"AAAA").decode(), 0)
    check("A5 no total => always continue (never guess completion)",
          a.push("x1", 4, base64.b64encode(b"B").decode(), 0)[0] == "continue")
    a.reset("x1")
    check("A6 reset clears the buffer", a.received("x1") == 0)

    st, _, msg = a.push("x1", 0, "!!!not base64", 4)
    check("A7 invalid base64 => rejected", st == "error" and "base64" in msg, msg[:40])

    print("\nB host chunking decision (fits => one shot; too big => chunked)")
    fake = FakeEnclave()
    srv, url = _serve(fake)
    try:
        tee = _tee(url)
        snap = b"S" * 3000
        deltas = [b"D" * 100 for _ in range(3)]
        r = tee._push_state("t1", "x1", snap, deltas)
        check("B1 a small snapshot uses a single request (protocol unchanged)",
              fake.single == snap and r.get("ok")
              and not (r.get("loaded") or {}).get("chunked")
              and len(fake.requests) == 1,
              f"requests={len(fake.requests)}")

        print("\nC large snapshot chunking end to end")
        fake = FakeEnclave()
        srv.shutdown()
        srv, url = _serve(fake)
        tee = _tee(url)
        tee.chunk_size = 1024 * 1024
        tee.chunk_limit = 2 * 1024 * 1024
        tee.delta_batch = 7
        snap = os.urandom(3 * 1024 * 1024 + 123)
        deltas = [os.urandom(64) for _ in range(20)]
        r = tee._push_state("t1", "x1", snap, deltas)
        check("C1 reassembled bytes are byte-identical to the original snapshot", fake.blob == snap,
              f"{len(fake.blob or b'')} vs {len(snap)}")
        check("C2 the chunk count matches (3MB+123B / 1MB => 4 chunks)",
              sum(1 for q in fake.requests if q.get("snapshot_chunk")) == 4)
        check("C3 WAL pushed in batches (20 entries / 7 per batch => 3 batches)",
              sum(1 for q in fake.requests if q.get("deltas")) == 3)
        check("C4 the response marks chunked and ok",
              r.get("ok") and (r.get("loaded") or {}).get("chunked") is True,
              str(r.get("loaded")))
        check("C5 reset before pushing (the first request carries snapshot_reset)",
              fake.requests[0].get("snapshot_reset") is True)

        print("\nD the host notices chunk errors (not silent)")
        fake2 = FakeEnclave()
        srv.shutdown()
        srv, url2 = _serve(fake2)
        tee2 = _tee(url2)
        tee2.chunk_size = 1024 * 1024
        tee2.chunk_limit = 1024
        orig = tee2._push_state

        def _broken(member, chain, s, d):
            _post = __import__("tee_http")._post
            url_ = tee2.endpoints[member].rstrip("/") + "/load_state"
            _post(url_, {"chain": chain, "snapshot_reset": True})
            _post(url_, {"chain": chain,
                         "snapshot_chunk": base64.b64encode(s[:100]).decode(),
                         "snapshot_offset": 0, "snapshot_total": len(s)})
            return _post(url_, {"chain": chain,
                                "snapshot_chunk": base64.b64encode(s[200:300]).decode(),
                                "snapshot_offset": 200,
                                "snapshot_total": len(s)})
        tee2._push_state = _broken
        r2 = tee2._push_state("t1", "x1", b"Z" * 1000, [])
        check("D1 an offset gap => the host sees ok=False", r2.get("ok") is False,
              str(r2.get("error"))[:60])
    finally:
        srv.shutdown()

    print(f"\npassed {len(PASS)} / failed {len(FAIL)}")
    if FAIL:
        print("failures: " + "; ".join(FAIL))
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
