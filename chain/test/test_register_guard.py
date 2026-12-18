import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN = os.path.dirname(HERE)
sys.path.insert(0, CHAIN)

TMP = tempfile.mkdtemp(prefix="yreg_")
OK, BAD = [], []


def ck(name, cond, detail=""):
    (OK if cond else BAD).append(name)
    print(("  \033[32m✓\033[0m " if cond else "  \033[31m✗\033[0m ") + name
          + (("   " + str(detail)) if (detail and not cond) else ""))


def main():
    cfg = json.load(open(os.path.join(CHAIN, "..", "config.y.json"), encoding="utf-8"))
    cfg["node"]["data_root"] = os.path.join(TMP, "data")
    cfg["node"]["port"] = 1
    cpath = os.path.join(TMP, "config.y.json")
    json.dump(cfg, open(cpath, "w", encoding="utf-8"), ensure_ascii=False)
    os.environ["DEMO_CONFIG"] = cpath

    import y_node as Y

    Y.save_state = lambda *a, **k: None
    Y.CHAINS = {}
    print("== 1/2) new chain / idempotence ==")
    r = Y.register({"chain_id": "x9", "url": "http://127.0.0.1:9001"})
    ck("the first registration of a new chain is allowed", r.get("ok") is True and r.get("last_height") == -1, r)
    r = Y.register({"chain_id": "x9", "url": "http://127.0.0.1:9001"})
    ck("re-registering the same URL is idempotent, replaced=None",
       r.get("ok") is True and r.get("replaced") is None, r)
    r = Y.register({"chain_id": "x9", "url": "http://127.0.0.1:9002"})
    ck("changing the address is still allowed with no history (last_height=-1)", r.get("ok") is True
       and r.get("url") == "http://127.0.0.1:9002", r)

    print("\n== 3/4/5) with history (last_height>=0) ==")
    Y.CHAINS = {"x1": {"url": "http://127.0.0.1:8401", "last_height": 2}}

    try:
        Y.register({"chain_id": "x1", "url": "http://127.0.0.1:9"})
        ck("changing the address without force is rejected", False, "it was allowed anyway")
    except Y.RegisterConflict as e:
        ck("changing the address without force is rejected (RegisterConflict)", True)
        ck("error code = CHAIN_URL_CONFLICT", getattr(e, "code", "") == "CHAIN_URL_CONFLICT",
           getattr(e, "code", ""))
        ck("HTTP status = 409", getattr(e, "http_status", 0) == 409,
           getattr(e, "http_status", 0))
        ck("the message explains how to take over (force:true / run.sh reset)",
           "force:true" in str(e) and "reset" in str(e), str(e))
    except Exception as e:
        ck("changing the address without force is rejected", False, f"{type(e).__name__}: {e}")

    ck("after the reject y registration is unchanged", Y.CHAINS["x1"]["url"] == "http://127.0.0.1:8401",
       Y.CHAINS["x1"])

    r = Y.register({"chain_id": "x1", "url": "http://127.0.0.1:9", "force": True})
    ck("allowed only with force:true, replaced=the old URL",
       r.get("ok") is True and r.get("url") == "http://127.0.0.1:9"
       and r.get("replaced") == "http://127.0.0.1:8401", r)
    ck("after force last_height is preserved (history is kept)", r.get("last_height") == 2, r)

    Y.CHAINS = {"x1": {"url": "http://127.0.0.1:8401", "last_height": 2}}
    r = Y.register({"chain_id": "x1", "url": "http://127.0.0.1:8401"})
    ck("re-registering the original URL is allowed (restart scenario)",
       r.get("ok") is True and r.get("replaced") is None, r)

    Y.CHAINS = {"x1": {"url": "http://127.0.0.1:8401", "last_height": 0}}
    try:
        Y.register({"chain_id": "x1", "url": "http://127.0.0.1:9"})
        ck("last_height=0 (genesis only) must also be blocked", False, "it was allowed anyway")
    except Y.RegisterConflict:
        ck("last_height=0 (genesis only) must also be blocked", True)

    print("\n================ summary ================")
    print("  passed %d / failed %d" % (len(OK), len(BAD)))
    if BAD:
        print("  failures: " + ";".join(BAD))
        return 1
    print("  ALL PASSED")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
