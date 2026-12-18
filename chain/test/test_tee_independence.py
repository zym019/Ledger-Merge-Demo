import ast
import io
import os
import sys
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from enclave_core import _drop_pub_ins


def _targets():
    yield os.path.join(ROOT, "enclave_core.py")
    for dp, _dn, fns in os.walk(os.path.join(ROOT, "tee_sim")):
        for fn in sorted(fns):
            if fn.endswith(".py"):
                yield os.path.join(dp, fn)


def _string_literals(text):
    out = []
    for tok in tokenize.generate_tokens(io.StringIO(text).readline):
        if tok.type == tokenize.STRING:
            out.append(tok.string)
    return out


def _reads_pub_ins(text):
    hits = []
    for node in ast.walk(ast.parse(text)):
        key = None
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            key = node.slice.value
        elif (isinstance(node, ast.Call)
              and isinstance(node.func, ast.Attribute)
              and node.func.attr == "get" and node.args
              and isinstance(node.args[0], ast.Constant)):
            key = node.args[0].value
        if key in ("pub_ins", "pi"):
            hits.append(getattr(node, "lineno", -1))
    return hits


def main():
    ok = True

    src = {"chain_id": "x1", "header": {}, "pub_ins": {"utxo_root": "ff" * 32}}
    out = _drop_pub_ins(src)
    cond = ("pub_ins" not in out) and ("chain_id" in out) and ("pub_ins" in src) and (out is not src)
    ok &= cond
    print(f"[1] _drop_pub_ins: drop pub_ins / keep the rest / do not mutate the original dict ==> {'OK' if cond else 'FAIL'}")

    for p in _targets():
        text = open(p, encoding="utf-8").read()
        hits = _reads_pub_ins(text)
        env = any("POC_TEE_XCHECK" in s for s in _string_literals(text))
        cond = (not hits) and (not env)
        ok &= cond
        rel = os.path.relpath(p, ROOT)
        detail = "" if cond else f"  pub_ins read lines={hits} with POC_TEE_XCHECK={env}"
        print(f"[2] {rel} ==> {'OK' if cond else 'FAIL'}{detail}")

    print("PASS: TEE does not depend on ZK public inputs" if ok else "FAIL: independence is broken")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
