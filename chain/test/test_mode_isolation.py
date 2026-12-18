import ast
import inspect
import os
import sys
import textwrap

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import y_node as YN

FAIL = []


def chk(name, cond, detail=""):
    print(("  [OK] " if cond else "  [FAIL] ") + name + (f"   {detail}" if detail else ""))
    if not cond:
        FAIL.append(name)


def _body_nodes(fn):
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    node = tree.body[0]
    body = node.body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return body


def _names(fn):
    out = set()
    for n in _body_nodes(fn):
        for x in ast.walk(n):
            if isinstance(x, ast.Name):
                out.add(x.id)
            elif isinstance(x, ast.Attribute):
                out.add(x.attr)
            elif isinstance(x, ast.Constant) and isinstance(x.value, str):
                out.add(x.value)
    return out


print("== 0) profiles ==")
print(f"  _MODE={YN._MODE!r} (this case requires both: both paths on, but independent)")
chk("the demo profile is both", YN._MODE == "both", YN._MODE)

print("\n== 1) parameters: neither accepts the other side fields ==")
p_tee = set(inspect.signature(YN._verify_tee_attest).parameters)
p_zk = set(inspect.signature(YN._verify_zk_attest).parameters)
chk("the tee function does not accept proof", "proof" not in p_tee, sorted(p_tee))
chk("the zk function does not accept tee", "tee" not in p_zk, sorted(p_zk))
chk("the zk function does not accept ident (the identity is derived by tee.mark and serves TEE only)",
    "ident" not in p_zk, sorted(p_zk))

print("\n== 2) AST level: the function bodies do not reference the other side identifiers ==")
n_tee = _names(YN._verify_tee_attest)
n_zk = _names(YN._verify_zk_attest)
for b in ("proof", "_pub_ins", "auth_acc", "used_auths", "_z0"):
    chk(f"the tee function body does not contain {b}", b not in n_tee,
        ("found: " + b) if b in n_tee else "")
for b in ("tee", "multisig", "signers", "TEE_PUBKEYS", "bls_multisig"):
    chk(f"the zk function body does not contain {b}", b not in n_zk,
        ("found: " + b) if b in n_zk else "")

print("\n== 3) behavior: each path reports its own reason ==")
HDR = {"chain_id": "x1", "height": 0, "prev": "00" * 32,
       "txroot": "11" * 32, "ts": 0, "mark": 2}
_bad_tee = YN._verify_tee_attest(
    {"multisig": "00" * 96, "signers": ["t1", "t2", "t3"]}, "x1", 0, HDR, "2")
chk("a bad multisig => a multisig-class reason", bool(_bad_tee) and "multisig" in _bad_tee.get("reason", ""),
    (_bad_tee or {}).get("reason", ""))
_bad_zk = YN._verify_zk_attest({}, HDR, "x1", 0, [], 0, 0)
chk("an empty proof => a proof-class reason",
    bool(_bad_zk) and ("proof" in _bad_zk.get("reason", "")
                       or "auth_acc" in _bad_zk.get("reason", "")),
    (_bad_zk or {}).get("reason", ""))
chk("the two reason strings do not cross over (the tee result does not mention proof)",
    "proof" not in (_bad_tee or {}).get("reason", "") and
    "multisig" not in (_bad_zk or {}).get("reason", ""))

print()
if FAIL:
    print(f"FAILED {len(FAIL)}: {FAIL}")
    sys.exit(1)
print("PASS: the two paths are structurally isolated (each works independently in both mode)")
