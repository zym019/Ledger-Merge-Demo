#!/usr/bin/env python3
import argparse
import ast
import hashlib
import os
import sys

FILES = ("step_xaddr.py", "hashing.py", "merkle.py")


def _strip_docstring(tree):
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef,
                             ast.FunctionDef, ast.AsyncFunctionDef)):
            b = getattr(node, "body", None)
            if (b and isinstance(b[0], ast.Expr)
                    and isinstance(b[0].value, ast.Constant)
                    and isinstance(b[0].value.value, str)):
                b.pop(0)
    return tree


def circuit_impl_digest(zkcore_dir: str) -> str:
    h = hashlib.sha256()
    for name in FILES:
        with open(os.path.join(zkcore_dir, name), encoding="utf-8") as f:
            h.update(ast.dump(_strip_docstring(ast.parse(f.read()))).encode())
    return h.hexdigest()[:8]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    a = ap.parse_args()
    d = os.path.join(a.root, "chain", "zkcore")
    if not os.path.isdir(d):
        sys.exit("[impl_digest] cannot find %s" % d)
    print(circuit_impl_digest(d))


if __name__ == "__main__":
    main()
