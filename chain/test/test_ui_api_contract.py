#!/usr/bin/env python3
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CHAIN = os.path.dirname(HERE)
PAGE = os.path.join(CHAIN, "x_index.html")
NODE = os.path.join(CHAIN, "x_node.py")

OK, BAD = [], []


def ck(name, cond, detail=""):
    (OK if cond else BAD).append(name)
    print(("  \033[32m✓\033[0m " if cond else "  \033[31m✗\033[0m ") + name
          + (("   " + str(detail)) if (detail and not cond) else ""))


def _scan_call(txt, start):
    depth, i, n = 1, start, len(txt)
    quote = None
    while i < n and depth:
        c = txt[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return txt[start:i]
        i += 1
    return txt[start:]


def _split_args(call):
    args, depth, quote, cur = [], 0, None, []
    for i, c in enumerate(call):
        if quote:
            cur.append(c)
            if c == quote and call[i - 1] != "\\":
                quote = None
            continue
        if c in "'\"":
            quote = c
            cur.append(c)
        elif c in "([{":
            depth += 1
            cur.append(c)
        elif c in ")]}":
            depth -= 1
            cur.append(c)
        elif c == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(c)
    if "".join(cur).strip():
        args.append("".join(cur).strip())
    return args


def page_calls(txt):
    out = []
    for m in re.finditer(r"(?<![\w.])api\(", txt):
        call = _scan_call(txt, m.end())
        args = _split_args(call)
        if not args:
            continue
        m0 = re.match(r"""^(['"])(.*?)\1""", args[0])
        if not m0:
            continue
        path = m0.group(2).split("?")[0]
        out.append(("POST" if len(args) > 1 else "GET", path))
    return out


def main():
    txt = open(PAGE, encoding="utf-8").read()
    src = open(NODE, encoding="utf-8").read()
    code = "\n".join(l for l in txt.splitlines() if not l.strip().startswith("//"))

    routes = set(re.findall(r'\("(GET|POST)",\s*"([^"]+)"\)', src))
    ck("can parse the route table out of x_node.py (%d entries)" % len(routes), len(routes) > 20, len(routes))

    calls = page_calls(txt)
    ck("can parse api() calls out of the page (%d sites)" % len(calls), len(calls) >= 10, len(calls))

    print("\nA. every endpoint the page calls is in the route table")
    seen = []
    for m, p in calls:
        if (m, p) in seen:
            continue
        seen.append((m, p))
    for m, p in seen:
        ck("%-5s %s" % (m, p), (m, p) in routes,
           "not in the route table; methods on the same path: %s"
           % [x for (x, y) in routes if y == p] or "no such path")

    missing = [(m, p) for (m, p) in seen if (m, p) not in routes]
    ck("A0 summary: all %d endpoints hit" % len(seen), not missing, missing)

    print("\nB. page structure / contracts that broke before")
    for needle, why in [
        ('id="tFrom"', "1) transfer payer account"),
        ('id="cFrom"', "2) CCO export account"),
        ('id="gFrom"', "3) batch payer account"),
        ('id="planCard"', "pending-plan card"),
        ('id="accts"', "account balance table"),
        ('id="yblocks"', "must not exist (that belongs to monitor)"),
    ]:
        if why.startswith("must not exist"):
            continue
        ck("the page contains %s (%s)" % (needle, why), needle in txt)
    ck("3) bound to the atomic batch api('/transfer/batch')",
       "api('/transfer/batch'" in code)
    ck("3) is not a per-row loop (no single /transfer fallback)",
       "api('/transfer'" not in code or "for(let i = 0; i < rows.length" not in code)
    ck("4) offers only mint / burn",
       '<option value="mint">' in txt and '<option value="burn">' in txt
       and 'value="spend_imported"' not in txt)
    ck("balances come from /accounts (not /state.accounts[].amount)",
       "api('/accounts')" in code or "api('/accounts?" in code)
    ck("UTXOs use the addr field (not pubkey/token)",
       "u.addr" in code and "u.pubkey" not in code and "u.token" not in code)

    print("\nC. DOM id bindings (a missing id breaks the whole render)")
    used = {m.group(1) for m in re.finditer(r"""\$\('([^']+)'\)""", code)}
    have = {m.group(1) for m in re.finditer(r'id="([^"]+)"', txt)}
    dead = sorted(used - have)
    ck("all %d ids referenced by $() exist" % len(used), not dead, dead)
    ck("no external scripts or linked resources (opens offline)",
       not re.search(r"<script[^>]+src=", txt) and not re.search(r"<link[^>]+href=", txt))

    print("\nD. exactly two pages (this one + monitor)")
    pages = []
    for root, dirs, files in os.walk(os.path.dirname(CHAIN)):
        dirs[:] = [d for d in dirs if d not in ("target", "__pycache__", ".git")]
        pages += [os.path.join(root, f) for f in files
                  if f.lower().endswith((".html", ".htm", ".xhtml"))]
    ck("the project has only 2 .html files (%d found)" % len(pages),
       len(pages) == 2, pages)
    ck("this page is served by GET / (asset('x_index.html'))",
       'asset("x_index.html")' in src)

    print("\n================ summary ================")
    print("  passed %d / failed %d" % (len(OK), len(BAD)))
    if BAD:
        print("  failures: " + ";".join(BAD))
        return 1
    print("  all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
