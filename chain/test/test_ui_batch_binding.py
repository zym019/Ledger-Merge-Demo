#!/usr/bin/env python3
import io
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = os.path.join(os.path.dirname(HERE), "x_index.html")
_PASS, _FAIL = 0, 0


def check(name, cond, detail=""):
    global _PASS, _FAIL
    if cond:
        _PASS += 1
        print("  \u2713 " + name)
    else:
        _FAIL += 1
        print("  \u2717 " + name + (("\n      " + str(detail)) if detail else ""))


def fn_block(js, name):
    m = re.search(r"(?:async\s+)?function\s+" + re.escape(name) + r"\s*\(", js)
    if not m:
        return ""
    nxt = re.search(r"^//\s*-{10,}", js[m.end():], re.M)
    end = m.end() + (nxt.start() if nxt else len(js) - m.end())
    return js[m.start():end]

def main():
    print("== page section 3 binding check ==")
    s = io.open(PAGE, encoding="utf-8").read()
    m = re.search(r"<script>([\s\S]*?)</script>", s)
    js = m.group(1) if m else ""
    check("the page is readable and contains <script>", bool(js))
    check("still plain vanilla JS (no external scripts)",
          not re.search(r"<script[^>]+src=", s))

    c0 = s.find("<h2>③")
    c1 = s.find("</div>", s.find('class="hint"', c0)) if c0 >= 0 else -1
    card = s[c0:c1] if c0 >= 0 and c1 > c0 else ""
    check("3) heading 'Pay one or many addresses'", "Pay one or many addresses" in card)
    check("3) the tag is POST /transfer/batch", "POST /transfer/batch" in card)
    check("3) the button reads 'Submit batch'", ">Submit batch<" in card)
    check("3) the hint explains batch atomicity", "batch atomicity" in card)
    check("3) the hint no longer uses the word pair", "pair" not in card.lower())
    check("3) the hint says a batch may span blocks", "different blocks" in card)

    d = fn_block(js, "doChain")
    check("doChain exists", bool(d))
    check("the code calls api('/transfer/batch')", "api('/transfer/batch'" in d)
    check("the whole batch is sent at once (to:rows)", "to:rows" in d)
    check("the body carries from=gFrom", "from:$('gFrom').value" in d)
    check("it is not a per-row loop (no for)", "for (" not in d and "for(" not in d)
    check("there is no single /transfer call", "api('/transfer'" not in d)
    check("the failure message reads 'batch not submitted'", "batch not submitted" in d)
    check("the failure message says 'atomic rollback, no partial success'", "atomic rollback, no partial success" in d)
    check("the success path shows r.count", "r.count" in d)

    check("the page has no /transfer/chain", "/transfer/chain" not in s)
    check("the page has no legacy step-by-step wording", "step by step" not in s)
    check("the page has no legacy multi-transfer mode", "multi-transfer" not in s)
    check("1) is still the single /transfer call (not broken)",
          "api('/transfer'" in fn_block(js, "doTransfer"))

    check("3) can add a payee row (addRow)",
          "function addRow(" in js and 'onclick="addRow()"' in card)
    check("3) can remove a payee row", "this.parentNode.remove()" in js)
    check("the top refresh button and the 4s auto refresh",
          'onclick="refresh()"' in s and "setInterval(refresh, 4000)" in js)
    check("the top /sync and /register buttons are present",
          'onclick="sync()"' in s and 'onclick="reg()"' in s)

    check("5) heading exists", "⑤ Simulate an offline transaction (ticket v2)" in s)
    check("5) all six step buttons are present",
          all(('onclick="' + f + '()"') in s for f in
              ("offAccounts", "offQuote", "offVerify", "offSign",
               "offMined", "offReplay")))
    check("5) run-all / issue / reclaim / clear",
          all(('onclick="' + f + '()"') in s for f in
              ("offAll", "offIssue", "offReclaim", "offClear")))
    check("5) the payer dropdown oFrom takes part in the auto refresh", "'oFrom'" in js)
    check("5) wires up /quote, /quote/verify and /offline/*",
          all(p in js for p in ("'/quote'", "'/quote/verify'",
                                "'/offline/accounts'", "'/offline/issue'",
                                "'/offline/reclaim'")))
    check("5) signs the ticket with offline:true", "offline:true" in js)
    check("5) replays decls to prove replay protection", "decls:OFF.decls" in js)
    check("5) the log area is separate (the auto refresh leaves it alone)",
          'id="offLog"' in s and "offPrint(" in js)

    check("the balance card distinguishes online / offline", "Account balances (online / offline)" in s)
    check("the balance table has a kind column and the three labels",
          "<th>kind</th>" in s
          and all(x in js for x in ("online", "offline · current", "offline · pending")))
    check("the balance table merges accounts and pending_issue from /offline/accounts",
          "api('/offline/accounts')" in js
          and "ofRows" in js and "ofPending" in js)

    ids = set(re.findall(r'\bid="([^"]+)"', s))
    refs = set(re.findall(r"\$\('([^']+)'\)", js))
    missing = sorted(refs - ids)
    check("no DOM id reference is missing", not missing, missing)
    fns = set(re.findall(r"(?:async\s+)?function\s+(\w+)\s*\(", js))
    calls = set(re.findall(r'on(?:click|change)="(\w+)\(', s))
    undef = sorted(calls - fns)
    check("every onclick/onchange handler is defined", not undef, undef)

    print("\n== result: %d passed / %d failed ==" % (_PASS, _FAIL))
    return 1 if _FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
