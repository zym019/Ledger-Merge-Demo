package main

import "fabric/headerhash"
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"fabric/chainlogic"
)
type ChainError struct {
	Status int
	Code   string
	Msg    string
}
func (e *ChainError) Error() string { return e.Msg }
func jsonErr(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg,
		"code": code, "type": "ChainError", "retryable": status >= 500})
}
func notImplemented(what string) error {
	return &ChainError{Status: 501, Code: "NOT_IMPLEMENTED",
		Msg: what + ": not implemented on the Go side (not proxied to Python, so a proxy is never mistaken for parity)"}
}
type handler func(*reqCtx) (any, error)
type reqCtx struct {
	w      http.ResponseWriter
	r      *http.Request
	srv    *server
	q      map[string]string
	body   map[string]any
	remote string
}
func (c *reqCtx) Q(name string) string { return c.q[name] }
func (c *reqCtx) QInt(name string, def int) (int, error) {
	v, ok := c.q[name]
	if !ok || v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, &ChainError{Status: 400, Code: "BAD_QUERY",
			Msg: fmt.Sprintf("parameter %s must be an integer: %q", name, v)}
	}
	return n, nil
}
type route struct {
	Method   string
	Path     string
	H        handler
	Internal bool
}
func routeTable(s *server) []route {
	rt := []route{
		{"GET", "/", hIndex, false},
		{"GET", "/state", hState, false},
		{"GET", "/utxos", hUtxos, false},
		{"GET", "/tx", hTx, false},
		{"GET", "/txs", hTxs, false},
		{"GET", "/spv", hTx, false},
		{"GET", "/auth", hAuthY, false},
		{"GET", "/ref", hRef, true},
		{"POST", "/import", hImport, true},
		{"GET", "/y_block", hYBlock, true},
		{"GET", "/header_by_hash", hHeaderByHash, true},
		{"GET", "/headers", hHeaders, false},
		{"GET", "/blocks", hBlocks, false},
		{"GET", "/healthz", hHealthz, false},
		{"GET", "/identity", hIdentity, false},
		{"POST", "/submit", hSubmit, false},
		{"POST", "/transfer", hTransfer, false},
		{"POST", "/transfer/batch", hTransferBatch, false},
		{"POST", "/quote", hQuote, false},
		{"POST", "/quote/verify", hQuoteVerify, false},
		{"POST", "/offline/issue", hOfflineIssue, false},
		{"GET", "/offline/accounts", hOfflineAccounts, false},
		{"POST", "/offline/renew", hOfflineRenew, false},
		{"POST", "/offline/reclaim", hOfflineReclaim, false},
		{"GET", "/accounts", hAccounts, false},
		{"POST", "/consolidate", hConsolidate, false},
		{"POST", "/cco", hCco, false},
		{"POST", "/mine", hMine, true},
		{"POST", "/sync", hSync, false},
		{"POST", "/authorize", hAuthorizeY, false},
		{"POST", "/register", hRegister, false},
		{"POST", "/resync", hResync, true},
	}
	out := append([]route{}, rt...)
	for _, r := range rt {
		if r.Path == "/" {
			continue
		}
		r.Path = "/v1" + r.Path
		out = append(out, r)
	}
	return out
}
func isLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	ip := net.ParseIP(strings.Split(host, "%")[0])
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}
func hIndex(c *reqCtx) (any, error) {
	p := filepath.Join(c.srv.webDir, "x_index.html")
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, &ChainError{Status: 404, Code: "NO_INDEX",
			Msg: "not found: " + p}
	}
	c.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = c.w.Write(b)
	return nil, nil
}
func window(n, from, limit int) (int, int) {
	if from < 0 {
		if limit <= 0 || limit >= n {
			from = 0
		} else {
			from = n - limit
		}
	}
	if from > n {
		from = n
	}
	if limit <= 0 || limit > n-from {
		limit = n - from
	}
	return from, limit
}
func hState(c *reqCtx) (any, error) {
	s := c.srv
	bf, err := c.QInt("blocks_from", -1)
	if err != nil {
		return nil, err
	}
	bl, err := c.QInt("blocks_limit", 200)
	if err != nil {
		return nil, err
	}
	uf, err := c.QInt("utxos_from", -1)
	if err != nil {
		return nil, err
	}
	ul, err := c.QInt("utxos_limit", 1000)
	if err != nil {
		return nil, err
	}
	bs, err := blockSummaries(s.dir)
	if err != nil {
		return nil, err
	}
	us := s.chain.UTXOSnapshot()
	var total uint64
	for _, u := range us {
		total += toU64(u["amount"])
	}
	bFrom, bCnt := window(len(bs), bf, bl)
	uFrom, uCnt := window(len(us), uf, ul)
	acc := map[string]any{}
	for _, name := range s.cfg.Accounts {
		pub := s.cfg.Pub[name]
		acc[name] = map[string]any{"pub": pub, "amount": AccountAmount(us, pub)}
	}
	submitted := s.submittedHeight(len(bs) - 1)
	out := map[string]any{
		"chain_id": s.cfg.ChainID, "height": len(bs),
		"utxo_count": len(us), "mempool": s.chain.MempoolLen(),
		"total_supply": total, "balance": total,
		"blocks": bs[bFrom : bFrom+bCnt], "utxos": us[uFrom : uFrom+uCnt],
		"page": map[string]any{
			"blocks": map[string]any{"total": len(bs), "from": bFrom, "count": bCnt},
			"utxos":  map[string]any{"total": len(us), "from": uFrom, "count": uCnt}},
		"imported": []any{}, "pending": s.pendingHeights(len(bs)-1, submitted),
		"submitted_height": submitted,
		"storage": map[string]any{"root": s.dir, "headers": len(bs),
			"txs": len(s.chain.txidIndex), "ref": s.chain.RefCount()},
		"txid_index":     len(s.chain.txidIndex),
		"imported_count": 0, "accounts": acc,
		"y_url": s.cfg.YURL, "y_pubkey": s.cfg.YPubkey,
	}
	return out, nil
}
func hUtxos(c *reqCtx) (any, error) {
	pk := c.Q("addr")
	if pk == "" {
		pk = c.Q("pubkey")
	}
	var filter []byte
	if pk != "" {
		b, err := addrFromJSON(pk)
		if err != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_ADDR", Msg: err.Error()}
		}
		filter = b
	}
	us := c.srv.chain.UTXOSnapshot()
	got := make([]map[string]any, 0, len(us))
	for _, u := range us {
		if filter == nil || fmt.Sprint(u["addr"]) == addrToJSON(filter) {
			got = append(got, u)
		}
	}
	from, err := c.QInt("from", -1)
	if err != nil {
		return nil, err
	}
	lim, err := c.QInt("limit", 0)
	if err != nil {
		return nil, err
	}
	f, n := window(len(got), from, lim)
	return map[string]any{"total": len(got), "from": f, "count": n,
		"utxos": got[f : f+n]}, nil
}
func hHeaders(c *reqCtx) (any, error) {
	hs, err := loadHeaders(c.srv.dir)
	if err != nil {
		return nil, err
	}
	from, err := c.QInt("from", -1)
	if err != nil {
		return nil, err
	}
	lim, err := c.QInt("limit", 0)
	if err != nil {
		return nil, err
	}
	f, n := window(len(hs), from, lim)
	return map[string]any{"total": len(hs), "from": f, "count": n,
		"headers": hs[f : f+n]}, nil
}
func hBlocks(c *reqCtx) (any, error) {
	from, err := c.QInt("from", -1)
	if err != nil {
		return nil, err
	}
	lim, err := c.QInt("limit", 200)
	if err != nil {
		return nil, err
	}
	bs, err := blockSummaries(c.srv.dir)
	if err != nil {
		return nil, err
	}
	f, n := window(len(bs), from, lim)
	return map[string]any{"total": len(bs), "from": f, "count": n,
		"blocks": bs[f : f+n]}, nil
}
func hTx(c *reqCtx) (any, error) {
	txid, err := reqTxID(c)
	if err != nil {
		return nil, err
	}
	v, err := c.srv.txJSON(txid)
	if err != nil {
		return nil, err
	}
	if v == nil {
		return map[string]any{"ok": false, "error": "transaction not found",
			"code": "TX_NOT_FOUND"}, nil
	}
	return v, nil
}
func reqTxID(c *reqCtx) (string, error) {
	h := strings.ToLower(strings.TrimSpace(c.Q("txid")))
	if h == "" {
		return "", &ChainError{Status: 400, Code: "MISSING_TXID",
			Msg: "missing required parameter txid (hash-width hex)"}
	}
	if len(h) != headerhash.Size*2 || strings.Trim(h, "0123456789abcdef") != "" {
		return "", &ChainError{Status: 400, Code: "BAD_TXID",
			Msg: fmt.Sprintf("txid must be 64-char hex: %q...", h[:min2(16, len(h))])}
	}
	return h, nil
}
func hTxs(c *reqCtx) (any, error) {
	from, err := c.QInt("from", 0)
	if err != nil {
		return nil, err
	}
	lim, err := c.QInt("limit", 50)
	if err != nil {
		return nil, err
	}
	all, err := txSummaries(c.srv.dir)
	if err != nil {
		return nil, err
	}
	acct := c.Q("account")
	remark := c.Q("remark")
	rows := make([]map[string]any, 0, len(all))
	for _, r := range all {
		if remark != "" && fmt.Sprint(r["remark"]) != remark {
			continue
		}
		if acct != "" && !txHasAccount(c.srv, r, acct) {
			continue
		}
		rows = append(rows, r)
	}
	f, n := window(len(rows), from, lim)
	return map[string]any{"ok": true, "txs": rows[f : f+n],
		"page": map[string]any{"from": from, "limit": lim, "returned": n}}, nil
}
func txHasAccount(s *server, row map[string]any, account string) bool {
	txid, _ := row["txid"].(string)
	tj, err := s.txJSON(txid)
	if err != nil || tj == nil {
		return false
	}
	want := account
	if pub, ok := s.cfg.Pub[account]; ok {
		want = pub
	}
	txObj, _ := tj.(map[string]any)
	raw, _ := json.Marshal(txObj["tx"])
	var t TxFile
	if json.Unmarshal(raw, &t) != nil {
		return false
	}
	for _, o := range t.Out {
		if o.Addr == want {
			return true
		}
	}
	return false
}
func hAccounts(c *reqCtx) (any, error) {
	v, err := accountView(c.srv, 10)
	if err != nil {
		return nil, err
	}
	q := strings.TrimSpace(c.Q("account"))
	if q == "" {
		return v, nil
	}
	want := map[string]bool{q: true}
	if pub, ok := c.srv.cfg.Pub[q]; ok && pub != "" {
		want[pub] = true
	}
	switch rows := v["accounts"].(type) {
	case []map[string]any:
		keep := make([]map[string]any, 0, 1)
		for _, m := range rows {
			if want[fmt.Sprint(m["account"])] {
				keep = append(keep, m)
			}
		}
		v["accounts"] = keep
		v["count"] = len(keep)
	case []any:
		keep := make([]any, 0, 1)
		for _, r := range rows {
			if m, ok := r.(map[string]any); ok && want[fmt.Sprint(m["account"])] {
				keep = append(keep, r)
			}
		}
		v["accounts"] = keep
		v["count"] = len(keep)
	}
	return v, nil
}
func hRef(c *reqCtx) (any, error) {
	s := c.srv
	name := c.Q("name")
	if name != "" {
		base := filepath.Base(name)
		okPrefix := strings.HasPrefix(base, "r") || strings.HasPrefix(base, "s") ||
			strings.HasPrefix(base, "imp_")
		if base != name || !strings.HasSuffix(base, ".json") || !okPrefix {
			return map[string]any{"error": "name only accepts r<height>_<index>.json / s<height>_<index>.json"}, nil
		}
		b, err := s.chain.GetRef(strings.TrimSuffix(base, ".json"))
		if err != nil || b == nil {
			return map[string]any{"error": "not found"}, nil
		}
		var v any
		if json.Unmarshal(b, &v) != nil {
			return map[string]any{"error": "the record is not valid JSON"}, nil
		}
		return v, nil
	}
	all, err := s.chain.ListRefs()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(all))
	for _, n := range all {
		if strings.HasPrefix(n, "r") || strings.HasPrefix(n, "s") ||
			strings.HasPrefix(n, "imp_") {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	return map[string]any{"ref": names}, nil
}
func hHealthz(c *reqCtx) (any, error) {
	s := c.srv
	hs, _ := loadHeaders(s.dir)
	us := s.chain.UTXOSnapshot()
	height := len(hs)
	tip := height - 1
	if tip < 0 {
		tip = 0
	}
	submitted := s.submittedHeight(tip)
	reach := false
	if resp, err := http.Get(strings.TrimRight(s.cfg.YURL, "/") + "/healthz"); err == nil {
		reach = resp.StatusCode == 200
		resp.Body.Close()
	}
	pending := s.pendingHeights(tip, submitted)
	reasons := []string{}
	if !reach {
		reasons = append(reasons, "y is unreachable")
	}
	if len(pending) > 32 {
		reasons = append(reasons, fmt.Sprintf("submission backlog of %d blocks (> 32): the submit thread cannot keep up with y", len(pending)))
	}
	out := map[string]any{
		"chain_id": s.cfg.ChainID, "height": height, "tip_height": tip,
		"submitted_height": submitted, "pending": pending,
		"mempool": s.chain.MempoolLen(), "utxos": len(us),
		"registered": s.registered, "ledger_incomplete": false,
		"cci_pending": 0, "cci_unclaimed": 0, "stuck": nil, "tee_lag": nil,
		"y_url": s.cfg.YURL, "y_reachable": reach,
		"tee": map[string]any{"backend": "http", "t": s.cfg.Threshold.T,
			"members": len(s.cfg.Threshold.Members)},
		"last_attest_error": s.lastAttestErr(),
		"ok":                len(reasons) == 0, "reasons": reasons,
	}
	return out, nil
}
func hIdentity(c *reqCtx) (any, error) { return hIdentityImpl(c) }
func hOfflineAccounts(c *reqCtx) (any, error) {
	s := c.srv
	nowMs := s.chainNowMs()
	bal := map[string]uint64{}
	addrs := map[string]bool{}
	for _, u := range s.chain.UTXOSnapshot() {
		a, _ := u["addr"].(string)
		if a == "" {
			continue
		}
		bal[a] += toU64(u["amount"])
		if chainlogic.ParseOfflineAddr(a) != nil {
			addrs[a] = true
		}
	}
	reg, _ := s.cfg.Params["offline_accounts"].(map[string]any)
	for k := range reg {
		addrs[k] = true
	}
	keys := make([]string, 0, len(addrs))
	for k := range addrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]any, 0, len(keys))
	for _, handle := range keys {
		rule := chainlogic.ParseOfflineAddr(handle)
		if rule == nil {
			continue
		}
		_, declared := reg[handle]
		if e, ok := reg[handle].(map[string]any); ok {
			if v, ok := e["expiry_ms"].(float64); ok && int64(v) < rule.ExpiryMs {
				rule.ExpiryMs = int64(v)
			}
			if v, ok := e["sweep_ms"].(float64); ok && int64(v) > rule.SweepMs {
				rule.SweepMs = int64(v)
			}
		}
		frozen := nowMs >= rule.ExpiryMs
		sweepable := nowMs > rule.SweepMs
		remain := rule.ExpiryMs - nowMs
		if remain < 0 {
			remain = 0
		}
		rows = append(rows, map[string]any{
			"account": handle, "main": rule.Main,
			"time_ymd": rule.TimeYMD, "n_days": rule.NDays,
			"expiry_ms": rule.ExpiryMs, "sweep_ms": rule.SweepMs,
			"key_id":        handle,
			"frozen":        frozen,
			"tickets_alive": !sweepable,
			"sweepable":     sweepable,
			"expired":       sweepable,
			"remaining_ms":  remain,
			"offline_only":  true,
			"declared":      declared,
			"balance":       bal[handle],
		})
	}
	pending := make([]any, 0)
	for k, e := range s.chain.loadOfflineLedger() {
		if _, declared := reg[k]; declared {
			continue
		}
		pending = append(pending, map[string]any{
			"key_id": k, "account": k,
			"main": e["main"], "prev": e["prev"],
			"time_ymd": e["time_ymd"], "n_days": e["n_days"],
			"expiry_ms": e["expiry_ms"], "sweep_ms": e["sweep_ms"],
			"issued_at": e["issued_at"], "issued_at_iso": e["issued_at_iso"],
		})
	}
	return map[string]any{"count": len(rows), "height": int64(s.chain.Height()),
		"cycle_blocks": int64(s.cycleBlocks()), "accounts": rows,
		"pending_issue": pending}, nil
}
func (s *server) yGet(path string, q map[string]string) (any, error) {
	u := strings.TrimRight(s.cfg.YURL, "/") + path
	if len(q) > 0 {
		vs := url.Values{}
		for k, v := range q {
			vs.Set(k, v)
		}
		u += "?" + vs.Encode()
	}
	resp, err := http.Get(u)
	if err != nil {
		return nil, &ChainError{Status: 502, Code: "UPSTREAM_UNREACHABLE",
			Msg: fmt.Sprintf("upstream %s unreachable: %v", u, err)}
	}
	defer resp.Body.Close()
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, &ChainError{Status: 502, Code: "UPSTREAM_BAD_JSON",
			Msg: fmt.Sprintf("upstream %s did not return JSON: %v", u, err)}
	}
	return v, nil
}
func yGetJSON(u string) (any, error) {
	resp, err := http.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}
func hAuthY(c *reqCtx) (any, error) {
	q := map[string]string{}
	for k, v := range c.q {
		q[k] = v
	}
	return c.srv.yGet("/auth", q)
}
func hYBlock(c *reqCtx) (any, error) {
	q := map[string]string{}
	for k, v := range c.q {
		q[k] = v
	}
	return c.srv.yGet("/y_block", q)
}
func hHeaderByHash(c *reqCtx) (any, error) {
	q := map[string]string{}
	for k, v := range c.q {
		q[k] = v
	}
	return c.srv.yGet("/header_by_hash", q)
}
func hAuthorizeY(c *reqCtx) (any, error) {
	return c.srv.authorize(c.body)
}
func hRegister(c *reqCtx) (any, error) {
	return c.srv.register()
}
func hSync(c *reqCtx) (any, error) { return hSyncImpl(c) }
func normalizeAuthRaw(v any) []byte {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil
	}
	if _, has := m["payload"]; !has {
		if a, ok := m["auth"].(map[string]any); ok && a != nil {
			m = a
		}
	}
	out := make(map[string]any, len(m))
	for k, vv := range m {
		if k == "spv" {
			continue
		}
		out[k] = vv
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil
	}
	return b
}
func hResync(c *reqCtx) (any, error) {
	s := c.srv
	hs, _ := loadHeaders(s.dir)
	tip := len(hs) - 1
	sub := s.submittedHeight(tip)
	pend := s.pendingHeights(tip, sub)
	if len(pend) == 0 {
		return map[string]any{"retried": 0, "left": 0, "pending": []any{}}, nil
	}
	n, err := s.SubmitTick()
	left := len(pend) - n
	if err != nil {
		log.Printf("[resync] backfill incomplete: %v", err)
		return map[string]any{"retried": n, "left": left,
			"pending": s.pendingHeights(tip, s.submittedHeight(tip))}, nil
	}
	return map[string]any{"retried": n, "left": left,
		"pending": s.pendingHeights(tip, s.submittedHeight(tip))}, nil
}
func hImport(c *reqCtx) (any, error) { return hImportImpl(c) }
func hMine(c *reqCtx) (any, error) {
	s := c.srv
	h0 := s.chain.Height()
	if iv := time.Duration(s.cfg.BlockInterval * float64(time.Second)); iv > 0 {
		s.chain.WaitBlockWindow(iv)
	}
	r, err := s.chain.Pack()
	if err != nil {
		return r, err
	}
	if mined, _ := r["mined"].(bool); !mined && s.chain.Height() > h0 {
		return map[string]any{"mined": true, "height": uint64(h0),
			"submitted_height": s.submittedHeight(h0),
			"note":             "the block was produced by the background miner while /mine waited for the window"}, nil
	}
	hs, _ := loadHeaders(s.dir)
	tip := len(hs) - 1
	if tip < 0 {
		tip = 0
	}
	sub := s.submittedHeight(tip)
	pend := s.pendingHeights(tip, sub)
	att := s.lastAttestErr()
	if h, ok := r["height"].(uint64); ok {
		acc := uint64(sub) >= h
		py := []any{}
		for _, v := range pend {
			if toU64(v) >= h {
				py = append(py, v)
			}
		}
		r["submitted_height"] = sub
		r["submitted"] = acc
		r["y_accepted"] = acc
		r["pending_y"] = py
		r["last_attest_error"] = att
		if acc {
			r["note"] = "block produced and included in y"
		} else {
			n := "block produced, but not yet included in y (submission is async; false right after a block is normal). "
			if m, ok := att.(map[string]any); ok {
				n += fmt.Sprintf("last endorsement failed: %v. ", m["error"])
			}
			n += "if it stays in pending_y, the endorsement was not obtained or y is unreachable -- " +
				"the submit thread retries automatically once it is filled in; no need to rebuild the block"
			r["note"] = n
		}
		return r, nil
	}
	r["pending_y"] = pend
	r["submitted_height"] = sub
	r["last_attest_error"] = att
	n := "mempool is empty, no block produced"
	if len(pend) > 0 {
		hs := make([]string, 0, len(pend))
		for i, v := range pend {
			if i >= 5 {
				break
			}
			hs = append(hs, strconv.FormatUint(toU64(v), 10))
		}
		n += fmt.Sprintf("; %d more blocks awaiting y inclusion (h%s)", len(pend), strings.Join(hs, ","))
		if m, ok := att.(map[string]any); ok {
			n += fmt.Sprintf(", last endorsement failed: %v", m["error"])
		} else {
			n += ", the submit thread will retry later"
		}
	}
	r["note"] = n
	return r, nil
}
func hConsolidate(c *reqCtx) (any, error) {
	return c.srv.chain.AutoConsolidate()
}
func hOfflineReclaim(c *reqCtx) (any, error) { return hOfflineReclaimImpl(c) }
func hSubmit(c *reqCtx) (any, error) {
	s := c.srv
	signer, _ := c.body["signer"].(string)
	if len(asList(c.body["outs"])) == 0 && authFromBody(c.body["auth"]) == nil {
		return nil, &ChainError{Status: 400, Code: "CHAIN_ERROR",
			Msg: "mint/burn transactions must carry an authorization (and it must already be on the y chain)"}
	}
	if signer == "" {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON",
			Msg: "missing signer (sender address/account name)"}
	}
	priv, pub, ok := s.signerKey(signer)
	if !ok {
		return nil, &ChainError{Status: 400, Code: "UNKNOWN_SIGNER",
			Msg: fmt.Sprintf("unknown signer: %s", signer)}
	}
	remark, _ := c.body["remark"].(string)
	if remark == "" {
		remark = "web"
	}
	var ins []chainlogic.TxIn
	for i, raw := range asList(c.body["ins"]) {
		m, _ := raw.(map[string]any)
		refS, _ := m["ref"].(string)
		ref, err := hexBytes32(refS)
		if err != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: fmt.Sprintf("invalid ins[%d].ref: %v", i, err)}
		}
		src, _ := m["src"].(string)
		if src == "" {
			src = s.cfg.ChainID
		}
		ins = append(ins, chainlogic.TxIn{Ref: ref, Index: uint64(toU64(m["index"])), Src: src})
	}
	var outs []chainlogic.TxOut
	for i, raw := range asList(c.body["outs"]) {
		m, _ := raw.(map[string]any)
		amount, amtOK := toU64Strict(m["amount"])
		if !amtOK {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: fmt.Sprintf("outs[%d] requires an integer amount", i)}
		}
		to, _ := m["to"].(string)
		dst, _ := m["dst"].(string)
		if dst == "" {
			dst = s.cfg.ChainID
		}
		var ab []byte
		if to == "" {
			ab, _ = hex.DecodeString(pub)
		} else {
			var err error
			if ab, err = addrFromJSON(to); err != nil {
				return nil, &ChainError{Status: 400, Code: "BAD_ADDR",
					Msg: fmt.Sprintf("invalid outs[%d].to: %v", i, err)}
			}
		}
		outs = append(outs, chainlogic.TxOut{Amount: amount, Addr: ab, Dst: dst})
	}
	ts := uint64(time.Now().UnixMilli())
	if v, ok := c.body["ts"].(float64); ok && v > 0 {
		ts = uint64(v)
	}
	auth := authFromBody(c.body["auth"])
	maxTries := 64
	if v, ok := s.cfg.Params["xout_grind_max"].(float64); ok && v > 0 {
		maxTries = int(v)
	}
	if maxTries < 1 {
		maxTries = 1
	}
	if maxTries > 4096 {
		maxTries = 4096
	}
	var txid [headerhash.Size]byte
	tries := 0
	for i := 1; i <= maxTries; i++ {
		tries = i
		_t, err := chainlogic.TxID(s.cfg.ChainID, ins, outs, auth, ts)
		if err != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_TX", Msg: err.Error()}
		}
		txid = _t
		conflict := false
		for _, o := range outs {
			if o.Dst == "" || o.Dst == s.cfg.ChainID {
				continue
			}
			if s.chain.XOutTaken(chainlogic.XOutKey(txid, o.Dst)) {
				conflict = true
				break
			}
		}
		if !conflict {
			break
		}
		if i == maxTries {
			return nil, &ChainError{Status: 409, Code: "XOUT_GRIND_EXHAUSTED",
				Msg: fmt.Sprintf("cross-chain output slot collided %d times in a row (hit %s): "+
					"retry, or use another payee address", maxTries,
					hex.EncodeToString(txid[:8]))}
		}
		ts++
	}
	full := &chainlogic.Tx{ChainID: s.cfg.ChainID, TS: ts, TxID: txid,
		Remark: remark, Auth: auth}
	full.AuthRaw = normalizeAuthRaw(c.body["auth"])
	for i := range ins {
		in := chainlogic.TxInFull{TxIn: ins[i]}
		if i == 0 {
			in.Permit = []byte(hex.EncodeToString(SignInput(priv, txid, remark)))
		}
		full.Ins = append(full.Ins, in)
	}
	full.Outs = outs
	res, err := s.chain.Submit(full, auth)
	if err != nil {
		return nil, err
	}
	res["tx"] = txToJSON(full)
	res["xout_tries"] = tries
	return res, nil
}
func hTransfer(c *reqCtx) (any, error) { return hTransferImpl(c) }
func hTransferBatch(c *reqCtx) (any, error) { return hTransferBatchImpl(c) }
func hQuote(c *reqCtx) (any, error) { return hQuoteImpl(c) }
func hQuoteVerify(c *reqCtx) (any, error) { return hQuoteVerifyImpl(c) }
func hOfflineIssue(c *reqCtx) (any, error) { return hOfflineIssueImpl(c) }
func hOfflineRenew(c *reqCtx) (any, error) { return hOfflineRenewImpl(c) }
func pyRepr(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, "\\", "\\\\"), "'", "\\'") + "'"
}
func strOr(vals ...any) string {
	for _, v := range vals {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return ""
}
func addrIsPubkey(s string) bool {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return false
	}
	b, err := addrFromJSON(s)
	return err == nil && len(b) == 65 && b[0] == 0x04
}
func hCco(c *reqCtx) (any, error) { return hCCOImpl(c) }
func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}
func min2(a, b int) int {
	if a < b {
		return a
	}
	return b
}
func hexBytes32(s string) ([headerhash.Size]byte, error) {
	var out [headerhash.Size]byte
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
	if err != nil {
		return out, fmt.Errorf("not hex: %w", err)
	}
	if len(b) != headerhash.Size {
		return out, fmt.Errorf("expected 32 bytes (got %d)", len(b))
	}
	copy(out[:], b)
	return out, nil
}
func hexDecode(s string) ([]byte, error) {
	return hex.DecodeString(strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X"))
}
func authFromBody(v any) *chainlogic.AuthPayload {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	for i := 0; i < 3; i++ {
		if p, ok := m["payload"].(map[string]any); ok {
			m = p
			continue
		}
		if a, ok := m["auth"].(map[string]any); ok {
			m = a
			continue
		}
		break
	}
	op, _ := m["op"].(string)
	chain, _ := m["chain"].(string)
	if chain == "" {
		chain, _ = m["chain_id"].(string)
	}
	var nonce []byte
	if s, ok := m["nonce"].(string); ok && s != "" {
		nonce, _ = hexDecode(s)
	}
	return &chainlogic.AuthPayload{Op: op, Chain: chain,
		Amount: toU64(m["amount"]),
		ExpiryHeight: func() uint64 {
			if v, ok := m["expiry_height"]; ok {
				return toU64(v)
			}
			return toU64(m["expiry"])
		}(),
		Nonce: nonce}
}
