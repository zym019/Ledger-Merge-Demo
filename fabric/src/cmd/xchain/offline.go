package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
	"fabric/chainlogic"
)
func (s *server) chainNowMs() int64 {
	if tip := s.chain.Tip(); tip != nil && tip.TS > 0 {
		return int64(tip.TS) * 1000
	}
	return time.Now().UnixMilli()
}
const offlineLedgerKey = "offline_issued"
func (c *Chain) loadOfflineLedger() map[string]map[string]any {
	out := map[string]map[string]any{}
	if b := c.MetaRaw(offlineLedgerKey); b != nil {
		_ = json.Unmarshal(b, &out)
	}
	return out
}
func (c *Chain) saveOfflineLedger(m map[string]map[string]any) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return c.SetMetaBytes(offlineLedgerKey, b)
}
func (s *server) reclaimExpired(maxTxs int) (map[string]any, error) {
	c := s.chain
	if maxTxs <= 0 {
		maxTxs = 8
	}
	nowMs := s.chainNowMs()
	snap := c.UTXOSnapshot()
	done, skipped := []any{}, []any{}
	seen := map[string]bool{}
	for _, u := range snap {
		if len(done)+len(skipped) >= maxTxs && len(done) >= maxTxs {
			break
		}
		addr, amt, _, _, ok := utxoFields(u)
		if !ok || seen[addr] {
			continue
		}
		rule := chainlogic.ParseOfflineAddr(addr)
		if rule == nil {
			continue
		}
		if nowMs <= rule.SweepMs {
			continue
		}
		seen[addr] = true
		if len(done) >= maxTxs {
			break
		}
		if c.cfg.UserMaster == nil {
			skipped = append(skipped, map[string]any{
				"account": addr, "error": "this node has no user_master (cannot sign on behalf)", "code": "NO_KEY"})
			continue
		}
		priv := chainlogic.DeriveUserPriv(c.cfg.UserMaster.String(), addr)
		tx, err := s.buildTransferTxPriv(addr, rule.Main, amt,
			"offline-reclaim:"+addr, snap, priv)
		if err != nil {
			skipped = append(skipped, map[string]any{
				"account": addr, "error": err.Error(), "code": errCode(err)})
			continue
		}
		if _, err := c.Submit(tx, nil); err != nil {
			skipped = append(skipped, map[string]any{
				"account": addr, "error": err.Error(), "code": errCode(err)})
			continue
		}
		done = append(done, map[string]any{"account": addr,
			"txid": hex.EncodeToString(tx.TxID[:]), "amount": amt, "to": rule.Main})
	}
	return map[string]any{"ok": true, "scheduled": done, "skipped": skipped,
		"mempool": c.MempoolLen()}, nil
}
func errCode(err error) any {
	if ce, ok := err.(*ChainError); ok {
		return ce.Code
	}
	return nil
}
func hOfflineReclaimImpl(c *reqCtx) (any, error) {
	n := 8
	if v, ok := c.body["max_txs"].(float64); ok && v > 0 {
		n = int(v)
	}
	return c.srv.reclaimExpired(n)
}
func hOfflineIssueImpl(c *reqCtx) (any, error) {
	s := c.srv
	h := strings.TrimSpace(fmt.Sprint(c.body["handle"]))
	if h == "" || h == "<nil>" {
		h = strings.TrimSpace(fmt.Sprint(c.body["account"]))
	}
	rule := chainlogic.ParseOfflineAddr(h)
	if rule == nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
			Msg: "an offline account id must be an offline address `userId~YYYYMMDD~N` (e.g. bob~20270204~90): " +
				"key_id is that address itself; renewing with a new address means a new key"}
	}
	main := strings.TrimSpace(fmt.Sprint(c.body["main"]))
	if main == "" || main == "<nil>" {
		main = ""
	}
	if main == "" {
		main = rule.Main
	}
	if main == h {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
			Msg: "main cannot equal the offline address itself"}
	}
	if s.cfg.BLSMaster == nil {
		return nil, &ChainError{Status: 503, Code: "BLS_UNAVAILABLE",
			Msg: "this node has no BLS master key, cannot issue offline keys"}
	}
	prev := strings.TrimSpace(fmt.Sprint(c.body["prev"]))
	if prev == "<nil>" {
		prev = ""
	}
	nowMsIssue := s.chainNowMs()
	capYMD := time.UnixMilli(nowMsIssue + int64(rule.NDays)*86400000).UTC().Format("20060102")
	if rule.TimeYMD > capYMD {
		return nil, &ChainError{Status: 400, Code: "DECL_EXPIRY_RANGE",
			Msg: fmt.Sprintf("expiry %s exceeds pool ts + N (upper bound %s, N is fixed at %d days). "+
				"the validity of an offline address is set by X and may not exceed one N",
				rule.TimeYMD, capYMD, rule.NDays)}
	}
	ledger := s.chain.loadOfflineLedger()
	if old, has := ledger[h]; has {
		return nil, &ChainError{Status: 409, Code: "OFFLINE_ACCT_EXISTS",
			Msg: fmt.Sprintf("this address already has a key (%v, key_id=%v): no duplicate issuance per address, "+
				"to renew, use a new expiry date", old["issued_at_iso"], old["key_id"])}
	}
	priv := chainlogic.BLSIdentityPriv(s.cfg.BLSMaster, h)
	nowMs := nowMsIssue
	ledger[h] = map[string]any{
		"key_id": h, "main": main, "prev": prev,
		"time_ymd": rule.TimeYMD, "n_days": rule.NDays,
		"expiry_ms": rule.ExpiryMs, "sweep_ms": rule.SweepMs,
		"issued_at":     nowMs / 1000,
		"issued_at_iso": time.UnixMilli(nowMs).UTC().Format("2006-01-02T15:04:05Z"),
	}
	if err := s.chain.saveOfflineLedger(ledger); err != nil {
		return nil, &ChainError{Status: 500, Code: "STORE_FAILED",
			Msg: "failed to write the issuance ledger: " + err.Error()}
	}
	entry := map[string]any{"main": main, "time": rule.TimeYMD, "n_days": rule.NDays,
		"key_id": h}
	if prev != "" {
		entry["prev"] = prev
	}
	return map[string]any{
		"ok": true, "account": h, "main": main,
		"time_ymd": rule.TimeYMD, "n_days": rule.NDays,
		"expiry_ms": rule.ExpiryMs, "sweep_ms": rule.SweepMs,
		"key_id":        h,
		"identity_priv": hex.EncodeToString(priv),
		"config_entry":  map[string]any{h: entry},
		"note": "identity_priv is delivered only to the account owner; the expiry is set by X and encoded in the address, " +
			"A and B each judge key validity with their own clock",
	}, nil
}
func (s *server) offlinePrivOf(addr string) (*big.Int, error) {
	if s.cfg.UserMaster == nil {
		return nil, fmt.Errorf("this node has no user_master")
	}
	return chainlogic.DeriveUserPriv(s.cfg.UserMaster.String(), addr), nil
}
func hOfflineRenewImpl(c *reqCtx) (any, error) {
	s := c.srv
	if sigHex := strings.TrimSpace(fmt.Sprint(c.body["signature"])); sigHex != "" && sigHex != "<nil>" {
		raw, _ := c.body["tx"].(map[string]any)
		if raw == nil {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: "stage 2 requires tx (the unsigned transaction returned by stage 1)"}
		}
		sig, err := hex.DecodeString(strings.TrimPrefix(sigHex, "0x"))
		if err != nil || len(sig) != 48 {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: "signature must be a 48B BLS signature (hex)"}
		}
		tx, err := txFromJSONValue(raw)
		if err != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: "failed to parse tx: " + err.Error()}
		}
		tx.Ins[0].Permit = []byte(hex.EncodeToString(sig))
		if _, err := s.chain.Submit(tx, nil); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true, "txid": hex.EncodeToString(tx.TxID[:]),
			"tx": txToJSON(tx)}, nil
	}
	handle := strings.TrimSpace(fmt.Sprint(c.body["account"]))
	if handle == "" || handle == "<nil>" {
		handle = strings.TrimSpace(fmt.Sprint(c.body["handle"]))
	}
	if handle == "<nil>" {
		handle = ""
	}
	cur := chainlogic.ParseOfflineAddr(handle)
	if cur == nil {
		return nil, &ChainError{Status: 400, Code: "RENEW_BAD_HANDLE",
			Msg: fmt.Sprintf("renewal only supports address-type offline pools (userId~YYYYMMDD~N): %q", handle)}
	}
	next, err := chainlogic.NextOfflineAddr(cur)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "RENEW_BAD_HANDLE", Msg: err.Error()}
	}
	if to := strings.TrimSpace(fmt.Sprint(c.body["to"])); to != "" && to != "<nil>" {
		next = to
	}
	var us []map[string]any
	for _, u := range s.chain.UTXOSnapshot() {
		if a, _ := u["addr"].(string); a == handle {
			us = append(us, u)
		}
	}
	if len(us) == 0 {
		return nil, &ChainError{Status: 409, Code: "NO_UTXO",
			Msg: fmt.Sprintf("offline pool %s has no renewable UTXO on this chain (balance 0)", handle)}
	}
	if len(us) > 1 {
		_, _ = s.chain.AutoConsolidate()
		return nil, &ChainError{Status: 409, Code: "NEED_CONSOLIDATE",
			Msg: fmt.Sprintf("offline pool %s holds %d UTXOs; auto consolidation was triggered, retry shortly",
				handle, len(us))}
	}
	_, amt, ref, idx, ok := utxoFields(us[0])
	if !ok {
		return nil, &ChainError{Status: 500, Code: "BAD_STATE", Msg: "UTXO field is missing"}
	}
	ins := []chainlogic.TxIn{{Ref: ref, Index: idx, Src: s.cfg.ChainID}}
	outs := []chainlogic.TxOut{{Amount: amt, Addr: addrOrRaw(next), Dst: s.cfg.ChainID}}
	remark := fmt.Sprintf("renew:%s->%s", handle, next)
	ts := uint64(time.Now().UnixMilli())
	txid, err := chainlogic.TxID(s.cfg.ChainID, ins, outs, nil, ts)
	if err != nil {
		return nil, err
	}
	if chainlogic.RenewTarget(&chainlogic.Tx{ChainID: s.cfg.ChainID,
		Outs: outs, Ins: []chainlogic.TxInFull{{TxIn: ins[0]}}}, cur) == nil {
		return nil, &ChainError{Status: 400, Code: "RENEW_BAD_TARGET",
			Msg: fmt.Sprintf("target address %q is not a valid next period (same userId, same N, advanced by whole periods)", next)}
	}
	tx := &chainlogic.Tx{ChainID: s.cfg.ChainID, TS: ts, TxID: txid, Remark: remark,
		Ins: []chainlogic.TxInFull{{TxIn: ins[0]}}, Outs: outs}
	return map[string]any{"ok": true, "handle": handle, "to": next, "amount": amt,
		"tx":      txToJSON(tx),
		"payload": hex.EncodeToString(chainlogic.SigMsg(txid, remark)),
		"note": "the user signs the payload with their own BLS identity key d(address), then sends {tx, signature} " +
			"back to this endpoint; the chain verifies only with the public bls_pub, never touches the master key and never signs on behalf"}, nil
}
