package main

import "fabric/headerhash"
import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
	"fabric/chainlogic"
)
func (s *server) resolveOwner(a string) string { return a }
func utxoFields(u map[string]any) (addr string, amount uint64, ref [headerhash.Size]byte, idx uint64, ok bool) {
	a, _ := u["addr"].(string)
	amount = toU64(u["amount"])
	r, _ := hex.DecodeString(fmt.Sprint(u["txid"]))
	if len(r) != headerhash.Size {
		return "", 0, ref, 0, false
	}
	copy(ref[:], r)
	return a, amount, ref, toU64(u["index"]), true
}
func sumAddr(snap []map[string]any, addr string) uint64 {
	var total uint64
	for _, u := range snap {
		if a, _ := u["addr"].(string); a == addr {
			total += toU64(u["amount"])
		}
	}
	return total
}
func utxoKeyStr(chain string, ref [headerhash.Size]byte, idx uint64) string {
	return chain + "/" + hex.EncodeToString(ref[:]) + "/" + strconv.FormatUint(idx, 10)
}
func (s *server) spendableFor(from, to string, snap []map[string]any) ([]map[string]any, error) {
	mps := s.chain.MempoolSnapshot()
	if len(mps) == 0 {
		return snap, nil
	}
	busyAll := map[string]bool{}
	busyUser := map[string]bool{}
	for _, t := range mps {
		consol := strings.HasPrefix(t.Remark, "consolidate:")
		for _, in := range t.Ins {
			k := utxoKeyStr(in.Src, in.Ref, in.Index)
			busyAll[k] = true
			if !consol {
				busyUser[k] = true
			}
		}
	}
	kept := make([]map[string]any, 0, len(snap))
	had := map[string]int{}
	free := map[string]int{}
	for _, u := range snap {
		addr, _, ref, idx, ok := utxoFields(u)
		if !ok {
			continue
		}
		had[addr]++
		if busyUser[utxoKeyStr(s.cfg.ChainID, ref, idx)] {
			continue
		}
		free[addr]++
		kept = append(kept, u)
	}
	addrs := []string{from}
	if to != "" && to != from {
		addrs = append(addrs, to)
	}
	for _, a := range addrs {
		if free[a] > 0 || had[a] == 0 {
			continue
		}
		v, ok := s.virtualFromMempool(mps, a, busyAll)
		if !ok {
			return nil, &ChainError{Status: 409, Code: "MEMPOOL_CONFLICT",
				Msg: "account " + a + " has its UTXO reserved by a pending tx, and no usable change output is left in the pool"}
		}
		kept = append(kept, v)
	}
	return kept, nil
}
func (s *server) virtualFromMempool(mps []*chainlogic.Tx, addr string,
	busyAll map[string]bool) (map[string]any, bool) {
	for i := len(mps) - 1; i >= 0; i-- {
		t := mps[i]
		for k, o := range t.Outs {
			if o.Dst != s.cfg.ChainID || o.Amount == 0 || string(o.Addr) != addr {
				continue
			}
			if busyAll[utxoKeyStr(s.cfg.ChainID, t.TxID, uint64(k))] {
				continue
			}
			return map[string]any{
				"chain_id": s.cfg.ChainID,
				"txid":     hex.EncodeToString(t.TxID[:]),
				"index":    float64(k),
				"amount":   o.Amount,
				"addr":     addr,
				"virt":     true,
			}, true
		}
	}
	return nil, false
}
func (s *server) buildTransferTx(from, to string, amount uint64, remark string,
	utxos []map[string]any) (*chainlogic.Tx, error) {
	return s.buildTransferTxPriv(from, to, amount, remark, utxos, nil)
}
func (s *server) buildTransferTxPriv(from, to string, amount uint64, remark string,
	utxos []map[string]any, privOverride *big.Int) (*chainlogic.Tx, error) {
	if bytes.Equal(addrOrRaw(from), addrOrRaw(to)) && from != "" {
		return nil, &ChainError{Status: 400, Code: "SELF_TRANSFER",
			Msg: "sender and receiver are the same account (nothing to transfer)"}
	}
	var fromIns, toIns []chainlogic.TxIn
	var fromSum, toSum uint64
	for _, u := range utxos {
		addr, amt, ref, idx, ok := utxoFields(u)
		if !ok {
			continue
		}
		switch addr {
		case from:
			fromSum += amt
			fromIns = append(fromIns, chainlogic.TxIn{Ref: ref, Index: idx, Src: s.cfg.ChainID})
		case to:
			if to != from {
				toSum += amt
				toIns = append(toIns, chainlogic.TxIn{Ref: ref, Index: idx, Src: s.cfg.ChainID})
			}
		}
	}
	if len(fromIns) == 0 {
		return nil, &ChainError{Status: 409, Code: "NO_UTXO", Msg: "account has no spendable UTXO (balance 0)"}
	}
	if fromSum < amount {
		return nil, &ChainError{Status: 409, Code: "INSUFFICIENT",
			Msg: fmt.Sprintf("insufficient balance: %d < %d", fromSum, amount)}
	}
	ins := append(append([]chainlogic.TxIn{}, fromIns...), toIns...)
	outs := []chainlogic.TxOut{{Amount: toSum + amount, Addr: addrOrRaw(to), Dst: s.cfg.ChainID}}
	if change := fromSum - amount; change > 0 {
		outs = append(outs, chainlogic.TxOut{Amount: change, Addr: addrOrRaw(from), Dst: s.cfg.ChainID})
	}
	if remark == "" {
		remark = "transfer"
	}
	ts := uint64(time.Now().UnixMilli())
	txid, err := chainlogic.TxID(s.cfg.ChainID, ins, outs, nil, ts)
	if err != nil {
		return nil, err
	}
	priv := privOverride
	if priv == nil {
		var ok bool
		priv, _, ok = s.signerKey(from)
		if !ok {
			return nil, &ChainError{Status: 404, Code: "NO_KEY",
				Msg: "no derived private key for this account (only custodial addresses can be signed by the node)"}
		}
	}
	tx := &chainlogic.Tx{ChainID: s.cfg.ChainID, TS: ts, TxID: txid, Remark: remark}
	for i := range ins {
		in := chainlogic.TxInFull{TxIn: ins[i]}
		if i < len(fromIns) {
			in.Permit = []byte(hex.EncodeToString(SignInput(priv, txid, remark)))
		}
		tx.Ins = append(tx.Ins, in)
	}
	tx.Outs = outs
	return tx, nil
}
func hTransferImpl(c *reqCtx) (any, error) {
	s := c.srv
	m := c.body
	if _, has := m["decls"]; has {
		return hTransferDecls(c)
	}
	if one, has := m["decl"]; has && one != nil {
		c.body["decls"] = []any{one}
		return hTransferDecls(c)
	}
	from := strings.TrimSpace(fmt.Sprint(m["from"]))
	to := strings.TrimSpace(fmt.Sprint(m["addr"]))
	if to == "" || to == "<nil>" {
		to = strings.TrimSpace(fmt.Sprint(m["to"]))
	}
	amtRaw, hasAmount := m["amount"]
	if from == "" || from == "<nil>" || to == "" || to == "<nil>" || !hasAmount || amtRaw == nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
			Msg: "from / to / amount required (or decls)"}
	}
	amount, amtOK := toU64Strict(amtRaw)
	if !amtOK {
		return nil, &ChainError{Status: 400, Code: "BAD_AMOUNT",
			Msg: "amount must be a positive integer (decimals, booleans and non-numeric strings are rejected)"}
	}
	if amount == 0 {
		return nil, &ChainError{Status: 400, Code: "BAD_AMOUNT", Msg: "amount must be a positive integer"}
	}
	if strings.HasPrefix(from, "04") && len(from) == 130 {
		return nil, &ChainError{Status: 400, Code: "DECL_ONLINE_FORBIDDEN",
			Msg: "declared signatures are not allowed online: for self-held keys use /submit with a whole-tx signature"}
	}
	if off, _ := m["offline"].(bool); off {
		if strings.Contains(from, "~") {
			return nil, &ChainError{Status: 400, Code: "DECL_REQUIRED",
				Msg: "transfers from an offline address require a **signed offline ticket**: {decls:[...]}"}
		}
		_rem := ""
		if v, ok := m["remark"]; ok && v != nil {
			_rem = fmt.Sprint(v)
		}
		d, derr := s.makeOfflineDecl(from, to, amount, _rem)
		if derr != nil {
			return nil, derr
		}
		c.body["decls"] = []any{d}
		return hTransferDecls(c)
	}
	if strings.Contains(from, "~") {
		return nil, &ChainError{Status: 400, Code: "DECL_REQUIRED",
			Msg: "transfers from an offline address require a **signed offline ticket**: {decl:{...,offline:true}} " +
				"or {decls:[...]} (A signs with the offline key; B or a third party submits). " +
				"for custodial addresses use the userId handle and let the node sign."}
	}
	rem := fmt.Sprint(m["remark"])
	if m["remark"] == nil {
		rem = ""
	}
	snap := s.chain.UTXOSnapshot()
	srcBefore := sumAddr(snap, from)
	dstAddr := s.resolveOwner(to)
	dstBefore := sumAddr(snap, dstAddr)
	spendable, serr := s.spendableFor(from, dstAddr, snap)
	if serr != nil {
		return nil, serr
	}
	tx, err := s.buildTransferTx(from, dstAddr, amount, rem, spendable)
	if err != nil {
		return nil, err
	}
	if _, err := s.chain.Submit(tx, nil); err != nil {
		return nil, err
	}
	change := uint64(0)
	if len(tx.Outs) > 1 {
		change = tx.Outs[1].Amount
	}
	shape := fmt.Sprintf("%din/%dout", len(tx.Ins), len(tx.Outs))
	return map[string]any{
		"ok": true, "txid": hex.EncodeToString(tx.TxID[:]),
		"tx": txToJSON(tx), "shape": shape,
		"mempool":     s.chain.MempoolLen(),
		"permit_kind": "full-tx",
		"decls":       []any{},
		"replay_key":  hex.EncodeToString(tx.Ins[0].Ref[:]),
		"from": map[string]any{
			"account": from, "balance_before": srcBefore,
			"balance_after": srcBefore - amount, "change": change,
		},
		"to": map[string]any{
			"account": dstAddr, "balance_before": dstBefore,
			"balance_after": dstBefore + amount,
			"merged":        dstBefore > 0,
		},
	}, nil
}
func hTransferBatchImpl(c *reqCtx) (any, error) {
	s := c.srv
	m := c.body
	from := strings.TrimSpace(fmt.Sprint(m["from"]))
	items, _ := m["to"].([]any)
	if from == "" || from == "<nil>" || len(items) == 0 {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON",
			Msg: "from and a non-empty to array required ([{addr, amount}, ...])"}
	}
	type item struct {
		addr   string
		amount uint64
	}
	var list []item
	for i, it := range items {
		o, _ := it.(map[string]any)
		a := strings.TrimSpace(fmt.Sprint(o["addr"]))
		amt := toU64(o["amount"])
		if a == "" || a == "<nil>" {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON",
				Msg: fmt.Sprintf("to[%d] requires addr and an integer amount", i)}
		}
		if amt == 0 {
			return nil, &ChainError{Status: 400, Code: "BAD_AMOUNT",
				Msg: fmt.Sprintf("to[%d] amount must be a positive integer", i)}
		}
		list = append(list, item{a, amt})
	}
	var txs []*chainlogic.Tx
	utxos := s.chain.UTXOSnapshot()
	cur := utxos
	for _, it := range list {
		tx, err := s.buildTransferTx(from, s.resolveOwner(it.addr), it.amount,
			"batch", cur)
		if err != nil {
			return nil, err
		}
		txs = append(txs, tx)
		for i, o := range tx.Outs {
			cur = append(cur, map[string]any{"chain_id": s.cfg.ChainID,
				"addr": addrToJSON(o.Addr), "amount": o.Amount,
				"txid": hex.EncodeToString(tx.TxID[:]), "index": i,
				"dst": o.Dst, "slot": 0})
		}
		for _, in := range tx.Ins {
			for i, u := range cur {
				if fmt.Sprint(u["txid"]) == hex.EncodeToString(in.Ref[:]) &&
					toU64(u["index"]) == in.Index {
					cur = append(cur[:i], cur[i+1:]...)
					break
				}
			}
		}
	}
	if _, err := s.chain.SubmitBatch(txs); err != nil {
		if ce, ok := err.(*ChainError); ok {
			return nil, ce
		}
		return nil, &ChainError{Status: 409, Code: "BATCH_FAILED", Msg: err.Error()}
	}
	ids := make([]any, 0, len(txs))
	for _, tx := range txs {
		ids = append(ids, hex.EncodeToString(tx.TxID[:]))
	}
	var total uint64
	rows := make([]any, 0, len(txs))
	for i, tx := range txs {
		total += list[i].amount
		rows = append(rows, map[string]any{
			"addr": s.resolveOwner(list[i].addr), "amount": list[i].amount,
			"txid": ids[i], "shape": fmt.Sprintf("%din/%dout", len(tx.Ins), len(tx.Outs)),
		})
	}
	return map[string]any{"ok": true, "mode": "batch", "count": len(txs),
		"total": total, "txs": rows}, nil
}
