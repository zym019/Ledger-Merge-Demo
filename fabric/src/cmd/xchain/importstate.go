package main

import "fabric/headerhash"
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"time"
	"fabric/chainlogic"
)
func impKey(src, txid string, idx uint64) string {
	return fmt.Sprintf("%s|%s|%d", src, txid, idx)
}
func (c *Chain) HasImported(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.importedKeys[key]
}
func (c *Chain) loadImportedView(spentXin map[string]bool) {
	st, err := openStoreIfExists(c.dir)
	if err != nil || st == nil {
		return
	}
	if c.importedKeys == nil {
		c.importedKeys = map[string]bool{}
	}
	var recs [][]byte
	_ = st.ListExternal(refPrefix, func(k, v []byte) error {
		name := string(k)
		if len(name) > 4 && name[:4] == "imp_" {
			recs = append(recs, append([]byte{}, v...))
		}
		return nil
	})
	for _, blob := range recs {
		var r struct {
			ChainID string `json:"chain_id"`
			TxID    string `json:"txid"`
			Index   uint64 `json:"index"`
			Amount  uint64 `json:"amount"`
			Addr    string `json:"addr"`
			Dst     string `json:"dst"`
			Ref     string `json:"ref"`
			Src     string `json:"src"`
		}
		if json.Unmarshal(blob, &r) != nil || r.Src == "" || r.TxID == "" {
			continue
		}
		c.importedKeys[impKey(r.Src, r.TxID, r.Index)] = true
		if spentXin[r.Src+"|"+r.TxID+"|"+fmt.Sprint(r.Index)] {
			continue
		}
		txidB, err := hex.DecodeString(r.TxID)
		if err != nil || len(txidB) != headerhash.Size {
			continue
		}
		addrB, err := addrFromJSON(r.Addr)
		if err != nil {
			continue
		}
		var refA [headerhash.Size]byte
		copy(refA[:], txidB)
		u := &chainlogic.UTXO{ChainID: r.Src, TxID: refA, Index: r.Index,
			Amount: r.Amount, Addr: addrB, Dst: c.ChainID(), Slot: c.nextSlot}
		c.utxos[u.Key()] = u
		c.nextSlot++
	}
}
func (c *Chain) AddImported(key string, txid [headerhash.Size]byte, index, amount uint64,
	addr []byte, src, self string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.importedKeys == nil {
		c.importedKeys = map[string]bool{}
	}
	c.importedKeys[key] = true
	u := &chainlogic.UTXO{ChainID: src, TxID: txid, Index: index, Amount: amount,
		Addr: addr, Dst: self, Slot: 0}
	c.utxos[u.Key()] = u
	return nil
}
func (s *server) claimImported(src string, txid [headerhash.Size]byte, index, amount uint64,
	addr []byte, self string) map[string]any {
	c := s.chain
	c.mu.Lock()
	u := &chainlogic.UTXO{ChainID: src, TxID: txid, Index: index, Amount: amount, Dst: self}
	if _, ok := c.utxos[u.Key()]; !ok {
		c.mu.Unlock()
		return map[string]any{"ok": true, "already": true}
	}
	for _, t := range c.mempool {
		for _, in := range t.Ins {
			if in.Src == src && in.Ref == txid && in.Index == index {
				c.mu.Unlock()
				return map[string]any{"ok": true, "pending": true}
			}
		}
	}
	c.mu.Unlock()
	ins := []chainlogic.TxIn{{Ref: txid, Index: index, Src: src}}
	outs := []chainlogic.TxOut{{Amount: amount, Addr: addr, Dst: self}}
	ts := uint64(time.Now().UnixMilli())
	txidNew, err := chainlogic.TxID(self, ins, outs, nil, ts)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	tx := &chainlogic.Tx{ChainID: self, TS: ts, TxID: txidNew,
		Remark: fmt.Sprintf("cci-claim:%s:%d", hex.EncodeToString(txid[:])[:16], index),
		Ins:    []chainlogic.TxInFull{{TxIn: ins[0]}}, Outs: outs}
	c.mu.Lock()
	var oldU *chainlogic.UTXO
	for _, u := range c.utxos {
		if u.ChainID == self && string(u.Addr) == string(addr) {
			oldU = u
			break
		}
	}
	c.mu.Unlock()
	if oldU != nil {
		consIns := []chainlogic.TxIn{
			{Ref: oldU.TxID, Index: oldU.Index, Src: self},
			{Ref: txidNew, Index: 0, Src: self},
		}
		consOuts := []chainlogic.TxOut{{Amount: oldU.Amount + amount,
			Addr: addr, Dst: self}}
		cts := ts + 1
		ctid, cerr := chainlogic.TxID(self, consIns, consOuts, nil, cts)
		if cerr == nil {
			cons := &chainlogic.Tx{ChainID: self, TS: cts, TxID: ctid,
				Remark: fmt.Sprintf("consolidate:cci:%s:%d",
					hex.EncodeToString(txid[:])[:12], index),
				Ins:  []chainlogic.TxInFull{{TxIn: consIns[0]}, {TxIn: consIns[1]}},
				Outs: consOuts}
			if _, perr := c.SubmitPair(tx, cons); perr == nil {
				logfImport(s, "[%s] ✓ CCI pair landed and consolidated %s:%d -> %s (%d + %d)",
					self, hex.EncodeToString(txid[:])[:12], index, addrToJSON(addr),
					oldU.Amount, amount)
				return map[string]any{"ok": true, "txid": hex.EncodeToString(txidNew[:]),
					"paired_consolidate": hex.EncodeToString(ctid[:])}
			} else {
				logfImport(s, "[%s] CCI pairing skipped (%v), landing as a single tx", self, perr)
			}
		}
	}
	if _, err := c.Submit(tx, nil); err != nil {
		logfImport(s, "[%s] ✗ CCI auto-landing failed (%v); the self-heal thread will retry", self, err)
		return map[string]any{"ok": false, "error": err.Error()}
	}
	logfImport(s, "[%s] ✓ CCI auto-landed %s:%d -> %s (%d)", self,
		hex.EncodeToString(txid[:])[:12], index, addrToJSON(addr), amount)
	return map[string]any{"ok": true, "txid": hex.EncodeToString(txidNew[:])}
}
func (s *server) sweepPendingClaims() (claimed, failed int) {
	c := s.chain
	type pend struct {
		src    string
		txid   [headerhash.Size]byte
		index  uint64
		amount uint64
		addr   []byte
	}
	c.mu.Lock()
	var todo []pend
	seenClaim := map[string]bool{}
	for _, t := range c.mempool {
		for _, in := range t.Ins {
			if in.Src != t.ChainID {
				seenClaim[in.Src+"|"+hex.EncodeToString(in.Ref[:])+"|"+fmt.Sprint(in.Index)] = true
			}
		}
	}
	for k, u := range c.utxos {
		if u.ChainID == c.cfg.ChainID {
			continue
		}
		if seenClaim[k] {
			continue
		}
		todo = append(todo, pend{src: u.ChainID, txid: u.TxID, index: u.Index,
			amount: u.Amount, addr: u.Addr})
	}
	c.mu.Unlock()
	for _, p := range todo {
		r := s.claimImported(p.src, p.txid, p.index, p.amount, p.addr, c.cfg.ChainID)
		if okv, _ := r["ok"].(bool); okv {
			if al, _ := r["already"].(bool); !al {
				claimed++
			}
		} else {
			failed++
		}
	}
	return claimed, failed
}
func (c *Chain) forgetImported(src string, txid [headerhash.Size]byte, index uint64) {
	name := fmt.Sprintf("imp_%s_%s_%d", src, hex.EncodeToString(txid[:])[:16], index)
	st, err := openStoreIfExists(c.dir)
	if err != nil || st == nil {
		return
	}
	_ = st.DelExternal(refPrefix + name)
}
func (c *Chain) archiveCCIRef(height uint64, txIndex int, src string, txid [headerhash.Size]byte,
	index uint64) {
	impName := fmt.Sprintf("imp_%s_%s_%d", src, hex.EncodeToString(txid[:])[:16], index)
	blob, err := c.GetRef(impName)
	if err != nil || blob == nil {
		return
	}
	var rec map[string]any
	if json.Unmarshal(blob, &rec) != nil {
		return
	}
	if err := c.PutRef(fmt.Sprintf("s%d_%d", height, txIndex), blob); err != nil {
		return
	}
	if srcTx, ok := rec["src_tx"]; ok {
		if b, err := json.Marshal(srcTx); err == nil {
			_ = c.PutRef(fmt.Sprintf("r%d_%d", height, txIndex), b)
		}
	}
	c.forgetImported(src, txid, index)
}
func (c *Chain) cciRefsOfBlock(height uint64) []map[string]any {
	txs, err := blockTxFiles(c.dir, height)
	if err != nil {
		return nil
	}
	var out []map[string]any
	for j := range txs {
		for _, in := range txs[j].In {
			if in.Src == "" || in.Src == c.cfg.ChainID {
				continue
			}
			blob, err := c.GetRef(fmt.Sprintf("s%d_%d", height, j))
			if err != nil || blob == nil {
				continue
			}
			var rec map[string]any
			if json.Unmarshal(blob, &rec) != nil {
				continue
			}
			out = append(out, map[string]any{"tx_index_in_block": j, "rec": rec})
		}
	}
	return out
}
func (c *Chain) ChainID() string { return c.cfg.ChainID }
func nowUnix() int64 { return time.Now().Unix() }
func mustHex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}
func anySliceToHex(v []any) []string {
	out := make([]string, 0, len(v))
	for _, x := range v {
		out = append(out, fmt.Sprint(x))
	}
	return out
}
func toI64(v any) int64 {
	switch x := v.(type) {
	case float64:
		return int64(x)
	case int64:
		return x
	case int:
		return int64(x)
	case json.Number:
		n, _ := x.Int64()
		return n
	}
	return -1
}
func logfImport(_ *server, format string, args ...any) {
	log.Printf(format, args...)
}
func toAnySlice(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i := range x {
			out[i] = x[i]
		}
		return out
	}
	return nil
}
