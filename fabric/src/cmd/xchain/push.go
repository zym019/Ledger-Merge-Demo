package main
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
	"fabric/chainlogic"
	"fabric/headerhash"
)
type ccoEntry struct {
	Height  uint64
	TxIndex int
	OutIdx  int
	TxID    string
	Dst     string
}
func pushedKey(src, txid string, idx int) string {
	return fmt.Sprintf("cco_pushed|%s|%s|%d", src, txid, idx)
}
func (c *Chain) registerCCOLocked(height uint64, txs []*chainlogic.Tx) {
	if c.pendingCCO == nil {
		c.pendingCCO = map[string]ccoEntry{}
	}
	for ti, t := range txs {
		for oi, o := range t.Outs {
			if o.Dst == "" || o.Dst == c.cfg.ChainID {
				continue
			}
			key := pushedKey(c.cfg.ChainID, hex.EncodeToString(t.TxID[:]), oi)
			if c.pushedSeen[key] {
				continue
			}
			c.pendingCCO[key] = ccoEntry{Height: height, TxIndex: ti, OutIdx: oi,
				TxID: hex.EncodeToString(t.TxID[:]), Dst: o.Dst}
		}
	}
}
func (c *Chain) rebuildPendingCCO() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pendingCCO = map[string]ccoEntry{}
	for h := range c.headers {
		txs, err := blockTxFiles(c.dir, uint64(h))
		if err != nil {
			continue
		}
		out := make([]*chainlogic.Tx, 0, len(txs))
		for i := range txs {
			t, err := txFromFile(&txs[i])
			if err != nil {
				continue
			}
			out = append(out, t)
		}
		c.registerCCOLocked(uint64(h), out)
	}
}
func (c *Chain) loadPushed() map[string]bool {
	out := map[string]bool{}
	st, err := openStoreIfExists(c.dir)
	if err != nil || st == nil {
		return out
	}
	keys, err := st.ListMetaPrefix("cco_pushed|")
	if err != nil {
		return out
	}
	for _, k := range keys {
		out[k] = true
	}
	return out
}
func (c *Chain) markPushed(key string) {
	c.mu.Lock()
	if c.pushedSeen == nil {
		c.pushedSeen = map[string]bool{}
	}
	c.pushedSeen[key] = true
	delete(c.pendingCCO, key)
	c.mu.Unlock()
	if err := c.SetMetaBytes(key, []byte("1")); err != nil {
		return
	}
}
func (c *Chain) SetMetaBytes(key string, v []byte) error {
	st, err := openStoreIfExists(c.dir)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("keydb not initialized")
	}
	return st.SetMeta(key, v)
}
func (s *server) peerURL(dst string) string {
	if u, ok := s.cfg.PeerURLs[dst]; ok && u != "" {
		return u
	}
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get(strings.TrimRight(s.cfg.YURL, "/") + "/headers")
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var hs []map[string]any
	if json.NewDecoder(resp.Body).Decode(&hs) != nil {
		return ""
	}
	for _, h := range hs {
		if cid, _ := h["chain_id"].(string); cid == dst {
			if u, _ := h["chain_url"].(string); u != "" {
				return u
			}
		}
	}
	return ""
}
func (c *Chain) yInclusion(chainID string, height uint64) (map[string]any, error) {
	u := fmt.Sprintf("%s/inclusion?chain_id=%s&height=%d",
		strings.TrimRight(c.cfg.YURL, "/"), chainID, height)
	cl := &http.Client{Timeout: 8 * time.Second}
	resp, err := cl.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, err
	}
	if okv, _ := m["exists"].(bool); !okv {
		return nil, nil
	}
	return m, nil
}
func (s *server) buildPushPayload(e ccoEntry, q map[string]any) (map[string]any, error) {
	c := s.chain
	c.mu.Lock()
	if int(e.Height) >= len(c.headers) {
		c.mu.Unlock()
		return nil, fmt.Errorf("this node has no block at height %d", e.Height)
	}
	rec := c.headers[e.Height]
	c.mu.Unlock()
	txs, err := blockTxFiles(c.dir, e.Height)
	if err != nil {
		return nil, err
	}
	if e.TxIndex >= len(txs) {
		return nil, fmt.Errorf("block h%d has only %d txs, cannot get tx_index=%d", e.Height, len(txs), e.TxIndex)
	}
	srcTx := &txs[e.TxIndex]
	if e.OutIdx >= len(srcTx.Out) {
		return nil, fmt.Errorf("the tx has only %d outputs, cannot get out_index=%d", len(srcTx.Out), e.OutIdx)
	}
	out := srcTx.Out[e.OutIdx]
	txids := make([][]byte, 0, len(txs))
	for i := range txs {
		b, err := hex.DecodeString(txs[i].TxID)
		if err != nil || len(b) != headerhash.Size {
			return nil, fmt.Errorf("block h%d has an invalid txid at index %d", e.Height, i)
		}
		txids = append(txids, b)
	}
	sibs, _, _, err := headerhash.TxPath(txids, e.TxIndex, 16, chainlogic.HashVariant())
	if err != nil {
		return nil, fmt.Errorf("level-2 SPV computation failed: %w", err)
	}
	path := make([]string, 0, len(sibs))
	for _, b := range sibs {
		path = append(path, hex.EncodeToString(b[:]))
	}
	mark := q["mark"]
	if mark == nil {
		mark = c.markFor()
	}
	srcTxObj, err := txFromFile(srcTx)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the source tx: %w", err)
	}
	return map[string]any{
		"src": c.cfg.ChainID, "txid": e.TxID, "index": e.OutIdx,
		"amount": out.Amount, "addr": out.Addr, "dst": out.Dst,
		"src_tx": txToJSON(srcTxObj),
		"x_header": map[string]any{"chain_id": rec.ChainID, "height": rec.Height,
			"prev": rec.Prev, "txroot": rec.TxRoot, "ts": rec.TS,
			"hash": rec.Hash, "mark": mark},
		"tx_spv": map[string]any{"out_index": e.OutIdx, "tx_index": e.TxIndex,
			"siblings": path, "txroot": rec.TxRoot, "leaf": e.TxID},
		"y_header": q["y_header"],
		"y_tee":    q["y_tee"],
		"y_inclusion": map[string]any{"y_height": q["y_height"], "index": q["index"],
			"included_root": q["included_root"], "siblings": q["siblings"]},
	}, nil
}
func (s *server) PushTick() (int, int) {
	c := s.chain
	c.mu.Lock()
	entries := make([]ccoEntry, 0, len(c.pendingCCO))
	keys := make([]string, 0, len(c.pendingCCO))
	for k, e := range c.pendingCCO {
		keys = append(keys, k)
		entries = append(entries, e)
	}
	c.mu.Unlock()
	if len(entries) == 0 {
		return 0, 0
	}
	sent, tried := 0, 0
	qCache := map[uint64]map[string]any{}
	for i, e := range entries {
		q, ok := qCache[e.Height]
		if !ok {
			var err error
			q, err = c.yInclusion(c.cfg.ChainID, e.Height)
			if err != nil {
				q = nil
			}
			qCache[e.Height] = q
		}
		if q == nil {
			continue
		}
		url := s.peerURL(e.Dst)
		if url == "" {
			continue
		}
		tried++
		payload, err := s.buildPushPayload(e, q)
		if err != nil {
			log.Printf("[%s] push %s:%d skipped: %v", c.cfg.ChainID, e.TxID[:12], e.OutIdx, err)
			continue
		}
		body, _ := json.Marshal(payload)
		cl := &http.Client{Timeout: 20 * time.Second}
		resp, err := cl.Post(strings.TrimRight(url, "/")+"/import",
			"application/json", bytes.NewReader(body))
		if err != nil {
			log.Printf("[%s] push %s:%d -> %s failed (retry next round): %v",
				c.cfg.ChainID, e.TxID[:12], e.OutIdx, e.Dst, err)
			continue
		}
		var rep map[string]any
		derr := json.NewDecoder(resp.Body).Decode(&rep)
		resp.Body.Close()
		if derr != nil || resp.StatusCode >= 400 {
			detail, _ := json.Marshal(rep)
			log.Printf("[%s] push %s:%d -> %s rejected (HTTP %d): %s",
				c.cfg.ChainID, e.TxID[:12], e.OutIdx, e.Dst, resp.StatusCode,
				truncate(string(detail), 240))
			continue
		}
		if okv, _ := rep["ok"].(bool); okv {
			c.markPushed(keys[i])
			sent++
			if dup, _ := rep["duplicate"].(bool); !dup {
				log.Printf("[%s] ✓ pushed cross-chain output %s:%d (%d -> %s)",
					c.cfg.ChainID, e.TxID[:12], e.OutIdx,
					uint64Of(payload["amount"]), e.Dst)
			}
		} else {
			log.Printf("[%s] push rejected by %s: %v", c.cfg.ChainID, e.Dst, rep["error"])
		}
	}
	return sent, tried
}
func uint64Of(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case int:
		return uint64(x)
	case float64:
		return uint64(x)
	}
	return 0
}
