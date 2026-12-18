package main
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"fabric/chainlogic"
	"fabric/headerhash"
)
type server struct {
	cfg        *NodeConfig
	dir        string
	chain      *Chain
	webDir     string
	mu         sync.Mutex
	registered bool
	synced     map[string]bool
	lastAttest map[string]any
}
func newServer(cfg *NodeConfig, webDir string) (*server, error) {
	ch, err := NewChain(cfg)
	if err != nil {
		return nil, err
	}
	return &server{cfg: cfg, dir: cfg.DataDir, chain: ch, webDir: webDir,
		synced: map[string]bool{}}, nil
}
func (s *server) submittedHeight(tip int) int {
	v := s.chain.MetaInt("submitted_height", -1)
	if v > tip {
		return tip
	}
	return v
}
func (s *server) setAttestErr(h uint64, msg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAttest = map[string]any{"height": h, "error": truncate(msg, 300)}
}
func (s *server) clearAttestErr() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastAttest = nil
}
func (s *server) lastAttestErr() any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastAttest == nil {
		return nil
	}
	return s.lastAttest
}
func (s *server) pendingHeights(tip, submitted int) []any {
	out := []any{}
	for h := submitted + 1; h <= tip; h++ {
		out = append(out, h)
	}
	return out
}
func (s *server) txJSON(txid string) (any, error) {
	pos, ok := s.chain.txidIndex[txid]
	if !ok {
		return nil, nil
	}
	height, idx := pos[0], pos[1]
	txs, err := blockTxFiles(s.dir, height)
	if err != nil || int(idx) >= len(txs) {
		return nil, nil
	}
	txRaw, err := json.Marshal(txs[idx])
	if err != nil {
		return nil, nil
	}
	hdr, err := s.headerAt(height)
	if err != nil {
		return nil, err
	}
	txids, err := txidsAt(s.dir, height)
	if err != nil {
		return nil, err
	}
	sibs, bits, _, err := headerhash.TxPath(txids, int(idx), 16, chainlogic.HashVariant())
	if err != nil {
		return nil, &ChainError{Status: 500, Code: "SPV_FAILED", Msg: err.Error()}
	}
	path := make([]string, 0, len(sibs))
	for _, b := range sibs {
		path = append(path, hex.EncodeToString(b[:]))
	}
	var txVal any
	if err := json.Unmarshal(txRaw, &txVal); err != nil {
		return nil, err
	}
	return map[string]any{
		"header": hdr,
		"tx":     txVal,
		"spv": map[string]any{"path": path, "sides": bits, "index": idx,
			"txroot": hdr.TxRoot, "leaf": txid},
	}, nil
}
func (s *server) headerAt(height uint64) (*HeaderRec, error) {
	if int(height) < len(s.chain.headers) {
		if rec := s.chain.headers[height]; rec.Height == height {
			out := rec
			return &out, nil
		}
	}
	for i := range s.chain.headers {
		if s.chain.headers[i].Height == height {
			out := s.chain.headers[i]
			return &out, nil
		}
	}
	return nil, fmt.Errorf("this node has no block at height %d", height)
}
func txidsAt(dir string, height uint64) ([][]byte, error) {
	txs, err := blockTxFiles(dir, height)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(txs))
	for i := range txs {
		id, err := hex.DecodeString(txs[i].TxID)
		if err != nil || len(id) != headerhash.Size {
			return nil, fmt.Errorf("block h%d has an invalid txid at index %d: %q", height, i, txs[i].TxID)
		}
		out = append(out, id)
	}
	return out, nil
}
func (s *server) yState() (map[string]any, error) {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(strings.TrimRight(s.cfg.YURL, "/") + "/state")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return v, nil
}
func (s *server) register() (any, error) {
	if st, err := s.yState(); err == nil {
		if chains, ok := st["chains"].(map[string]any); ok {
			if prev, ok := chains[s.cfg.ChainID].(map[string]any); ok {
				purl, _ := prev["url"].(string)
				ph := -1
				if fv, ok := prev["last_height"].(float64); ok {
					ph = int(fv)
				}
				if purl != "" && purl != s.cfg.SelfURL && ph >= 0 &&
					os.Getenv("DEMO_X_FORCE_REGISTER") == "" {
					return map[string]any{
						"ok":   false,
						"code": "CHAIN_URL_CONFLICT",
						"error": fmt.Sprintf("y already registered %s as %s (%d blocks in place) while this instance is %s => refusing to overwrite. "+
							"to take over this chain deliberately: bash run.sh reset, or restart this node with DEMO_X_FORCE_REGISTER=1.",
							s.cfg.ChainID, purl, ph+1, s.cfg.SelfURL),
					}, nil
				}
			}
		}
	}
	payload := map[string]any{"chain_id": s.cfg.ChainID, "url": s.cfg.SelfURL}
	if os.Getenv("DEMO_X_FORCE_REGISTER") != "" {
		payload["force"] = true
	}
	body, _ := json.Marshal(payload)
	resp, err := http.Post(strings.TrimRight(s.cfg.YURL, "/")+"/register",
		"application/json", bytes.NewReader(body))
	if err != nil {
		return map[string]any{"error": err.Error()}, nil
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var v map[string]any
	if json.Unmarshal(raw, &v) != nil {
		return map[string]any{"error": string(raw)}, nil
	}
	if okv, _ := v["ok"].(bool); okv {
		s.mu.Lock()
		s.registered = true
		s.mu.Unlock()
	}
	return v, nil
}
func (s *server) authorize(body map[string]any) (any, error) {
	raw, _ := json.Marshal(body)
	resp, err := http.Post(strings.TrimRight(s.cfg.YURL, "/")+"/authorize",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		return nil, &ChainError{Status: 502, Code: "UPSTREAM_UNREACHABLE",
			Msg: fmt.Sprintf("upstream %s/authorize unreachable: %v", s.cfg.YURL, err)}
	}
	defer resp.Body.Close()
	raw, _ = io.ReadAll(resp.Body)
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return map[string]any{"error": string(raw)}, nil
	}
	if leaf, ok := m["leaf"]; ok && leaf != nil && fmt.Sprint(leaf) != "" {
		out := map[string]any{"ok": true}
		for k, v := range m {
			out[k] = v
		}
		if _, has := out["payload"]; !has {
			if au, ok := out["auth"].(map[string]any); ok {
				out["payload"] = au["payload"]
			}
		}
		return out, nil
	}
	if resp.StatusCode >= 400 {
		msg := ""
		if v, ok := m["error"].(string); ok && v != "" {
			msg = v
		} else if v, ok := m["reason"].(string); ok && v != "" {
			msg = v
		} else {
			msg = strings.TrimSpace(string(raw))
		}
		if len([]rune(msg)) > 240 {
			msg = string([]rune(msg)[:240])
		}
		code := "UPSTREAM_HTTP"
		if v, ok := m["code"].(string); ok && v != "" {
			code = v
		}
		status := resp.StatusCode
		if status < 400 || status >= 500 {
			status = 503
		}
		return nil, &ChainError{Status: status, Msg: fmt.Sprintf(
			"upstream %s/authorize returned %d: %s", s.cfg.YURL, resp.StatusCode, msg), Code: code}
	}
	return m, nil
}
func (s *server) syncedSeen(k string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.synced[k]
}
func (s *server) markSynced(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.synced[k] = true
}
func (s *server) signerKey(signer string) (*big.Int, string, bool) {
	if p, has := s.cfg.Priv[signer]; has {
		return p, s.cfg.Pub[signer], true
	}
	b, err := addrFromJSON(signer)
	if err != nil {
		return nil, "", false
	}
	if len(b) == 65 && b[0] == 0x04 {
		want := hex.EncodeToString(b)
		for name, pub := range s.cfg.Pub {
			if pub == want {
				return s.cfg.Priv[name], pub, true
			}
		}
		return nil, "", false
	}
	d := chainlogic.DeriveUserPriv(s.cfg.UserMaster.String(), string(b))
	return d, hex.EncodeToString(chainlogic.PubFromPriv(d)), true
}
