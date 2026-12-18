package main
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"fabric/chainlogic"
)
func teeSigner() string {
	if v := os.Getenv("POC_TEE_SIGN"); v != "" {
		return v
	}
	if exe, err := os.Executable(); err == nil {
		if real, e := filepath.EvalSymlinks(exe); e == nil {
			exe = real
		}
		cand := filepath.Join(filepath.Dir(exe), "..", "..", "chain", "tee_sign_stdin.py")
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return filepath.Join("chain", "tee_sign_stdin.py")
}
func (c *Chain) SetMetaInt(key string, n int) error {
	st, err := openStoreIfExists(c.dir)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("keydb not initialized (%s/keydb)", c.dir)
	}
	b, _ := json.Marshal(n)
	return st.SetMeta(key, b)
}
func (c *Chain) yAuthSPV(leafHex string) (map[string]any, error) {
	u := strings.TrimRight(c.cfg.YURL, "/") + "/auth?hash=" + leafHex
	cl := &http.Client{Timeout: 5 * time.Second}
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
func (c *Chain) blockData(height uint64) (map[string]any, error) {
	if int(height) >= len(c.headers) {
		return nil, fmt.Errorf("this node has no block at height %d", height)
	}
	rec := c.headers[height]
	txs, err := blockTxFiles(c.dir, height)
	if err != nil {
		return nil, err
	}
	txD := make([]map[string]any, 0, len(txs))
	authRaw := make([]any, 0, len(txs))
	for i := range txs {
		t := &txs[i]
		m := map[string]any{"chain_id": t.ChainID, "remark": t.Remark,
			"ts": t.TS, "txid": t.TxID,
			"in": []any{}, "out": []any{}}
		for _, in := range t.In {
			im := map[string]any{"ref": in.Ref, "index": in.Index, "src": in.Src}
			if len(in.Permit) > 0 && string(in.Permit) != "null" {
				var pv any
				if json.Unmarshal(in.Permit, &pv) == nil {
					im["permit"] = pv
				}
			} else {
				im["permit"] = nil
			}
			m["in"] = append(m["in"].([]any), im)
		}
		for _, o := range t.Out {
			m["out"] = append(m["out"].([]any), map[string]any{
				"amount": o.Amount, "addr": o.Addr, "dst": o.Dst})
		}
		if len(t.Auth) > 0 && string(t.Auth) != "null" {
			var av any
			if json.Unmarshal(t.Auth, &av) == nil {
				m["auth"] = av
				m["is_mint"] = len(t.In) == 0
				m["is_burn"] = len(t.Out) == 0
			}
		}
		txD = append(txD, m)
		var raw any
		if len(t.Auth) > 0 && string(t.Auth) != "null" {
			var av any
			if json.Unmarshal(t.Auth, &av) == nil {
				if auth := authFromBody(av); auth != nil {
					if ah, err := chainlogic.AuthHash(auth); err == nil {
						q, err := c.yAuthSPV(hex.EncodeToString(ah[:]))
						if err != nil {
							return nil, fmt.Errorf("failed to fetch auth SPV (h%d tx%d): %w", height, i, err)
						}
						if q == nil {
							return nil, fmt.Errorf("authorization is not on the y chain yet (h%d tx%d)", height, i)
						}
						raw = q
					}
				}
			}
		}
		authRaw = append(authRaw, raw)
	}
	blockMark := any(c.markFor())
	var cciMats []map[string]any
	for _, ent := range c.cciRefsOfBlock(height) {
		rec, _ := ent["rec"].(map[string]any)
		if rec == nil {
			continue
		}
		src, _ := rec["src"].(string)
		spvH := toI64(rec["spv_height"])
		q, err := c.yInclusion(src, uint64(spvH))
		if err != nil || q == nil {
			return nil, fmt.Errorf(
				"a block with CCI needs the level-1 SPV (tree_y path) for %s h%d from y, currently unavailable: %v",
				src, spvH, err)
		}
		sibs, _ := q["siblings"].([]any)
		tySibs, _ := q["tree_y_siblings"].([]any)
		if len(tySibs) == 0 {
			return nil, fmt.Errorf(
				"y's /inclusion is missing the tree_y path (%s h%d) -- is the y side not upgraded to tree_y yet?",
				src, spvH)
		}
		yh, _ := rec["y_header"].(map[string]any)
		if yh != nil {
			if cur, ok := blockMark.(string); ok && cur != "" && cur != fmt.Sprint(yh["hash"]) {
				return nil, fmt.Errorf(
					"CCI entries in the same block reference different y blocks (%s... vs %s...) => mark is ambiguous",
					cur[:12], fmt.Sprint(yh["hash"])[:12])
			}
			blockMark = fmt.Sprint(yh["hash"])
		}
		cciMats = append(cciMats, map[string]any{
			"src": src, "txid": rec["txid"], "index": rec["index"],
			"src_tx": rec["src_tx"], "x_header": rec["x_header"],
			"tx_sib": anySliceToHex(toAnySlice(rec["tx_sib"])), "tx_index": rec["tx_index"],
			"yh": yh, "y_tee": rec["y_tee"],
			"h_sib": anySliceToHex(sibs), "y_index": q["index"],
			"tree_y_siblings": anySliceToHex(tySibs),
			"tree_y_root":     q["tree_y_root"],
		})
	}
	return map[string]any{
		"config":   c.cfg.Path,
		"chain_id": c.cfg.ChainID,
		"header": map[string]any{"chain_id": rec.ChainID, "height": rec.Height,
			"prev": rec.Prev, "txroot": rec.TxRoot, "ts": rec.TS},
		"txs":      txD,
		"auth_raw": authRaw,
		"mark": blockMark,
		"cci": cciMats,
	}, nil
}
func (c *Chain) markFor() int {
	var total uint64
	for _, u := range c.utxos {
		total += u.Amount
	}
	if total > 0 {
		return 2
	}
	return 3
}
func teeSign(bd map[string]any) (map[string]any, error) {
	script := teeSigner()
	if _, err := os.Stat(script); err != nil {
		return nil, fmt.Errorf("TEE adapter script unavailable (%s): %w", script, err)
	}
	in, _ := json.Marshal(bd)
	cmd := exec.Command("python3", script)
	cmd.Dir = filepath.Dir(script)
	cmd.Stdin = bytes.NewReader(in)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if out.Len() == 0 {
			return nil, fmt.Errorf("TEE adapter script exited: %v (%s)", err,
				truncate(errb.String(), 400))
		}
	}
	var r struct {
		OK    bool           `json:"ok"`
		Tee   map[string]any `json:"tee"`
		Err   string         `json:"error"`
		Refus map[string]any `json:"refused_reasons"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return nil, fmt.Errorf("adapter script output is not JSON: %s", truncate(out.String(), 200))
	}
	if !r.OK || r.Tee == nil {
		msg := r.Err
		if len(r.Refus) > 0 {
			b, _ := json.Marshal(r.Refus)
			msg += " reject reason=" + truncate(string(b), 300)
		}
		return nil, fmt.Errorf("%s", msg)
	}
	return r.Tee, nil
}
func (s *server) submitOne(h uint64) (bool, bool, error) {
	bd, err := s.chain.blockData(h)
	if err != nil {
		return false, true, err
	}
	mode := proofModeDebug(s, proofModeOf(s))
	var tee map[string]any
	if mode != "zk" {
		if teeNativeEnabled() {
			tee, err = s.chain.teeAttest(bd)
		} else {
			tee, err = teeSign(bd)
		}
		if err != nil {
			if isPoint0bLag(err.Error()) {
				s.tryResyncTEEMembers()
			}
			s.setAttestErr(h, err.Error())
			return false, true, err
		}
		if lst, ok := tee["refused"].([]string); ok && len(lst) > 0 {
			s.tryResyncTEEMembers()
		}
		s.clearAttestErr()
	}
	hdr := bd["header"].(map[string]any)
	body := map[string]any{
		"header": map[string]any{"chain_id": hdr["chain_id"], "height": hdr["height"],
			"prev": hdr["prev"], "txroot": hdr["txroot"], "ts": hdr["ts"]},
		"chain_url": s.cfg.SelfURL,
	}
	if tee != nil {
		body["header"].(map[string]any)["mark"] = tee["mark"]
		body["tee"] = tee
	}
	if mode != "tee" {
		proof, perr := s.buildProofForBlock(h)
		if perr != nil {
			return false, true, fmt.Errorf("proving failed (h%d): %w", h, perr)
		}
		body["proof"] = proof
		if os.Getenv("POC_DUMP_PROOF") != "" {
			if raw, je := json.Marshal(proof); je == nil {
				_ = os.WriteFile("/tmp/go_proof_last.json", raw, 0644)
			}
		}
		body["header"].(map[string]any)["mark"] = proof.Public["mark"]
	}
	if auths := s.blockAuths(h); len(auths) > 0 {
		body["auths"] = auths
	}
	raw, _ := json.Marshal(body)
	if os.Getenv("POC_DUMP_PROOF") != "" {
		_ = os.WriteFile("/tmp/go_submit_body.json", raw, 0644)
	}
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Post(strings.TrimRight(s.cfg.YURL, "/")+"/submit_block",
		"application/json", bytes.NewReader(raw))
	if err != nil {
		return false, true, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		return false, true, fmt.Errorf("y response is not JSON: %s", truncate(string(out), 200))
	}
	if okv, _ := m["accepted"].(bool); okv {
		return true, false, nil
	}
	reason := fmt.Sprint(m["reason"])
	code := fmt.Sprint(m["code"])
	if code == "ALREADY_SUBMITTED" || strings.Contains(reason, "already submitted") {
		return true, false, nil
	}
	return false, true, fmt.Errorf("y rejected h%d: %s", h, truncate(reason, 200))
}
func (s *server) blockAuths(h uint64) []any {
	txs, err := blockTxFiles(s.chain.dir, h)
	if err != nil {
		return nil
	}
	out := make([]any, 0, len(txs))
	for i := range txs {
		if len(txs[i].Auth) == 0 || string(txs[i].Auth) == "null" {
			continue
		}
		var av any
		if json.Unmarshal(txs[i].Auth, &av) == nil {
			out = append(out, av)
		}
	}
	return out
}
func (s *server) yLastHeight() (int64, bool) {
	v, err := s.yGet("/state", nil)
	if err != nil {
		return 0, false
	}
	m, ok := v.(map[string]any)
	if !ok {
		return 0, false
	}
	ch, ok := m["chains"].(map[string]any)
	if !ok {
		return 0, false
	}
	one, ok := ch[s.cfg.ChainID].(map[string]any)
	if !ok {
		return 0, false
	}
	switch x := one["last_height"].(type) {
	case float64:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, e := x.Int64()
		return n, e == nil
	}
	return 0, false
}
func (s *server) SubmitTick() (int, error) {
	hs, err := loadHeaders(s.chain.dir)
	if err != nil {
		return 0, err
	}
	if len(hs) == 0 {
		return 0, nil
	}
	tip := len(hs) - 1
	sub := s.submittedHeight(tip)
	done := 0
	for h := sub + 1; h <= tip; h++ {
		ok, _, err := s.submitOne(uint64(h))
		if !ok {
			if err != nil {
				if isPoint0bLag(err.Error()) {
					if yh, okY := s.yLastHeight(); okY && yh < int64(sub) {
						log.Printf("[x] checkpoint rolled back: submitted_height %d -> %d (the enclave cursor lags behind)", sub, yh)
						_ = s.chain.SetMetaInt("submitted_height", int(yh))
					}
				}
				return done, err
			}
			return done, nil
		}
		if err := s.chain.SetMetaInt("submitted_height", h); err != nil {
			return done, err
		}
		done++
	}
	return done, nil
}
func isPoint0bLag(s string) bool {
	return strings.Contains(s, "point 0b") && strings.Contains(s, "not contiguous")
}
