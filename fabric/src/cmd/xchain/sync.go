package main
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"fabric/chainlogic"
	"fabric/headerhash"
)
func verifyProof(cfg *NodeConfig, hdr map[string]any, proof any) (bool, error) {
	if script := os.Getenv("POC_ZK_VERIFY"); script != "" {
		return verifyProofViaScript(script, hdr, proof)
	}
	pm, ok := proof.(map[string]any)
	if !ok {
		return false, fmt.Errorf("proof is not an object: %T", proof)
	}
	p := chainlogic.DefaultZKParams()
	if cfg != nil {
		if v, ok := cfg.Params["chains"].(float64); ok && v > 0 {
			p = p.WithSrcChains(int(v))
		}
	}
	exe := chainlogic.ZKBinary()
	if _, err := os.Stat(exe); err != nil {
		return false, fmt.Errorf("zk_binius unavailable (%s): %w", exe, err)
	}
	return chainlogic.ZKVerify(pm, hdr, p, exe), nil
}
func verifyProofViaScript(script string, hdr map[string]any, proof any) (bool, error) {
	if _, err := os.Stat(script); err != nil {
		return false, fmt.Errorf("ZK verifier unavailable (%s): %w", script, err)
	}
	in, _ := json.Marshal(map[string]any{"header": hdr, "proof": proof})
	cmd := exec.Command("python3", script)
	cmd.Stdin = bytes.NewReader(in)
	cmd.Dir = filepath.Dir(script)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return false, fmt.Errorf("verifier exited: %v (%s)", err, truncate(errb.String(), 160))
	}
	var r struct {
		OK  bool   `json:"ok"`
		Err string `json:"error"`
	}
	if err := json.Unmarshal(out.Bytes(), &r); err != nil {
		return false, fmt.Errorf("verifier output is not JSON: %s", truncate(out.String(), 160))
	}
	if r.Err != "" {
		return false, fmt.Errorf("verifier error: %s", r.Err)
	}
	return r.OK, nil
}
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
func hSyncImpl(c *reqCtx) (any, error) {
	s := c.srv
	base := s.cfg.YURL
	resp, err := yGetJSON(base + "/headers")
	if err != nil {
		return map[string]any{"error": "failed to reach y: " + err.Error()}, nil
	}
	list, _ := resp.([]any)
	imported := []any{}
	skipped := []any{}
	proofOK, proofFail := 0, 0
	for _, it := range list {
		h, _ := it.(map[string]any)
		if h == nil {
			continue
		}
		cid, _ := h["chain_id"].(string)
		if cid == s.cfg.ChainID {
			continue
		}
		height := toU64(h["height"])
		key := cid + "|" + fmt.Sprint(height)
		if s.syncedSeen(key) {
			continue
		}
		prev, _ := hex.DecodeString(fmt.Sprint(h["prev"]))
		txroot, _ := hex.DecodeString(fmt.Sprint(h["txroot"]))
		xhh, err := headerhash.HeaderHash(cid, height, prev, txroot,
			int64(toU64(h["ts"])), chainlogic.HashVariant())
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s h%d invalid header: %v", cid, height, err))
			continue
		}
		rec, err := yGetJSON(base + "/proof_by_hash?hash=" + url.QueryEscape(hex.EncodeToString(xhh[:])))
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("failed to fetch proof %s: %v", cid, err))
			continue
		}
		m, _ := rec.(map[string]any)
		var proof any
		if m != nil {
			proof = m["proof"]
		}
		if proof == nil {
			skipped = append(skipped, fmt.Sprintf("failed to fetch proof %s h%d (external store has no such hash)", cid, height))
			continue
		}
		ok, err := verifyProof(s.cfg, h, proof)
		if err != nil {
			skipped = append(skipped, fmt.Sprintf("%s h%d verification unavailable: %v", cid, height, err))
			continue
		}
		if !ok {
			proofFail++
			skipped = append(skipped, fmt.Sprintf("%s h%d invalid proof", cid, height))
			continue
		}
		s.markSynced(key)
		proofOK++
	}
	return map[string]any{"ok": true, "imported": imported, "skipped": skipped,
		"proof_ok": proofOK, "proof_fail": proofFail}, nil
}
