package main
import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
	"fabric/chainlogic"
	"fabric/teec"
)
var (
	teeCliMu sync.Mutex
	teeCli   *teec.Client
)
func teeNativeEnabled() bool { return os.Getenv("POC_TEE_SIGN") == "" }
func (c *Chain) teeClientLazy() (*teec.Client, error) {
	teeCliMu.Lock()
	defer teeCliMu.Unlock()
	if teeCli != nil {
		return teeCli, nil
	}
	cfg, err := c.loadTEEConfig()
	if err != nil {
		return nil, err
	}
	cli, err := teec.New(cfg)
	if err != nil {
		return nil, err
	}
	fmt.Printf("[teec] native TEE client ready: members=%v t=%d state_dir=%s\n",
		cfg.Members, cfg.T, cfg.StateDir)
	teeCli = cli
	return cli, nil
}
func (c *Chain) loadTEEConfig() (teec.Config, error) {
	var out teec.Config
	root := c.cfg.Root
	path := root + "/config.tee.json"
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, fmt.Errorf("failed to read %s (required in TEE mode): %w", path, err)
	}
	var doc struct {
		Threshold struct {
			T int `json:"t"`
			N int `json:"n"`
		} `json:"threshold"`
		Members   []string          `json:"members"`
		Endpoints map[string]string `json:"endpoints"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out, fmt.Errorf("failed to parse %s: %w", path, err)
	}
	reg := map[string]string{}
	if rawNode, err := os.ReadFile(c.cfg.Path); err == nil {
		var top map[string]any
		if json.Unmarshal(rawNode, &top) == nil {
			if y, ok := top["y"].(map[string]any); ok {
				if v, ok := y["tee_bls_pubkeys"].(map[string]any); ok {
					for k, p := range v {
						reg[k] = fmt.Sprint(p)
					}
				}
			}
			if t, ok := top["tee"].(map[string]any); ok {
				if v, ok := t["bls_pubkeys"].(map[string]any); ok {
					for k, p := range v {
						reg[k] = fmt.Sprint(p)
					}
				}
			}
		}
	}
	if len(reg) == 0 {
		return out, fmt.Errorf("this node's config has no y.tee_bls_pubkeys (member pubkey registry): run tee/keygen.py first")
	}
	out.Members = doc.Members
	out.Endpoints = doc.Endpoints
	out.T = doc.Threshold.T
	out.Pubkeys = reg
	out.StateDir = c.cfg.Root + "/data/tee"
	if v := os.Getenv("POC_TEE_STATE_DIR"); v != "" {
		out.StateDir = v
	}
	if v := os.Getenv("POC_TEE_SNAPSHOT_EVERY"); v != "" {
		fmt.Sscanf(v, "%d", &out.SnapEvery)
	}
	if v := os.Getenv("POC_TEE_LOAD_CHUNK_LIMIT"); v != "" {
		fmt.Sscanf(v, "%d", &out.ChunkLimit)
	}
	out.Logf = func(f string, a ...any) { fmt.Printf("[teec] "+f+"\n", a...) }
	return out, nil
}
func (c *Chain) teeAttest(bd map[string]any) (map[string]any, error) {
	cli, err := c.teeClientLazy()
	if err != nil {
		return nil, err
	}
	hdr, ok := bd["header"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("block_data is missing header")
	}
	in, need, err := c.buildTEEInput(bd)
	if err != nil {
		return nil, err
	}
	seg, err := cli.YChainNew(c.cfg.ChainID, need, c.yHeadersSeg)
	if err != nil {
		return nil, err
	}
	in.YChainNew = seg
	blockData, _, err := teec.BuildBlockData(*in)
	if err != nil {
		return nil, err
	}
	return cli.Attest(c.cfg.ChainID, hdr, blockData)
}
func (c *Chain) buildTEEInput(bd map[string]any) (*teec.BuildInput, int, error) {
	in := &teec.BuildInput{ChainID: c.cfg.ChainID}
	in.Header, _ = bd["header"].(map[string]any)
	if in.Header == nil {
		return nil, -1, fmt.Errorf("block_data is missing header")
	}
	if v, ok := bd["txs"].([]map[string]any); ok {
		in.Txs = v
	} else if v, ok := bd["txs"].([]any); ok {
		for _, it := range v {
			if m, ok := it.(map[string]any); ok {
				in.Txs = append(in.Txs, m)
			}
		}
	}
	in.AuthRaw, _ = bd["auth_raw"].([]any)
	if v, ok := bd["cci"].([]map[string]any); ok {
		in.CCIMats = v
	} else if v, ok := bd["cci"].([]any); ok {
		for _, it := range v {
			if m, ok := it.(map[string]any); ok {
				in.CCIMats = append(in.CCIMats, m)
			}
		}
	}
	in.Mark = bd["mark"]
	in.YPubkey = c.cfg.YPubkey
	if c.cfg.NodeSalt != "" {
		if hexSalt, err := chainlogic.DeriveBalSalt(c.cfg.NodeSalt); err == nil {
			if v, err := teec.SlotHex(hexSalt); err == nil {
				in.BalSalt = v.String()
			}
		}
	}
	par := zkParams(c.cfg)
	in.YDepth, in.TreeYDepth = par.YDepth, par.TreeY
	need := -1
	for _, it := range in.AuthRaw {
		if m, ok := it.(map[string]any); ok {
			if h, ok := m["y_height"]; ok {
				if n, err := toI64Err(h); err == nil && int(n) > need {
					need = int(n)
				}
			}
		}
	}
	for _, cm := range in.CCIMats {
		if yh, ok := cm["yh"].(map[string]any); ok {
			if h, ok := yh["height"]; ok {
				if n, err := toI64Err(h); err == nil && int(n) > need {
					need = int(n)
				}
			}
		}
	}
	return in, need, nil
}
func (c *Chain) yHeadersSeg(from, to int) ([]any, error) {
	u := fmt.Sprintf("%s/y_headers?from=%d&to=%d",
		strings.TrimRight(c.cfg.YURL, "/"), from, to)
	cl := &http.Client{Timeout: 10 * time.Second}
	resp, err := cl.Get(u)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, fmt.Errorf("y_headers response is not JSON: %w", err)
	}
	if ok, _ := m["ok"].(bool); !ok {
		return nil, fmt.Errorf("%v", m["error"])
	}
	arr, _ := m["y_headers"].([]any)
	return arr, nil
}
func toI64Err(v any) (int64, error) {
	switch n := v.(type) {
	case float64:
		return int64(n), nil
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case json.Number:
		return n.Int64()
	}
	return 0, fmt.Errorf("not a number: %T", v)
}
