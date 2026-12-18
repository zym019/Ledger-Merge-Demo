package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"fabric/chainlogic"
)
type NodeConfig struct {
	Path       string
	Root       string
	ChainID    string
	Num        int
	BindHost   string
	Port       int
	DataDir    string
	SelfURL    string
	YURL       string
	YPubkey    string
	NodeSalt   string
	Accounts   []string
	Priv       map[string]*big.Int
	Pub        map[string]string
	UserMaster *big.Int
	BLSMaster *big.Int
	BLSPub    string
	BlockInterval float64
	ProofMode     string
	ZKTries       int
	TEE           map[string]any
	Threshold     struct {
		T, N    int
		Members []string
	}
	Params map[string]any
	Raw    map[string]any
	PeerURLs map[string]string
}
func LoadNodeConfig(path string) (*NodeConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	c := &NodeConfig{Path: path, Root: filepath.Dir(path), Raw: top,
		Priv: map[string]*big.Int{}, Pub: map[string]string{},
		PeerURLs: map[string]string{}}
	if pu, ok := top["peer_urls"].(map[string]any); ok {
		for k, v := range pu {
			if s, ok := v.(string); ok && s != "" {
				c.PeerURLs[k] = s
			}
		}
	}
	node, _ := top["node"].(map[string]any)
	if node == nil {
		return nil, fmt.Errorf("config is missing the node section")
	}
	c.ChainID, _ = node["id"].(string)
	c.BindHost, _ = node["host"].(string)
	if c.BindHost == "" {
		c.BindHost = "0.0.0.0"
	}
	if v, ok := node["num"].(float64); ok {
		c.Num = int(v)
	}
	if v, ok := node["port"].(float64); ok {
		c.Port = int(v)
	}
	rel, _ := node["data_root"].(string)
	if rel == "" {
		rel = filepath.Join("data", c.ChainID)
	}
	c.DataDir = rel
	if !filepath.IsAbs(c.DataDir) {
		c.DataDir = filepath.Join(c.Root, rel)
	}
	if acc, ok := node["accounts"].([]any); ok {
		for _, a := range acc {
			if s, ok := a.(string); ok {
				c.Accounts = append(c.Accounts, s)
			}
		}
	}
	adv := c.BindHost
	if adv == "0.0.0.0" || adv == "" || adv == "::" {
		adv = "127.0.0.1"
	}
	c.SelfURL = fmt.Sprintf("http://%s:%d", adv, c.Port)
	if y, ok := top["y"].(map[string]any); ok {
		h, _ := y["host"].(string)
		p := 8400
		if v, ok := y["port"].(float64); ok {
			p = int(v)
		}
		c.YURL = fmt.Sprintf("http://%s:%d", h, p)
		c.YPubkey, _ = y["pubkey"].(string)
	}
	if c.YURL == "" {
		c.YURL = "http://127.0.0.1:8400"
	}
	if t, ok := top["tee"].(map[string]any); ok {
		c.TEE = t
	}
	if p, ok := top["params"].(map[string]any); ok {
		c.Params = p
		if v, ok := p["block_interval_sec"].(float64); ok {
			c.BlockInterval = v
		}
		c.ProofMode, _ = p["proof_mode"].(string)
		if v, ok := p["xout_grind_max"].(float64); ok {
			c.ZKTries = int(v)
		}
		if th, ok := p["threshold"].(map[string]any); ok {
			if v, ok := th["t"].(float64); ok {
				c.Threshold.T = int(v)
			}
			if v, ok := th["n"].(float64); ok {
				c.Threshold.N = int(v)
			}
			if ms, ok := th["members"].([]any); ok {
				for _, m := range ms {
					if s, ok := m.(string); ok {
						c.Threshold.Members = append(c.Threshold.Members, s)
					}
				}
			}
		}
	}
	if c.ProofMode == "" {
		c.ProofMode = "both"
	}
	var kb []byte
	nd, _ := top["node"].(map[string]any)
	sv, _ := nd["salt"].(string)
	if sv == "" {
		return nil, fmt.Errorf(
			"config %s has no node.salt (the salt is the identity and determines every account address); "+
				"run chain/init_anchors.py first to generate it and write it back to the config", path)
	}
	kb = []byte(fmt.Sprintf(`{"node_salt":%q}`, sv))
	var ks struct {
		NodeSalt string `json:"node_salt"`
	}
	if err := json.Unmarshal(kb, &ks); err != nil {
		return nil, fmt.Errorf("parse config salt (%s): %w", path, err)
	}
	if len(ks.NodeSalt) != 64 {
		return nil, fmt.Errorf("node.salt in config %s must be 32-byte hex (got %d chars)",
			path, len(ks.NodeSalt))
	}
	c.NodeSalt = ks.NodeSalt
	if err := c.deriveKeys(); err != nil {
		return nil, err
	}
	return c, nil
}
func (c *NodeConfig) deriveKeys() error {
	um, err := chainlogic.DeriveUserMasterPriv(c.NodeSalt)
	if err != nil {
		return fmt.Errorf("invalid node.salt: %w", err)
	}
	c.UserMaster = um
	_blsSeed, err := chainlogic.DeriveBLSSeed(c.NodeSalt)
	if err != nil {
		return fmt.Errorf("invalid node.salt (BLS seed): %w", err)
	}
	c.BLSMaster = chainlogic.BLSMasterFromSeed(_blsSeed)
	c.BLSPub = hex.EncodeToString(chainlogic.BLSPubOfMaster(c.BLSMaster))
	for _, name := range c.Accounts {
		priv := chainlogic.DeriveUserPriv(c.UserMaster.String(), name)
		c.Priv[name] = priv
		c.Pub[name] = hex.EncodeToString(chainlogic.PubFromPriv(priv))
	}
	return nil
}
func AccountAmount(utxos []map[string]any, pubHex string) uint64 {
	var sum uint64
	for _, u := range utxos {
		if a, ok := u["addr"].(string); ok && a == pubHex {
			sum += toU64(u["amount"])
		}
	}
	return sum
}
func mustAtoi(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
