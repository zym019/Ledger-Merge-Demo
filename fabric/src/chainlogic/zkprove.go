package chainlogic
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)
type ZKParams struct {
	KDepth     int    `json:"kdepth"`
	Depth      int    `json:"depth"`
	TXDepth    int    `json:"txdepth"`
	YDepth     int    `json:"ydepth"`
	TreeY      int    `json:"tree_y"`
	NSrc       int    `json:"n_src"`
	BaseID     string `json:"-"`
	ImplDigest string `json:"-"`
	HashTag    string `json:"-"`
}
type ZKStep map[string]Elem
type ZKPayload struct {
	CircuitID string              `json:"circuit_id"`
	NumSteps  int                 `json:"num_steps"`
	Params    ZKParams            `json:"params"`
	Z0        []string            `json:"z0"`
	ZN        []string            `json:"zn"`
	Steps     []map[string]string `json:"steps"`
	Hash      string              `json:"hash"`
	States [][]string `json:"states,omitempty"`
}
func BuildPayload(circuitID string, params ZKParams, z0, expectedZN []Elem,
	valsPerStep []map[string]Elem) (*ZKPayload, error) {
	if len(z0) != 19 || len(expectedZN) != 19 {
		return nil, fmt.Errorf("z0/zn must each have 19 elements (got %d/%d)", len(z0), len(expectedZN))
	}
	p := &ZKPayload{
		CircuitID: circuitID, NumSteps: len(valsPerStep), Params: params,
		Z0: make([]string, 19), ZN: make([]string, 19),
		Steps: make([]map[string]string, 0, len(valsPerStep)),
		Hash:  string(HashVariant()),
	}
	for i := 0; i < 19; i++ {
		p.Z0[i] = hex.EncodeToString(z0[i][:])
		p.ZN[i] = hex.EncodeToString(expectedZN[i][:])
	}
	for _, vals := range valsPerStep {
		step := make(map[string]string, len(WITNames))
		for _, name := range WITNames {
			v := vals[name]
			step[name] = hex.EncodeToString(v[:])
		}
		p.Steps = append(p.Steps, step)
	}
	return p, nil
}
type ProveResult struct {
	OK         bool     `json:"ok"`
	Msg        string   `json:"msg"`
	ZN         []string `json:"zn"`
	ProofB64   string   `json:"proof_b64"`
	VkDigest   string   `json:"vk_digest"`
	CircDigest string   `json:"circuit_digest"`
	NumSteps   int      `json:"num_steps"`
	NChips     int      `json:"n_chips"`
	Mode       string   `json:"mode"`
	Chunks     []ChunkProof `json:"chunks"`
}
func ZKBinary() string {
	if v := os.Getenv("POC_ZK_BIN"); v != "" {
		return v
	}
	hv := strings.ToLower(strings.TrimSpace(os.Getenv("POC_HASH")))
	if hv == "" {
		hv = "blake3"
	}
	name := "zk_binius." + hv
	var cands []string
	if root := os.Getenv("POC_DEMO_ROOT"); root != "" {
		cands = append(cands, filepath.Join(root, "zkp", "bin", name))
	}
	if exe, err := os.Executable(); err == nil {
		if real, e2 := filepath.EvalSymlinks(exe); e2 == nil {
			exe = real
		}
		cands = append(cands, filepath.Join(filepath.Dir(exe), "..", "..",
			"zkp", "bin", name))
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return "zk_binius"
}
func CLIProve(p *ZKPayload, timeoutSec int) (*ProveResult, error) {
	exe := ZKBinary()
	if _, err := os.Stat(exe); err != nil {
		return nil, fmt.Errorf("zk_binius unavailable (%s): %w", exe, err)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "zkprove-")
	if err != nil {
		return nil, err
	}
	keep := os.Getenv("POC_KEEP_PAYLOAD") != ""
	if !keep {
		defer os.RemoveAll(tmp)
	} else {
		os.WriteFile("/tmp/zk_payload_last.json", raw, 0644)
	}
	pp := filepath.Join(tmp, "payload.json")
	out := filepath.Join(tmp, "proof.json")
	if err := os.WriteFile(pp, raw, 0600); err != nil {
		return nil, err
	}
	cmd := exec.Command(exe, "prove", "--payload", pp, "--out", out, "--chip")
	if timeoutSec > 0 {
		cmd.Env = append(os.Environ(), fmt.Sprintf("POC_ZK_TIMEOUT=%d", timeoutSec))
	}
	res, err := cmd.CombinedOutput()
	if _, statErr := os.Stat(out); statErr == nil {
		b, rerr := os.ReadFile(out)
		if rerr == nil {
			var pr ProveResult
			if jerr := json.Unmarshal(b, &pr); jerr == nil {
				if pr.OK {
					return &pr, nil
				}
				return &pr, fmt.Errorf("zk prove failed: %s", pr.Msg)
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("zk_binius exited: %v (%s)", err,
			strings.TrimSpace(string(res))[:min(400, len(strings.TrimSpace(string(res))))])
	}
	return nil, fmt.Errorf("zk_binius produced no proof.json: %s",
		strings.TrimSpace(string(res))[:min(400, len(strings.TrimSpace(string(res))))])
}
func CheckZN(proof *ProveResult, expected []Elem) error {
	if len(proof.ZN) != 19 {
		return fmt.Errorf("zk returned zn with %d elements (expected 19)", len(proof.ZN))
	}
	for i := 0; i < 19; i++ {
		want := hex.EncodeToString(expected[i][:])
		if !strings.EqualFold(proof.ZN[i], want) {
			return fmt.Errorf("zn[%d] mismatch: rust=%s expected=%s", i, proof.ZN[i], want)
		}
	}
	return nil
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
