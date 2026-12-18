package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"fabric/chainlogic"
)
type payload struct {
	Z0     []string                     `json:"z0"`
	Steps  []map[string]json.RawMessage `json:"steps"`
	NSteps int                          `json:"n_steps"`
	Params struct {
		KDepth  int `json:"kdepth"`
		Depth   int `json:"depth"`
		TXDepth int `json:"txdepth"`
		YDepth  int `json:"ydepth"`
		TreeY   int `json:"tree_y"`
	} `json:"params"`
	Chains []string `json:"chains"`
	Trees struct {
		Uniq struct {
			Leaves map[string]string `json:"leaves"`
		} `json:"uniq"`
		Utxo struct {
			Leaves map[string]string `json:"leaves"`
		} `json:"utxo"`
	} `json:"trees"`
}
func str(m json.RawMessage) (string, bool) {
	var s string
	if json.Unmarshal(m, &s) == nil {
		return s, true
	}
	return "", false
}
func num(m json.RawMessage) (uint64, bool) {
	var n uint64
	if json.Unmarshal(m, &n) == nil {
		return n, true
	}
	return 0, false
}
func parsePre(m json.RawMessage, types []string, chains []string) ([][]Elem, error) {
	if len(m) == 0 || string(m) == "null" {
		return nil, nil
	}
	var rows [][]json.RawMessage
	if err := json.Unmarshal(m, &rows); err != nil {
		return nil, err
	}
	out := make([][]Elem, 0, len(rows))
	for _, cols := range rows {
		r := make([]Elem, 0, len(types))
		for i, t := range types {
			if i >= len(cols) {
				return nil, fmt.Errorf("not enough preimage columns")
			}
			switch t {
			case "hex":
				s, _ := str(cols[i])
				r = append(r, mustElem(s))
			case "u64":
				n, _ := num(cols[i])
				r = append(r, u64Elem(n))
			case "chain":
				s, _ := str(cols[i])
				e, err := chainlogic.ChainElem(s)
				if err != nil {
					return nil, err
				}
				r = append(r, e)
			case "pub":
				s, _ := str(cols[i])
				t := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(s), "0x"), "0X")
				if t == "" {
					r = append(r, chainlogic.Blake3Bytes(nil))
					break
				}
				if t[0] >= '0' && t[0] <= '9' {
					b, err := hex.DecodeString(t)
					if err != nil || len(b) != 65 || b[0] != 0x04 {
						return nil, fmt.Errorf("an address starting with a digit must be 65B public-key hex (04...): %s", t)
					}
					r = append(r, chainlogic.Blake3Bytes(b))
				} else {
					r = append(r, chainlogic.Blake3Bytes([]byte(t)))
				}
			default:
				return nil, fmt.Errorf("unknown column type %s", t)
			}
		}
		out = append(out, r)
	}
	return out, nil
}
func slotList(m json.RawMessage) []uint64 {
	var xs []uint64
	_ = json.Unmarshal(m, &xs)
	return xs
}
func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: stategen <input.json> <out.json>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var probe struct {
		Z0 json.RawMessage `json:"z0"`
	}
	_ = json.Unmarshal(raw, &probe)
	if len(probe.Z0) == 0 {
		runGensteps(raw, os.Args[2])
		return
	}
	var p payload
	if err := json.Unmarshal(raw, &p); err != nil {
		panic(err)
	}
	k, dep, txd := p.Params.KDepth, p.Params.Depth, p.Params.TXDepth
	yd, tyd := p.Params.YDepth, p.Params.TreeY
	if k == 0 {
		k = 62
	}
	if dep == 0 {
		dep = 64
	}
	if txd == 0 {
		txd = 16
	}
	if yd == 0 {
		yd = 12
	}
	if tyd == 0 {
		tyd = 32
	}
	chains := p.Chains
	if len(chains) == 0 {
		chains = []string{"x1", "x2", "x3"}
	}
	n := len(p.Steps)
	if p.NSteps != 0 && p.NSteps != n {
		panic(fmt.Errorf("n_steps=%d does not match the actual steps %d", p.NSteps, n))
	}
	if len(p.Z0) != 19 {
		panic(fmt.Errorf("z0 must have 19 elements, got %d", len(p.Z0)))
	}
	z := make([]Elem, 19)
	for j := 0; j < 19; j++ {
		z[j] = mustElem(p.Z0[j])
	}
	c := newStepCtx(k, dep, txd, yd, tyd, chains)
	c.loadLeaves(p.Trees.Uniq.Leaves, p.Trees.Utxo.Leaves)
	states := make([][]string, 0, n)
	treeRoots := make([]map[string]string, 0, n)
	for i, st := range p.Steps {
		vals, berr := c.build(st, i)
		if berr != nil {
			panic(fmt.Errorf("step %d witness: %w", i, berr))
		}
		uri, uti, txi := c.uniq.root(), c.utxo.root(), c.txTree.root()
		z2, serr := stateOut(z, vals, uri, uti, txi)
		if serr != nil {
			panic(fmt.Errorf("step %d state transition: %w", i, serr))
		}
		z = z2
		hs := make([]string, 19)
		for j := 0; j < 19; j++ {
			hs[j] = hex.EncodeToString(z[j][:])
		}
		states = append(states, hs)
		treeRoots = append(treeRoots, map[string]string{
			"uniq_root": hex.EncodeToString(uri[:]),
			"utxo_root": hex.EncodeToString(uti[:]),
			"txroot":    hex.EncodeToString(txi[:]),
		})
	}
	out, _ := json.Marshal(map[string]any{"ok": true, "states": states, "tree_roots": treeRoots})
	os.WriteFile(os.Args[2], out, 0o644)
	fmt.Printf("go states: %d steps -> %s\n", len(states), os.Args[2])
}
func stringOf(m json.RawMessage) string {
	s, _ := str(m)
	return s
}
func leU64(e Elem) uint64 {
	var x uint64
	for i := 0; i < 8; i++ {
		x |= uint64(e[i]) << (8 * uint(i))
	}
	return x
}
func chainNameOf(e Elem, chains []string) string {
	for _, c := range chains {
		if ce, err := chainlogic.ChainElem(c); err == nil && ce == e {
			return c
		}
	}
	if len(chains) > 0 {
		return chains[0]
	}
	return ""
}
