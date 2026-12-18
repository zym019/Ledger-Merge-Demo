package main
import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"fabric/chainlogic"
)
type gsDoc struct {
	Depths struct {
		K     int `json:"k"`
		D     int `json:"d"`
		TX    int `json:"tx"`
		Y     int `json:"y"`
		TreeY int `json:"tree_y"`
	} `json:"depths"`
	Chains []string `json:"chains"`
	Trees  struct {
		Uniq struct {
			Leaves map[string]string `json:"leaves"`
		} `json:"uniq"`
		Utxo struct {
			Leaves map[string]string `json:"leaves"`
		} `json:"utxo"`
	} `json:"trees"`
	Steps []map[string]json.RawMessage `json:"steps"`
}
func runGensteps(raw []byte, outPath string) {
	var d gsDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		panic(err)
	}
	k, dep := d.Depths.K, d.Depths.D
	if k == 0 {
		k = 62
	}
	if dep == 0 {
		dep = 64
	}
	txd, yd, tyd := d.Depths.TX, d.Depths.Y, d.Depths.TreeY
	if txd == 0 {
		txd = 16
	}
	if yd == 0 {
		yd = 12
	}
	if tyd == 0 {
		tyd = 32
	}
	c := newStepCtx(k, dep, txd, yd, tyd, d.Chains)
	c.loadLeaves(d.Trees.Uniq.Leaves, d.Trees.Utxo.Leaves)
	ur, tr := make([]string, 0, len(d.Steps)), make([]string, 0, len(d.Steps))
	wits := make([]map[string]string, 0, len(d.Steps))
	zeroHex := strings.Repeat("0", 64)
	for i, st := range d.Steps {
		vals, err := c.build(st, i)
		if err != nil {
			panic(err)
		}
		ur = append(ur, hex.EncodeToString(elemPtr(c.uniq.root())))
		tr = append(tr, hex.EncodeToString(elemPtr(c.utxo.root())))
		w := make(map[string]string, len(chainlogic.WITNames))
		for _, n := range chainlogic.WITNames {
			w[n] = zeroHex
		}
		for kk, v := range vals {
			if _, ok := w[kk]; ok {
				w[kk] = hex.EncodeToString(v[:])
			}
		}
		wits = append(wits, w)
	}
	last := func(xs []string) string {
		if len(xs) == 0 {
			return ""
		}
		return xs[len(xs)-1]
	}
	tss := make([]map[string]string, len(ur))
	for i := range ur {
		tss[i] = map[string]string{"uniq_root": ur[i], "utxo_root": tr[i]}
	}
	out, _ := json.Marshal(map[string]any{
		"ok": true, "steps": wits, "tree_states": tss,
		"final_uniq_root": last(ur), "final_utxo_root": last(tr),
	})
	os.WriteFile(outPath, out, 0o644)
}
func elemPtr(e Elem) []byte { return e[:] }
