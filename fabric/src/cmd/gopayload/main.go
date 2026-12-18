package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"fabric/chainlogic"
)
type baseline struct {
	Vals      map[string]string `json:"vals"`
	Z0Expect  []string          `json:"z0_expect"`
	PayloadEx struct {
		CircuitID string              `json:"circuit_id"`
		Params    chainlogic.ZKParams `json:"params"`
		ZN        []string            `json:"zn"`
	} `json:"payload_expect"`
}
func elems(hexes []string) []chainlogic.Elem {
	out := make([]chainlogic.Elem, len(hexes))
	for i, h := range hexes {
		b, err := hex.DecodeString(h)
		if err != nil || len(b) != 32 {
			panic(fmt.Sprintf("bad elem %d: %s (%v)", i, h, err))
		}
		copy(out[i][:], b)
	}
	return out
}
func main() {
	raw, err := os.ReadFile("chainlogic/testdata/txvals_baseline.json")
	if err != nil {
		panic(err)
	}
	var f baseline
	if err := json.Unmarshal(raw, &f); err != nil {
		panic(err)
	}
	vals := map[string]chainlogic.Elem{}
	for k, v := range f.Vals {
		b, err := hex.DecodeString(v)
		if err != nil || len(b) != 32 {
			panic(fmt.Sprintf("bad val %s", k))
		}
		var e chainlogic.Elem
		copy(e[:], b)
		vals[k] = e
	}
	pl, err := chainlogic.BuildPayload(f.PayloadEx.CircuitID, f.PayloadEx.Params,
		elems(f.Z0Expect), elems(f.PayloadEx.ZN), []map[string]chainlogic.Elem{vals})
	if err != nil {
		panic(err)
	}
	out, err := json.Marshal(pl)
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile("/tmp/go_payload.json", out, 0644); err != nil {
		panic(err)
	}
	fmt.Println("GO_PAYLOAD_WRITTEN steps=", len(pl.Steps), "fields=", len(pl.Steps[0]))
}
