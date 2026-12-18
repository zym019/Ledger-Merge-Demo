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
func elemHex(e Elem) string { return hex.EncodeToString(e[:]) }
func addrJSON(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) == 65 && b[0] == 0x04 {
		return hex.EncodeToString(b)
	}
	return string(b)
}
type witnessStep map[string]any
func specToWitnessInput(specs []*TxValsSpec) (map[string]any, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("empty spec list")
	}
	s0 := specs[0]
	steps := make([]witnessStep, 0, len(specs))
	for _, sp := range specs {
		st := witnessStep{
			"out_pre":         []any{},
			"in_pre":          []any{},
			"ucreate_pre":     []any{},
			"uspend_pre":      []any{},
			"uc_slots":        sp.UCSlots,
			"us_slots":        sp.USSlots,
			"in_amts":         elemsToHex(sliceU64ToElems(sp.InAmts)),
			"tx_path":         nil,
			"in_spv":          nil,
			"auth_spv":        nil,
			"auth_en":         sp.AuthEn,
			"auth_amt":        sp.AuthAmnt,
			"auth_burn":       sp.AuthBurn,
			"auth_hash":       elemHex(sp.AuthHash),
			"auth_elems":      elemsToHex(sp.AuthElems[:]),
			"txid_self":       elemHex(sp.TxidSelf),
			"tx_chain":        sp.TxChainID(),
			"tx_ts":           sp.TxTS,
			"bal_plain":       sp.BalPlain,
			"bal_salt":        elemHex(sp.BalSalt),
			"height":          sp.Height,
			"block_ts":        sp.BlockTS,
			"prev_block_hash": elemHex(sp.PrevBlockHash),
		}
		for _, o := range sp.OutPre {
			st["out_pre"] = append(st["out_pre"].([]any), []any{
				elemHex(o.TxID), o.Dst, o.Amnt, addrJSON(o.Pub)})
		}
		for _, in := range sp.InPre {
			st["in_pre"] = append(st["in_pre"].([]any), []any{
				elemHex(in.Ref), in.Idx, in.Src})
		}
		for _, uc := range sp.UCreatePre {
			st["ucreate_pre"] = append(st["ucreate_pre"].([]any), []any{
				elemHex(uc.TxID), uc.Idx, uc.Amnt, addrJSON(uc.Pub), uc.Dst})
		}
		for _, us := range sp.USpendPre {
			st["uspend_pre"] = append(st["uspend_pre"].([]any), []any{
				elemHex(us.TxID), us.Idx, us.Amnt, us.Src})
		}
		if len(sp.TxSibs) > 0 {
			st["tx_path"] = map[string]any{
				"sibs": elemsToHex(sp.TxSibs), "bits": uintsToAny(sp.TxBits)}
		}
		if sp.CCISPV != nil {
			st["in_spv"] = []any{ccispvToJSON(sp.CCISPV)}
		}
		if sp.AuthSPV != nil {
			st["auth_spv"] = authspvToJSON(sp.AuthSPV)
		}
		steps = append(steps, st)
	}
	return map[string]any{
		"depths": map[string]any{
			"k": s0.KDEPTH, "d": s0.DEPTH, "tx": s0.TXDEPTH,
			"y": s0.YDEPTH, "tree_y": s0.TREEYDEPTH,
		},
		"chains":    s0.CS.Chains,
		"wit_names": WITNames,
		"trees": map[string]any{
			"uniq": treeToJSON(s0.XoutTree),
			"utxo": treeToJSON(s0.UTXOTree),
		},
		"steps": steps,
	}, nil
}
func treeToJSON(t *SparseTree) map[string]any {
	leaves := map[string]string{}
	for slot, e := range t.LeavesCopy() {
		leaves[fmt.Sprintf("%d", slot)] = elemHex(e)
	}
	return map[string]any{"leaves": leaves}
}
func elemsToHex(es []Elem) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = elemHex(e)
	}
	return out
}
func sliceU64ToElems(us []uint64) []Elem {
	out := make([]Elem, len(us))
	for i, u := range us {
		out[i] = U64Elem(u)
	}
	return out
}
func uintsToAny(us []uint64) []any {
	out := make([]any, len(us))
	for i, u := range us {
		out[i] = u
	}
	return out
}
func ccispvToJSON(sp *CCISPVStruct) map[string]any {
	return map[string]any{
		"c": elemHex(sp.C), "h": elemHex(sp.H), "p": elemHex(sp.P),
		"t": elemHex(sp.T), "k": elemHex(sp.K),
		"h_sib": elemsToHex(sp.HSib), "h_bit": uintsToAny(sp.HBit),
		"tx_sib": elemsToHex(sp.TxSib), "tx_bit": uintsToAny(sp.TxBit),
		"y_c": elemHex(sp.YC), "y_h": elemHex(sp.YH), "y_p": elemHex(sp.YP),
		"y_r": elemHex(sp.YR), "y_t": elemHex(sp.YT),
		"ybit_sib": elemsToHex(sp.YBitSib), "ybit_bit": uintsToAny(sp.YBitBit),
		"src_elems": elemsToHex(sp.SrcElems),
	}
}
func authspvToJSON(a *AuthSPVWitness) map[string]any {
	return map[string]any{
		"y_c": elemHex(a.YC), "y_h": elemHex(a.YH), "y_p": elemHex(a.YP),
		"y_r": elemHex(a.YR), "y_t": elemHex(a.YT),
		"h_sib": elemsToHex(a.HSib), "h_bit": uintsToAny(a.HBit),
		"ybit_sib": elemsToHex(a.YBitSib), "ybit_bit": uintsToAny(a.YBitBit),
	}
}
type rustGenstepsResult struct {
	OK            bool                `json:"ok"`
	Msg           string              `json:"msg"`
	Steps         []map[string]string `json:"steps"`
	FinalUniqRoot string              `json:"final_uniq_root"`
	FinalUtxoRoot string              `json:"final_utxo_root"`
	TreeStates    []map[string]any    `json:"tree_states"`
}
type RustWitnessResult struct {
	Steps         []map[string]Elem
	FinalUniqRoot Elem
	FinalUtxoRoot Elem
	StepRoots []StepRoot
}
type WitnessResult = RustWitnessResult
func RustWitness(specs []*TxValsSpec) (*WitnessResult, error) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("POC_WITNESS_ENGINE")), "exec") {
		return rustWitnessExec(specs)
	}
	return GoWitness(specs)
}
func rustWitnessExec(specs []*TxValsSpec) (*RustWitnessResult, error) {
	input, err := specToWitnessInput(specs)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "rustwit-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	inPath := filepath.Join(tmp, "input.json")
	outPath := filepath.Join(tmp, "steps.json")
	if err := os.WriteFile(inPath, raw, 0644); err != nil {
		return nil, err
	}
	if os.Getenv("POC_KEEP_WITNESS_INPUT") == "1" {
		os.WriteFile("/tmp/witness_input_last.json", raw, 0644)
	}
	exe := ZKBinary()
	if _, err := os.Stat(exe); err != nil {
		return nil, fmt.Errorf("zk_binius unavailable: %w", err)
	}
	cmd := exec.Command(exe, "gensteps", "--input", inPath, "--out", outPath)
	out, err := cmd.CombinedOutput()
	var res rustGenstepsResult
	if b, rerr := os.ReadFile(outPath); rerr == nil {
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("gensteps output parse: %w (%s)", err, string(out))
		}
	} else {
		if err := json.Unmarshal(out, &res); err != nil {
			return nil, fmt.Errorf("gensteps output parse: %w (%s)", err, string(out))
		}
	}
	if os.Getenv("POC_KEEP_WITNESS_INPUT") == "1" {
		os.WriteFile("/tmp/witness_output_last.json", out, 0644)
	}
	if !res.OK {
		return nil, fmt.Errorf("gensteps failed: %s", res.Msg)
	}
	result := make([]map[string]Elem, len(res.Steps))
	for i, st := range res.Steps {
		m := make(map[string]Elem, len(st))
		for name, hxv := range st {
			b, err := hex.DecodeString(hxv)
			if err != nil || len(b) != ElemBytes {
				return nil, fmt.Errorf("gensteps field %s is not valid hex (needs %d bytes, got %d)", name, ElemBytes, len(b))
			}
			var e Elem
			copy(e[:], b)
			m[name] = e
		}
		result[i] = m
	}
	var uniqRoot, utxoRoot Elem
	if b, err := hex.DecodeString(res.FinalUniqRoot); err == nil && len(b) == ElemBytes {
		copy(uniqRoot[:], b)
	}
	if b, err := hex.DecodeString(res.FinalUtxoRoot); err == nil && len(b) == ElemBytes {
		copy(utxoRoot[:], b)
	}
	return &RustWitnessResult{Steps: result, FinalUniqRoot: uniqRoot,
		FinalUtxoRoot: utxoRoot}, nil
}
