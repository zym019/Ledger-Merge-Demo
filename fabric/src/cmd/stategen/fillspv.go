package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)
func dbgSPV(sp map[string]json.RawMessage, hs []string, nhb int) {
	if os.Getenv("ZK_DBG_SPV") == "" {
		return
	}
	k0 := ""
	if len(hs) > 0 {
		k0 = hs[0]
	}
	fmt.Fprintf(os.Stderr, "[spv] sp=%v hs=%d hb=%d hs0=%q\n", sp != nil, len(hs), nhb, k0)
}
func safeElem(s string) Elem {
	if s == "" {
		return Elem{}
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return Elem{}
	}
	var e Elem
	copy(e[:], b)
	return e
}
type spvDepths struct {
	Y     int
	TX    int
	TreeY int
}
func setvE(vals map[string]Elem, k string, v Elem) { vals[k] = v }
func setuE(vals map[string]Elem, k string, v uint64) { vals[k] = u64Elem(v) }
func arrStr(m json.RawMessage) []string {
	var xs []string
	_ = json.Unmarshal(m, &xs)
	return xs
}
func arrU64(m json.RawMessage) []uint64 {
	var xs []uint64
	_ = json.Unmarshal(m, &xs)
	return xs
}
func fillSPV(vals map[string]Elem, inSPV, authSPV json.RawMessage, dep spvDepths) {
	var arr []map[string]json.RawMessage
	_ = json.Unmarshal(inSPV, &arr)
	var sp map[string]json.RawMessage
	fromIn := len(arr) > 0
	if fromIn {
		sp = arr[0]
	}
	if sp == nil {
		var one map[string]json.RawMessage
		if json.Unmarshal(authSPV, &one) == nil && len(one) > 0 {
			sp = one
		} else {
			var aa []map[string]json.RawMessage
			_ = json.Unmarshal(authSPV, &aa)
			if len(aa) > 0 {
				sp = aa[0]
			}
		}
	}
	if sp == nil {
		setuE(vals, "xin_spv_en_0", 0)
		for _, nm := range []string{"xin_h_c", "xin_h_h", "xin_h_p", "xin_h_t", "xin_h_k",
			"yb_c", "yb_h", "yb_p", "yb_r", "yb_t"} {
			setuE(vals, nm+"_0", 0)
		}
		for d := 0; d < dep.Y; d++ {
			setuE(vals, "xin_h_sib_0_"+itoa(d), 0)
			setuE(vals, "xin_h_bit_0_"+itoa(d), 0)
		}
		for d := 0; d < dep.TX; d++ {
			setuE(vals, "xin_tx_sib_0_"+itoa(d), 0)
			setuE(vals, "xin_tx_bit_0_"+itoa(d), 0)
		}
		for d := 0; d < dep.TreeY; d++ {
			setuE(vals, "ybit_sib_0_"+itoa(d), 0)
			setuE(vals, "ybit_bit_0_"+itoa(d), 0)
		}
		names := srcNames()
		for _, nm := range names {
			setuE(vals, "xin_src_"+nm+"_0", 0)
		}
		return
	}
	if fromIn {
		setuE(vals, "xin_spv_en_0", 1)
	} else {
		setuE(vals, "xin_spv_en_0", 0)
	}
	for _, kv := range [][2]string{{"xin_h_c", "c"}, {"xin_h_h", "h"}, {"xin_h_p", "p"},
		{"xin_h_t", "t"}, {"xin_h_k", "k"}} {
		s, _ := str(sp[kv[1]])
		setvE(vals, kv[0]+"_0", safeElem(s))
	}
	hs, hb := arrStr(sp["h_sib"]), arrU64(sp["h_bit"])
	dbgSPV(sp, hs, len(hb))
	for d := 0; d < dep.Y && d < len(hs); d++ {
		setvE(vals, "xin_h_sib_0_"+itoa(d), safeElem(hs[d]))
		if d < len(hb) {
			setuE(vals, "xin_h_bit_0_"+itoa(d), hb[d])
		}
	}
	ts, tb := arrStr(sp["tx_sib"]), arrU64(sp["tx_bit"])
	for d := 0; d < dep.TX && d < len(ts); d++ {
		setvE(vals, "xin_tx_sib_0_"+itoa(d), safeElem(ts[d]))
		if d < len(tb) {
			setuE(vals, "xin_tx_bit_0_"+itoa(d), tb[d])
		}
	}
	for _, kv := range [][2]string{{"yb_c", "y_c"}, {"yb_h", "y_h"}, {"yb_p", "y_p"},
		{"yb_r", "y_r"}, {"yb_t", "y_t"}} {
		s, _ := str(sp[kv[1]])
		setvE(vals, kv[0]+"_0", safeElem(s))
	}
	ys, yb := arrStr(sp["ybit_sib"]), arrU64(sp["ybit_bit"])
	for d := 0; d < dep.TreeY && d < len(ys); d++ {
		setvE(vals, "ybit_sib_0_"+itoa(d), safeElem(ys[d]))
		if d < len(yb) {
			setuE(vals, "ybit_bit_0_"+itoa(d), yb[d])
		}
	}
	se := arrStr(sp["src_elems"])
	names := srcNames()
	for i, nm := range names {
		if i+1 < len(se) && se[i+1] != "" {
			setvE(vals, "xin_src_"+nm+"_0", safeElem(se[i+1]))
		} else {
			setuE(vals, "xin_src_"+nm+"_0", 0)
		}
	}
}
func srcNames() []string {
	return []string{"n_in", "n_out", "in0_ref", "in0_idx", "in0_src", "in1_ref", "in1_idx", "in1_src",
		"lo0_amt", "lo0_pub", "lo0_dst", "lo1_amt", "lo1_pub", "lo1_dst",
		"xo_amt", "xo_pub", "xo_dst", "ts", "auth"}
}
func itoa(x int) string {
	if x == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for x > 0 {
		i--
		b[i] = byte('0' + x%10)
		x /= 10
	}
	return string(b[i:])
}
