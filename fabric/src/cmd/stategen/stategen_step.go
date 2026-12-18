package main
import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"fabric/chainlogic"
)
func parseSlot(s string) (uint64, error) { return strconv.ParseUint(s, 10, 64) }
type stepCtx struct {
	uniq, utxo *incTree
	txTree     *incTree
	cs         chainlogic.ZKChainSet
	chains     []string
	k, d, tx   int
	y, treeY   int
	hyRun      uint64
}
func newStepCtx(k, d, tx, y, treeY int, chains []string) *stepCtx {
	return &stepCtx{
		uniq: newInc(k), utxo: newInc(d), txTree: newInc(tx),
		cs: chainlogic.ZKChainSet{Chains: chains}, chains: chains,
		k: k, d: d, tx: tx, y: y, treeY: treeY,
	}
}
func (c *stepCtx) loadLeaves(uniq, utxo map[string]string) {
	for s, h := range uniq {
		if n, err := parseSlot(s); err == nil {
			c.uniq.set(n, mustElem(h))
		}
	}
	for s, h := range utxo {
		if n, err := parseSlot(s); err == nil {
			c.utxo.set(n, mustElem(h))
		}
	}
}
func (c *stepCtx) build(st map[string]json.RawMessage, txIndex int) (map[string]Elem, error) {
	vals := map[string]Elem{}
	txChainS := stringOf(st["tx_chain"])
	if txChainS == "" && len(c.chains) > 0 {
		txChainS = c.chains[0]
	}
	txChain, err := chainlogic.ChainElem(txChainS)
	if err != nil {
		return nil, err
	}
	outPre, err := parsePre(st["out_pre"], []string{"hex", "chain", "u64", "pub"}, c.chains)
	if err != nil {
		return nil, err
	}
	outAmts := make([]Elem, len(outPre))
	for j := range outPre {
		outAmts[j] = outPre[j][2]
	}
	if err := fillGroup(groupSpec{
		prefix: "xout", fields: []string{"txid", "dst", "amt", "pub"},
		keyFn: func(p []Elem) Elem { return xoutKey(p[0], p[1]) },
		tree:  c.uniq, pres: outPre, nslots: 1, depth: c.k, amts: outAmts, out: vals,
		slotFn: func(key Elem, _ []Elem) (uint64, error) { return c.cs.XOutSlot(key, c.k), nil },
	}); err != nil {
		return nil, err
	}
	inPre, err := parsePre(st["in_pre"], []string{"hex", "u64", "chain"}, c.chains)
	if err != nil {
		return nil, err
	}
	var inAmts []Elem
	if rawA, ok := st["in_amts"]; ok {
		var xs []json.RawMessage
		_ = json.Unmarshal(rawA, &xs)
		for _, x := range xs {
			if n, okn := num(x); okn {
				inAmts = append(inAmts, u64Elem(n))
				continue
			}
			if sx, oks := str(x); oks && sx != "" {
				inAmts = append(inAmts, mustElem(sx))
			}
		}
	}
	var ek *Elem
	var es *uint64
	if authEnX, _ := num(st["auth_en"]); authEnX == 1 {
		if s, oks := str(st["auth_hash"]); oks && s != "" {
			ah := mustElem(s)
			slot := c.cs.AuthSlot(ah, c.k)
			ek, es = &ah, &slot
		}
	}
	if err := fillGroup(groupSpec{
		prefix: "xin", fields: []string{"ref", "idx", "src"},
		keyFn: func(p []Elem) Elem { return xinKey(p[0], txChain) },
		tree:  c.uniq, pres: inPre, nslots: 1, depth: c.k, amts: inAmts, out: vals,
		extraKey: ek, extraSlot: es,
		slotFn: func(key Elem, p []Elem) (uint64, error) {
			return c.cs.SlotOf(key, chainNameOf(p[2], c.chains), c.k)
		},
	}); err != nil {
		return nil, err
	}
	fillSPV(vals, st["in_spv"], st["auth_spv"], spvDepths{Y: c.y, TX: c.tx, TreeY: c.treeY})
	authEn, authAmt, authBurn := uint64(0), uint64(0), uint64(0)
	if v, ok := num(st["auth_en"]); ok {
		authEn = v
	}
	if v, ok := num(st["auth_amt"]); ok {
		authAmt = v
	}
	if v, ok := num(st["auth_burn"]); ok {
		authBurn = v
	}
	setuE(vals, "auth_en", authEn)
	setuE(vals, "auth_amt", authAmt)
	setuE(vals, "auth_burn", authBurn)
	aeNames := []string{"auth_op", "auth_chain", "auth_el_amount", "auth_expiry", "auth_nonce"}
	var ae []json.RawMessage
	if rawA, ok := st["auth_elems"]; ok {
		_ = json.Unmarshal(rawA, &ae)
	}
	for i, nm := range aeNames {
		if i < len(ae) {
			if s, oks := str(ae[i]); oks && s != "" {
				setvE(vals, nm, mustElem(s))
				continue
			}
		}
		setuE(vals, nm, 0)
	}
	ahE := Elem{}
	if s, oks := str(st["auth_hash"]); oks && s != "" {
		ahE = mustElem(s)
	}
	setvE(vals, "auth_hash", ahE)
	txid := Elem{}
	if s, oks := str(st["txid_self"]); oks && s != "" {
		txid = mustElem(s)
	}
	setvE(vals, "txid_self", txid)
	setvE(vals, "tx_chain", txChain)
	if n, ok := num(st["tx_ts"]); ok {
		setuE(vals, "tx_ts", n)
	}
	c.txTree.set(uint64(txIndex), txid)
	if rawP, ok := st["tx_path"]; ok {
		var tp struct {
			Sibs []string `json:"sibs"`
			Bits []uint64 `json:"bits"`
		}
		if json.Unmarshal(rawP, &tp) == nil && len(tp.Sibs) > 0 {
			for dd := 0; dd < c.tx && dd < len(tp.Sibs); dd++ {
				setvE(vals, "tx_sib_"+itoa(dd), mustElem(tp.Sibs[dd]))
				if dd < len(tp.Bits) {
					setuE(vals, "tx_bit_"+itoa(dd), tp.Bits[dd])
				}
			}
		}
	}
	for _, nm := range []string{"bal_plain", "bal_salt", "height", "block_ts", "prev_block_hash"} {
		if rawV, ok := st[nm]; ok {
			if n, ok2 := num(rawV); ok2 {
				setuE(vals, nm, n)
			} else if s, ok2 := str(rawV); ok2 && s != "" {
				setvE(vals, nm, mustElem(s))
			}
		}
	}
	if leU64(vals["xin_en_0"]) != 0 || authEn != 0 {
		yh := leU64(vals["yb_h_0"])
		if yh >= c.hyRun {
			vals["height_ge_0"] = u64Elem(1)
			c.hyRun = yh
		} else {
			vals["height_ge_0"] = u64Elem(0)
		}
	}
	usPre, err := parsePre(st["uspend_pre"], []string{"hex", "u64", "u64", "chain"}, c.chains)
	if err != nil {
		return nil, err
	}
	if len(usPre) > 0 {
		if err := fillGroup(groupSpec{
			prefix: "us", fields: []string{"txid", "idx", "amt", "src"},
			keyFn: func(p []Elem) Elem { return utxoKey(p[0], leU64(p[1]), leU64(p[2])) },
			tree:  c.utxo, pres: usPre, nslots: len(usPre), spend: true,
			slots: slotList(st["us_slots"]), depth: c.d, out: vals,
		}); err != nil {
			return nil, err
		}
	}
	ucPre, err := parsePre(st["ucreate_pre"], []string{"hex", "u64", "u64", "pub", "chain"}, c.chains)
	if err != nil {
		return nil, err
	}
	if len(ucPre) > 0 {
		if err := fillGroup(groupSpec{
			prefix: "uc", fields: []string{"txid", "idx", "amt", "pub", "dst"},
			keyFn: func(p []Elem) Elem { return utxoKey(p[0], leU64(p[1]), leU64(p[2])) },
			tree:  c.utxo, pres: ucPre, nslots: len(ucPre),
			slots: slotList(st["uc_slots"]), depth: c.d, out: vals,
		}); err != nil {
			return nil, err
		}
	}
	return vals, nil
}
func stateOut(z []Elem, v map[string]Elem, uniqRoot, utxoRoot, txRoot Elem) ([]Elem, error) {
	if len(z) != 19 {
		return nil, fmt.Errorf("state must have 19 elements, got %d", len(z))
	}
	out := make([]Elem, 19)
	copy(out, z)
	out[0], out[1], out[18] = uniqRoot, uniqRoot, uniqRoot
	out[2] = utxoRoot
	authEn := leU64(v["auth_en"])
	authAmt := leU64(v["auth_amt"])
	authBurn := leU64(v["auth_burn"])
	abAmt := authBurn * authAmt
	authSrc := authEn * (authAmt - abAmt)
	authSink := authEn * abAmt
	balIn := leU64(v["bal_plain"])
	xinIn := leU64(v["xin_en_0"]) * leU64(v["xin_amt_0"])
	xoutOut := leU64(v["xout_en_0"]) * leU64(v["xout_amt_0"])
	if balIn+xinIn+authSrc < xoutOut+authSink {
		return nil, errors.New("negative balance (witness is inconsistent)")
	}
	balOut := balIn + xinIn + authSrc - xoutOut - authSink
	out[3] = chainlogic.HashElems([]Elem{u64Elem(balOut), v["bal_salt"]})
	if balOut == 0 {
		out[4] = u64Elem(3)
	} else {
		out[4] = u64Elem(2)
	}
	out[5] = txRoot
	out[6] = z[6]
	enY := leU64(v["xin_en_0"]) ^ authEn
	if leU64(v["height_ge_0"]) == 1 && enY == 1 {
		out[7] = chainlogic.HashElems([]Elem{v["yb_c_0"], v["yb_h_0"],
			v["yb_p_0"], v["yb_r_0"], v["yb_t_0"]})
		out[8] = v["yb_h_0"]
	} else {
		out[7], out[8] = z[7], z[8]
	}
	out[9] = z[9]
	out[10] = u64Elem(leU64(z[10]) + leU64(v["uc_en_0"]) + leU64(v["uc_en_1"]))
	out[11] = u64Elem(leU64(z[11]) + 1)
	if authEn == 1 {
		out[12] = chainlogic.HashElems([]Elem{z[12], v["auth_hash"]})
	} else {
		out[12] = z[12]
	}
	out[13] = u64Elem(leU64(z[13]) + authAmt - abAmt)
	out[14] = u64Elem(leU64(z[14]) + abAmt)
	out[15] = chainlogic.HashElems([]Elem{z[9], v["height"], v["prev_block_hash"],
		txRoot, v["block_ts"]})
	out[16] = v["height"]
	out[17] = v["block_ts"]
	return out, nil
}
