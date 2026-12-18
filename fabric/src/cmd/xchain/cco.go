package main

import "fabric/headerhash"
import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"time"
	"fabric/chainlogic"
)
type ccoPlan struct {
	Split  *chainlogic.Tx
	CCO    *chainlogic.Tx
	PID    string
	Mode   string
	Amount uint64
	Change uint64
	Dst    string
	UTXO   map[string]any
}
func (s *server) grindXOut(build func(ts uint64) (*chainlogic.Tx, error),
	ts0 uint64, maxTries int) (*chainlogic.Tx, error) {
	if maxTries <= 0 {
		maxTries = 64
	}
	ts := ts0
	for i := 0; i < maxTries; i++ {
		tx, err := build(ts)
		if err != nil {
			return nil, err
		}
		conflict := false
		for _, o := range tx.Outs {
			if o.Dst == "" || o.Dst == tx.ChainID {
				continue
			}
			if s.chain.XOutTaken(chainlogic.XOutKey(tx.TxID, o.Dst)) {
				conflict = true
				break
			}
		}
		if !conflict {
			return tx, nil
		}
		ts++
	}
	return nil, &ChainError{Status: 409, Code: "XOUT_GRIND_EXHAUSTED",
		Msg: fmt.Sprintf("cross-chain output slot collided %d times in a row, retry later", maxTries)}
}
func (s *server) buildCCOPlan(account string, amount uint64, dst, to string,
	priv *big.Int) (*ccoPlan, error) {
	chainID := s.cfg.ChainID
	if dst == chainID {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON",
			Msg: "dst is this chain => this is an intra-chain transfer, use /transfer"}
	}
	if to == "" {
		to = account
	}
	var mine []map[string]any
	for _, u := range s.chain.UTXOSnapshot() {
		addr, _ := u["addr"].(string)
		cid, _ := u["chain_id"].(string)
		if addr == account && cid == chainID {
			mine = append(mine, u)
		}
	}
	if len(mine) == 0 {
		return nil, &ChainError{Status: 409, Code: "NO_UTXO",
			Msg: fmt.Sprintf("account %q has no exportable UTXO on this chain (balance 0)", account)}
	}
	if len(mine) > 1 {
		return nil, &ChainError{Status: 409, Code: "NEED_CONSOLIDATE",
			Msg: fmt.Sprintf("account %q holds %d UTXOs; wait for the consolidation block and retry", account, len(mine))}
	}
	u := mine[0]
	uAmt := toU64(u["amount"])
	refB, err := hex.DecodeString(fmt.Sprint(u["txid"]))
	if err != nil || len(refB) != headerhash.Size {
		return nil, fmt.Errorf("invalid UTXO txid: %v", u["txid"])
	}
	var refA [headerhash.Size]byte
	copy(refA[:], refB)
	uIdx := toU64(u["index"])
	if amount == 0 || amount > uAmt {
		return nil, &ChainError{Status: 409, Code: "INSUFFICIENT",
			Msg: fmt.Sprintf("invalid export amount: %d (the UTXO holds %d; requires 0 < amount <= %d)",
				amount, uAmt, uAmt)}
	}
	pid := randHex(8)
	ts0 := uint64(time.Now().UnixMilli())
	plan := &ccoPlan{PID: pid, Amount: amount, Dst: dst, UTXO: u}
	in := chainlogic.TxIn{Ref: refA, Index: uIdx, Src: chainID}
	if amount == uAmt {
		plan.Mode = "single"
		cco, err := s.grindXOut(func(ts uint64) (*chainlogic.Tx, error) {
			ins := []chainlogic.TxIn{in}
			outs := []chainlogic.TxOut{{Amount: amount, Addr: addrOrRaw(to), Dst: dst}}
			txid, err := chainlogic.TxID(chainID, ins, outs, nil, ts)
			if err != nil {
				return nil, err
			}
			return &chainlogic.Tx{ChainID: chainID, TS: ts, TxID: txid,
				Remark: "cco-out:" + pid, Ins: []chainlogic.TxInFull{{TxIn: in}},
				Outs: outs}, nil
		}, ts0, s.grindTries())
		if err != nil {
			return nil, err
		}
		plan.CCO = cco
	} else {
		plan.Mode = "pair"
		plan.Change = uAmt - amount
		splitOuts := []chainlogic.TxOut{
			{Amount: amount, Addr: addrOrRaw(account), Dst: chainID},
			{Amount: uAmt - amount, Addr: addrOrRaw(account), Dst: chainID},
		}
		splitID, err := chainlogic.TxID(chainID, []chainlogic.TxIn{in}, splitOuts, nil, ts0)
		if err != nil {
			return nil, err
		}
		plan.Split = &chainlogic.Tx{ChainID: chainID, TS: ts0, TxID: splitID,
			Remark: "cco-split:" + pid, Ins: []chainlogic.TxInFull{{TxIn: in}},
			Outs: splitOuts, AllowSelfSplit: true}
		splitIn := chainlogic.TxIn{Ref: splitID, Index: 0, Src: chainID}
		cco, err := s.grindXOut(func(ts uint64) (*chainlogic.Tx, error) {
			ins := []chainlogic.TxIn{splitIn}
			outs := []chainlogic.TxOut{{Amount: amount, Addr: addrOrRaw(to), Dst: dst}}
			txid, err := chainlogic.TxID(chainID, ins, outs, nil, ts)
			if err != nil {
				return nil, err
			}
			return &chainlogic.Tx{ChainID: chainID, TS: ts, TxID: txid,
				Remark: "cco-out:" + pid, Ins: []chainlogic.TxInFull{{TxIn: splitIn}},
				Outs: outs}, nil
		}, ts0+1, s.grindTries())
		if err != nil {
			return nil, err
		}
		plan.CCO = cco
	}
	if priv != nil {
		plan.CCO.Ins[0].Permit = []byte(hex.EncodeToString(
			SignInput(priv, plan.CCO.TxID, plan.CCO.Remark)))
	}
	return plan, nil
}
func (s *server) grindTries() int {
	n := int(s.cfg.ZKTries)
	if n <= 0 {
		return 64
	}
	return n
}
func (s *server) submitCCOPlan(plan *ccoPlan) (map[string]any, error) {
	r, err := s.chain.SubmitPair(plan.Split, plan.CCO)
	if err != nil {
		return nil, err
	}
	if plan.PID == "" {
		if v, ok := r["pair_id"].(string); ok {
			plan.PID = v
		}
	}
	ccoTxid := hex.EncodeToString(plan.CCO.TxID[:])
	splitTxid := ccoTxid
	if plan.Split != nil {
		splitTxid = hex.EncodeToString(plan.Split.TxID[:])
	}
	return map[string]any{"ok": true, "mode": plan.Mode, "pair_id": plan.PID,
		"split": splitTxid, "cco": ccoTxid,
		"amount": plan.Amount, "dst": plan.Dst}, nil
}
func hCCOImpl(c *reqCtx) (any, error) {
	s := c.srv
	m := c.body
	if sig := strings.TrimSpace(fmt.Sprint(m["signature"])); sig != "" && sig != "<nil>" {
		return s.submitSignedCCO(m)
	}
	acct := strings.TrimSpace(fmt.Sprint(m["account"]))
	if acct == "" || acct == "<nil>" {
		acct = strings.TrimSpace(fmt.Sprint(m["from"]))
	}
	if acct == "" || acct == "<nil>" {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "missing account (whose funds to export)"}
	}
	dst := strings.TrimSpace(fmt.Sprint(m["dst"]))
	if dst == "" || dst == "<nil>" {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "missing dst (target chain id)"}
	}
	amount, amtOK := toU64Strict(m["amount"])
	if !amtOK {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "amount must be an integer"}
	}
	to := strings.TrimSpace(fmt.Sprint(m["to"]))
	if to == "<nil>" {
		to = ""
	}
	var priv *big.Int
	if p, _, ok := s.signerKey(acct); ok {
		priv = p
	}
	plan, err := s.buildCCOPlan(acct, amount, dst, to, priv)
	if err != nil {
		return nil, err
	}
	if priv != nil {
		return s.submitCCOPlan(plan)
	}
	resp := map[string]any{"ok": true, "mode": plan.Mode, "pair_id": plan.PID,
		"amount": plan.Amount, "dst": dst, "utxo": plan.UTXO,
		"cco": map[string]any{"tx": txToJSON(plan.CCO),
			"payload": hex.EncodeToString(chainlogic.SigMsg(plan.CCO.TxID, plan.CCO.Remark))},
		"note": "sign cco.payload with a 64B whole-tx signature, then submit {split?, cco, signature, pair_id}"}
	if plan.Split != nil {
		resp["change"] = plan.Change
		resp["split"] = map[string]any{"tx": txToJSON(plan.Split), "unsigned": true, "payload": nil}
		resp["sign"] = []string{"cco"}
	}
	return resp, nil
}
func (s *server) submitSignedCCO(m map[string]any) (map[string]any, error) {
	ccoObj, _ := m["cco"].(map[string]any)
	if ccoObj == nil {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "missing cco"}
	}
	cco, err := txFromJSONValue(ccoObj)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "failed to parse cco: " + err.Error()}
	}
	sigHex := strings.TrimSpace(fmt.Sprint(m["signature"]))
	sigB, err := hex.DecodeString(sigHex)
	if err != nil || len(sigB) != 64 {
		return nil, &ChainError{Status: 400, Code: "BAD_SIG", Msg: "signature must be 64B hex"}
	}
	if len(cco.Ins) != 1 || len(cco.Outs) != 1 || cco.Outs[0].Dst == s.cfg.ChainID {
		return nil, &ChainError{Status: 400, Code: "BAD_CCO",
			Msg: "cco must be 1in/1out with dst != this chain"}
	}
	cco.Ins[0].Permit = []byte(sigHex)
	var split *chainlogic.Tx
	if spObj, _ := m["split"].(map[string]any); spObj != nil {
		split, err = txFromJSONValue(spObj)
		if err != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_JSON", Msg: "failed to parse split: " + err.Error()}
		}
		if len(split.Ins) != 1 || len(split.Outs) != 2 {
			return nil, &ChainError{Status: 400, Code: "BAD_SPLIT", Msg: "split must be 1in/2out"}
		}
		split.AllowSelfSplit = true
	}
	r, err := s.chain.SubmitPair(split, cco)
	if err != nil {
		return nil, err
	}
	mode := "single"
	if split != nil {
		mode = "pair"
	}
	pid := ""
	if v, ok := m["pair_id"].(string); ok {
		pid = v
	}
	if pid == "" {
		if v, ok := r["pair_id"].(string); ok {
			pid = v
		}
	}
	ccoTxid := hex.EncodeToString(cco.TxID[:])
	splitTxid := ccoTxid
	if split != nil {
		splitTxid = hex.EncodeToString(split.TxID[:])
	}
	return map[string]any{"ok": true, "mode": mode, "pair_id": pid,
		"split": splitTxid, "cco": ccoTxid,
		"amount": cco.Outs[0].Amount, "dst": cco.Outs[0].Dst}, nil
}
func txFromJSONValue(m map[string]any) (*chainlogic.Tx, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var f TxFile
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return txFromFile(&f)
}
func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
