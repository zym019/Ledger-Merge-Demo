package main

import "fabric/headerhash"
import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
	"fabric/chainlogic"
)
type declItem struct {
	raw  map[string]any
	decl chainlogic.OfflineDecl
}
func parseDecl(v any) (*declItem, error) {
	m, ok := v.(map[string]any)
	if !ok || m == nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "each entry of decls must be an object"}
	}
	if off, _ := m["offline"].(bool); !off {
		return nil, &ChainError{Status: 400, Code: "DECL_ONLINE_FORBIDDEN",
			Msg: "{decls} only accepts offline tickets with offline=true; for online use a whole-tx signature (/submit) or a custodial transfer"}
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "failed to serialize the declaration"}
	}
	d, err := chainlogic.OfflineDeclFromJSON(raw)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: err.Error()}
	}
	return &declItem{raw: m, decl: d}, nil
}
func (s *server) pickTicketInput(d chainlogic.OfflineDecl, want uint64,
	hint string) (map[string]any, error) {
	c := s.chain
	subj, _, err := chainlogic.SplitKeyID(d.FromID)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
			Msg: "invalid from_id: " + err.Error()}
	}
	busy := map[string]bool{}
	for _, t := range c.MempoolSnapshot() {
		for _, in := range t.Ins {
			busy[in.Src+"|"+hex.EncodeToString(in.Ref[:])+"|"+fmt.Sprint(in.Index)] = true
		}
	}
	var cands []map[string]any
	for _, u := range c.UTXOSnapshot() {
		addr, _ := u["addr"].(string)
		cid, _ := u["chain_id"].(string)
		if cid != c.cfg.ChainID {
			continue
		}
		if !chainlogic.SubjectMatches(addr, subj) {
			continue
		}
		k := fmt.Sprintf("%s|%v|%v", cid, u["txid"], u["index"])
		if hint != "" && strings.EqualFold(fmt.Sprint(u["txid"]), hint) {
			return u, nil
		}
		if busy[k] {
			continue
		}
		if toU64(u["amount"]) >= want {
			cands = append(cands, u)
		}
	}
	if len(cands) == 0 {
		return nil, &ChainError{Status: 409, Code: "NO_UTXO",
			Msg: fmt.Sprintf("payer account %q has no usable UTXO on this chain (unreserved, amount >= %d)",
				subj, want)}
	}
	sort.Slice(cands, func(i, j int) bool {
		return toU64(cands[i]["amount"]) > toU64(cands[j]["amount"])
	})
	return cands[0], nil
}
func (s *server) buildDeclTx(it *declItem, remark string) (*chainlogic.Tx, error) {
	chainID := s.cfg.ChainID
	d := it.decl
	if d.Amount == 0 {
		return nil, &ChainError{Status: 400, Code: "DECLARE_AMOUNT",
			Msg: "declared amount must be > 0"}
	}
	if len(d.Nonce) != 16 {
		return nil, &ChainError{Status: 400, Code: "BAD_JSON",
			Msg: "offline tickets must carry a nonce (= bts6||rand10, 16B): the ticket is not bound to a txid, this is what stops replay"}
	}
	hint, _ := it.raw["ref"].(string)
	uA, err := s.pickTicketInput(d, d.Amount, strings.TrimSpace(hint))
	if err != nil {
		return nil, err
	}
	var refA [headerhash.Size]byte
	rb, _ := hex.DecodeString(fmt.Sprint(uA["txid"]))
	if len(rb) == len(refA) {
		copy(refA[:], rb)
	}
	idxA := toU64(uA["index"])
	amtA := toU64(uA["amount"])
	ins := []chainlogic.TxIn{{Ref: refA, Index: idxA, Src: chainID}}
	var bareSum uint64
	for _, u := range s.chain.UTXOSnapshot() {
		addr, _ := u["addr"].(string)
		cid, _ := u["chain_id"].(string)
		if cid != chainID || addr != string(d.Addr) {
			continue
		}
		var rb2 [headerhash.Size]byte
		b2, _ := hex.DecodeString(fmt.Sprint(u["txid"]))
		if len(b2) != headerhash.Size {
			continue
		}
		copy(rb2[:], b2)
		ins = append(ins, chainlogic.TxIn{Ref: rb2, Index: toU64(u["index"]), Src: chainID})
		bareSum += toU64(u["amount"])
		break
	}
	change := amtA - d.Amount
	outs := []chainlogic.TxOut{{Amount: d.Amount + bareSum, Addr: d.Addr, Dst: chainID}}
	if change > 0 {
		outs = append(outs, chainlogic.TxOut{Amount: change,
			Addr: addrOrRaw(fmt.Sprint(uA["addr"])), Dst: chainID})
	}
	if remark == "" {
		remark = "declare"
	}
	ts := uint64(time.Now().UnixMilli())
	txid, err := chainlogic.TxID(chainID, ins, outs, nil, ts)
	if err != nil {
		return nil, err
	}
	tx := &chainlogic.Tx{ChainID: chainID, TS: ts, TxID: txid, Remark: remark}
	rawPermit, _ := json.Marshal(it.raw)
	tx.Ins = append(tx.Ins, chainlogic.TxInFull{TxIn: ins[0], Permit: rawPermit})
	for i := 1; i < len(ins); i++ {
		tx.Ins = append(tx.Ins, chainlogic.TxInFull{TxIn: ins[i]})
	}
	tx.Outs = outs
	return tx, nil
}
func hTransferDecls(c *reqCtx) (any, error) {
	s := c.srv
	list, ok := c.body["decls"].([]any)
	if !ok || len(list) == 0 {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "declaration list is empty"}
	}
	if len(list) > 1 {
		return nil, &ChainError{Status: 400, Code: "MULTI_DECLARE",
			Msg: fmt.Sprintf("a transaction accepts at most 1 declaration (got %d): "+
				"the payee needs no declaration; the balance is accumulated from bare inputs", len(list))}
	}
	it, err := parseDecl(list[0])
	if err != nil {
		return nil, err
	}
	if err := chainlogic.ValidateTicketOnly(s.cfg.ChainID, it.decl); err != nil {
		return nil, &ChainError{Status: 400, Code: "TX_INVALID", Msg: err.Error()}
	}
	if s.chain.TicketSeen(s.cfg.ChainID, it.decl.Nonce) {
		return nil, &ChainError{Status: 409, Code: "DECL_REPLAY",
			Msg: "this offline ticket has already been used (the ticket number is unique and single-use)"}
	}
	rem, _ := c.body["remark"].(string)
	tx, err := s.buildDeclTx(it, rem)
	if err != nil {
		return nil, err
	}
	if _, err := s.chain.Submit(tx, nil); err != nil {
		return nil, err
	}
	return map[string]any{
		"ok": true, "txid": hex.EncodeToString(tx.TxID[:]),
		"shape":   fmt.Sprintf("%din/%dout", len(tx.Ins), len(tx.Outs)),
		"mempool": s.chain.MempoolLen(),
		"decls": []any{map[string]any{
			"ref": hex.EncodeToString(tx.Ins[0].Ref[:]), "input_index": tx.Ins[0].Index,
			"src": tx.Ins[0].Src, "ts": it.raw["ts"],
			"addr": addrToJSON(it.decl.Addr), "amount": it.decl.Amount,
			"remark":  it.decl.Remark,
			"offline": true, "from_id": it.decl.FromID, "b_id": it.decl.BID,
			"b_ts": it.decl.BTS, "nonce": hex.EncodeToString(it.decl.Nonce),
			"b_sig":          hex.EncodeToString(it.decl.BSig),
			"signature_kind": "bls12-381",
			"signature":      hex.EncodeToString(it.decl.ASig), "signed": true,
		}},
		"replay_keys": []string{chainlogic.TicketReplayKey(tx.ChainID, it.decl.Nonce)},
	}, nil
}
func (s *server) offlineKeyID(subject string) string {
	days := 365
	if v, ok := s.cfg.Params["offline_key_days"].(float64); ok && v > 0 {
		days = int(v)
	}
	ymd := time.Now().UTC().AddDate(0, 0, days).Format("20060102")
	return subject + "-" + ymd
}
func (s *server) makeOfflineDecl(from, to string, amount uint64, remark string) (map[string]any, error) {
	if s.cfg.BLSMaster == nil {
		return nil, &ChainError{Status: 503, Code: "BLS_UNAVAILABLE",
			Msg: "this node has no BLS master key, cannot sign offline tickets"}
	}
	minBal := uint64(500)
	if v, ok := s.cfg.Params["offline_min_balance"].(float64); ok {
		minBal = uint64(v)
	}
	if bal := sumAddr(s.chain.UTXOSnapshot(), from); bal < minBal {
		return nil, &ChainError{Status: 403, Code: "DECL_KEY_BALANCE",
			Msg: fmt.Sprintf("offline key/ticket balance threshold not met: %s balance %d < %d"+
				" (params.offline_min_balance; offline keys are only issued once the balance qualifies)", from, bal, minBal)}
	}
	toB, fromB := addrOrRaw(to), addrOrRaw(from)
	bts := uint64(s.chainNowMs())
	var rb [10]byte
	if _, err := crand.Read(rb[:]); err != nil {
		return nil, &ChainError{Status: 500, Code: "RNG_FAILED", Msg: err.Error()}
	}
	rb[9] |= 1
	nonce := make([]byte, 16)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], bts)
	copy(nonce[0:6], tmp[2:8])
	copy(nonce[6:16], rb[:])
	bid := s.offlineKeyID(addrToJSON(toB))
	fid := s.offlineKeyID(addrToJSON(fromB))
	quote := chainlogic.QuotePayload(s.cfg.ChainID, toB, amount, nonce, bts, remark)
	bsig := chainlogic.BLSSign(s.cfg.BLSMaster, bid, quote)
	qd := sha256.Sum256(quote)
	asig := chainlogic.BLSSign(s.cfg.BLSMaster, fid,
		chainlogic.DeclPayloadV2(s.cfg.ChainID, qd))
	return map[string]any{
		"src": s.cfg.ChainID, "addr": addrToJSON(toB), "amount": amount,
		"remark": remark, "offline": true,
		"nonce":   hex.EncodeToString(nonce),
		"from_id": fid, "b_id": bid, "b_ts": bts,
		"b_sig":          hex.EncodeToString(bsig),
		"signature":      hex.EncodeToString(asig),
		"signature_kind": "bls12-381",
	}, nil
}
