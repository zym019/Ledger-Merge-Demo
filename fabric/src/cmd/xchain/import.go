package main
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"fabric/chainlogic"
	"fabric/headerhash"
)
func importReject(c *reqCtx, code, msg string) (any, error) {
	c.w.Header().Set("Content-Type", "application/json")
	c.w.WriteHeader(400)
	_ = json.NewEncoder(c.w).Encode(map[string]any{"ok": false,
		"error": msg, "code": code})
	return nil, nil
}
func idxBits(idx, depth int) []int {
	out := make([]int, depth)
	for d := 0; d < depth; d++ {
		out[d] = (idx >> d) & 1
	}
	return out
}
func hex32Of(s string) ([headerhash.Size]byte, error) {
	var out [headerhash.Size]byte
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil || len(b) != headerhash.Size {
		return out, fmt.Errorf("not 32-byte hex: %q", s)
	}
	copy(out[:], b)
	return out, nil
}
func hImportImpl(c *reqCtx) (any, error) {
	s := c.srv
	cid := s.cfg.ChainID
	m := c.body
	str := func(k string) string {
		v, ok := m[k]
		if !ok || v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}
	src, dst := str("src"), str("dst")
	txidHex := strings.ToLower(str("txid"))
	idxF, hasIdx := m["index"].(float64)
	if src == "" || dst == "" || txidHex == "" || !hasIdx {
		return importReject(c, "IMPORT_REJECTED",
			"payload is missing fields or has wrong types: src / dst / txid / index required")
	}
	index := int(idxF)
	if dst != cid {
		return importReject(c, "IMPORT_REJECTED", fmt.Sprintf("dst=%s is not this chain (%s)", dst, cid))
	}
	if src == cid {
		return importReject(c, "IMPORT_REJECTED", "src cannot be this chain itself")
	}
	if len(txidHex) != 64 {
		return importReject(c, "IMPORT_REJECTED", "txid is not 32-byte hex")
	}
	xhRaw, _ := m["x_header"].(map[string]any)
	spvRaw, _ := m["tx_spv"].(map[string]any)
	yhRaw, _ := m["y_header"].(map[string]any)
	yiRaw, _ := m["y_inclusion"].(map[string]any)
	srcTxRaw, _ := m["src_tx"].(map[string]any)
	if xhRaw == nil || spvRaw == nil || yhRaw == nil || yiRaw == nil || srcTxRaw == nil {
		return importReject(c, "IMPORT_REJECTED",
			"payload is missing fields or has wrong types: x_header / tx_spv / y_header / y_inclusion / src_tx required")
	}
	tx, err := txFromJSONValue(srcTxRaw)
	if err != nil {
		return importReject(c, "IMPORT_REJECTED", "failed to parse src_tx: "+err.Error())
	}
	if tx.ChainID != src {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("src_tx.chain_id=%s does not match src=%s", tx.ChainID, src))
	}
	if got := hex.EncodeToString(tx.TxID[:]); got != txidHex {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("recomputed txid mismatch: %s... != %s...", got[:16], txidHex[:16]))
	}
	if index < 0 || index >= len(tx.Outs) {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("index=%d out of range (the tx has %d outputs)", index, len(tx.Outs)))
	}
	if index != len(tx.Outs)-1 {
		return importReject(c, "IMPORT_REJECTED", fmt.Sprintf(
			"a cross-chain output must be the last output of the source tx: index=%d, the tx has %d outputs"+
				" (circuit constraint xin_idx_0 == n_out-1, otherwise the CCI step is unprovable)",
			index, len(tx.Outs)))
	}
	out := tx.Outs[index]
	if out.Dst != cid {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("output dst=%s is not this chain", out.Dst))
	}
	if v, ok := m["amount"].(float64); ok && uint64(v) != out.Amount {
		return importReject(c, "IMPORT_REJECTED", "payload amount does not match the transaction body")
	}
	if a := str("addr"); a != "" && a != addrToJSON(out.Addr) {
		return importReject(c, "IMPORT_REJECTED", "payload addr does not match the transaction body")
	}
	if out.Amount == 0 {
		return importReject(c, "IMPORT_REJECTED", "import amount is 0 (requires 0 < x < 2^64)")
	}
	txRootHex := strings.ToLower(fmt.Sprint(xhRaw["txroot"]))
	txIdxF, ok := spvRaw["tx_index"].(float64)
	if !ok || int(txIdxF) < 0 {
		return importReject(c, "IMPORT_REJECTED", "tx_spv is missing tx_index (index of the source tx inside the block)")
	}
	txIdx := int(txIdxF)
	sibs2, _ := spvRaw["siblings"].([]any)
	if len(sibs2) != 16 {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("level-2 SPV path length must be 16 (got %d)", len(sibs2)))
	}
	if v := strings.ToLower(fmt.Sprint(spvRaw["txroot"])); v != "" && v != txRootHex {
		return importReject(c, "IMPORT_REJECTED", "tx_spv.txroot does not match x_header.txroot")
	}
	sibs2Hex := anySliceToHex(sibs2)
	ok2, err := headerhash.VerifyPathHex(txidHex, txRootHex, sibs2Hex,
		idxBits(txIdx, 16), chainlogic.HashVariant())
	if err != nil || !ok2 {
		return importReject(c, "IMPORT_REJECTED", "level-2 SPV fails: the source tx is not in that block's txroot")
	}
	xChain, _ := xhRaw["chain_id"].(string)
	if xChain != src {
		return importReject(c, "IMPORT_REJECTED", "x_header.chain_id does not match src")
	}
	xHeight := toI64(xhRaw["height"])
	xPrev, err1 := hex32Of(fmt.Sprint(xhRaw["prev"]))
	xRoot, err2 := hex32Of(txRootHex)
	xTS := toI64(xhRaw["ts"])
	if err1 != nil || err2 != nil || xHeight < 0 {
		return importReject(c, "IMPORT_REJECTED", "invalid x_header fields")
	}
	calcX, err := headerhash.HeaderHash(xChain, uint64(xHeight), xPrev[:], xRoot[:],
		xTS, chainlogic.HashVariant())
	if err != nil {
		return importReject(c, "IMPORT_REJECTED", "x block header recompute failed: "+err.Error())
	}
	if got := hex.EncodeToString(calcX[:]); got != strings.ToLower(fmt.Sprint(xhRaw["hash"])) {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("x block header hash mismatch: %s...", got[:16]))
	}
	yChain, _ := yhRaw["chain_id"].(string)
	yHeight := toI64(yhRaw["height"])
	yPrev, err1 := hex32Of(fmt.Sprint(yhRaw["prev"]))
	yRootY, err2 := hex32Of(fmt.Sprint(yhRaw["root_y"]))
	yTS := toI64(yhRaw["ts"])
	if yChain == "" || yHeight < 0 || err1 != nil || err2 != nil {
		return importReject(c, "IMPORT_REJECTED", "y_header is missing root_y/chain_id or has invalid fields")
	}
	calcY, err := headerhash.YBlockHeaderHash(yChain, uint64(yHeight), yPrev[:], yRootY[:],
		uint64(yTS), chainlogic.HashVariant())
	if err != nil {
		return importReject(c, "IMPORT_REJECTED", "y block header recompute failed: "+err.Error())
	}
	if got := hex.EncodeToString(calcY[:]); got != strings.ToLower(fmt.Sprint(yhRaw["hash"])) {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("y block header hash mismatch: %s...", got[:16]))
	}
	yPubHex := strings.TrimSpace(s.cfg.YPubkey)
	if yPubHex == "" {
		return importReject(c, "IMPORT_REJECTED", "this node has no y.pubkey, cannot verify the y block header signature")
	}
	yPub, err := hex.DecodeString(strings.TrimPrefix(yPubHex, "0x"))
	if err != nil || len(yPub) != 65 {
		return importReject(c, "IMPORT_REJECTED", "y.pubkey in the config is not 65B hex")
	}
	yTee, _ := m["y_tee"].(map[string]any)
	sigHex := ""
	if yTee != nil {
		sigHex = strings.TrimSpace(fmt.Sprint(yTee["sig"]))
	}
	if sigHex == "" {
		return importReject(c, "IMPORT_REJECTED", "missing y block header signature (y_tee.sig)")
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(sigHex, "0x"))
	if err != nil || len(sig) != 64 {
		return importReject(c, "IMPORT_REJECTED", "y_tee.sig is not 64B hex")
	}
	digest, err := headerhash.YBlockDigest("demo/y-block/v1", yChain, uint64(yHeight),
		yPrev[:], yRootY[:], uint64(yTS), chainlogic.HashVariant())
	if err != nil {
		return importReject(c, "IMPORT_REJECTED", "y signature digest recompute failed: "+err.Error())
	}
	if !chainlogic.VerifySig(digest[:], sig, yPub) {
		return importReject(c, "IMPORT_REJECTED", "y block header signature does not verify (not signed by the current y)")
	}
	leaf, err := headerhash.YIncludedLeaf(xChain, uint64(xHeight), xPrev[:], xRoot[:],
		xhRaw["mark"], chainlogic.HashVariant())
	if err != nil {
		return importReject(c, "IMPORT_REJECTED", "level-1 SPV leaf recompute failed: "+err.Error())
	}
	yIdxF, ok := yiRaw["index"].(float64)
	if !ok || int(yIdxF) < 0 {
		return importReject(c, "IMPORT_REJECTED", "y_inclusion is missing index (index of the source block inside the y block)")
	}
	yIdx := int(yIdxF)
	sibs1, _ := yiRaw["siblings"].([]any)
	if len(sibs1) != 12 {
		return importReject(c, "IMPORT_REJECTED",
			fmt.Sprintf("level-1 SPV path length must be 12 (got %d)", len(sibs1)))
	}
	ok1, err := headerhash.VerifyPathHex(hex.EncodeToString(leaf[:]),
		hex.EncodeToString(yRootY[:]), anySliceToHex(sibs1),
		idxBits(yIdx, 12), chainlogic.HashVariant())
	if err != nil || !ok1 {
		return importReject(c, "IMPORT_REJECTED",
			"level-1 SPV fails: the source block header is not in that y block's inclusion root")
	}
	for _, in := range tx.Ins {
		if in.Src != src {
			return importReject(c, "IMPORT_REJECTED",
				fmt.Sprintf("the source tx references an input from another chain %q (src=%s)", in.Src, src))
		}
	}
	key := src + "|" + txidHex + "|" + fmt.Sprint(index)
	if s.chain.HasImported(key) {
		return map[string]any{"ok": true, "duplicate": true, "src": src,
			"txid": txidHex, "index": index}, nil
	}
	rec := map[string]any{
		"chain_id": dst, "txid": txidHex, "index": index,
		"amount": out.Amount, "addr": addrToJSON(out.Addr), "dst": dst,
		"ref": txidHex, "src": src, "spv_height": xHeight,
		"tx_sib": sibs2Hex, "tx_index": txIdx, "src_tx": srcTxRaw,
		"x_header": map[string]any{"chain_id": src, "height": xHeight,
			"prev": fmt.Sprint(xhRaw["prev"]), "txroot": txRootHex,
			"ts": xTS, "hash": hex.EncodeToString(calcX[:]), "mark": xhRaw["mark"]},
		"y_header": yhRaw, "y_tee": yTee,
		"y_inclusion": map[string]any{"y_height": yHeight, "index": yIdx,
			"included_root": fmt.Sprint(yiRaw["included_root"]), "siblings": sibs1},
		"imported_at": nowUnix(),
	}
	blob, _ := json.Marshal(rec)
	name := fmt.Sprintf("imp_%s_%s_%d", src, txidHex[:16], index)
	if err := s.chain.PutRef(name, blob); err != nil {
		return nil, &ChainError{Status: 500, Code: "STORE_FAILED",
			Msg: "failed to persist the import record: " + err.Error()}
	}
	var refA [headerhash.Size]byte
	copy(refA[:], mustHex(txidHex))
	if err := s.chain.AddImported(key, refA, uint64(index), out.Amount, out.Addr, src, cid); err != nil {
		return nil, &ChainError{Status: 500, Code: "STORE_FAILED",
			Msg: "failed to book the imported UTXO: " + err.Error()}
	}
	logfImport(s, "[%s] ✓ received a cross-chain output from %s: %s:%d (%d) => ref/%s, spendable immediately",
		cid, src, txidHex[:12], index, out.Amount, name)
	claimOut := s.claimImported(src, refA, uint64(index), out.Amount, out.Addr, cid)
	return map[string]any{"ok": true, "src": src, "txid": txidHex, "index": index,
		"amount": out.Amount, "cci_claim": claimOut}, nil
}
