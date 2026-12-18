package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"fabric/chainlogic"
)
type snarkSection struct {
	ProofB64      string              `json:"proof_b64"`
	VkDigest      string              `json:"vk_digest"`
	CircuitDigest string              `json:"circuit_digest"`
	NumSteps      int                 `json:"num_steps"`
	NChips        int                 `json:"n_chips"`
	Z0Hex         []string            `json:"z0_hex"`
	ZN            []string            `json:"zn"`
	CircuitID     string              `json:"circuit_id"`
	Params        chainlogic.ZKParams `json:"params"`
	Mode          string              `json:"mode"`
	Chunks  []chainlogic.ChunkProof `json:"chunks"`
	ZkExe   string                  `json:"zk_exe,omitempty"`
}
type BlockProof struct {
	Backend    string         `json:"backend"`
	SNARK      snarkSection   `json:"snark"`
	Public     map[string]any `json:"public_inputs"`
	Z0         []string       `json:"z0"`
	ZN         []string       `json:"zn"`
	WitnessDig string         `json:"witness_digest"`
}
func (s *server) buildProofForBlock(h uint64) (*BlockProof, error) {
	w, werr := s.chain.getWitness(h)
	if werr != nil {
		return nil, fmt.Errorf("failed to read the proving snapshot for height %d: %w", h, werr)
	}
	if w == nil {
		return nil, fmt.Errorf("height %d has no proving snapshot (the block was written by an older version; the ledger must be rebuilt)", h)
	}
	rec := s.chain.headers[h]
	txs, err := blockTxFiles(s.chain.dir, h)
	if err != nil {
		return nil, err
	}
	par := w.Depth
	cs := w.CS
	if len(w.TxSibs) != len(txs) || len(w.TxBits) != len(txs) {
		sibs := make([][]chainlogic.Elem, len(txs))
		bits := make([][]uint64, len(txs))
		for j := range txs {
			prog := map[uint64]chainlogic.Elem{}
			for i := 0; i < j; i++ {
				te, e := hexToElem(txs[i].TxID)
				if e != nil {
					return nil, fmt.Errorf("h%d tx%d txid:%w", h, i, e)
				}
				prog[uint64(i)] = te
			}
			tree := chainlogic.NewSparseTree(prog, par.TXDepth)
			sibs[j], bits[j] = tree.Path(uint64(j))
		}
		w.TxSibs, w.TxBits = sibs, bits
	}
	valsList := make([]map[string]chainlogic.Elem, 0, len(txs))
	balRun := w.Balance
	nextSlotRun := w.NextIdx
	nCreated := 0
	xoutAmtSum := uint64(0)
	blockCreated := map[string]struct{ slot, amt uint64 }{}
	mintSum, burnSum := uint64(0), uint64(0)
	authAcc := chainlogic.Elem{}
	authNonces := []string{}
	var uniqR, utxoR chainlogic.Elem
	var txRootFinal chainlogic.Elem
	var treeY chainlogic.Elem
	specs := make([]*chainlogic.TxValsSpec, 0, len(txs))
	var yBlockHash string
	var cciYHeight uint64
	setYAnchor := func(h uint64, hash string) {
		if h >= cciYHeight {
			cciYHeight = h
			if hash != "" {
				yBlockHash = strings.ToLower(hash)
			}
		}
	}
	cciByKey := map[string]map[string]any{}
	if bd, berr := s.chain.blockData(h); berr == nil {
		cciList, _ := bd["cci"].([]map[string]any)
		for _, mm := range cciList {
			{
				k := cciMatKey(fmt.Sprint(mm["src"]), fmt.Sprint(mm["txid"]), u64Of(mm["index"]))
				cciByKey[k] = mm
			}
		}
	}
	for j, t := range txs {
		txid, _ := hexToElem(t.TxID)
		inPre := make([]chainlogic.XinPre, 0, 1)
		inAmts := make([]uint64, 0, 1)
		ins := make([]chainlogic.USpendPre, 0, len(t.In))
		uslots := make([]uint64, 0, len(t.In))
		outs := make([]chainlogic.UCreatePre, 0, len(t.Out))
		xouts := make([]chainlogic.XoutPre, 0, 1)
		var cciSPV *chainlogic.CCISPVStruct
		for _, in := range t.In {
			if in.Src != s.cfg.ChainID {
				ref, err := hexToElem(in.Ref)
				if err != nil {
					return nil, err
				}
				mk := cciMatKey(in.Src, in.Ref, in.Index)
				mat := cciByKey[mk]
				if mat == nil {
					return nil, fmt.Errorf("h%d tx%d cross-chain input %s/%s:%d is missing CCI material",
						h, j, in.Src, in.Ref[:12], in.Index)
				}
				inPre = append(inPre, chainlogic.XinPre{Ref: ref, Idx: in.Index, Src: in.Src})
				inAmts = append(inAmts, cciImportAmt(mat, s.cfg.ChainID))
				csp, cerr := cciSPVFromMat(mat, &par)
				if cerr != nil {
					return nil, fmt.Errorf("h%d tx%d CCI SPV:%w", h, j, cerr)
				}
				cciSPV = csp
				if csp.TreeYRoot != (chainlogic.Elem{}) {
					treeY = csp.TreeYRoot
				}
				if yh, ok := mat["yh"].(map[string]any); ok {
					hv, has := yh["height"]
					if !has {
						return nil, fmt.Errorf("h%d tx%d CCI material's y header is missing height (hash_y would pair with height_y=0)", h, j)
					}
					setYAnchor(u64Of(hv), fmt.Sprint(yh["hash"]))
				}
				continue
			}
			ref, err := hexToElem(in.Ref)
			if err != nil {
				return nil, err
			}
			key := chainlogic.ViewKey(in.Src, ref, in.Index)
			amt, slot := uint64(0), uint64(0)
			if bc, ok := blockCreated[key]; ok {
				amt, slot = bc.amt, bc.slot
			} else if a, okA := w.Amounts[key]; okA {
				if sl, okS := w.Slots[key]; okS {
					amt, slot = a, sl
				} else {
					return nil, fmt.Errorf("h%d tx%d input UTXO has no slot in the snapshot (ref=%s idx=%d)", h, j, in.Ref, in.Index)
				}
			} else {
				return nil, fmt.Errorf("h%d tx%d input UTXO is not in the pre-block snapshot (ref=%s idx=%d)",
					h, j, in.Ref, in.Index)
			}
			ins = append(ins, chainlogic.USpendPre{TxID: ref, Idx: in.Index, Amnt: amt, Src: in.Src})
			uslots = append(uslots, slot)
		}
		slotsU := uslots
		for k, o := range t.Out {
			txid, err := hexToElem(t.TxID)
			if err != nil {
				return nil, err
			}
			addr, err := addrFromJSON(o.Addr)
			if err != nil {
				return nil, err
			}
			if o.Dst != s.cfg.ChainID {
				xouts = append(xouts, chainlogic.XoutPre{
					TxID: txid, Dst: o.Dst, Amnt: o.Amount, Pub: addr})
				xoutAmtSum += o.Amount
				continue
			}
			outs = append(outs, chainlogic.UCreatePre{
				TxID: txid, Idx: uint64(k), Amnt: o.Amount, Pub: addr, Dst: o.Dst})
		}
		slotsC := make([]uint64, len(outs))
		for k := range slotsC {
			slotsC[k] = nextSlotRun + uint64(k)
		}
		for k, o := range outs {
			bk := chainlogic.ViewKey(s.cfg.ChainID, txid, uint64(k))
			blockCreated[bk] = struct{ slot, amt uint64 }{slotsC[k], o.Amnt}
		}
		nextSlotRun += uint64(len(outs))
		nCreated += len(outs)
		txChain, _ := chainlogic.ChainElem(s.cfg.ChainID)
		var authEn, authBurn int
		var authAmnt uint64
		var authHash chainlogic.Elem
		var authElems [5]chainlogic.Elem
		var authSPV *chainlogic.AuthSPVWitness
		if len(t.Auth) > 0 && string(t.Auth) != "null" {
			var av any
			if json.Unmarshal(t.Auth, &av) == nil {
				if ap := authFromBody(av); ap != nil {
					var aerr error
					authHash, aerr = chainlogic.AuthHash(ap)
					if aerr != nil {
						return nil, fmt.Errorf("h%d tx%d AuthHash:%w", h, j, aerr)
					}
					authElems, aerr = chainlogic.AuthElems(ap)
					if aerr != nil {
						return nil, fmt.Errorf("h%d tx%d AuthElems:%w", h, j, aerr)
					}
					authEn = 1
					authAmnt = ap.Amount
					if ap.Op == "burn" || ap.Op == "redeem" {
						authBurn = 1
					}
					ahHex := hex.EncodeToString(authHash[:])
					q, qerr := s.chain.yAuthSPV(ahHex)
					if qerr != nil || q == nil {
						return nil, fmt.Errorf("h%d tx%d failed to fetch auth SPV: %v", h, j, qerr)
					}
					as, cerr := authSPVFromY(q, par.YDepth, par.TreeY)
					if cerr != nil {
						return nil, fmt.Errorf("h%d tx%d auth SPV conversion: %w", h, j, cerr)
					}
					authSPV = as
					setYAnchor(as.YBlockHeight, as.YBlockHash)
					if tyr, ok := q["tree_y_root"].(string); ok {
						treeY = hexToElemOrZero(tyr)
					}
				}
			}
		}
		if authEn == 1 {
			authAcc = chainlogic.HashElems([]chainlogic.Elem{authAcc, authHash})
			if av := authPayloadNonce(&t); av != "" {
				authNonces = append(authNonces, av)
			}
		}
		d := int64(0) - int64(authAmnt)*int64(authBurn) + int64(authAmnt)*int64(authEn)*(1-int64(authBurn))
		for _, xo := range xouts {
			d -= int64(xo.Amnt)
		}
		for _, ia := range inAmts {
			d += int64(ia)
		}
		balPlain := balRun
		var nextBal uint64
		if d >= 0 {
			nextBal = balRun + uint64(d)
		} else if balRun >= uint64(-d) {
			nextBal = balRun - uint64(-d)
		}
		if authEn == 1 && authBurn == 0 {
			mintSum += authAmnt
		} else if authEn == 1 && authBurn == 1 {
			burnSum += authAmnt
		}
		spec := &chainlogic.TxValsSpec{
			CS: cs, KDEPTH: par.KDepth, DEPTH: par.Depth, TXDEPTH: par.TXDepth,
			YDEPTH: par.YDepth, TREEYDEPTH: par.TreeY,
			XoutTree: w.UniqTree, UTXOTree: w.UTXOTree,
			USpendPre: ins, UCreatePre: outs, OutPre: xouts,
			InPre: inPre, InAmts: inAmts, CCISPV: cciSPV,
			USSlots: slotsU, UCSlots: slotsC,
			TxidSelf: txid, TxChain: txChain,
			AuthEn: authEn, AuthAmnt: authAmnt, AuthBurn: authBurn,
			AuthHash: authHash, AuthElems: authElems,
			AuthSlot: cs.AuthSlot(authHash, par.KDepth), AuthSPV: authSPV,
			TxTS: t.TS, Height: rec.Height,
			BlockTS: rec.TS, PrevBlockHash: w.PrevHash,
			BalPlain: balPlain, BalSalt: w.BalSalt,
			TxSibs: w.TxSibs[j], TxBits: w.TxBits[j],
		}
		specs = append(specs, spec)
		txTree := chainlogic.NewSparseTree(map[uint64]chainlogic.Elem{}, par.TXDepth)
		for k := 0; k <= len(txs); k++ {
			_ = k
		}
		_ = txTree
		balRun = nextBal
	}
	wr, werr := chainlogic.RustWitness(specs)
	if werr != nil {
		return nil, fmt.Errorf("h%d RustWitness:%w", h, werr)
	}
	if len(wr.Steps) != len(txs) {
		return nil, fmt.Errorf("h%d RustWitness step count mismatch: got %d want %d", h, len(wr.Steps), len(txs))
	}
	valsList = append(valsList, wr.Steps...)
	uniqR, utxoR = wr.FinalUniqRoot, wr.FinalUtxoRoot
	txLeaves := map[uint64]chainlogic.Elem{}
	for j := range txs {
		te, _ := hexToElem(txs[j].TxID)
		txLeaves[uint64(j)] = te
	}
	txRootFinal = chainlogic.NewSparseTree(txLeaves, par.TXDepth).Root()
	uniqRoot := w.UniqTree.Root()
	utxoRoot := w.UTXOTree.Root()
	z0, err := chainlogic.BuildZ0(&chainlogic.ZStateInput{
		ChainID:  s.cfg.ChainID,
		XoutRoot: uniqRoot, XinRoot: uniqRoot, UTXORoot: utxoRoot,
		Balance: w.Balance, BalSalt: w.BalSalt, TXDepth: par.TXDepth,
		TreeY:   treeY,
		NextIdx: w.NextIdx, PrevBlockHash: w.PrevHash,
		PrevHeight: prevHeightOf(h), PrevTs: w.PrevTS,
	})
	if err != nil {
		return nil, err
	}
	zn := make([]chainlogic.Elem, 19)
	copy(zn, z0)
	zn[0] = uniqR
	zn[1] = uniqR
	zn[2] = utxoR
	zn[3] = chainlogic.HashElems([]chainlogic.Elem{
		chainlogic.U64Elem(balRun), w.BalSalt})
	if balRun == 0 {
		zn[4] = chainlogic.U64Elem(3)
	} else {
		zn[4] = chainlogic.U64Elem(2)
	}
	zn[5] = txRootFinal
	if yBlockHash != "" {
		zn[7] = hexToElemOrZero(yBlockHash)
	}
	if cciYHeight > 0 {
		zn[8] = chainlogic.U64Elem(cciYHeight)
	}
	zn[9] = z0[9]
	zn[10] = chainlogic.U64Elem(w.NextIdx + uint64(nCreated))
	zn[11] = chainlogic.U64Elem(uint64(len(txs)))
	zn[12] = authAcc
	zn[13] = chainlogic.U64Elem(mintSum)
	zn[14] = chainlogic.U64Elem(burnSum)
	zn[15] = hexToElemOrZero(rec.Hash)
	zn[16] = chainlogic.U64Elem(h)
	zn[17] = chainlogic.U64Elem(rec.TS)
	zn[18] = uniqR
	pl, err := chainlogic.BuildPayload(circuitIDOf(s.cfg), par, z0, zn, valsList)
	if err != nil {
		return nil, err
	}
	if sts, serr := chainlogic.StateChain(z0, valsList, wr.StepRoots); serr != nil {
		log.Printf("[%s] h%d state chain computation failed (payload carries no states): %v", s.cfg.ChainID, h, serr)
	} else {
		pl.States = make([][]string, len(sts))
		for i := range sts {
			pl.States[i] = make([]string, 19)
			for j := 0; j < 19; j++ {
				pl.States[i][j] = hex.EncodeToString(sts[i][j][:])
			}
		}
	}
	pr, err := provePayload(pl, h)
	if err != nil {
		return nil, fmt.Errorf("h%d zk prove:%w", h, err)
	}
	v := 3
	if balRun > 0 {
		v = 2
	}
	chainIDElem, _ := chainlogic.ChainElem(s.cfg.ChainID)
	vElem := chainlogic.U64Elem(uint64(v))
	mark := any(v)
	if yBlockHash != "" {
		mark = yBlockHash
	}
	mintSumHex := hex.EncodeToString(zn[13][:])
	burnSumHex := hex.EncodeToString(zn[14][:])
	mintTotal, burnTotal := int(mintSum), int(burnSum)
	balFinal := chainlogic.HashElems([]chainlogic.Elem{
		chainlogic.U64Elem(balRun), w.BalSalt})
	pub := map[string]any{
		"v": hex.EncodeToString(vElem[:]), "txroot": hex.EncodeToString(zn[5][:]),
		"chain_id":    hex.EncodeToString(chainIDElem[:]),
		"auth_acc":    hex.EncodeToString(authAcc[:]),
		"auth_nonces": authNonces,
		"auth_root":   hex.EncodeToString(zn[18][:]),
		"balance":     hex.EncodeToString(balFinal[:]),
		"xout_root":   hex.EncodeToString(zn[0][:]),
		"xin_root":    hex.EncodeToString(zn[1][:]),
		"utxo_root":   hex.EncodeToString(zn[2][:]),
		"height_y":    hex.EncodeToString(zn[8][:]),
		"block_hash": hex.EncodeToString(zn[15][:]),
		"prev_height": func() string {
			e := zn[16]
			return hex.EncodeToString(e[:])
		}(),
		"prev_ts":       hex.EncodeToString(zn[17][:]),
		"hash_y":        hex.EncodeToString(zn[7][:]),
		"mark":          mark,
		"tree_y":        hex.EncodeToString(treeY[:]),
		"next_idx":      hex.EncodeToString(zn[10][:]),
		"tx_count":      hex.EncodeToString(zn[11][:]),
		"auth_mint_sum": mintSumHex, "auth_burn_sum": burnSumHex,
		"auth_mint_total": mintTotal, "auth_burn_total": burnTotal,
	}
	return &BlockProof{
		Backend: "binius64",
		SNARK: snarkSection{
			ProofB64: pr.ProofB64, VkDigest: pr.VkDigest,
			CircuitDigest: pr.CircDigest, NumSteps: pr.NumSteps,
			Z0Hex: pl.Z0, ZN: pr.ZN, CircuitID: pl.CircuitID,
			Params: par, Mode: modeOf(pr), NChips: nChipsOf(pr), Chunks: pr.Chunks,
			ZkExe: chainlogic.ZKBinary(),
		},
		Public: pub, Z0: pl.Z0, ZN: pr.ZN, WitnessDig: "",
	}, nil
}
func hexToElem(s string) (chainlogic.Elem, error) {
	b, err := hex.DecodeString(s)
	var e chainlogic.Elem
	if err != nil || len(b) != chainlogic.ElemBytes {
		return e, fmt.Errorf("invalid element (needs %d bytes): %q", chainlogic.ElemBytes, s)
	}
	copy(e[:], b)
	return e, nil
}
func hexToElemOrZero(s string) chainlogic.Elem {
	e, _ := hexToElem(s)
	return e
}
func prevHeightOf(h uint64) uint64 {
	if h == 0 {
		return 0
	}
	return h - 1
}
func proofModeDebug(s *server, v string) string {
	log.Printf("[%s] proving mode decision=%s (dir=%s)", s.cfg.ChainID, v, s.dir)
	return v
}
func proofModeOf(s *server) string {
	if v := os.Getenv("POC_PROOF_MODE"); v != "" {
		return v
	}
	for _, p := range []string{
		filepath.Join(filepath.Dir(s.dir), ".proof_mode"),
		filepath.Join(s.dir, ".proof_mode"),
	} {
		if b, err := os.ReadFile(p); err == nil {
			if v := strings.TrimSpace(string(b)); v != "" {
				return v
			}
		}
	}
	if s.cfg.ProofMode != "" {
		return s.cfg.ProofMode
	}
	return "both"
}
func cciMatKey(src, txid string, index uint64) string {
	return src + "|" + txid + "|" + fmt.Sprintf("%d", index)
}
func cciImportAmt(mat map[string]any, selfChain string) uint64 {
	stRaw, _ := mat["src_tx"].(map[string]any)
	outs, _ := stRaw["out"].([]any)
	for _, o := range outs {
		om, _ := o.(map[string]any)
		if fmt.Sprint(om["dst"]) == selfChain {
			return u64Of(om["amount"])
		}
	}
	return 0
}
func cciSPVFromMat(mat map[string]any, par *chainlogic.ZKParams) (*chainlogic.CCISPVStruct, error) {
	sp := &chainlogic.CCISPVStruct{}
	src, _ := mat["src"].(string)
	var err error
	if sp.C, err = chainlogic.ChainElem(src); err != nil {
		return nil, fmt.Errorf("CCI src chain id: %w", err)
	}
	xh, _ := mat["x_header"].(map[string]any)
	if xh == nil {
		return nil, fmt.Errorf("CCI material is missing x_header")
	}
	sp.H = u64ElemOf(xh["height"])
	sp.P = hexToElemOrZero(fmt.Sprint(xh["prev"]))
	sp.T = hexToElemOrZero(fmt.Sprint(xh["txroot"]))
	mkstr := fmt.Sprint(xh["mark"])
	if len(mkstr) == 64 {
		sp.K = hexToElemOrZero(mkstr)
	} else {
		var mk uint64
		if _, err := fmt.Sscan(mkstr, &mk); err != nil {
			return nil, fmt.Errorf("invalid CCI mark: %q", mkstr)
		}
		sp.K = chainlogic.U64Elem(mk)
	}
	yidx := u64Of(mat["y_index"])
	hs, _ := mat["h_sib"].([]string)
	if len(hs) != par.YDepth {
		return nil, fmt.Errorf("CCI h_sib length %d != YDEPTH %d", len(hs), par.YDepth)
	}
	sp.HSib = make([]chainlogic.Elem, par.YDepth)
	sp.HBit = make([]uint64, par.YDepth)
	for d := 0; d < par.YDepth; d++ {
		sp.HSib[d] = hexToElemOrZero(hs[d])
		sp.HBit[d] = (yidx >> uint(d)) & 1
	}
	txidx := u64Of(mat["tx_index"])
	tsib, _ := mat["tx_sib"].([]string)
	if len(tsib) != par.TXDepth {
		return nil, fmt.Errorf("CCI tx_sib length %d != TXDEPTH %d", len(tsib), par.TXDepth)
	}
	sp.TxSib = make([]chainlogic.Elem, par.TXDepth)
	sp.TxBit = make([]uint64, par.TXDepth)
	for d := 0; d < par.TXDepth; d++ {
		sp.TxSib[d] = hexToElemOrZero(tsib[d])
		sp.TxBit[d] = (txidx >> uint(d)) & 1
	}
	yh, _ := mat["yh"].(map[string]any)
	if yh == nil || fmt.Sprint(yh["hash"]) == "" || fmt.Sprint(yh["hash"]) == "<nil>" {
		return nil, fmt.Errorf("CCI material is missing yh")
	}
	if sp.YC, err = chainlogic.ChainElem(fmt.Sprint(yh["chain_id"])); err != nil {
		return nil, err
	}
	sp.YH = u64ElemOf(yh["height"])
	sp.YP = hexToElemOrZero(fmt.Sprint(yh["prev"]))
	sp.YR = hexToElemOrZero(fmt.Sprint(yh["root_y"]))
	sp.YT = u64ElemOf(yh["ts"])
	ysib, _ := mat["tree_y_siblings"].([]string)
	if len(ysib) != par.TreeY {
		return nil, fmt.Errorf("CCI tree_y_siblings length %d != TREE_Y %d", len(ysib), par.TreeY)
	}
	sp.YBitSib = make([]chainlogic.Elem, par.TreeY)
	sp.YBitBit = make([]uint64, par.TreeY)
	yhH := u64Of(yh["height"])
	for d := 0; d < par.TreeY; d++ {
		sp.YBitSib[d] = hexToElemOrZero(ysib[d])
		sp.YBitBit[d] = (yhH >> uint(d)) & 1
	}
	srcTxRaw, _ := mat["src_tx"].(map[string]any)
	if srcTxRaw == nil {
		return nil, fmt.Errorf("CCI material is missing src_tx")
	}
	st, err := txFromJSONValue(srcTxRaw)
	if err != nil {
		return nil, fmt.Errorf("CCI src_tx parse: %w", err)
	}
	ins := make([]chainlogic.TxIn, len(st.Ins))
	for i := range st.Ins {
		ins[i] = st.Ins[i].TxIn
	}
	sp.SrcElems, err = chainlogic.TxIDElems(st.ChainID, ins, st.Outs, st.Auth, st.TS)
	if err != nil {
		return nil, fmt.Errorf("CCI src_elems:%w", err)
	}
	if tyr, ok := mat["tree_y_root"].(string); ok && tyr != "" {
		sp.TreeYRoot = hexToElemOrZero(tyr)
	} else if tyr, ok := mat["tree_y_root"].(map[string]any); ok {
		_ = tyr
	}
	return sp, nil
}
func authSPVFromY(q map[string]any, ydepth, treeYDepth int) (*chainlogic.AuthSPVWitness, error) {
	yh, ok := q["y_header"].(map[string]any)
	if !ok {
		return nil, fmt.Errorf("y /auth response is missing y_header")
	}
	a := &chainlogic.AuthSPVWitness{}
	a.YBlockHash = strings.ToLower(fmt.Sprint(yh["hash"]))
	hv, hasH := yh["height"]
	if !hasH {
		return nil, fmt.Errorf("y /auth response y_header is missing height (height_y would be 0)")
	}
	a.YBlockHeight = u64Of(hv)
	var err error
	if a.YC, err = chainElemOf(fmt.Sprint(yh["chain_id"])); err != nil {
		return nil, err
	}
	a.YH = u64ElemOf(yh["height"])
	a.YP = hexToElemOrZero(fmt.Sprint(yh["prev"]))
	a.YR = hexToElemOrZero(fmt.Sprint(yh["root_y"]))
	a.YT = u64ElemOf(yh["ts"])
	idx := u64Of(q["index"])
	sibs, _ := q["siblings"].([]any)
	if len(sibs) != ydepth {
		return nil, fmt.Errorf("siblings length %d != YDEPTH %d", len(sibs), ydepth)
	}
	a.HSib = make([]chainlogic.Elem, ydepth)
	a.HBit = make([]uint64, ydepth)
	for d := 0; d < ydepth; d++ {
		a.HSib[d] = hexToElemOrZero(fmt.Sprint(sibs[d]))
		a.HBit[d] = (idx >> uint(d)) & 1
	}
	yhH := u64Of(q["y_height"])
	ysibs, _ := q["tree_y_siblings"].([]any)
	if len(ysibs) != treeYDepth {
		return nil, fmt.Errorf("tree_y_siblings length %d != TREE_Y %d", len(ysibs), treeYDepth)
	}
	a.YBitSib = make([]chainlogic.Elem, treeYDepth)
	a.YBitBit = make([]uint64, treeYDepth)
	for d := 0; d < treeYDepth; d++ {
		a.YBitSib[d] = hexToElemOrZero(fmt.Sprint(ysibs[d]))
		a.YBitBit[d] = (yhH >> uint(d)) & 1
	}
	return a, nil
}
func chainElemOf(s string) (chainlogic.Elem, error) { return chainlogic.ChainElem(s) }
func u64Of(v any) uint64 {
	switch t := v.(type) {
	case float64:
		return uint64(t)
	case json.Number:
		n, _ := strconv.ParseUint(t.String(), 10, 64)
		return n
	case uint64:
		return t
	case int:
		return uint64(t)
	}
	return 0
}
func u64ElemOf(v any) chainlogic.Elem { return chainlogic.U64Elem(u64Of(v)) }
func u64FromElem(e chainlogic.Elem) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(e[i]) << (8 * uint(i))
	}
	return v
}
func authPayloadNonce(t *TxFile) string {
	if len(t.Auth) == 0 || string(t.Auth) == "null" {
		return ""
	}
	var v map[string]any
	if json.Unmarshal(t.Auth, &v) != nil {
		return ""
	}
	pl, _ := v["payload"].(map[string]any)
	if pl == nil {
		return ""
	}
	if n, ok := pl["nonce"]; ok && n != nil {
		return fmt.Sprint(n)
	}
	return ""
}
func circuitIDOf(cfg *NodeConfig) string {
	if v := os.Getenv("POC_CIRCUIT_ID"); v != "" {
		return v
	}
	if v, ok := cfg.Params["zk_circuit_id"].(string); ok && v != "" {
		return v
	}
	return chainlogic.DefaultZKParams().CircuitID()
}
func provePayload(pl *chainlogic.ZKPayload, h uint64) (*chainlogic.ProveResult, error) {
	chunk := envIntOf("POC_ZK_CHUNK", 0)
	pieces := envIntOf("POC_ZK_PIECES", 0)
	hosts := splitHosts(os.Getenv("POC_ZK_HOSTS"))
	if chunk <= 0 && pieces <= 1 && len(hosts) == 0 {
		return chainlogic.CLIProve(pl, 900)
	}
	opt := chainlogic.DistOptions{
		Chunk: chunk, Pieces: pieces, Par: envIntOf("POC_ZK_PAR", 0),
		Hosts: hosts, RemoteBin: os.Getenv("POC_ZK_BIN_REMOTE"),
		Transport: os.Getenv("POC_ZK_TRANSPORT"),
		SSHOpts: strings.Fields(os.Getenv("POC_ZK_SSH_OPTS")),
	}
	pf, err := chainlogic.DistProve(pl, opt)
	if err != nil {
		return nil, err
	}
	if chunk <= 0 {
		chunk = 64
	}
	where := fmt.Sprintf("%d local processes", max(1, opt.Par))
	if len(hosts) > 0 {
		where = fmt.Sprintf("%d machines, %s", len(hosts), transportName(opt.Transport))
	}
	nPieces := len(pf.Chunks)
	if nPieces == 0 {
		nPieces = 1
	}
	log.Printf("[zk] h%d distributed proving: %d shards (%s, chunk=%d)", h, nPieces, where, chunk)
	return &chainlogic.ProveResult{OK: pf.OK, Msg: pf.Msg, ZN: pf.ZN, ProofB64: pf.ProofB64,
		VkDigest: pf.VkDigest, CircDigest: pf.CircuitDigest, NumSteps: pf.NumSteps,
		NChips: pf.NChips, Mode: pf.Mode, Chunks: pf.Chunks}, nil
}
func transportName(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "pipe":
		return "all piped, nothing on disk"
	case "scp":
		return "scp to disk"
	default:
		return "pipe first, fall back to scp"
	}
}
func splitHosts(s string) []string {
	var out []string
	for _, h := range strings.Split(s, ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}
func envIntOf(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
func modeOf(pr *chainlogic.ProveResult) string {
	if pr.Mode != "" {
		return pr.Mode
	}
	return "chip"
}
func nChipsOf(pr *chainlogic.ProveResult) int {
	if pr.NChips > 0 {
		return pr.NChips
	}
	return 1
}
