package chainlogic
type witTree struct {
	depth int
	lv    []map[uint64]Elem
	zero  []Elem
}
func newWitTree(leaves map[uint64]Elem, depth int) *witTree {
	t := &witTree{depth: depth, lv: make([]map[uint64]Elem, depth+1),
		zero: make([]Elem, depth+1)}
	for i := 1; i <= depth; i++ {
		t.zero[i] = compress(t.zero[i-1], t.zero[i-1])
	}
	for i := 0; i <= depth; i++ {
		t.lv[i] = map[uint64]Elem{}
	}
	for slot, v := range leaves {
		if v == (Elem{}) {
			continue
		}
		t.set(slot, v)
	}
	return t
}
func (t *witTree) at(d int, i uint64) Elem {
	if d < 0 || d > t.depth {
		return Elem{}
	}
	if v, ok := t.lv[d][i]; ok {
		return v
	}
	return t.zero[d]
}
func (t *witTree) rebuild(idx uint64) {
	for d := 0; d < t.depth; d++ {
		i := idx >> uint(d)
		t.lv[d+1][i>>1] = compress(t.at(d, i&^1), t.at(d, i|1))
	}
}
func (t *witTree) set(idx uint64, v Elem) {
	if v == (Elem{}) {
		t.del(idx)
		return
	}
	t.lv[0][idx] = v
	t.rebuild(idx)
}
func (t *witTree) del(idx uint64) {
	delete(t.lv[0], idx)
	t.rebuild(idx)
}
func (t *witTree) path(slot uint64) []Elem {
	out := make([]Elem, t.depth)
	for d := 0; d < t.depth; d++ {
		out[d] = t.at(d, (slot>>uint(d))^1)
	}
	return out
}
func (t *witTree) root() Elem { return t.at(t.depth, 0) }
const (
	witKIn      = 1
	witKOut     = 1
	witKUspend  = 2
	witKUcreate = 2
)
type witGroup struct {
	prefix  string
	fields  []string
	keyFn   func([]Elem) Elem
	tree    *witTree
	pres    [][]Elem
	nslots  int
	spend   bool
	slots   []uint64
	slotFn  func(Elem, []Elem) (uint64, error)
	depth   int
	amts    []Elem
	out     map[string]Elem
	extraK  *Elem
	extraSl *uint64
}
func fillWitGroup(g witGroup) error {
	if len(g.pres) > g.nslots {
		return errf("%s preimage out of bounds: %d > %d (split the tx or increase K)", g.prefix, len(g.pres), g.nslots)
	}
	if g.amts != nil && len(g.amts) < len(g.pres) {
		return errf("%s_amt count insufficient: %d < preimages %d (amount witnesses must align one-to-one)",
			g.prefix, len(g.amts), len(g.pres))
	}
	if g.slots != nil && len(g.slots) < len(g.pres) {
		return errf("%s_slot count insufficient: %d < preimages %d (must align one-to-one)",
			g.prefix, len(g.slots), len(g.pres))
	}
	setu := func(k string, v uint64) { g.out[k] = U64Elem(v) }
	setv := func(k string, v Elem) { g.out[k] = v }
	for j := 0; j < g.nslots; j++ {
		if j < len(g.pres) {
			pre := g.pres[j]
			key := g.keyFn(pre)
			var slot uint64
			var err error
			switch {
			case g.slots != nil:
				slot = g.slots[j]
			case g.slotFn != nil:
				slot, err = g.slotFn(key, pre)
				if err != nil {
					return err
				}
			default:
				slot = lowBits(key, g.depth)
			}
			sibs := g.tree.path(slot)
			setu(g.prefix+"_en_"+u64s(uint64(j)), 1)
			for i, nm := range g.fields {
				if i < len(pre) {
					setv(g.prefix+"_"+nm+"_"+u64s(uint64(j)), pre[i])
				}
			}
			setu(g.prefix+"_slot_"+u64s(uint64(j)), slot)
			if g.amts != nil && j < len(g.amts) {
				setv(g.prefix+"_amt_"+u64s(uint64(j)), g.amts[j])
			}
			for d := 0; d < g.depth; d++ {
				setv(g.prefix+"_sib_"+u64s(uint64(j))+"_"+u64s(uint64(d)), sibs[d])
			}
			if g.spend {
				g.tree.del(slot)
			} else {
				g.tree.set(slot, key)
			}
		} else {
			setu(g.prefix+"_en_"+u64s(uint64(j)), 0)
			for _, nm := range g.fields {
				setu(g.prefix+"_"+nm+"_"+u64s(uint64(j)), 0)
			}
			setu(g.prefix+"_slot_"+u64s(uint64(j)), 0)
			setu(g.prefix+"_amt_"+u64s(uint64(j)), 0)
			for d := 0; d < g.depth; d++ {
				setu(g.prefix+"_sib_"+u64s(uint64(j))+"_"+u64s(uint64(d)), 0)
			}
		}
	}
	if g.extraK != nil {
		if g.extraSl == nil {
			return errf("extraKey requires extraSlot")
		}
		sibs := g.tree.path(*g.extraSl)
		for d := 0; d < g.depth; d++ {
			setv(g.prefix+"_sib_0_"+u64s(uint64(d)), sibs[d])
		}
		g.tree.set(*g.extraSl, *g.extraK)
	}
	return nil
}
var witSrcNames = []string{"n_in", "n_out", "in0_ref", "in0_idx", "in0_src", "in1_ref",
	"in1_idx", "in1_src", "lo0_amt", "lo0_pub", "lo0_dst", "lo1_amt", "lo1_pub",
	"lo1_dst", "xo_amt", "xo_pub", "xo_dst", "ts", "auth"}
func fillWitSPV(vals map[string]Elem, cci *CCISPVStruct, auth *AuthSPVWitness,
	dY, dTX, dTreeY int) {
	setu := func(k string, v uint64) { vals[k] = U64Elem(v) }
	setv := func(k string, v Elem) { vals[k] = v }
	if cci != nil {
		setu("xin_spv_en_0", 1)
		for i, nm := range []string{"xin_h_c", "xin_h_h", "xin_h_p", "xin_h_t", "xin_h_k"} {
			setv(nm+"_0", [5]Elem{cci.C, cci.H, cci.P, cci.T, cci.K}[i])
		}
		for d := 0; d < dY && d < len(cci.HSib); d++ {
			setv("xin_h_sib_0_"+u64s(uint64(d)), cci.HSib[d])
			if d < len(cci.HBit) {
				setu("xin_h_bit_0_"+u64s(uint64(d)), cci.HBit[d])
			}
		}
		for d := 0; d < dTX && d < len(cci.TxSib); d++ {
			setv("xin_tx_sib_0_"+u64s(uint64(d)), cci.TxSib[d])
			if d < len(cci.TxBit) {
				setu("xin_tx_bit_0_"+u64s(uint64(d)), cci.TxBit[d])
			}
		}
		for i, nm := range []string{"yb_c", "yb_h", "yb_p", "yb_r", "yb_t"} {
			setv(nm+"_0", [5]Elem{cci.YC, cci.YH, cci.YP, cci.YR, cci.YT}[i])
		}
		for d := 0; d < dTreeY && d < len(cci.YBitSib); d++ {
			setv("ybit_sib_0_"+u64s(uint64(d)), cci.YBitSib[d])
			if d < len(cci.YBitBit) {
				setu("ybit_bit_0_"+u64s(uint64(d)), cci.YBitBit[d])
			}
		}
		for i, nm := range witSrcNames {
			if i+1 < len(cci.SrcElems) {
				setv("xin_src_"+nm+"_0", cci.SrcElems[i+1])
			} else {
				setu("xin_src_"+nm+"_0", 0)
			}
		}
		return
	}
	setu("xin_spv_en_0", 0)
	for _, nm := range []string{"xin_h_c", "xin_h_h", "xin_h_p", "xin_h_t", "xin_h_k",
		"yb_c", "yb_h", "yb_p", "yb_r", "yb_t"} {
		setu(nm+"_0", 0)
	}
	for d := 0; d < dY; d++ {
		setu("xin_h_sib_0_"+u64s(uint64(d)), 0)
		setu("xin_h_bit_0_"+u64s(uint64(d)), 0)
	}
	for d := 0; d < dTX; d++ {
		setu("xin_tx_sib_0_"+u64s(uint64(d)), 0)
		setu("xin_tx_bit_0_"+u64s(uint64(d)), 0)
	}
	for d := 0; d < dTreeY; d++ {
		setu("ybit_sib_0_"+u64s(uint64(d)), 0)
		setu("ybit_bit_0_"+u64s(uint64(d)), 0)
	}
	for _, nm := range witSrcNames {
		setu("xin_src_"+nm+"_0", 0)
	}
	if auth != nil {
		for i, nm := range []string{"yb_c", "yb_h", "yb_p", "yb_r", "yb_t"} {
			setv(nm+"_0", [5]Elem{auth.YC, auth.YH, auth.YP, auth.YR, auth.YT}[i])
		}
		for d := 0; d < dY && d < len(auth.HSib); d++ {
			setv("xin_h_sib_0_"+u64s(uint64(d)), auth.HSib[d])
			if d < len(auth.HBit) {
				setu("xin_h_bit_0_"+u64s(uint64(d)), auth.HBit[d])
			}
		}
		for d := 0; d < dTreeY && d < len(auth.YBitSib); d++ {
			setv("ybit_sib_0_"+u64s(uint64(d)), auth.YBitSib[d])
			if d < len(auth.YBitBit) {
				setu("ybit_bit_0_"+u64s(uint64(d)), auth.YBitBit[d])
			}
		}
	}
}
type StepRoot struct {
	Uniq   Elem
	Utxo   Elem
	TxRoot Elem
}
func GoWitness(specs []*TxValsSpec) (*RustWitnessResult, error) {
	if len(specs) == 0 {
		return nil, errf("empty spec list")
	}
	s0 := specs[0]
	if s0.XoutTree == nil || s0.UTXOTree == nil {
		return nil, errf("spec is missing the pre-block tree snapshot (XoutTree/UTXOTree)")
	}
	if s0.KDEPTH <= 0 || s0.DEPTH <= 0 || s0.TXDEPTH <= 0 {
		return nil, errf("spec depth invalid: k=%d d=%d tx=%d", s0.KDEPTH, s0.DEPTH, s0.TXDEPTH)
	}
	uniq := newWitTree(s0.XoutTree.LeavesCopy(), s0.KDEPTH)
	utxo := newWitTree(s0.UTXOTree.LeavesCopy(), s0.DEPTH)
	res := &RustWitnessResult{Steps: make([]map[string]Elem, 0, len(specs)),
		StepRoots: make([]StepRoot, 0, len(specs))}
	hyRun := uint64(0)
	txTree := newWitTree(nil, s0.TXDEPTH)
	for i, sp := range specs {
		vals := make(map[string]Elem, len(WITNames))
		outPre := make([][]Elem, 0, len(sp.OutPre))
		outAmts := make([]Elem, 0, len(sp.OutPre))
		for _, o := range sp.OutPre {
			dst, err := ChainElem(o.Dst)
			if err != nil {
				return nil, err
			}
			outPre = append(outPre, []Elem{o.TxID, dst, U64Elem(o.Amnt), Blake3Bytes(o.Pub)})
			outAmts = append(outAmts, U64Elem(o.Amnt))
		}
		if err := fillWitGroup(witGroup{
			prefix: "xout", fields: []string{"txid", "dst", "amt", "pub"},
			keyFn: func(p []Elem) Elem { return HashElems([]Elem{p[0], p[1]}) },
			tree:  uniq, pres: outPre, nslots: witKOut, depth: sp.KDEPTH,
			amts: outAmts, out: vals,
			slotFn: func(key Elem, _ []Elem) (uint64, error) {
				return sp.CS.XOutSlot(key, sp.KDEPTH), nil
			},
		}); err != nil {
			return nil, err
		}
		inPre := make([][]Elem, 0, len(sp.InPre))
		for _, in := range sp.InPre {
			src, err := ChainElem(in.Src)
			if err != nil {
				return nil, err
			}
			inPre = append(inPre, []Elem{in.Ref, U64Elem(in.Idx), src})
		}
		inAmts := make([]Elem, 0, len(sp.InAmts))
		for _, a := range sp.InAmts {
			inAmts = append(inAmts, U64Elem(a))
		}
		var ek *Elem
		var es *uint64
		if sp.AuthEn == 1 {
			h := sp.AuthHash
			slot := sp.CS.AuthSlot(h, sp.KDEPTH)
			ek, es = &h, &slot
		}
		if err := fillWitGroup(witGroup{
			prefix: "xin", fields: []string{"ref", "idx", "src"},
			keyFn: func(p []Elem) Elem { return HashElems([]Elem{p[0], sp.TxChain}) },
			tree:  uniq, pres: inPre, nslots: witKIn, depth: sp.KDEPTH,
			amts: inAmts, out: vals, extraK: ek, extraSl: es,
			slotFn: func(key Elem, p []Elem) (uint64, error) {
				src := ""
				if len(p) > 2 {
					src = chainNameOfElem(p[2], sp.CS.Chains)
				}
				if src == "" {
					return 0, errf("xin source-chain id is not in the whitelist: %s (the order of the chain set is the tag)",
						hexHash(p[2]))
				}
				return sp.CS.SlotOf(key, src, sp.KDEPTH)
			},
		}); err != nil {
			return nil, err
		}
		fillWitSPV(vals, sp.CCISPV, sp.AuthSPV, sp.YDEPTH, sp.TXDEPTH, sp.TREEYDEPTH)
		vals["auth_en"] = U64Elem(uint64(sp.AuthEn))
		vals["auth_amt"] = U64Elem(sp.AuthAmnt)
		vals["auth_burn"] = U64Elem(uint64(sp.AuthBurn))
		for i, nm := range []string{"auth_op", "auth_chain", "auth_el_amount",
			"auth_expiry", "auth_nonce"} {
			vals[nm] = sp.AuthElems[i]
		}
		vals["auth_hash"] = sp.AuthHash
		vals["txid_self"] = sp.TxidSelf
		vals["tx_chain"] = sp.TxChain
		vals["tx_ts"] = U64Elem(sp.TxTS)
		for d := 0; d < sp.TXDEPTH; d++ {
			if d < len(sp.TxSibs) {
				vals["tx_sib_"+u64s(uint64(d))] = sp.TxSibs[d]
				vals["tx_bit_"+u64s(uint64(d))] = U64Elem(sp.TxBits[d])
			} else {
				vals["tx_sib_"+u64s(uint64(d))] = Elem{}
				vals["tx_bit_"+u64s(uint64(d))] = Elem{}
			}
		}
		vals["bal_plain"] = U64Elem(sp.BalPlain)
		vals["bal_salt"] = sp.BalSalt
		vals["height"] = U64Elem(sp.Height)
		vals["block_ts"] = U64Elem(sp.BlockTS)
		vals["prev_block_hash"] = sp.PrevBlockHash
		if e := vals["xin_en_0"]; leU64Elem(e) != 0 || sp.AuthEn != 0 {
			yh := leU64Elem(vals["yb_h_0"])
			if yh >= hyRun {
				vals["height_ge_0"] = U64Elem(1)
				hyRun = yh
			} else {
				vals["height_ge_0"] = U64Elem(0)
			}
		}
		usPre := make([][]Elem, 0, len(sp.USpendPre))
		for _, u := range sp.USpendPre {
			src, err := ChainElem(u.Src)
			if err != nil {
				return nil, err
			}
			usPre = append(usPre, []Elem{u.TxID, U64Elem(u.Idx), U64Elem(u.Amnt), src})
		}
		if err := fillWitGroup(witGroup{
			prefix: "us", fields: []string{"txid", "idx", "amt", "src"},
			keyFn:  func(p []Elem) Elem { return UTXOKeyOf(p[0], leU64Elem(p[1]), leU64Elem(p[2])) },
			tree:   utxo, pres: usPre, nslots: witKUspend, spend: true,
			slots: sp.USSlots, depth: sp.DEPTH, out: vals,
		}); err != nil {
			return nil, err
		}
		ucPre := make([][]Elem, 0, len(sp.UCreatePre))
		for _, u := range sp.UCreatePre {
			dst, err := ChainElem(u.Dst)
			if err != nil {
				return nil, err
			}
			ucPre = append(ucPre, []Elem{u.TxID, U64Elem(u.Idx), U64Elem(u.Amnt),
				Blake3Bytes(u.Pub), dst})
		}
		if err := fillWitGroup(witGroup{
			prefix: "uc", fields: []string{"txid", "idx", "amt", "pub", "dst"},
			keyFn:  func(p []Elem) Elem { return UTXOKeyOf(p[0], leU64Elem(p[1]), leU64Elem(p[2])) },
			tree:   utxo, pres: ucPre, nslots: witKUcreate,
			slots: sp.UCSlots, depth: sp.DEPTH, out: vals,
		}); err != nil {
			return nil, err
		}
		txTree.set(uint64(i), sp.TxidSelf)
		res.Steps = append(res.Steps, vals)
		res.StepRoots = append(res.StepRoots, StepRoot{
			Uniq: uniq.root(), Utxo: utxo.root(), TxRoot: txTree.root()})
	}
	res.FinalUniqRoot = uniq.root()
	res.FinalUtxoRoot = utxo.root()
	return res, nil
}
func leU64Elem(e Elem) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(e[i]) << (8 * uint(i))
	}
	return v
}
func chainNameOfElem(e Elem, chains []string) string {
	for _, c := range chains {
		if ce, err := ChainElem(c); err == nil && ce == e {
			return c
		}
	}
	return ""
}
func StateOut(z []Elem, v map[string]Elem, r StepRoot) ([]Elem, error) {
	if len(z) != 19 {
		return nil, errf("state must have 19 elements, got %d", len(z))
	}
	out := make([]Elem, 19)
	copy(out, z)
	authEn := leU64Elem(v["auth_en"])
	authAmt := leU64Elem(v["auth_amt"])
	authBurn := leU64Elem(v["auth_burn"])
	abAmt := authBurn * authAmt
	authSrc := authEn * (authAmt - abAmt)
	authSink := authEn * abAmt
	balIn := leU64Elem(v["bal_plain"])
	xinIn := leU64Elem(v["xin_en_0"]) * leU64Elem(v["xin_amt_0"])
	xoutOut := leU64Elem(v["xout_en_0"]) * leU64Elem(v["xout_amt_0"])
	if balIn+xinIn+authSrc < xoutOut+authSink {
		return nil, errf("negative balance (witness is inconsistent)")
	}
	balOut := balIn + xinIn + authSrc - xoutOut - authSink
	out[0], out[1], out[18] = r.Uniq, r.Uniq, r.Uniq
	out[2] = r.Utxo
	out[3] = HashElems([]Elem{U64Elem(balOut), v["bal_salt"]})
	if balOut == 0 {
		out[4] = U64Elem(3)
	} else {
		out[4] = U64Elem(2)
	}
	out[5] = r.TxRoot
	out[6] = z[6]
	if leU64Elem(v["height_ge_0"]) == 1 && (leU64Elem(v["xin_en_0"])^authEn) == 1 {
		out[7] = HashElems([]Elem{v["yb_c_0"], v["yb_h_0"], v["yb_p_0"], v["yb_r_0"], v["yb_t_0"]})
		out[8] = v["yb_h_0"]
	} else {
		out[7], out[8] = z[7], z[8]
	}
	out[9] = z[9]
	out[10] = U64Elem(leU64Elem(z[10]) + leU64Elem(v["uc_en_0"]) + leU64Elem(v["uc_en_1"]))
	out[11] = U64Elem(leU64Elem(z[11]) + 1)
	if authEn == 1 {
		out[12] = HashElems([]Elem{z[12], v["auth_hash"]})
	} else {
		out[12] = z[12]
	}
	out[13] = U64Elem(leU64Elem(z[13]) + authAmt - abAmt)
	out[14] = U64Elem(leU64Elem(z[14]) + abAmt)
	out[15] = HashElems([]Elem{z[9], v["height"], v["prev_block_hash"], r.TxRoot, v["block_ts"]})
	out[16] = v["height"]
	out[17] = v["block_ts"]
	return out, nil
}
func StateChain(z0 []Elem, steps []map[string]Elem, roots []StepRoot) ([][]Elem, error) {
	if len(steps) != len(roots) {
		return nil, errf("step count %d does not match root count %d", len(steps), len(roots))
	}
	out := make([][]Elem, 0, len(steps))
	z := z0
	for i, v := range steps {
		nz, err := StateOut(z, v, roots[i])
		if err != nil {
			return nil, errf("step %d: %w", i, err)
		}
		out = append(out, nz)
		z = nz
	}
	return out, nil
}
