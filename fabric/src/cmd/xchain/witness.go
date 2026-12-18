package main

import "fabric/headerhash"
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"fabric/chainlogic"
)
type BlockWitness struct {
	UniqTree *chainlogic.SparseTree
	UTXOTree *chainlogic.SparseTree
	Amounts  map[string]uint64
	Addrs    map[string][]byte
	Slots    map[string]uint64
	Balance  uint64
	NextIdx  uint64
	PrevTS   uint64
	BalSalt  chainlogic.Elem
	PrevHash [headerhash.Size]byte
	TxSibs [][]chainlogic.Elem
	TxBits [][]uint64
	Depth  chainlogic.ZKParams
	CS     chainlogic.ZKChainSet
	TxTree *chainlogic.SparseTree
}
func zkParams(cfg *NodeConfig) chainlogic.ZKParams {
	p := chainlogic.ZKParams{KDepth: 62, Depth: 64, TXDepth: 16,
		YDepth: 12, TreeY: 32, NSrc: 254}
	get := func(k string, def int) int {
		if v, ok := cfg.Params[k].(float64); ok && v > 0 {
			return int(v)
		}
		return def
	}
	p.KDepth, p.Depth = get("zk_kdepth", 62), get("zk_depth", 64)
	p.TXDepth, p.YDepth = get("zk_txdepth", 16), get("zk_ydepth", 12)
	p.TreeY = get("zk_treey_depth", 32)
	if v, ok := cfg.Params["chains"].(float64); ok && v > 0 {
		p.NSrc = int(v)
	}
	return p
}
func zkChains(n int) chainlogic.ZKChainSet {
	cs := chainlogic.ZKChainSet{}
	for i := 1; i <= n; i++ {
		cs.Chains = append(cs.Chains, fmt.Sprintf("x%d", i))
	}
	return cs
}
func (c *Chain) buildBlockWitness(txs []*chainlogic.Tx) (*BlockWitness, error) {
	par := zkParams(c.cfg)
	cs := zkChains(par.NSrc)
	w := &BlockWitness{
		Amounts: map[string]uint64{}, Addrs: map[string][]byte{},
		Slots:  map[string]uint64{},
		PrevTS: c.prevTS(), NextIdx: c.nextSlot, Depth: par, CS: cs,
		PrevHash: c.prevHash(),
	}
	w.BalSalt = deriveBalSalt(c.cfg.NodeSalt)
	utxoLeaves := map[uint64]chainlogic.Elem{}
	for k, u := range c.utxos {
		if u.ChainID != c.cfg.ChainID || u.Dst != c.cfg.ChainID {
			continue
		}
		utxoLeaves[u.Slot] = chainlogic.UTXOKeyOf(u.TxID, u.Index, u.Amount)
		w.Slots[k] = u.Slot
		w.Amounts[k] = u.Amount
		w.Addrs[k] = append([]byte(nil), u.Addr...)
		w.Balance += u.Amount
	}
	w.UTXOTree = chainlogic.NewSparseTree(utxoLeaves, par.Depth)
	uniq := map[uint64]chainlogic.Elem{}
	for k := range c.xoutSeen {
		sl := cs.XOutSlot(k, par.KDepth)
		if old, ok := uniq[sl]; ok && old != k {
			return nil, fmt.Errorf("xout slot collision: slot %d", sl)
		}
		uniq[sl] = k
	}
	for k := range c.authSeen {
		sl := cs.AuthSlot(k, par.KDepth)
		if old, ok := uniq[sl]; ok && old != k {
			return nil, fmt.Errorf("auth slot collision: slot %d", sl)
		}
		uniq[sl] = k
	}
	for k, src := range c.xinSeen {
		sl, err := cs.SlotOf(k, src, par.KDepth)
		if err != nil {
			return nil, fmt.Errorf("xin slot computation failed: %w", err)
		}
		if old, ok := uniq[sl]; ok && old != k {
			return nil, fmt.Errorf("xin slot collision: slot %d", sl)
		}
		uniq[sl] = k
	}
	w.UniqTree = chainlogic.NewSparseTree(uniq, par.KDepth)
	w.TxSibs = make([][]chainlogic.Elem, len(txs))
	w.TxBits = make([][]uint64, len(txs))
	for j := range txs {
		prog := map[uint64]chainlogic.Elem{}
		for i := 0; i < j; i++ {
			prog[uint64(i)] = txs[i].TxID
		}
		tree := chainlogic.NewSparseTree(prog, par.TXDepth)
		w.TxSibs[j], w.TxBits[j] = tree.Path(uint64(j))
	}
	return w, nil
}
func (c *Chain) prevHash() [headerhash.Size]byte {
	var h [headerhash.Size]byte
	if len(c.headers) == 0 {
		return h
	}
	b, err := hex.DecodeString(c.headers[len(c.headers)-1].Hash)
	if err == nil && len(b) == len(h) {
		copy(h[:], b)
	}
	return h
}
func (c *Chain) prevTS() uint64 {
	if len(c.headers) == 0 {
		return 0
	}
	return c.headers[len(c.headers)-1].TS
}
type witnessDisk struct {
	UniqLeaves map[string]string `json:"uniq_leaves"`
	UTXOLeaves map[string]string `json:"utxo_leaves"`
	Amounts    map[string]uint64 `json:"amounts"`
	Slots    map[string]uint64   `json:"slots"`
	Addrs    map[string]string   `json:"addrs"`
	Balance  uint64              `json:"balance"`
	NextIdx  uint64              `json:"next_idx"`
	PrevTS   uint64              `json:"prev_ts"`
	BalSalt  string              `json:"bal_salt"`
	PrevHash string              `json:"prev_hash"`
	TxSibs   [][]string          `json:"tx_sibs"`
	TxBits   [][]uint64          `json:"tx_bits"`
	Depth    chainlogic.ZKParams `json:"depth"`
	NSrc     int                 `json:"nsrc"`
}
func elemHex(e chainlogic.Elem) string { return hex.EncodeToString(e[:]) }
func (c *Chain) saveWitness(h uint64, w *BlockWitness) error {
	d := &witnessDisk{
		UniqLeaves: map[string]string{}, UTXOLeaves: map[string]string{},
		Amounts: w.Amounts, Slots: map[string]uint64{}, Addrs: map[string]string{},
		Balance: w.Balance, NextIdx: w.NextIdx, PrevTS: w.PrevTS,
		BalSalt: elemHex(w.BalSalt), PrevHash: elemHex(w.PrevHash),
		Depth: w.Depth, NSrc: len(w.CS.Chains),
	}
	for slot, e := range w.UniqTree.LeavesCopy() {
		d.UniqLeaves[fmt.Sprint(slot)] = elemHex(e)
	}
	for slot, e := range w.UTXOTree.LeavesCopy() {
		d.UTXOLeaves[fmt.Sprint(slot)] = elemHex(e)
	}
	for k, sl := range w.Slots {
		d.Slots[k] = sl
	}
	for k, a := range w.Addrs {
		d.Addrs[k] = hex.EncodeToString(a)
	}
	d.TxSibs = make([][]string, len(w.TxSibs))
	for j, sibs := range w.TxSibs {
		d.TxSibs[j] = make([]string, len(sibs))
		for k, e := range sibs {
			d.TxSibs[j][k] = elemHex(e)
		}
	}
	d.TxBits = w.TxBits
	blob, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return c.PutRef("wit|"+fmt.Sprint(h), blob)
}
func (c *Chain) loadWitness(h uint64) (*BlockWitness, error) {
	blob, err := c.GetRef("wit|" + fmt.Sprint(h))
	if err != nil || blob == nil {
		return nil, err
	}
	var d witnessDisk
	if err := json.Unmarshal(blob, &d); err != nil {
		return nil, err
	}
	parseLeaves := func(m map[string]string) map[uint64]chainlogic.Elem {
		out := map[uint64]chainlogic.Elem{}
		for k, v := range m {
			slot, err := strconv.ParseUint(k, 10, 64)
			if err != nil {
				continue
			}
			e, err := hexToElem(v)
			if err == nil {
				out[slot] = e
			}
		}
		return out
	}
	w := &BlockWitness{
		UniqTree: chainlogic.NewSparseTree(parseLeaves(d.UniqLeaves), d.Depth.KDepth),
		UTXOTree: chainlogic.NewSparseTree(parseLeaves(d.UTXOLeaves), d.Depth.Depth),
		Amounts:  d.Amounts, Slots: d.Slots, Addrs: map[string][]byte{},
		Balance: d.Balance, NextIdx: d.NextIdx, PrevTS: d.PrevTS,
		BalSalt: hexToElemOrZero(d.BalSalt), PrevHash: hexToElemOrZero(d.PrevHash),
		Depth: d.Depth, CS: zkChains(d.NSrc),
		TxBits: d.TxBits,
	}
	if w.Slots == nil {
		w.Slots = map[string]uint64{}
	}
	if len(w.Slots) == 0 && len(d.Amounts) > 0 {
		logfWitness("[witness] h%d snapshot has no slots (old format) => this block may not be provable; "+
			"moving to the new format needs a reset, or wait for the next re-produced block", h)
	}
	for k, v := range d.Addrs {
		b, err := hex.DecodeString(v)
		if err == nil {
			w.Addrs[k] = b
		}
	}
	w.TxSibs = make([][]chainlogic.Elem, len(d.TxSibs))
	for j, ss := range d.TxSibs {
		w.TxSibs[j] = make([]chainlogic.Elem, len(ss))
		for k, x := range ss {
			w.TxSibs[j][k] = hexToElemOrZero(x)
		}
	}
	return w, nil
}
func (c *Chain) getWitness(h uint64) (*BlockWitness, error) {
	if w := c.blockWitness[h]; w != nil {
		return w, nil
	}
	w, err := c.loadWitness(h)
	if err != nil || w == nil {
		return w, err
	}
	c.blockWitness[h] = w
	return w, nil
}
func deriveBalSalt(nodeSaltHex string) chainlogic.Elem {
	var z chainlogic.Elem
	tag := []byte("pocdemo/bal_salt/v1")
	sb, err := hex.DecodeString(nodeSaltHex)
	if err != nil {
		return z
	}
	h := sha256.New()
	h.Write(tag)
	h.Write(sb)
	sum := h.Sum(nil)
	copy(z[:], sum)
	return z
}
func logfWitness(format string, args ...any) {
	log.Printf(format, args...)
}
