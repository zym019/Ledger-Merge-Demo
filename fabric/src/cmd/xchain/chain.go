package main

import "fabric/headerhash"
import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
	"fabric/chainlogic"
)
type HeaderRec struct {
	ChainID string `json:"chain_id"`
	Height  uint64 `json:"height"`
	Prev    string `json:"prev"`
	TxRoot  string `json:"txroot"`
	TS      uint64 `json:"ts"`
	Hash    string `json:"hash"`
}
type TxFile struct {
	ChainID string   `json:"chain_id"`
	Remark  string   `json:"remark"`
	TS      uint64   `json:"ts"`
	TxID    string   `json:"txid"`
	In      []TxInJ  `json:"in"`
	Out     []TxOutJ `json:"out"`
	Auth json.RawMessage `json:"auth,omitempty"`
}
type TxInJ struct {
	Ref    string          `json:"ref"`
	Index  uint64          `json:"index"`
	Src    string          `json:"src"`
	Auth   string          `json:"auth,omitempty"`
	Permit json.RawMessage `json:"permit"`
}
type TxOutJ struct {
	Amount uint64 `json:"amount"`
	Addr   string `json:"addr"`
	Dst    string `json:"dst"`
}
type Chain struct {
	cfg *NodeConfig
	dir string
	mu           sync.Mutex
	headers      []HeaderRec
	utxos        chainlogic.View
	nextSlot     uint64
	mempool      []*chainlogic.Tx
	mempoolSince time.Time
	txidIndex    map[string][2]uint64
	xoutSeen    map[[headerhash.Size]byte]bool
	xoutPending map[[headerhash.Size]byte]bool
	xinSeen     map[[headerhash.Size]byte]string
	authSeen map[[headerhash.Size]byte]bool
	pendingCCO map[string]ccoEntry
	pushedSeen map[string]bool
	importedKeys map[string]bool
	ticketSeen map[string]bool
	txGroup   map[string]string
	groupNeed map[string]int
	blockWitness map[uint64]*BlockWitness
}
func NewChain(cfg *NodeConfig) (*Chain, error) {
	c := &Chain{cfg: cfg, dir: cfg.DataDir, txidIndex: map[string][2]uint64{},
		xoutSeen: map[[headerhash.Size]byte]bool{}, xoutPending: map[[headerhash.Size]byte]bool{},
		xinSeen:  map[[headerhash.Size]byte]string{},
		authSeen: map[[headerhash.Size]byte]bool{}, pendingCCO: map[string]ccoEntry{},
		pushedSeen: map[string]bool{}, importedKeys: map[string]bool{},
		ticketSeen: map[string]bool{},
		txGroup:    map[string]string{}, groupNeed: map[string]int{},
		blockWitness: map[uint64]*BlockWitness{}}
	if err := c.Reload(); err != nil {
		return nil, err
	}
	c.pushedSeen = c.loadPushed()
	c.rebuildPendingCCO()
	return c, nil
}
func (c *Chain) Reload() error {
	hs, err := loadHeaders(c.dir)
	if err != nil {
		return err
	}
	c.headers = hs
	rr, err := replayView(c.dir, hs)
	if err != nil {
		return err
	}
	c.utxos, c.nextSlot, c.txidIndex = rr.View, rr.NextSlot, rr.TxIndex
	c.xoutSeen, c.xinSeen, c.authSeen = rr.XoutSeen, rr.XinSeen, rr.AuthSeen
	c.loadImportedView(rr.SpentXin)
	return nil
}
func (c *Chain) Height() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.headers)
}
func (c *Chain) Tip() *HeaderRec {
	if len(c.headers) == 0 {
		return nil
	}
	h := c.headers[len(c.headers)-1]
	return &h
}
func (c *Chain) nowMsLocked() int64 {
	if n := len(c.headers); n > 0 && c.headers[n-1].TS > 0 {
		return int64(c.headers[n-1].TS) * 1000
	}
	return time.Now().UnixMilli()
}
func (c *Chain) MempoolSnapshot() []*chainlogic.Tx {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]*chainlogic.Tx, len(c.mempool))
	copy(out, c.mempool)
	return out
}
func (c *Chain) MempoolLen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.mempool)
}
func (c *Chain) UTXOSnapshot() []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	return utxoJSON(c.utxos, c.nextSlot)
}
func utxoJSON(view chainlogic.View, nextSlot uint64) []map[string]any {
	list := make([]*chainlogic.UTXO, 0, len(view))
	for _, u := range view {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slot < list[j].Slot })
	out := make([]map[string]any, 0, len(list))
	for _, u := range list {
		out = append(out, map[string]any{
			"chain_id": u.ChainID, "txid": hex.EncodeToString(u.TxID[:]),
			"index": u.Index, "amount": u.Amount,
			"addr": addrToJSON(u.Addr), "dst": u.Dst, "slot": u.Slot})
	}
	return out
}
const kvDirName = "keydb"
func openStoreIfExists(dir string) (*chainlogic.Store, error) {
	kv := filepath.Join(dir, kvDirName)
	storeMu.Lock()
	defer storeMu.Unlock()
	if st, ok := openStores[kv]; ok {
		return st, nil
	}
	if _, err := os.Stat(filepath.Join(kv, "CURRENT")); err != nil {
		return nil, nil
	}
	st, err := chainlogic.OpenStore(kv)
	if err != nil {
		return nil, err
	}
	openStores[kv] = st
	return st, nil
}
var (
	storeMu    sync.Mutex
	openStores = map[string]*chainlogic.Store{}
)
func loadHeaders(dir string) ([]HeaderRec, error) {
	if _dbg := os.Getenv("POC_DBG_STORE"); _dbg != "" {
		_st, _e := openStoreIfExists(dir)
		fmt.Fprintf(os.Stderr, "[dbg] loadHeaders dir=%q store=%v err=%v\n", dir, _st != nil, _e)
	}
	if st, err := openStoreIfExists(dir); err != nil {
		return nil, err
	} else if st != nil {
		var out []HeaderRec
		for h := uint64(0); ; h++ {
			blob, err := st.GetBlock(h)
			if err != nil {
				return nil, err
			}
			if blob == nil {
				break
			}
			var wrap struct {
				Header json.RawMessage `json:"header"`
			}
			if err := json.Unmarshal(blob, &wrap); err != nil {
				return nil, fmt.Errorf("failed to parse leveldb block h%d: %w", h, err)
			}
			var r HeaderRec
			if err := json.Unmarshal(wrap.Header, &r); err != nil {
				return nil, fmt.Errorf("failed to parse leveldb block header h%d: %w", h, err)
			}
			out = append(out, r)
		}
		return out, nil
	}
	return nil, fmt.Errorf("keydb not initialized (%s/keydb): a node only reads and writes its own key-value store; "+
		"start it once to create the store, or run bash run.sh reset", dir)
}
type ReplayResult struct {
	View     chainlogic.View
	NextSlot uint64
	TxIndex  map[string][2]uint64
	SpentXin map[string]bool
	XoutSeen map[[headerhash.Size]byte]bool
	XinSeen  map[[headerhash.Size]byte]string
	AuthSeen map[[headerhash.Size]byte]bool
}
func replayFromStore(st *chainlogic.Store, hs []HeaderRec) (*ReplayResult, error) {
	view := chainlogic.View{}
	idx := map[string][2]uint64{}
	xoutSeen := map[[headerhash.Size]byte]bool{}
	xinSeen := map[[headerhash.Size]byte]string{}
	authSeen := map[[headerhash.Size]byte]bool{}
	spentXin := map[string]bool{}
	var next uint64
	for h := 0; h < len(hs); h++ {
		blob, err := st.GetBlock(uint64(h))
		if err != nil {
			return nil, err
		}
		if blob == nil {
			return nil, fmt.Errorf("keydb is missing block h%d (height=%d)", h, len(hs)-1)
		}
		var wrap struct {
			Txs []TxFile `json:"txs"`
		}
		if err := json.Unmarshal(blob, &wrap); err != nil {
			return nil, fmt.Errorf("failed to parse keydb block h%d: %w", h, err)
		}
		for j := range wrap.Txs {
			tx, err := txFromFile(&wrap.Txs[j])
			if err != nil {
				return nil, err
			}
			for _, in := range tx.Ins {
				if in.Src != tx.ChainID {
					spentXin[in.Src+"|"+hex.EncodeToString(in.Ref[:])+"|"+fmt.Sprint(in.Index)] = true
				}
			}
			if err := chainlogic.ApplyTxToView(tx, view, &next); err != nil {
				return nil, err
			}
			idx[wrap.Txs[j].TxID] = [2]uint64{uint64(h), uint64(j)}
			for _, o := range tx.Outs {
				if o.Dst != "" && o.Dst != tx.ChainID {
					xoutSeen[chainlogic.XOutKey(tx.TxID, o.Dst)] = true
				}
			}
			for _, in := range tx.Ins {
				if in.Src != "" && in.Src != tx.ChainID {
					xinSeen[chainlogic.XOutKey(in.Ref, tx.ChainID)] = in.Src
				}
			}
			if tx.Auth != nil {
				if ah, aerr := chainlogic.AuthHash(tx.Auth); aerr == nil {
					authSeen[ah] = true
				}
			}
		}
	}
	return &ReplayResult{View: view, NextSlot: next, TxIndex: idx,
		SpentXin: spentXin, XoutSeen: xoutSeen, XinSeen: xinSeen, AuthSeen: authSeen}, nil
}
func replayView(dir string, hs []HeaderRec) (*ReplayResult, error) {
	st, err := openStoreIfExists(dir)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("keydb not initialized (%s/keydb)", dir)
	}
	return replayFromStore(st, hs)
}
func txFromFile(t *TxFile) (*chainlogic.Tx, error) {
	out := &chainlogic.Tx{ChainID: t.ChainID, TS: t.TS, Remark: t.Remark}
	id, err := hex.DecodeString(t.TxID)
	if err != nil || len(id) != headerhash.Size {
		return nil, fmt.Errorf("invalid txid: %q", t.TxID)
	}
	copy(out.TxID[:], id)
	for _, i := range t.In {
		ref, err := hex.DecodeString(i.Ref)
		if err != nil || len(ref) != headerhash.Size {
			return nil, fmt.Errorf("invalid input ref: %q", i.Ref)
		}
		var r32 [headerhash.Size]byte
		copy(r32[:], ref)
		in := chainlogic.TxInFull{TxIn: chainlogic.TxIn{Ref: r32, Index: i.Index, Src: i.Src}}
		if len(i.Permit) > 0 && string(i.Permit) != "null" {
			if i.Permit[0] == '"' {
				var s string
				_ = json.Unmarshal(i.Permit, &s)
				if s != "" {
					in.Permit = []byte(s)
				}
			} else {
				in.Permit = i.Permit
			}
		}
		out.Ins = append(out.Ins, in)
	}
	for _, o := range t.Out {
		ab, err := addrFromJSON(o.Addr)
		if err != nil {
			return nil, err
		}
		out.Outs = append(out.Outs, chainlogic.TxOut{Amount: o.Amount, Addr: ab, Dst: o.Dst})
	}
	if len(t.Auth) > 0 && string(t.Auth) != "null" {
		out.AuthRaw = append([]byte{}, t.Auth...)
		var v any
		if json.Unmarshal(t.Auth, &v) == nil {
			out.Auth = authFromBody(v)
		}
	}
	return out, nil
}
func addrToJSON(b []byte) string {
	if len(b) == 65 && b[0] == 0x04 {
		return hex.EncodeToString(b)
	}
	return string(b)
}
func addrOrRaw(s string) []byte {
	if b, err := addrFromJSON(s); err == nil {
		return b
	}
	return []byte(s)
}
func addrFromJSON(s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("address must not be empty")
	}
	if s[0] >= '0' && s[0] <= '9' {
		h := strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("an address starting with a digit must be hex: %q", s)
		}
		if len(b) != 65 || b[0] != 0x04 {
			return nil, fmt.Errorf("starts with a digit => treated as a pubkey, but %d bytes / first byte %#x is not a 65B 0x04 key",
				len(b), b[0])
		}
		return b, nil
	}
	return []byte(s), nil
}
func (c *Chain) Submit(tx *chainlogic.Tx, auth *chainlogic.AuthPayload) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.submitLocked(tx, auth)
}
func (c *Chain) SubmitPair(split, cco *chainlogic.Tx) (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	startLen := len(c.mempool)
	var addedKeys [][headerhash.Size]byte
	for _, t := range []*chainlogic.Tx{split, cco} {
		if t == nil {
			continue
		}
		for _, o := range t.Outs {
			if o.Dst == "" || o.Dst == t.ChainID {
				continue
			}
			addedKeys = append(addedKeys, chainlogic.XOutKey(t.TxID, o.Dst))
		}
	}
	rollback := func() {
		c.mempool = c.mempool[:startLen]
		for _, k := range addedKeys {
			delete(c.xoutPending, k)
		}
		for _, t := range []*chainlogic.Tx{split, cco} {
			if t != nil {
				delete(c.txGroup, hex.EncodeToString(t.TxID[:]))
			}
		}
		if startLen == 0 {
			c.mempoolSince = time.Time{}
		}
	}
	out := map[string]any{"ok": true}
	base := split
	if base == nil {
		base = cco
	}
	pid := fmt.Sprintf("pair:%s", hex.EncodeToString(base.TxID[:8]))
	n := 0
	for _, t := range []*chainlogic.Tx{split, cco} {
		if t == nil {
			continue
		}
		r, err := c.submitLocked(t, nil)
		if err != nil {
			rollback()
			return nil, err
		}
		c.txGroup[hex.EncodeToString(t.TxID[:])] = pid
		n++
		out["txid"] = r["txid"]
	}
	c.groupNeed[pid] = n
	out["pair_id"] = pid
	out["mempool"] = len(c.mempool)
	return out, nil
}
func (c *Chain) TicketSeen(chainID string, nonce []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ticketSeen[chainlogic.TicketReplayKey(chainID, nonce)]
}
func (c *Chain) SubmitBatch(txs []*chainlogic.Tx) ([]map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	startLen := len(c.mempool)
	var addedKeys [][headerhash.Size]byte
	for _, t := range txs {
		for _, o := range t.Outs {
			if o.Dst == "" || o.Dst == t.ChainID {
				continue
			}
			addedKeys = append(addedKeys, chainlogic.XOutKey(t.TxID, o.Dst))
		}
	}
	rollback := func() {
		c.mempool = c.mempool[:startLen]
		for _, k := range addedKeys {
			delete(c.xoutPending, k)
		}
		for _, t := range txs {
			delete(c.txGroup, hex.EncodeToString(t.TxID[:]))
		}
		if startLen == 0 {
			c.mempoolSince = time.Time{}
		}
	}
	out := make([]map[string]any, 0, len(txs))
	for _, t := range txs {
		r, err := c.submitLocked(t, nil)
		if err != nil {
			rollback()
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}
func (c *Chain) XOutTaken(k [headerhash.Size]byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.xoutSeen[k] || c.xoutPending[k]
}
const maxTxsPerBlock = 1 << 16
func (c *Chain) submitLocked(tx *chainlogic.Tx, auth *chainlogic.AuthPayload) (map[string]any, error) {
	if v, ok := c.cfg.Params["mempool_max"].(float64); ok && v > 0 && len(c.mempool) >= int(v) {
		return nil, &ChainError{Status: 503, Code: "MEMPOOL_FULL",
			Msg: fmt.Sprintf("mempool is full (%d txs), retry after the chain produces a block", int(v))}
	}
	if len(c.mempool) >= maxTxsPerBlock {
		return nil, &ChainError{Status: 503, Code: "BLOCK_FULL",
			Msg: fmt.Sprintf("mempool reached the per-block cap of %d txs (2^TXDEPTH): "+
				"nothing more fits in one block, retry after the next automatic block", maxTxsPerBlock)}
	}
	for _, o := range tx.Outs {
		if o.Dst == "" || o.Dst == tx.ChainID {
			continue
		}
		k := chainlogic.XOutKey(tx.TxID, o.Dst)
		if c.xoutSeen[k] || c.xoutPending[k] {
			return nil, &ChainError{Status: 409, Code: "XOUT_TAKEN",
				Msg: "cross-chain output address key is already taken (retry with a new ts)"}
		}
	}
	for _, o := range tx.Outs {
		if o.Dst == "" || o.Dst == tx.ChainID {
			continue
		}
		c.xoutPending[chainlogic.XOutKey(tx.TxID, o.Dst)] = true
	}
	view := chainlogic.View{}
	for k, v := range c.utxos {
		view[k] = v
	}
	slot := c.nextSlot
	for _, t := range c.mempool {
		if err := chainlogic.ApplyTxToView(t, view, &slot); err != nil {
			return nil, err
		}
	}
	if tx.Auth != nil {
		h := uint64(len(c.headers))
		exp := tx.Auth.ExpiryHeight
		if exp != 0 && h >= exp {
			return nil, &ChainError{Status: 400, Code: "AUTH_EXPIRED",
				Msg: fmt.Sprintf("authorization expired: next block height %d >= expiry_height %d"+
					" (expired authorizations cannot enter a block)", h, exp)}
		}
		capH := uint64(86400)
		if v, ok := c.cfg.Params["auth_expiry_height"].(float64); ok && v > 0 {
			capH = uint64(v)
		}
		if capH > 1<<32 {
			capH = 1 << 32
		}
		if exp > h && exp-h > capH {
			return nil, &ChainError{Status: 400, Code: "AUTH_EXPIRY_TOO_FAR",
				Msg: fmt.Sprintf("authorization expiry_height too far: %d - block height %d = %d > window %d"+
					" (expiry is a **block height**, not a timestamp)", exp, h, exp-h, capH)}
		}
		op := strings.ToLower(tx.Auth.Op)
		isMint := len(tx.Ins) == 0
		isBurn := len(tx.Outs) == 0
		if isMint && op != "mint" {
			return nil, &ChainError{Status: 400, Code: "AUTH_OP",
				Msg: fmt.Sprintf("authorization op=%q does not match a mint tx shape (expected 'mint'; "+
					"circuit constraint auth_op == 1 + auth_burn is unsatisfiable)", tx.Auth.Op)}
		}
		if isBurn && op != "burn" && op != "redeem" {
			return nil, &ChainError{Status: 400, Code: "AUTH_OP",
				Msg: fmt.Sprintf("authorization op=%q does not match a burn tx shape (expected 'burn'/'redeem'; "+
					"circuit constraint auth_op == 1 + auth_burn is unsatisfiable)", tx.Auth.Op)}
		}
		if len(tx.Auth.Nonce) == 0 {
			return nil, &ChainError{Status: 400, Code: "AUTH_NONCE_MISSING",
				Msg: "authorization is missing nonce: the key is H(issuer, nonce); without it the auth cannot be located or deduplicated"}
		}
		ah, aerr := chainlogic.AuthHash(tx.Auth)
		if aerr != nil {
			return nil, &ChainError{Status: 400, Code: "BAD_AUTH_KIND",
				Msg: "failed to serialize the authorization: " + aerr.Error()}
		}
		onY, qerr := c.authOnY(ah)
		if qerr != nil {
			return nil, &ChainError{Status: 503, Code: "AUTH_SPV_UNAVAIL",
				Msg: "failed to fetch auth SPV (y unreachable): " + qerr.Error()}
		}
		if !onY {
			return nil, &ChainError{Status: 503, Code: "AUTH_NOT_ON_Y",
				Msg: fmt.Sprintf("authorization is not on the y chain yet (hash=%s) => cannot enter the mempool: "+
					"retry once y includes it (one block cycle)",
					hex.EncodeToString(ah[:8]))}
		}
	}
	skipped, err := chainlogic.ValidateTx(tx, view, c.cfg.UserMaster.String())
	if err != nil {
		if ce, ok := err.(*chainlogic.CodedError); ok {
			return nil, &ChainError{Status: 400, Code: ce.Code, Msg: ce.Msg}
		}
		return nil, &ChainError{Status: 400, Code: "TX_INVALID", Msg: err.Error()}
	}
	hasCCI := false
	for _, in := range tx.Ins {
		if in.Src != "" && in.Src != c.cfg.ChainID {
			hasCCI = true
			break
		}
	}
	hasCCO := false
	for _, o := range tx.Outs {
		if o.Dst != "" && o.Dst != c.cfg.ChainID {
			hasCCO = true
			break
		}
	}
	if !hasCCI && !hasCCO && tx.Auth == nil && len(tx.Ins) > 0 && len(tx.Outs) > 0 {
		spent := map[string]bool{}
		for _, in := range tx.Ins {
			spent[chainlogic.ViewKey(in.Src, in.Ref, in.Index)] = true
		}
		for _, t := range c.mempool {
			for _, in := range t.Ins {
				spent[chainlogic.ViewKey(in.Src, in.Ref, in.Index)] = true
			}
		}
		rAddr := string(tx.Outs[0].Addr)
		for k, u := range view {
			if string(u.Addr) != rAddr || u.ChainID != c.cfg.ChainID || spent[k] {
				continue
			}
			return nil, &ChainError{Status: 400, Code: "MUST_CREDIT_RECIPIENT",
				Msg: fmt.Sprintf("the recipient already holds a UTXO on this chain (%s...) but it was not merged into this tx: "+
					"an address may hold only one UTXO; include it as in[0]",
					hex.EncodeToString(u.TxID[:8]))}
		}
	}
	if len(tx.Ins) > 0 && len(tx.Ins[0].Permit) == 96 {
		if u := view[chainlogic.ViewKey(tx.ChainID, tx.Ins[0].Ref, tx.Ins[0].Index)]; u != nil {
			if cur := chainlogic.ParseOfflineAddr(string(u.Addr)); cur != nil {
				if c.nowMsLocked() > cur.SweepMs {
					return nil, &ChainError{Status: 403, Code: "BAD_AUTH_KIND",
						Msg: fmt.Sprintf("offline pool %s passed its rollback deadline (%s UTC): its balance is swept back to main, "+
							"no further renewal is accepted", cur.Addr,
							time.UnixMilli(cur.SweepMs).UTC().Format("2006-01-02"))}
				}
			}
		}
	}
	ticket, err := chainlogic.ValidateDeclSemantics(tx, view)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "TX_INVALID", Msg: err.Error()}
	}
	if ticket != nil {
		rk := chainlogic.TicketReplayKey(tx.ChainID, ticket.Nonce)
		if c.ticketSeen[rk] {
			return nil, &ChainError{Status: 409, Code: "TICKET_REPLAY",
				Msg: "this ticket was already redeemed (ticket no. " + hex.EncodeToString(ticket.Nonce)[:16] +
					"...): offline tickets are not bound to a UTXO, resubmitting with another coin is still the same ticket"}
		}
	}
	for _, t := range c.mempool {
		if t.TxID == tx.TxID {
			return nil, &ChainError{Status: 409, Code: "DUPLICATE_TX",
				Msg: "the same transaction is already in the mempool: " + hex.EncodeToString(tx.TxID[:])}
		}
	}
	c.mempool = append(c.mempool, tx)
	if ticket != nil {
		c.ticketSeen[chainlogic.TicketReplayKey(tx.ChainID, ticket.Nonce)] = true
	}
	if c.mempoolSince.IsZero() {
		c.mempoolSince = time.Now()
	}
	if len(skipped) > 0 {
		log.Printf("[%s] validation skipped items: %v", c.cfg.ChainID, skipped)
	}
	autoMineIn := any(nil)
	if c.cfg.BlockInterval > 0 && !c.mempoolSince.IsZero() {
		left := c.cfg.BlockInterval - time.Since(c.mempoolSince).Seconds()
		if left < 0 {
			left = 0
		}
		autoMineIn = math.Round(left*10) / 10
	}
	return map[string]any{"ok": true, "txid": hex.EncodeToString(tx.TxID[:]),
		"mempool": len(c.mempool), "auto_mine_in": autoMineIn}, nil
}
func blockTxFiles(dir string, height uint64) ([]TxFile, error) {
	st, err := openStoreIfExists(dir)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("keydb not initialized (%s/keydb)", dir)
	}
	blob, err := st.GetBlock(height)
	if err != nil {
		return nil, err
	}
	if blob == nil {
		return nil, nil
	}
	var wrap struct {
		Txs []TxFile `json:"txs"`
	}
	if err := json.Unmarshal(blob, &wrap); err != nil {
		return nil, fmt.Errorf("failed to parse keydb block h%d: %w", height, err)
	}
	return wrap.Txs, nil
}
const refPrefix = "ref|"
func (c *Chain) PutRef(name string, blob []byte) error {
	st, err := openStoreIfExists(c.dir)
	if err != nil {
		return err
	}
	if st == nil {
		return fmt.Errorf("keydb not initialized (%s/keydb)", c.dir)
	}
	return st.PutExternal(refPrefix+name, blob)
}
func (c *Chain) GetRef(name string) ([]byte, error) {
	st, err := openStoreIfExists(c.dir)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("keydb not initialized (%s/keydb)", c.dir)
	}
	return st.GetExternal(refPrefix + name)
}
func (c *Chain) ListRefs() ([]string, error) {
	st, err := openStoreIfExists(c.dir)
	if err != nil {
		return nil, err
	}
	if st == nil {
		return nil, fmt.Errorf("keydb not initialized (%s/keydb)", c.dir)
	}
	var names []string
	err = st.ListExternal(refPrefix, func(k, _ []byte) error {
		names = append(names, strings.TrimPrefix(string(k), refPrefix))
		return nil
	})
	sort.Strings(names)
	return names, err
}
func (c *Chain) RefCount() int {
	n, err := c.ListRefs()
	if err != nil {
		return 0
	}
	return len(n)
}
func (c *Chain) MetaRaw(key string) []byte {
	st, err := openStoreIfExists(c.dir)
	if err != nil || st == nil {
		return nil
	}
	b, err := st.Meta(key)
	if err != nil {
		return nil
	}
	return b
}
func (c *Chain) MetaInt(key string, def int) int {
	st, err := openStoreIfExists(c.dir)
	if err != nil || st == nil {
		return def
	}
	b, err := st.Meta(key)
	if err != nil || b == nil {
		return def
	}
	var n int
	if json.Unmarshal(b, &n) != nil {
		return def
	}
	return n
}
func (c *Chain) authOnY(ah [headerhash.Size]byte) (bool, error) {
	ok, _, err := c.authOnYDetail(ah)
	return ok, err
}
func (c *Chain) authOnYDetail(ah [headerhash.Size]byte) (bool, *int64, error) {
	u := strings.TrimRight(c.cfg.YURL, "/") + "/auth?hash=" +
		url.QueryEscape(hex.EncodeToString(ah[:]))
	cl := &http.Client{Timeout: 3 * time.Second}
	resp, err := cl.Get(u)
	if err != nil {
		return false, nil, err
	}
	defer resp.Body.Close()
	var m struct {
		Exists  bool   `json:"exists"`
		YHeight *int64 `json:"y_height"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return false, nil, err
	}
	return m.Exists, m.YHeight, nil
}
func (c *Chain) Pack() (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.mempool) == 0 {
		return map[string]any{"mined": false, "mempool": 0}, nil
	}
	ready := make([]*chainlogic.Tx, 0, len(c.mempool))
	var deferred []*chainlogic.Tx
	for _, t := range c.mempool {
		if t.Auth == nil {
			ready = append(ready, t)
			continue
		}
		ah, err := chainlogic.AuthHash(t.Auth)
		if err != nil {
			deferred = append(deferred, t)
			continue
		}
		if c.authSeen[ah] {
			continue
		}
		ok, yh, err := c.authOnYDetail(ah)
		if err != nil || !ok {
			deferred = append(deferred, t)
			continue
		}
		t.AuthYHeight = yh
		ready = append(ready, t)
	}
	if len(ready) == 0 {
		c.mempool = deferred
		return map[string]any{"mined": false, "mempool": len(deferred),
			"deferred": len(deferred)}, nil
	}
	incomplete := map[string]bool{}
	cntByGroup := map[string]int{}
	for _, t := range ready {
		if pid := c.txGroup[hex.EncodeToString(t.TxID[:])]; pid != "" {
			cntByGroup[pid]++
		}
	}
	for pid, n := range cntByGroup {
		if n < c.groupNeed[pid] {
			incomplete[pid] = true
		}
	}
	if len(incomplete) > 0 {
		var keep []*chainlogic.Tx
		var wait []*chainlogic.Tx
		for _, t := range ready {
			if pid := c.txGroup[hex.EncodeToString(t.TxID[:])]; pid != "" && incomplete[pid] {
				wait = append(wait, t)
				continue
			}
			keep = append(keep, t)
		}
		ready = keep
		deferred = append(deferred, wait...)
		if len(ready) == 0 {
			c.mempool = deferred
			return map[string]any{"mined": false, "mempool": len(deferred),
				"deferred": len(deferred)}, nil
		}
	}
	c.mempool = ready
	pendingAuth := deferred
	ts := uint64(time.Now().Unix())
	tip := c.Tip()
	if tip != nil && ts <= tip.TS {
		ts = tip.TS + 1
	}
	witness, werr := c.buildBlockWitness(c.mempool)
	if werr != nil {
		return nil, fmt.Errorf("failed to build the block witness: %w", werr)
	}
	work := make(chainlogic.View, len(c.utxos))
	for k, u := range c.utxos {
		work[k] = u
	}
	slot := c.nextSlot
	blockTxs := make([]*chainlogic.Tx, 0, len(c.mempool)+4)
	for _, t := range c.mempool {
		if err := chainlogic.ApplyTxToView(t, work, &slot); err != nil {
			return nil, err
		}
		blockTxs = append(blockTxs, t)
	}
	blockTxs = append(blockTxs, c.closeMultiUTXO(work, &slot, ts)...)
	txids := make([][headerhash.Size]byte, 0, len(blockTxs))
	for _, t := range blockTxs {
		txids = append(txids, t.TxID)
	}
	h, err := chainlogic.BuildHeader(c.cfg.ChainID, tipHeader(tip), txids, ts)
	if err != nil {
		return nil, err
	}
	rec := HeaderRec{ChainID: h.ChainID, Height: h.Height,
		Prev: hex.EncodeToString(h.Prev[:]), TxRoot: hex.EncodeToString(h.TxRoot[:]),
		TS: h.TS, Hash: hex.EncodeToString(h.Hash[:])}
	hdr := map[string]any{"chain_id": rec.ChainID, "height": rec.Height,
		"prev": rec.Prev, "txroot": rec.TxRoot, "ts": rec.TS, "hash": rec.Hash,
		"auths": []any{}, "schema_version": c.prevSchemaVersion(rec.Height)}
	_before := c.utxos
	for _, t := range blockTxs {
		for _, o := range t.Outs {
			if o.Dst == "" || o.Dst == t.ChainID {
				continue
			}
			k := chainlogic.XOutKey(t.TxID, o.Dst)
			if c.xoutSeen == nil {
				c.xoutSeen = map[[headerhash.Size]byte]bool{}
			}
			c.xoutSeen[k] = true
			delete(c.xoutPending, k)
		}
		for _, in := range t.Ins {
			if in.Src == "" || in.Src == c.cfg.ChainID {
				continue
			}
			if c.xinSeen == nil {
				c.xinSeen = map[[headerhash.Size]byte]string{}
			}
			c.xinSeen[chainlogic.XOutKey(in.Ref, c.cfg.ChainID)] = in.Src
		}
	}
	if st, err := openStoreIfExists(c.dir); err == nil && st != nil {
		txJSONs := make([]any, 0, len(blockTxs))
		for _, t := range blockTxs {
			txJSONs = append(txJSONs, txToJSON(t))
		}
		blob, mErr := json.Marshal(map[string]any{"header": hdr, "txs": txJSONs})
		if mErr != nil {
			return nil, mErr
		}
		bw := chainlogic.BlockWrite{Height: rec.Height, Blob: blob,
			Put: map[string][]byte{}}
		for k, u := range work {
			if _, existed := _before[k]; existed {
				continue
			}
			recJSON, _ := json.Marshal(map[string]any{
				"chain_id": u.ChainID, "txid": hex.EncodeToString(u.TxID[:]),
				"index": u.Index, "amount": u.Amount,
				"addr": addrToJSON(u.Addr), "dst": u.Dst, "slot": u.Slot})
			bw.Put[string(chainlogic.UTXOKey(u.TxID[:], uint32(u.Index)))] = recJSON
		}
		for k, u := range _before {
			if _, still := work[k]; !still {
				bw.Del = append(bw.Del, chainlogic.UTXOKey(u.TxID[:], uint32(u.Index)))
			}
		}
		wErr := st.WriteBlockAtomic(bw)
		if wErr != nil {
			return nil, fmt.Errorf("failed to persist the block to keydb: %w", wErr)
		}
	} else {
		return nil, fmt.Errorf("cannot open keydb (%s), refusing to produce a block: blocks must be persisted", c.dir)
	}
	c.utxos = work
	c.nextSlot = slot
	c.headers = append(c.headers, rec)
	for j, t := range blockTxs {
		c.txidIndex[hex.EncodeToString(t.TxID[:])] = [2]uint64{rec.Height, uint64(j)}
		if t.Auth != nil {
			if ah, err := chainlogic.AuthHash(t.Auth); err == nil {
				c.authSeen[ah] = true
			}
		}
	}
	c.registerCCOLocked(rec.Height, blockTxs)
	for j, t := range blockTxs {
		for _, in := range t.Ins {
			if in.Src != "" && in.Src != c.cfg.ChainID {
				c.archiveCCIRef(rec.Height, j, in.Src, in.Ref, in.Index)
			}
		}
	}
	c.blockWitness[rec.Height] = witness
	if ew := c.saveWitness(rec.Height, witness); ew != nil {
		log.Printf("[%s] warning: failed to persist the proving snapshot for h%d (zk-mode re-proving will be limited): %v",
			c.cfg.ChainID, rec.Height, ew)
	}
	for _, t := range blockTxs {
		delete(c.txGroup, hex.EncodeToString(t.TxID[:]))
	}
	c.mempool = pendingAuth
	if len(c.mempool) > 0 {
		c.mempoolSince = time.Now()
	} else {
		c.mempoolSince = time.Time{}
	}
	return map[string]any{"mined": true, "height": rec.Height, "hash": rec.Hash,
		"header": map[string]any{"chain_id": rec.ChainID, "height": rec.Height,
			"prev": rec.Prev, "txroot": rec.TxRoot, "ts": rec.TS, "hash": rec.Hash}}, nil
}
func (c *Chain) closeMultiUTXO(view chainlogic.View, slot *uint64, ts uint64) []*chainlogic.Tx {
	var out []*chainlogic.Tx
	for round := 0; round < 64; round++ {
		grp := map[string][]*chainlogic.UTXO{}
		for _, u := range view {
			if u.ChainID != c.cfg.ChainID || u.Dst != c.cfg.ChainID {
				continue
			}
			grp[string(u.Addr)] = append(grp[string(u.Addr)], u)
		}
		var pick string
		for a, us := range grp {
			if len(us) > 1 {
				pick = a
				break
			}
		}
		if pick == "" {
			return out
		}
		us := grp[pick]
		sort.Slice(us, func(i, j int) bool {
			if us[i].Amount != us[j].Amount {
				return us[i].Amount < us[j].Amount
			}
			if a, b := hex.EncodeToString(us[i].TxID[:]), hex.EncodeToString(us[j].TxID[:]); a != b {
				return a < b
			}
			return us[i].Index < us[j].Index
		})
		a, b := us[0], us[1]
		ins := []chainlogic.TxIn{
			{Ref: a.TxID, Index: a.Index, Src: c.cfg.ChainID},
			{Ref: b.TxID, Index: b.Index, Src: c.cfg.ChainID},
		}
		outs := []chainlogic.TxOut{{Amount: a.Amount + b.Amount,
			Addr: a.Addr, Dst: c.cfg.ChainID}}
		txid, err := chainlogic.TxID(c.cfg.ChainID, ins, outs, nil, ts)
		if err != nil {
			return out
		}
		tx := &chainlogic.Tx{ChainID: c.cfg.ChainID, TS: ts, TxID: txid,
			Remark: "consolidate:" + pick}
		for _, i := range ins {
			tx.Ins = append(tx.Ins, chainlogic.TxInFull{TxIn: i})
		}
		tx.Outs = outs
		if err := chainlogic.ApplyTxToView(tx, view, slot); err != nil {
			return out
		}
		out = append(out, tx)
	}
	return out
}
func (c *Chain) prevSchemaVersion(height uint64) int {
	if height > 0 {
		var b []byte
		if st, err := openStoreIfExists(c.dir); err == nil && st != nil {
			if blob, _ := st.GetBlock(height - 1); blob != nil {
				var wrap struct {
					Header json.RawMessage `json:"header"`
				}
				if json.Unmarshal(blob, &wrap) == nil {
					b = wrap.Header
				}
			}
		}
		if b != nil {
			var m struct {
				V int `json:"schema_version"`
			}
			if json.Unmarshal(b, &m) == nil && m.V > 0 {
				return m.V
			}
		}
	}
	return 12
}
func tipHeader(t *HeaderRec) *chainlogic.Header {
	if t == nil {
		return nil
	}
	h := &chainlogic.Header{ChainID: t.ChainID, Height: t.Height, TS: t.TS}
	b, _ := hex.DecodeString(t.Prev)
	copy(h.Prev[:], b)
	b, _ = hex.DecodeString(t.Hash)
	copy(h.Hash[:], b)
	return h
}
func txToJSON(t *chainlogic.Tx) map[string]any {
	ins := make([]map[string]any, 0, len(t.Ins))
	for _, i := range t.Ins {
		m := map[string]any{"ref": hex.EncodeToString(i.Ref[:]),
			"index": i.Index, "src": i.Src}
		if len(i.Permit) > 0 && i.Permit[0] == '{' {
			var v any
			if json.Unmarshal(i.Permit, &v) == nil {
				m["permit"] = v
			} else {
				m["permit"] = nil
			}
		} else if len(i.Permit) > 0 {
			m["permit"] = string(i.Permit)
		} else {
			m["permit"] = nil
		}
		ins = append(ins, m)
	}
	outs := make([]map[string]any, 0, len(t.Outs))
	for _, o := range t.Outs {
		outs = append(outs, map[string]any{"amount": o.Amount,
			"addr": addrToJSON(o.Addr), "dst": o.Dst})
	}
	d := map[string]any{"chain_id": t.ChainID, "remark": t.Remark,
		"ts": t.TS, "txid": hex.EncodeToString(t.TxID[:]),
		"in": ins, "out": outs}
	if t.Auth != nil {
		p := map[string]any{
			"op":            t.Auth.Op,
			"chain_id":      t.Auth.Chain,
			"amount":        t.Auth.Amount,
			"expiry_height": t.Auth.ExpiryHeight,
			"nonce":         hex.EncodeToString(t.Auth.Nonce),
		}
		rec := map[string]any{"payload": p}
		if ah, aerr := chainlogic.AuthHash(t.Auth); aerr == nil {
			rec["leaf"] = hex.EncodeToString(ah[:])
		}
		if t.AuthYHeight != nil {
			rec["y_height"] = *t.AuthYHeight
		}
		d["auth"] = rec
	}
	return d
}
func SignInput(priv *big.Int, txid [headerhash.Size]byte, remark string) []byte {
	msg := chainlogic.SigMsg(txid, remark)
	h := sha256.Sum256(msg)
	var kb [32]byte
	priv.FillBytes(kb[:])
	key := secp256k1.PrivKeyFromBytes(kb[:])
	sig := ecdsa.Sign(key, h[:])
	r, ss := sig.R(), sig.S()
	rb, sb := r.Bytes(), ss.Bytes()
	var out [64]byte
	copy(out[0:32], rb[:])
	copy(out[32:64], sb[:])
	return out[:]
}
func (c *Chain) AutoConsolidate() (map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	by := map[string][]*chainlogic.UTXO{}
	var order []string
	for _, u := range c.utxos {
		a := string(u.Addr)
		if len(by[a]) == 0 {
			order = append(order, a)
		}
		by[a] = append(by[a], u)
	}
	sort.Strings(order)
	scheduled := []any{}
	skipped := []any{}
	for _, a := range order {
		us := by[a]
		if len(us) < 2 {
			continue
		}
		if c.hasConsolidationFor(a) {
			continue
		}
		sort.Slice(us, func(i, j int) bool { return us[i].Slot < us[j].Slot })
		var total uint64
		ins := make([]chainlogic.TxIn, 0, len(us))
		for _, u := range us {
			total += u.Amount
			ins = append(ins, chainlogic.TxIn{Ref: u.TxID, Index: u.Index, Src: c.cfg.ChainID})
		}
		outs := []chainlogic.TxOut{{Amount: total, Addr: us[0].Addr, Dst: c.cfg.ChainID}}
		remark := "consolidate:" + a
		ts := uint64(time.Now().UnixMilli())
		txid, err := chainlogic.TxID(c.cfg.ChainID, ins, outs, nil, ts)
		if err != nil {
			skipped = append(skipped, map[string]any{"account": a, "reason": err.Error()})
			continue
		}
		tx := &chainlogic.Tx{ChainID: c.cfg.ChainID, TS: ts, TxID: txid, Remark: remark}
		for i := range ins {
			tx.Ins = append(tx.Ins, chainlogic.TxInFull{TxIn: ins[i]})
		}
		tx.Outs = outs
		c.mempool = append(c.mempool, tx)
		if c.mempoolSince.IsZero() {
			c.mempoolSince = time.Now()
		}
		scheduled = append(scheduled, a)
	}
	return map[string]any{"ok": true, "scheduled": scheduled, "skipped": skipped,
		"mempool": len(c.mempool)}, nil
}
func (c *Chain) hasConsolidationFor(addr string) bool {
	want := "consolidate:" + addr
	for _, t := range c.mempool {
		if t.Remark == want {
			return true
		}
	}
	return false
}
func (c *Chain) WaitBlockWindow(interval time.Duration) {
	if interval <= 0 {
		return
	}
	deadline := time.Now().Add(interval + 2*time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		empty := len(c.mempool) == 0
		since := c.mempoolSince
		c.mu.Unlock()
		if empty {
			return
		}
		left := interval - time.Since(since)
		if left <= 0 {
			return
		}
		if left > 200*time.Millisecond {
			left = 200 * time.Millisecond
		}
		time.Sleep(left)
	}
}
func (c *Chain) MinerTick(interval time.Duration) (bool, error) {
	c.mu.Lock()
	empty := len(c.mempool) == 0
	since := c.mempoolSince
	c.mu.Unlock()
	if empty {
		if _, err := c.AutoConsolidate(); err != nil {
			return false, err
		}
		return false, nil
	}
	if interval > 0 && time.Since(since) < interval {
		return false, nil
	}
	_, err := c.Pack()
	return err == nil, err
}
