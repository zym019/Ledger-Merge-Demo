package chainlogic
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"crypto/sha256"
	"fabric/headerhash"
)
const (
	zkTAG     = "pocdemo/zk_binius/v2-zk"
	zkBaseID  = "poc_xaddr"
	zkZLen    = 19
	zkChainAt = 9
)
var zkImplDigest = ""

func ZKImplDigest() string { return zkImplDigest }
var zkStateNames = [zkZLen]string{
	"xout_root", "xin_root", "utxo_root", "balance", "v", "txroot",
	"tree_y", "hash_y", "height_y", "chain_id", "next_idx", "tx_count",
	"auth_acc", "auth_mint_sum", "auth_burn_sum", "block_hash",
	"prev_height", "prev_ts", "auth_root",
}
var zkEmptyTxRoot = mustBigHex("3342a229ee352cc6db6013bc56100b9f21b4bc04c2e1f9762f49f96226cb67b8")
func mustBigHex(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 16)
	if !ok {
		panic("zkverify: constant is not valid hex: " + s)
	}
	return v
}
func DefaultZKParams() ZKParams {
	return ZKParams{
		KDepth: 62, Depth: 64, TXDepth: 16, YDepth: 12, TreeY: 32, NSrc: 254,
		BaseID: zkBaseID, ImplDigest: zkImplDigest,
		HashTag: string(HashVariant()),
	}
}
func (p ZKParams) WithSrcChains(n int) ZKParams {
	if n > 0 {
		p.NSrc = n
	}
	return p
}
func (p ZKParams) Fingerprint() string {
	return fmt.Sprintf("k%d_d%d_t%d_y%d_ty%d_n%d",
		p.KDepth, p.Depth, p.TXDepth, p.YDepth, p.TreeY, p.NSrc)
}
func (p ZKParams) CircuitID() string {
	base := p.BaseID
	if base == "" {
		base = zkBaseID
	}
	impl := p.ImplDigest
	if impl == "" {
		impl = zkImplDigest
	}
	if impl == "" {
		impl = "unstamped"
	}
	tag := p.HashTag
	if tag == "" {
		tag = string(HashVariant())
	}
	return fmt.Sprintf("%s_k%d_d%d_t%d_y%d_ty%d_n%d_%s_%s",
		base, p.KDepth, p.Depth, p.TXDepth, p.YDepth, p.TreeY, p.NSrc, impl, tag)
}
func (p ZKParams) depthsCSV() string {
	return fmt.Sprintf("%d,%d,%d,%d,%d",
		p.KDepth, p.Depth, p.TXDepth, p.YDepth, p.TreeY)
}
func (p ZKParams) chainsCSV() string {
	parts := make([]string, 0, p.NSrc)
	for i := 1; i <= p.NSrc; i++ {
		parts = append(parts, fmt.Sprintf("x%d", i))
	}
	return strings.Join(parts, ",")
}
func (p ZKParams) exeArgs() []string {
	return []string{"--depths", p.depthsCSV(), "--chains", p.chainsCSV()}
}
func zkSha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
func (p ZKParams) CircuitDigest(cid string, nSteps int) string {
	return zkSha(fmt.Sprintf("%s|cd|%s|%s|%d", zkTAG, cid, p.Fingerprint(), nSteps))
}
func (p ZKParams) VkDigestChip(cid string, nSteps, mainAnd, chipAnd int) string {
	return zkSha(fmt.Sprintf("%s|vk|chip|%s|%s|%d|main=%d,chip=%d",
		zkTAG, cid, p.Fingerprint(), nSteps, mainAnd, chipAnd))
}
type statsKey struct {
	exe          string
	steps, chips int
	fp           string
}
var (
	statsMu    sync.Mutex
	statsCache = map[statsKey][2]int{}
)
func (p ZKParams) StatsChip(exe string, nSteps, nChips int) (int, int, error) {
	if nChips <= 0 {
		nChips = 1
	}
	k := statsKey{exe: exe, steps: nSteps, chips: nChips, fp: p.Fingerprint()}
	statsMu.Lock()
	if v, ok := statsCache[k]; ok {
		statsMu.Unlock()
		return v[0], v[1], nil
	}
	statsMu.Unlock()
	args := append([]string{"stats-chip", "--steps", fmt.Sprint(nSteps),
		"--chips", fmt.Sprint(nChips)}, p.exeArgs()...)
	cmd := exec.Command(exe, args...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return 0, 0, fmt.Errorf("stats-chip failed: %v (%s)", err,
			truncStr(errb.String(), 300))
	}
	var r struct {
		NAndMain int `json:"n_and_main"`
		NAndChip int `json:"n_and_chip"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &r); err != nil {
		return 0, 0, fmt.Errorf("stats-chip output is not JSON: %v (%s)", err,
			truncStr(out.String(), 200))
	}
	statsMu.Lock()
	statsCache[k] = [2]int{r.NAndMain, r.NAndChip}
	statsMu.Unlock()
	return r.NAndMain, r.NAndChip, nil
}
func (p ZKParams) cliVerify(exe, proofB64 string, z0, zn []string, nSteps int,
	cid, cd, vkd, mode string, nChips int, chunks []any) (map[string]any, error) {
	if len(zn) == 0 {
		return map[string]any{"ok": false, "msg": "verify needs zn (public IO = z0 || zn)"}, nil
	}
	if proofB64 == "" && len(chunks) == 0 {
		return map[string]any{"ok": false, "msg": "verify needs proof_b64 or chunks"}, nil
	}
	td, err := os.MkdirTemp("", "zkv")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(td)
	pf := filepath.Join(td, "proof.json")
	pp := filepath.Join(td, "payload.json")
	if chunks == nil {
		chunks = []any{}
	}
	proofDoc := map[string]any{
		"ok": true, "backend": "binius64-sha256",
		"circuit_id": cid, "circuit_digest": cd, "vk_digest": vkd,
		"num_steps": nSteps, "proof_b64": proofB64, "zn": zn,
		"mode": mode, "n_chips": nChips, "chunks": chunks,
	}
	payDoc := map[string]any{
		"circuit_id": cid, "z0": z0, "zn": zn, "num_steps": nSteps,
	}
	for path, doc := range map[string]any{pf: proofDoc, pp: payDoc} {
		b, err := json.Marshal(doc)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return nil, err
		}
	}
	cmd := exec.Command(exe, append([]string{"verify", "--proof", pf,
		"--payload", pp}, p.exeArgs()...)...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	_ = cmd.Run()
	if strings.TrimSpace(out.String()) == "" {
		return map[string]any{"ok": false,
			"msg": "no stdout; stderr=" + truncStr(errb.String(), 600)}, nil
	}
	var r map[string]any
	if err := json.Unmarshal([]byte(out.String()), &r); err != nil {
		return map[string]any{"ok": false,
			"msg": "stdout is not JSON: " + truncStr(out.String(), 200)}, nil
	}
	return r, nil
}
func ZKVerify(proofObj map[string]any, header map[string]any, p ZKParams, exe string) bool {
	fail := func(f string, a ...any) bool {
		fmt.Printf("[zkv] proof rejected: "+f+"\n", a...)
		return false
	}
	if proofObj == nil {
		return fail("proof is empty")
	}
	if be, _ := proofObj["backend"].(string); be == "pub-ins-only" {
		return fail("backend=pub-ins-only (placeholder proof for the TEE mode, must not go through ZK verification)")
	}
	pub, ok := proofObj["public_inputs"].(map[string]any)
	if !ok || pub == nil {
		return fail("missing public_inputs")
	}
	chain, _ := header["chain_id"].(string)
	height := toI64(header["height"])
	prevHex := fmt.Sprint(header["prev"])
	txrootHex := fmt.Sprint(header["txroot"])
	ts := toI64(header["ts"])
	ce, err := ChainElem(chain)
	if err != nil {
		return fail("block header chain_id invalid: %v", err)
	}
	if fmt.Sprint(pub["chain_id"]) != hex.EncodeToString(ce[:]) {
		return fail("chain_id mismatch: pub=%v header=%s", pub["chain_id"], chain)
	}
	prevB, err1 := hex.DecodeString(normHex(prevHex))
	txB, err2 := hex.DecodeString(normHex(txrootHex))
	if err1 != nil || err2 != nil {
		return fail("header prev/txroot is not valid hex")
	}
	xhh, err := headerhash.HeaderHash(chain, uint64(height), prevB, txB, ts, HashVariant())
	if err != nil {
		return fail("header hash recompute failed: %v", err)
	}
	if fmt.Sprint(pub["block_hash"]) != hex.EncodeToString(xhh[:]) {
		return fail("block_hash mismatch: pub=%v recomputed=%x", pub["block_hash"], xhh)
	}
	if lenLE(pub["prev_height"]) != height {
		return fail("prev_height mismatch: pub=%v header.height=%d", pub["prev_height"], height)
	}
	if lenLE(pub["prev_ts"]) != ts {
		return fail("prev_ts mismatch: pub=%v header.ts=%d", pub["prev_ts"], ts)
	}
	if fmt.Sprint(pub["txroot"]) != txrootHex {
		return fail("txroot mismatch: pub=%v header=%s", pub["txroot"], txrootHex)
	}
	for _, k := range []string{"xout_root", "xin_root", "utxo_root"} {
		if _, ok := pub[k]; !ok {
			return fail("missing %s", k)
		}
		if _, err := hexNum(pub[k]); err != nil {
			return fail("%s format invalid: %v", k, pub[k])
		}
	}
	for _, k := range []string{"balance", "v", "txroot", "tree_y", "hash_y",
		"height_y", "chain_id", "next_idx", "auth_acc", "auth_mint_sum",
		"auth_burn_sum"} {
		if _, ok := pub[k]; !ok {
			return fail("missing %s", k)
		}
		if _, err := hexNum(pub[k]); err != nil {
			return fail("%s format invalid: %v", k, pub[k])
		}
	}
	if v := lenLE(pub["v"]); v != 2 && v != 3 {
		return fail("v=%v (must be 2/3)", pub["v"])
	}
	be, _ := proofObj["backend"].(string)
	switch strings.ToLower(be) {
	case "binius64":
		return zkVerifyRust(proofObj, pub, p, exe, fail)
	case "python-noproof":
		if os.Getenv("POC_ALLOW_NOPROOF") == "" ||
			os.Getenv("POC_ALLOW_NOPROOF") == "0" ||
			strings.EqualFold(os.Getenv("POC_ALLOW_NOPROOF"), "false") {
			return fail("backend=python-noproof but POC_ALLOW_NOPROOF is not enabled")
		}
		want := Blake3Bytes(append([]byte("dummy-proof"), xhh[:]...))
		if fmt.Sprint(proofObj["proof"]) != hex.EncodeToString(want[:]) {
			return fail("placeholder proof dummy mismatch")
		}
		return true
	}
	return fail("rejected unknown/disabled proof backend backend=%q", be)
}
func zkVerifyRust(proofObj, pub map[string]any, p ZKParams, exe string,
	fail func(string, ...any) bool) bool {
	s, _ := proofObj["snark"].(map[string]any)
	if s == nil || fmt.Sprint(s["proof_b64"]) == "" {
		return fail("missing snark.proof_b64")
	}
	z0 := anyStrSlice(s["z0_hex"])
	if len(z0) < zkZLen {
		return fail("z0 length %d < %d", len(z0), zkZLen)
	}
	if lenLE(z0[11]) != 0 {
		return fail("z0.tx_count != 0 (the tx counter must start at 0, otherwise point 9 _first gating breaks)")
	}
	if lenBig(z0[5]).Cmp(zkEmptyTxRoot) != 0 {
		return fail("z0.txroot != empty tree root (this block tx tree must start from the empty tree)")
	}
	for _, i := range []int{12, 13, 14} {
		if lenLE(z0[i]) != 0 {
			return fail("z0.%s != 0 (accumulator origin must be 0)", zkStateNames[i])
		}
	}
	wantPN := lenLE(pub["prev_height"])
	wantZ0 := wantPN - 1
	if wantZ0 < 0 {
		wantZ0 = 0
	}
	if lenLE(z0[16]) != wantZ0 {
		return fail("z0.prev_height=%d ≠ prev_height-1=%d", lenLE(z0[16]), wantZ0)
	}
	cid := fmt.Sprint(s["circuit_id"])
	if cid == "" {
		cid = p.CircuitID()
	}
	if cid != p.CircuitID() {
		return fail("circuit_id: proof declares %q != this node %q (a prover cannot pick the circuit)",
			cid, p.CircuitID())
	}
	n := int(toI64(s["num_steps"]))
	if n <= 0 {
		return fail("num_steps invalid: %v", s["num_steps"])
	}
	cd := p.CircuitDigest(cid, n)
	if fmt.Sprint(s["circuit_digest"]) != cd {
		return fail("circuit_digest: proof %v != local recompute %s", s["circuit_digest"], cd)
	}
	zn := anyStrSlice(s["zn"])
	if len(zn) != zkZLen {
		return fail("zn length %d != %d", len(zn), zkZLen)
	}
	vkd := fmt.Sprint(s["vk_digest"])
	if vkd == "" {
		return fail("vk_digest missing (missing means reject; removing the field must not skip the size binding)")
	}
	chunks, _ := s["chunks"].([]any)
	mode := fmt.Sprint(s["mode"])
	nChips := int(toI64(s["n_chips"]))
	if nChips <= 0 {
		nChips = 1
	}
	if len(chunks) == 0 {
		ma, ca, err := p.StatsChip(exe, n, nChips)
		if err != nil {
			return fail("local circuit size recompute failed: %v", err)
		}
		if vkd != p.VkDigestChip(cid, n, ma, ca) {
			return fail("vk_digest does not match the local circuit size: %s... != %s...",
				truncStr(vkd, 12), truncStr(p.VkDigestChip(cid, n, ma, ca), 12))
		}
	} else {
		for i, it := range chunks {
			ch, _ := it.(map[string]any)
			if ch == nil {
				return fail("shard %d is not an object", i)
			}
			cn := int(toI64(ch["num_steps"]))
			cnk := int(toI64(ch["n_chips"]))
			if cnk <= 0 {
				cnk = nChips
			}
			ccd := fmt.Sprint(ch["circuit_digest"])
			cvd := fmt.Sprint(ch["vk_digest"])
			if cn <= 0 || ccd == "" || cvd == "" {
				return fail("shard %d digest field missing (missing means reject)", i)
			}
			if ccd != p.CircuitDigest(cid, cn) {
				return fail("shard %d circuit_digest does not match local", i)
			}
			ma, ca, err := p.StatsChip(exe, cn, cnk)
			if err != nil {
				return fail("shard %d size recompute failed: %v", i, err)
			}
			if cvd != p.VkDigestChip(cid, cn, ma, ca) {
				return fail("shard %d vk_digest does not match local", i)
			}
		}
		last, _ := chunks[len(chunks)-1].(map[string]any)
		ln := int(toI64(last["num_steps"]))
		lnk := int(toI64(last["n_chips"]))
		if lnk <= 0 {
			lnk = nChips
		}
		if ln <= 0 {
			return fail("last shard step count invalid")
		}
		ma, ca, err := p.StatsChip(exe, ln, lnk)
		if err != nil {
			return fail("last shard size recompute failed: %v", err)
		}
		if vkd != p.VkDigestChip(cid, n, ma, ca) {
			return fail("top-level vk_digest does not match the local circuit size")
		}
	}
	ver, err := p.cliVerify(exe, fmt.Sprint(s["proof_b64"]), z0, zn, n,
		cid, cd, vkd, mode, nChips, chunks)
	if err != nil {
		return fail("calling zk_binius verify failed: %v", err)
	}
	if okv, _ := ver["ok"].(bool); !okv {
		return fail("SNARK:%v", ver["msg"])
	}
	znOut := anyStrSlice(ver["zn"])
	if len(znOut) != zkZLen {
		return fail("verifier returned zn length %d != %d", len(znOut), zkZLen)
	}
	for i := 0; i < zkZLen; i++ {
		if lenBig(znOut[i]).Cmp(lenBig(fmt.Sprint(pub[zkStateNames[i]]))) != 0 {
			return fail("zn[%s] does not match pub_ins", zkStateNames[i])
		}
	}
	if lenBig(z0[zkChainAt]).Cmp(lenBig(fmt.Sprint(pub["chain_id"]))) != 0 {
		return fail("z0[chain_id] does not match pub_ins.chain_id")
	}
	return true
}
func normHex(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
		return t[2:]
	}
	return t
}
func lenBig(h string) *big.Int {
	b, err := hex.DecodeString(normHex(h))
	if err != nil {
		return new(big.Int)
	}
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}
func lenLE(v any) int64 { return lenBig(fmt.Sprint(v)).Int64() }
func hexNum(v any) (*big.Int, error) {
	s := fmt.Sprint(v)
	if _, err := hex.DecodeString(normHex(s)); err != nil {
		return nil, err
	}
	return lenBig(s), nil
}
func toI64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int:
		return int64(n)
	case int64:
		return n
	case json.Number:
		x, _ := n.Int64()
		return x
	case string:
		var x int64
		fmt.Sscanf(strings.TrimSpace(n), "%d", &x)
		return x
	}
	return 0
}
func anyStrSlice(v any) []string {
	switch a := v.(type) {
	case []string:
		return a
	case []any:
		out := make([]string, 0, len(a))
		for _, it := range a {
			out = append(out, fmt.Sprint(it))
		}
		return out
	}
	return nil
}
func truncStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
