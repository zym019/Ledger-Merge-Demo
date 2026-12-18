package teec
import (
	"fmt"
	"math/big"
	"strings"
	"fabric/chainlogic"
)
type BuildInput struct {
	ChainID string
	Header  map[string]any
	Txs     []map[string]any
	AuthRaw []any
	CCIMats []map[string]any
	Mark    any
	BalSalt string
	YPubkey string
	YChainNew []any
	YDepth     int
	TreeYDepth int
}
func BuildBlockData(in BuildInput) (map[string]any, any, error) {
	if in.YDepth <= 0 {
		in.YDepth = 12
	}
	if in.TreeYDepth <= 0 {
		in.TreeYDepth = 32
	}
	if in.ChainID == "" {
		return nil, nil, fmt.Errorf("missing chain_id")
	}
	authSPV := make([]any, 0, len(in.Txs))
	for i := range in.Txs {
		var q any
		if i < len(in.AuthRaw) {
			q = in.AuthRaw[i]
		}
		if q == nil {
			authSPV = append(authSPV, nil)
			continue
		}
		qm, ok := q.(map[string]any)
		if !ok {
			return nil, nil, fmt.Errorf("auth_raw of tx %d has an unsupported form: %T", i, q)
		}
		if ex, ok := qm["exists"].(bool); ok && !ex {
			return nil, nil, fmt.Errorf("the authorization of tx %d is not on chain yet (y exists=false) => retry later", i)
		}
		w, err := authSPVFromY(qm, in.YDepth, in.TreeYDepth)
		if err != nil {
			return nil, nil, fmt.Errorf("authorization SPV for tx %d is unavailable: %w", i, err)
		}
		authSPV = append(authSPV, w)
	}
	var inSPV, srcTxs, yHeaders, yTees []any
	for j, c := range in.CCIMats {
		w, srcTx, yh, yTee, err := inSPVFromCCI(c, in.YDepth, in.TreeYDepth)
		if err != nil {
			return nil, nil, fmt.Errorf("assembling the CCI witness for tx %d failed: %w", j, err)
		}
		inSPV = append(inSPV, w)
		srcTxs = append(srcTxs, srcTx)
		yHeaders = append(yHeaders, yh)
		yTees = append(yTees, yTee)
	}
	mark := in.Mark
	if len(yHeaders) > 0 {
		if yh, ok := yHeaders[0].(map[string]any); ok {
			mark = strings.ToLower(fmt.Sprint(yh["hash"]))
		}
	}
	for _, a := range authSPV {
		am, ok := a.(map[string]any)
		if !ok {
			continue
		}
		if yh, ok := am["y_header"].(map[string]any); ok {
			if h, ok := yh["hash"]; ok && fmt.Sprint(h) != "" {
				mark = strings.ToLower(fmt.Sprint(h))
			}
		}
	}
	if mark == nil {
		return nil, nil, fmt.Errorf("mark is empty (the signature preimage requires it)")
	}
	var balSalt big.Int
	if s := strings.TrimSpace(in.BalSalt); s != "" {
		if _, ok := balSalt.SetString(s, 10); !ok {
			return nil, nil, fmt.Errorf("bal_salt is not a decimal integer: %q", trunc(s, 24))
		}
	}
	state := map[string]any{"bal_salt": &balSalt, "y_pubkey": in.YPubkey}
	bd := map[string]any{
		"chain_id": in.ChainID,
		"header":   in.Header,
		"txs":      in.Txs,
		"state":    state,
		"auth_spv": authSPV,
		"mark":     mark,
	}
	if len(inSPV) > 0 {
		bd["in_spv"] = inSPV
		bd["cci_src_txs"] = srcTxs
		bd["y_headers"] = yHeaders
		bd["y_tee"] = yTees
	} else {
		bd["in_spv"] = nil
		bd["cci_src_txs"] = nil
		bd["y_headers"] = nil
		bd["y_tee"] = nil
	}
	if len(in.YChainNew) > 0 {
		bd["y_chain_new"] = in.YChainNew
	} else {
		bd["y_chain_new"] = nil
	}
	return bd, mark, nil
}
func authSPVFromY(q map[string]any, ydepth, tydepth int) (map[string]any, error) {
	yh, err := yHeaderVerified(q["y_header"])
	if err != nil {
		return nil, err
	}
	idx, err := toInt(q["index"])
	if err != nil {
		return nil, fmt.Errorf("index:%w", err)
	}
	yhH, err := toInt(q["y_height"])
	if err != nil {
		return nil, fmt.Errorf("y_height:%w", err)
	}
	hs, err := hexSibs(q["siblings"])
	if err != nil {
		return nil, fmt.Errorf("siblings:%w", err)
	}
	ys, err := hexSibs(q["tree_y_siblings"])
	if err != nil {
		return nil, fmt.Errorf("tree_y_siblings:%w", err)
	}
	if len(hs) != ydepth || len(ys) != tydepth {
		return nil, fmt.Errorf(
			"authorization SPV path is incomplete (h_sib %d/%d, tree_y_sib %d/%d) => y may have just sealed a block, retry later",
			len(hs), ydepth, len(ys), tydepth)
	}
	tyr := q["tree_y_root"]
	if tyr == nil || fmt.Sprint(tyr) == "" {
		return nil, fmt.Errorf("y has no block yet (tree_y=null) => cannot attest yet, retry after y seals a block")
	}
	ycr, err := ChainElemInt(fmt.Sprint(yh["chain_id"]))
	if err != nil {
		return nil, err
	}
	yp, err := SlotHex(fmt.Sprint(yh["prev"]))
	if err != nil {
		return nil, err
	}
	yr, err := SlotHex(fmt.Sprint(yh["root_y"]))
	if err != nil {
		return nil, err
	}
	yts, err := toU64(yh["ts"])
	if err != nil {
		return nil, err
	}
	tyrI, err := SlotHex(fmt.Sprint(tyr))
	if err != nil {
		return nil, fmt.Errorf("tree_y_root:%w", err)
	}
	return map[string]any{
		"h_sib":       hs,
		"h_bit":       bitList(idx, ydepth),
		"y_c":         ycr,
		"y_h":         yhH,
		"y_p":         yp,
		"y_r":         yr,
		"y_t":         yts,
		"ybit_sib":    ys,
		"ybit_bit":    bitList(yhH, tydepth),
		"y_c_name":    fmt.Sprint(yh["chain_id"]),
		"y_tee":       orEmptyMap(q["y_tee"]),
		"tree_y_root": tyrI,
		"y_header":    yh,
	}, nil
}
func inSPVFromCCI(c map[string]any, ydepth, tydepth int) (
	map[string]any, any, any, any, error) {
	xh, ok := c["x_header"].(map[string]any)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("missing x_header")
	}
	yhRaw, ok := c["yh"].(map[string]any)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("missing y block header (yh)")
	}
	if s, _ := yhRaw["hash"].(string); s == "" {
		return nil, nil, nil, nil, fmt.Errorf("y block header is missing hash")
	}
	yh, err := yHeaderVerified(yhRaw)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	src := fmt.Sprint(c["src"])
	srcC, err := ChainElemInt(src)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	xhH, err := toU64(xh["height"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("x_header.height:%w", err)
	}
	xp, err := SlotHex(fmt.Sprint(xh["prev"]))
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("x_header.prev:%w", err)
	}
	xt, err := SlotHex(fmt.Sprint(xh["txroot"]))
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("x_header.txroot:%w", err)
	}
	xk, err := MarkToFq(xh["mark"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("x_header.mark:%w", err)
	}
	hs, err := hexSibs(c["h_sib"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("h_sib:%w", err)
	}
	txs, err := hexSibs(c["tx_sib"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("tx_sib:%w", err)
	}
	ybs, err := hexSibs(c["tree_y_siblings"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("tree_y_siblings:%w", err)
	}
	if len(hs) != ydepth || len(txs) < 1 || len(ybs) != tydepth {
		return nil, nil, nil, nil, fmt.Errorf(
			"CCI path length mismatch (h_sib %d/%d, tree_y_sib %d/%d)", len(hs), ydepth,
			len(ybs), tydepth)
	}
	yIdx, err := toInt(c["y_index"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("y_index:%w", err)
	}
	txIdx, err := toInt(c["tx_index"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("tx_index:%w", err)
	}
	yhH, err := toU64(yh["height"])
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("yh.height:%w", err)
	}
	yC, err := ChainElemInt(fmt.Sprint(yh["chain_id"]))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	yP, err := SlotHex(fmt.Sprint(yh["prev"]))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	yR, err := SlotHex(fmt.Sprint(yh["root_y"]))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	yT, err := toU64(yh["ts"])
	if err != nil {
		return nil, nil, nil, nil, err
	}
	srcTx, ok := c["src_tx"].(map[string]any)
	if !ok {
		return nil, nil, nil, nil, fmt.Errorf("missing src_tx (the source CCO transaction in clear)")
	}
	elems, err := TxidElems(srcTx)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("src_elems:%w", err)
	}
	w := map[string]any{
		"c": srcC,
		"h": xhH,
		"p": xp,
		"t": xt,
		"k": xk,
		"h_sib": hs,
		"h_bit": bitList(yIdx, ydepth),
		"tx_sib": txs,
		"tx_bit": bitList(txIdx, len(txs)),
		"y_c": yC, "y_h": yhH, "y_p": yP, "y_r": yR, "y_t": yT,
		"ybit_sib": ybs,
		"ybit_bit": bitList(int(yhH), tydepth),
		"src_elems": elems,
	}
	return w, srcTx, yh, c["y_tee"], nil
}
func yHeaderVerified(v any) (map[string]any, error) {
	yh, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("the y side returned no y block header (SPV must carry the full y header)")
	}
	for _, k := range []string{"chain_id", "height", "prev", "root_y", "ts"} {
		if yh[k] == nil {
			return nil, fmt.Errorf("y block header is missing field %s (SPV must carry the full y header)", k)
		}
	}
	h, err := YHeaderHash(yh)
	if err != nil {
		return nil, err
	}
	got := strings.ToLower(fmt.Sprint(yh["hash"]))
	if got != "" && got != h {
		return nil, fmt.Errorf("y block header hash mismatch: reported %s... != recomputed %s...",
			trunc(got, 16), trunc(h, 16))
	}
	out := map[string]any{
		"chain_id": fmt.Sprint(yh["chain_id"]),
		"height":   yh["height"],
		"prev":     fmt.Sprint(yh["prev"]),
		"root_y":   fmt.Sprint(yh["root_y"]),
		"ts":       yh["ts"],
	}
	if got != "" {
		out["hash"] = got
	}
	return out, nil
}
func YHeaderHash(yh map[string]any) (string, error) {
	ce, err := chainlogic.ChainElem(fmt.Sprint(yh["chain_id"]))
	if err != nil {
		return "", err
	}
	hgt, err := toU64(yh["height"])
	if err != nil {
		return "", err
	}
	pe, err := hexElem(fmt.Sprint(yh["prev"]), "y.prev")
	if err != nil {
		return "", err
	}
	re, err := hexElem(fmt.Sprint(yh["root_y"]), "y.root_y")
	if err != nil {
		return "", err
	}
	ts, err := toU64(yh["ts"])
	if err != nil {
		return "", err
	}
	h := chainlogic.HashElems([]chainlogic.Elem{
		ce, chainlogic.U64Elem(hgt), pe, re, chainlogic.U64Elem(ts)})
	return fmt.Sprintf("%x", h[:]), nil
}
func hexSibs(v any) ([]*big.Int, error) {
	if v == nil {
		return nil, nil
	}
	var arr []any
	switch a := v.(type) {
	case []any:
		arr = a
	case []string:
		arr = make([]any, len(a))
		for i := range a {
			arr[i] = a[i]
		}
	default:
		return nil, fmt.Errorf("not an array: %T", v)
	}
	out := make([]*big.Int, 0, len(arr))
	for i, it := range arr {
		x, err := SlotHex(fmt.Sprint(it))
		if err != nil {
			return nil, fmt.Errorf("[%d] %w", i, err)
		}
		out = append(out, x)
	}
	return out, nil
}
func bitList(idx, depth int) []int {
	out := make([]int, depth)
	for d := 0; d < depth; d++ {
		out[d] = (idx >> d) & 1
	}
	return out
}
func orEmptyMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return map[string]any{}
}
