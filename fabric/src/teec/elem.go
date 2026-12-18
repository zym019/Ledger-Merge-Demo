package teec
import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"fabric/chainlogic"
)
const elemBytes = 32
func normHex(s string) string {
	t := strings.TrimSpace(s)
	if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
		return t[2:]
	}
	return t
}
func leToInt(b []byte) *big.Int {
	rev := make([]byte, len(b))
	for i := range b {
		rev[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(rev)
}
func intToElem(v *big.Int) (chainlogic.Elem, error) {
	var e chainlogic.Elem
	if v == nil {
		return e, nil
	}
	if v.Sign() < 0 {
		return e, fmt.Errorf("field element must not be negative: %s", v)
	}
	be := v.Bytes()
	if len(be) > elemBytes {
		return e, fmt.Errorf("field element exceeds 32 bytes: %d", len(be))
	}
	for i := range be {
		e[i] = be[len(be)-1-i]
	}
	return e, nil
}
func SlotHex(h string) (*big.Int, error) {
	t := strings.TrimSpace(h)
	if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
		t = t[2:]
	}
	if t == "" {
		return new(big.Int), nil
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return nil, fmt.Errorf("invalid hex (%q): %w", trunc(h, 24), err)
	}
	if len(b) > elemBytes {
		return nil, fmt.Errorf("hex field exceeds %d bytes: %d", elemBytes, len(b))
	}
	buf := make([]byte, elemBytes)
	copy(buf, b)
	return leToInt(buf), nil
}
func SlotHexElem(h string) (chainlogic.Elem, error) {
	var e chainlogic.Elem
	v, err := SlotHex(h)
	if err != nil {
		return e, err
	}
	return intToElem(v)
}
func ChainElemInt(chainID string) (*big.Int, error) {
	e, err := chainlogic.ChainElem(chainID)
	if err != nil {
		return nil, err
	}
	return leToInt(e[:]), nil
}
func MarkToFq(m any) (*big.Int, error) {
	if s, ok := m.(string); ok {
		if len(s) == 64 && isHex(s) {
			return SlotHex(s)
		}
		if v, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return big.NewInt(v), nil
		}
		return SlotHex(s)
	}
	switch v := m.(type) {
	case nil:
		return nil, fmt.Errorf("mark is empty (the signature preimage requires it)")
	case int:
		return big.NewInt(int64(v)), nil
	case int64:
		return big.NewInt(v), nil
	case uint64:
		return new(big.Int).SetUint64(v), nil
	case json.Number:
		if v2, ok := new(big.Int).SetString(v.String(), 10); ok {
			return v2, nil
		}
		return nil, fmt.Errorf("mark is not a decimal integer: %q", v.String())
	case float64:
		return big.NewInt(int64(v)), nil
	case *big.Int:
		return new(big.Int).Set(v), nil
	}
	return nil, fmt.Errorf("mark has an unsupported form: %T", m)
}
func MarkDigest(chainID string, height uint64, prevHex, txrootHex string,
	ts uint64, mark *big.Int) ([]byte, error) {
	ce, err := chainlogic.ChainElem(chainID)
	if err != nil {
		return nil, err
	}
	pe, err := hexElem(prevHex, "prev")
	if err != nil {
		return nil, err
	}
	te, err := hexElem(txrootHex, "txroot")
	if err != nil {
		return nil, err
	}
	me, err := intToElem(mark)
	if err != nil {
		return nil, fmt.Errorf("mark:%w", err)
	}
	h := chainlogic.HashElems([]chainlogic.Elem{
		ce, chainlogic.U64Elem(height), pe, te, chainlogic.U64Elem(ts), me})
	out := make([]byte, 32)
	copy(out, h[:])
	return out, nil
}
func hexElem(h, what string) (chainlogic.Elem, error) {
	var e chainlogic.Elem
	t := strings.TrimSpace(h)
	if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
		t = t[2:]
	}
	if t == "" {
		return e, nil
	}
	b, err := hex.DecodeString(t)
	if err != nil {
		return e, fmt.Errorf("%s is not valid hex: %w", what, err)
	}
	if len(b) > elemBytes {
		return e, fmt.Errorf("%s exceeds %d bytes: %d", what, elemBytes, len(b))
	}
	copy(e[:], b)
	return e, nil
}
func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}
func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
func TxidElems(tx map[string]any) ([]*big.Int, error) {
	ins, outs, auth, ts, err := txParts(tx)
	if err != nil {
		return nil, err
	}
	elems, err := chainlogic.TxIDElems(fmt.Sprint(tx["chain_id"]), ins, outs, auth, ts)
	if err != nil {
		return nil, err
	}
	out := make([]*big.Int, 0, len(elems))
	for _, e := range elems {
		out = append(out, leToInt(e[:]))
	}
	return out, nil
}
