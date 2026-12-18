package teec
import (
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"fabric/chainlogic"
)
const offlineSep = "~"
func addrBytes(v any) ([]byte, error) {
	switch a := v.(type) {
	case nil:
		return nil, nil
	case []byte:
		return a, nil
	case string:
		s := a
		if s == "" {
			return nil, nil
		}
		if s[0] >= '0' && s[0] <= '9' {
			t := s
			if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
				t = t[2:]
			}
			b, err := hex.DecodeString(t)
			if err != nil || len(b) != 65 || b[0] != 0x04 {
				return nil, fmt.Errorf("an address starting with a digit must be 65B public-key hex (04...): %q",
					trunc(s, 20))
			}
			return b, nil
		}
		if strings.Contains(s, offlineSep) {
			return []byte(s), nil
		}
		return []byte(s), nil
	}
	return nil, fmt.Errorf("unsupported address form: %T", v)
}
func toU64(v any) (uint64, error) {
	switch n := v.(type) {
	case nil:
		return 0, nil
	case float64:
		if n < 0 {
			return 0, fmt.Errorf("negative value: %v", n)
		}
		return uint64(n), nil
	case int:
		if n < 0 {
			return 0, fmt.Errorf("negative value: %d", n)
		}
		return uint64(n), nil
	case int64:
		if n < 0 {
			return 0, fmt.Errorf("negative value: %d", n)
		}
		return uint64(n), nil
	case uint64:
		return n, nil
	case string:
		return strconv.ParseUint(strings.TrimSpace(n), 10, 64)
	case fmt.Stringer:
		return strconv.ParseUint(strings.TrimSpace(n.String()), 10, 64)
	}
	return 0, fmt.Errorf("unsupported numeric form: %T", v)
}
func toInt(v any) (int, error) {
	u, err := toU64(v)
	return int(u), err
}
func authFromDict(v any) (*chainlogic.AuthPayload, error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("unsupported auth form: %T", v)
	}
	p, _ := m["payload"].(map[string]any)
	if p == nil {
		p = m
	}
	amt, err := toU64(p["amount"])
	if err != nil {
		return nil, fmt.Errorf("auth.amount:%w", err)
	}
	exp, err := toU64(p["expiry_height"])
	if err != nil {
		return nil, fmt.Errorf("auth.expiry_height:%w", err)
	}
	var nonce []byte
	if s, ok := p["nonce"].(string); ok && s != "" {
		t := s
		if len(t) >= 2 && (t[:2] == "0x" || t[:2] == "0X") {
			t = t[2:]
		}
		nonce, err = hex.DecodeString(t)
		if err != nil {
			return nil, fmt.Errorf("auth.nonce is not valid hex: %w", err)
		}
	}
	return &chainlogic.AuthPayload{
		Op:           fmt.Sprint(p["op"]),
		Chain:        fmt.Sprint(p["chain_id"]),
		Amount:       amt,
		ExpiryHeight: exp,
		Nonce:        nonce,
	}, nil
}
func txParts(tx map[string]any) ([]chainlogic.TxIn, []chainlogic.TxOut,
	*chainlogic.AuthPayload, uint64, error) {
	ts, err := toU64(tx["ts"])
	if err != nil {
		return nil, nil, nil, 0, fmt.Errorf("tx.ts:%w", err)
	}
	var ins []chainlogic.TxIn
	rawIns, _ := tx["in"].([]any)
	for j, it := range rawIns {
		im, ok := it.(map[string]any)
		if !ok {
			return nil, nil, nil, 0, fmt.Errorf("tx.in[%d] has an unsupported form: %T", j, it)
		}
		refHex := fmt.Sprint(im["ref"])
		rb, err := hex.DecodeString(strings.TrimPrefix(refHex, "0x"))
		if err != nil || len(rb) != 32 {
			return nil, nil, nil, 0, fmt.Errorf("tx.in[%d].ref is not 32B hex: %q",
				j, trunc(refHex, 20))
		}
		idx, err := toU64(im["index"])
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("tx.in[%d].index:%w", j, err)
		}
		var in chainlogic.TxIn
		copy(in.Ref[:], rb)
		in.Index = idx
		in.Src = fmt.Sprint(im["src"])
		ins = append(ins, in)
	}
	var outs []chainlogic.TxOut
	rawOuts, _ := tx["out"].([]any)
	for j, it := range rawOuts {
		om, ok := it.(map[string]any)
		if !ok {
			return nil, nil, nil, 0, fmt.Errorf("tx.out[%d] has an unsupported form: %T", j, it)
		}
		amt, err := toU64(om["amount"])
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("tx.out[%d].amount:%w", j, err)
		}
		addrAny := om["addr"]
		if addrAny == nil {
			addrAny = om["pubkey"]
		}
		ab, err := addrBytes(addrAny)
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("tx.out[%d].addr:%w", j, err)
		}
		outs = append(outs, chainlogic.TxOut{
			Amount: amt, Addr: ab, Dst: fmt.Sprint(om["dst"])})
	}
	auth, err := authFromDict(tx["auth"])
	if err != nil {
		return nil, nil, nil, 0, err
	}
	return ins, outs, auth, ts, nil
}
