package chainlogic
import (
	"encoding/hex"
	"encoding/json"
)
func (p AuthPayload) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Op           string `json:"op"`
		ChainID      string `json:"chain_id"`
		Amount       uint64 `json:"amount"`
		ExpiryHeight uint64 `json:"expiry_height"`
		Nonce        string `json:"nonce"`
	}{p.Op, p.Chain, p.Amount, p.ExpiryHeight, hex.EncodeToString(p.Nonce)})
}
func (p *AuthPayload) UnmarshalJSON(b []byte) error {
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	num := func(keys ...string) uint64 {
		for _, k := range keys {
			if v, ok := m[k].(float64); ok {
				return uint64(v)
			}
		}
		return 0
	}
	p.Op = str("op")
	p.Chain = str("chain_id", "chain")
	p.Amount = num("amount")
	p.ExpiryHeight = num("expiry_height", "expiry")
	if s := str("nonce"); s != "" {
		if raw, err := hex.DecodeString(s); err == nil {
			p.Nonce = raw
		}
	}
	return nil
}
