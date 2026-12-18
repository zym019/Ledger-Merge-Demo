package chainlogic
import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strings"
)
const (
	quoteDomain = "xchain-quote-v1|"
	declDomainV2 = "xchain-declare-v2|"
	decltNonceBytes = 16
)
func lp(b []byte) []byte {
	if len(b) > 0xFFFF {
		panic("declaration field too long (> 65535B)")
	}
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(b)))
	copy(out[2:], b)
	return out
}
func QuotePayload(chain string, addr []byte, amount uint64, nonce []byte,
	bts uint64, remark string) []byte {
	out := []byte(quoteDomain)
	out = append(out, lp([]byte(chain))...)
	out = append(out, lp(addr)...)
	var be [8]byte
	binary.BigEndian.PutUint64(be[:], amount)
	out = append(out, be[:]...)
	out = append(out, nonce...)
	binary.BigEndian.PutUint64(be[:], bts)
	out = append(out, be[:]...)
	h := sha256.Sum256([]byte(remark))
	return append(out, h[:]...)
}
func DeclPayloadV2(chain string, quoteDigest [32]byte) []byte {
	out := []byte(declDomainV2)
	out = append(out, lp([]byte(chain))...)
	return append(out, quoteDigest[:]...)
}
type OfflineDecl struct {
	Addr    []byte
	Amount  uint64
	Nonce   []byte
	BTS     uint64
	Remark  string
	FromID  string
	BID     string
	BSig    []byte
	ASig    []byte
}
func VerifyTicket(blsPub []byte, chainID string, d OfflineDecl) error {
	if len(blsPub) != 96 {
		return errf("bls_pub must be 96B (G2), got %d", len(blsPub))
	}
	if len(d.Nonce) != decltNonceBytes {
		return errf("offline ticket nonce must be %d bytes, got %d", decltNonceBytes, len(d.Nonce))
	}
	quote := QuotePayload(chainID, d.Addr, d.Amount, d.Nonce, d.BTS, d.Remark)
	qd := sha256.Sum256(quote)
	decl := DeclPayloadV2(chainID, qd)
	if !BLSVerify(blsPub, d.BID, quote, d.BSig) {
		return errf("sigma_B verification failed (B quote, b_id=%q)", d.BID)
	}
	if !BLSVerify(blsPub, d.FromID, decl, d.ASig) {
		return errf("sigma_A verification failed (A payment confirmation, from_id=%q)", d.FromID)
	}
	return nil
}
var BLSMasterPub []byte
func SetBLSMasterPub(hexStr string) error {
	b, err := hexDecode(hexStr)
	if err != nil {
		return fmt.Errorf("bls_pub is not hex: %w", err)
	}
	BLSMasterPub = b
	return nil
}
func OfflineDeclFromJSON(raw []byte) (OfflineDecl, error) {
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return OfflineDecl{}, errf("permit is not valid JSON: %v", err)
	}
	str := func(k string) string {
		if s, ok := m[k].(string); ok {
			return s
		}
		return ""
	}
	num := func(k string) uint64 {
		if f, ok := m[k].(float64); ok {
			return uint64(f)
		}
		return 0
	}
	byt := func(k string) ([]byte, error) {
		s := str(k)
		if s == "" {
			return nil, nil
		}
		return hexDecode(s)
	}
	addr := str("addr")
	var ab []byte
	if addr != "" {
		if addr[0] >= '0' && addr[0] <= '9' {
			b, err := hexDecode(strings.TrimPrefix(strings.TrimPrefix(addr, "0x"), "0X"))
			if err != nil {
				return OfflineDecl{}, errf("offline ticket address is not hex: %v", err)
			}
			ab = b
		} else {
			ab = []byte(addr)
		}
	}
	nonce, err := byt("nonce")
	if err != nil {
		return OfflineDecl{}, errf("nonce:%v", err)
	}
	bsig, err := byt("b_sig")
	if err != nil {
		return OfflineDecl{}, errf("b_sig:%v", err)
	}
	asig, err := byt("signature")
	if err != nil {
		return OfflineDecl{}, errf("signature:%v", err)
	}
	return OfflineDecl{Addr: ab, Amount: num("amount"), Nonce: nonce,
		BTS: num("b_ts"), Remark: str("remark"),
		FromID: str("from_id"), BID: str("b_id"), BSig: bsig, ASig: asig}, nil
}
