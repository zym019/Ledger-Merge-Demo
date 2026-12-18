package main
import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
	"fabric/chainlogic"
)
const (
	declBTSBits = 48
)
func ticketNonce(randVal *big.Int, bts uint64) []byte {
	out := make([]byte, 16)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], bts&((1<<declBTSBits)-1))
	copy(out[0:6], b[2:8])
	r := new(big.Int).Set(randVal)
	if r.Sign() < 0 {
		r.SetInt64(0)
	}
	rb := r.FillBytes(make([]byte, 10))
	copy(out[6:16], rb)
	return out
}
func ticketNonceParts(nonce []byte) (uint64, *big.Int, error) {
	if len(nonce) != 16 {
		return 0, nil, fmt.Errorf("ticket number must be 16B, got %d", len(nonce))
	}
	var b [8]byte
	copy(b[2:], nonce[0:6])
	bts := binary.BigEndian.Uint64(b[:])
	return bts, new(big.Int).SetBytes(nonce[6:16]), nil
}
func offlineKeyID(s *server, subject string) string {
	days := 365
	if v, ok := s.cfg.Params["offline_key_days"].(float64); ok && v > 0 {
		days = int(v)
	}
	if v, ok := s.cfg.Params["offline_key_expiry"].(string); ok && len(v) == chainlogic.KeyIDDateLen {
		return subject + chainlogic.KeyIDSep + v
	}
	return subject + chainlogic.KeyIDSep + chainlogic.DefaultKeyExpiry(days)
}
func hQuoteImpl(c *reqCtx) (any, error) {
	s := c.srv
	m := c.body
	toRaw := strings.TrimSpace(fmt.Sprint(m["addr"]))
	if toRaw == "" || toRaw == "<nil>" {
		toRaw = strings.TrimSpace(fmt.Sprint(m["to"]))
	}
	if toRaw == "" || toRaw == "<nil>" {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "to / amount required"}
	}
	toB, err := addrFromJSON(toRaw)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "invalid to address: " + err.Error()}
	}
	amount := toU64(m["amount"])
	if amount == 0 {
		return nil, &ChainError{Status: 400, Code: "BAD_AMOUNT",
			Msg: fmt.Sprintf("quote amount must satisfy 0 < amount < 2^64: %v", m["amount"])}
	}
	if v, ok := s.cfg.Params["offline_max_amount"].(float64); ok && v > 0 && float64(amount) > v {
		return nil, &ChainError{Status: 403, Code: "DECL_AMOUNT_CAP",
			Msg: fmt.Sprintf("offline single-tx amount over limit: %d > %d (use an online ticket for large amounts)", amount, int(v))}
	}
	if s.cfg.BLSMaster == nil {
		return nil, &ChainError{Status: 503, Code: "BLS_UNAVAILABLE",
			Msg: "this node has no BLS master key, cannot issue quotes"}
	}
	bts := uint64(time.Now().UnixMilli())
	if v, ok := m["bts"].(float64); ok && v > 0 {
		bts = uint64(v)
	}
	randVal := parseBigish(m["rand"])
	if randVal == nil || randVal.Sign() <= 0 {
		randVal = parseBigish(m["r"])
	}
	if randVal == nil || randVal.Sign() <= 0 {
		var buf [10]byte
		if _, err := rand.Read(buf[:]); err != nil {
			buf = [10]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 1}
		}
		randVal = new(big.Int).SetBytes(buf[:])
		randVal.SetBit(randVal, 0, 1)
	}
	remark := ""
	if v, ok := m["remark"].(string); ok {
		remark = v
	}
	nonce := ticketNonce(randVal, bts)
	bid := offlineKeyID(s, toRaw)
	payload := chainlogic.QuotePayload(s.cfg.ChainID, toB, amount, nonce, bts, remark)
	sig := chainlogic.BLSSign(s.cfg.BLSMaster, bid, payload)
	digest := sha256.Sum256(payload)
	return map[string]any{
		"ok": true, "chain_id": s.cfg.ChainID, "to": toRaw, "amount": amount,
		"bts": bts, "rand": randVal.String(), "r": randVal.String(), "remark": remark,
		"nonce": hex.EncodeToString(nonce), "b_id": bid,
		"b_sig":            hex.EncodeToString(sig),
		"b_payload_digest": hex.EncodeToString(digest[:]),
		"signature_kind":   "bls12-381",
	}, nil
}
func parseBigish(v any) *big.Int {
	switch x := v.(type) {
	case nil:
		return nil
	case float64:
		if x <= 0 {
			return nil
		}
		return new(big.Int).SetUint64(uint64(x))
	case string:
		s := strings.TrimSpace(x)
		if s == "" || s == "<nil>" {
			return nil
		}
		n, ok := new(big.Int).SetString(s, 10)
		if !ok {
			return nil
		}
		return n
	case json.Number:
		n, ok := new(big.Int).SetString(x.String(), 10)
		if !ok {
			return nil
		}
		return n
	}
	return nil
}
func trustPin(dir string) ([]byte, map[string]any, error) {
	b, err := os.ReadFile(filepath.Join(dir, "trust_anchor.json"))
	if err != nil {
		return nil, nil, nil
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, nil, err
	}
	h, _ := raw["bls_pub"].(string)
	pub, err := hex.DecodeString(strings.TrimPrefix(h, "0x"))
	if err != nil || len(pub) != 96 {
		return nil, raw, fmt.Errorf("bls_pub in the pin file is not 96B hex")
	}
	return pub, raw, nil
}
func hQuoteVerifyImpl(c *reqCtx) (any, error) {
	s := c.srv
	m := c.body
	q, _ := m["quote"].(map[string]any)
	if q == nil {
		q = m
	}
	pin, pinRaw, err := trustPin(s.dir)
	if err != nil {
		return nil, &ChainError{Status: 500, Code: "TRUST_ANCHOR_BAD", Msg: err.Error()}
	}
	if pin == nil {
		return nil, &ChainError{Status: 409, Code: "TRUST_ANCHOR_MISSING",
			Msg: "the system BLS master public key P_pub is not pinned on this host, cannot verify σ_B: " +
				"pin it from the key-issuance receipt with trust_pin.py set <96B hex> (never take it from the node or a quote)"}
	}
	for _, pair := range [][2]string{
		{"pinned_bls_pub", fmt.Sprint(m["pinned_bls_pub"])},
		{"bls_pub", fmt.Sprint(m["bls_pub"])},
	} {
		v := pair[1]
		if v == "" || v == "<nil>" {
			continue
		}
		b, e := hex.DecodeString(strings.TrimPrefix(v, "0x"))
		if e != nil || len(b) != 96 {
			return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
				Msg: pair[0] + " must be 96B hex"}
		}
		if string(b) != string(pin) {
			return nil, &ChainError{Status: 403, Code: "TRUST_ANCHOR_MISMATCH",
				Msg: fmt.Sprintf("%s does not match the local trust root (%s != %s): "+
					"the verify key may only come from the local pin; any key arriving with a request or a quote is only cross-checked",
					pair[0], fingerprintOf(b), fingerprintOf(pin))}
		}
	}
	if q == nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "quote must be an object"}
	}
	toRaw := strings.TrimSpace(fmt.Sprint(q["addr"]))
	if toRaw == "" || toRaw == "<nil>" {
		toRaw = strings.TrimSpace(fmt.Sprint(q["to"]))
	}
	amtF, hasAmt := q["amount"].(float64)
	if toRaw == "" || toRaw == "<nil>" || !hasAmt {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST",
			Msg: "quote.addr / quote.amount required"}
	}
	amount := uint64(amtF)
	toB, err := addrFromJSON(toRaw)
	if err != nil {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "invalid quote.addr: " + err.Error()}
	}
	nonce, err := hex.DecodeString(strings.TrimSpace(fmt.Sprint(q["nonce"])))
	if err != nil || len(nonce) != 16 {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "quote.nonce must be 16B hex"}
	}
	bid := strings.TrimSpace(fmt.Sprint(q["b_id"]))
	bsig, err := hex.DecodeString(strings.TrimSpace(fmt.Sprint(q["b_sig"])))
	if err != nil || len(bsig) != 48 {
		return nil, &ChainError{Status: 400, Code: "BAD_REQUEST", Msg: "quote.b_sig must be 48B hex"}
	}
	bts := uint64(0)
	if v, ok := q["bts"].(float64); ok {
		bts = uint64(v)
	} else if v, ok := q["b_ts"].(float64); ok {
		bts = uint64(v)
	}
	remark := ""
	if v, ok := q["remark"].(string); ok {
		remark = v
	}
	if v := strings.TrimSpace(fmt.Sprint(q["chain_id"])); v != "" && v != "<nil>" && v != s.cfg.ChainID {
		return map[string]any{"ok": false, "verified": false,
			"checks":     map[string]any{"chain": false},
			"mismatches": []string{fmt.Sprintf("quote chain id %q != this chain %q", v, s.cfg.ChainID)}}, nil
	}
	checks := map[string]any{}
	var mism []string
	checks["chain"] = true
	payload := chainlogic.QuotePayload(s.cfg.ChainID, toB, amount, nonce, bts, remark)
	checks["sig"] = chainlogic.BLSVerify(pin, bid, payload, bsig)
	if checks["sig"] != true {
		mism = append(mism, "σ_B verification failed (the quote was modified, or signed by another key)")
	}
	subj, ymd, kerr := chainlogic.SplitKeyID(bid)
	ownerOK := kerr == nil && subj != "" && chainlogic.SubjectMatches(toRaw, subj)
	checks["owner"] = ownerOK
	if !ownerOK {
		mism = append(mism, fmt.Sprintf("b_id subject %q != payee %q", subj, toRaw))
	}
	if ymd == "" {
		checks["key"] = false
		mism = append(mism, "b_id has no expiry suffix (expected subject-YYYYMMDD)")
	} else if _, dl, e := chainlogic.KeyIDDeadlineMs(bid); e != nil {
		checks["key"] = false
		mism = append(mism, "invalid b_id: "+e.Error())
	} else {
		now := time.Now().UnixMilli()
		checks["key"] = now <= dl
		if now > dl {
			mism = append(mism, fmt.Sprintf("B's identity key has expired (expired at %d ms)", dl))
		}
		if bts > 0 && int64(bts) > dl {
			mism = append(mism, "issue time is later than the key expiry (the ticket is void from the moment it is signed)")
		}
	}
	pbts, prand, perr := ticketNonceParts(nonce)
	nonceOK := perr == nil && pbts > 0 && prand.Sign() > 0
	checks["nonce"] = nonceOK
	if !nonceOK {
		mism = append(mism, "invalid nonce structure (expected bts(6B)||rand(10B), both non-zero)")
	} else if bts > 0 && pbts != bts {
		mism = append(mism, fmt.Sprintf("issue time in nonce %d != quote bts %d", pbts, bts))
	}
	checks["amount"] = amount > 0
	if amount == 0 {
		mism = append(mism, "amount is 0")
	}
	if v, ok := s.cfg.Params["offline_max_amount"].(float64); ok && v > 0 && float64(amount) > v {
		checks["amount"] = false
		mism = append(mism, fmt.Sprintf("amount %d exceeds the offline single-tx limit %d", amount, int(v)))
	}
	if v, ok := m["expect_addr"].(string); ok && v != "" && v != toRaw {
		mism = append(mism, fmt.Sprintf("payee mismatch: %q != %q", toRaw, v))
	}
	if v, ok := m["expect_amount"].(float64); ok && uint64(v) != amount {
		mism = append(mism, fmt.Sprintf("amount mismatch: %d != %d", amount, uint64(v)))
	}
	verified := len(mism) == 0
	out := map[string]any{"ok": verified, "verified": verified,
		"checks": checks, "mismatches": mism,
		"pub_source": "local_pin",
		"trust_anchor": map[string]any{"pinned": true,
			"fingerprint": fingerprintOf(pin),
			"chain_id":    pinRaw["chain_id"]}}
	return out, nil
}
func fingerprintOf(pub []byte) string {
	h := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(h[:8])
}
