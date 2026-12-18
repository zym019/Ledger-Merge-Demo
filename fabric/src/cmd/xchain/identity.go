package main
import (
	"os"
	"path/filepath"
)
func BlsPub(cfg *NodeConfig) string { return cfg.BLSPub }
func hIdentityImpl(c *reqCtx) (any, error) {
	s := c.srv
	pub := BlsPub(s.cfg)
	backend := "blspy"
	if pub == "" {
		backend = "unavailable"
	}
	pinPath := filepath.Join(s.dir, "trust_anchor.json")
	_, pinErr := os.Stat(pinPath)
	pinned := pinErr == nil
	daysAhead := 365
	var fixedExpiry any
	if v, ok := s.cfg.Params["offline_key_days"].(float64); ok {
		daysAhead = int(v)
	}
	oa, _ := hOfflineAccounts(c)
	oam, _ := oa.(map[string]any)
	return map[string]any{
		"chain_id":    s.cfg.ChainID,
		"bls_pub":     ifStr(pub),
		"bls_backend": backend,
		"trust_anchor": map[string]any{
			"pinned": pinned, "path": pinPath, "chain_id": s.cfg.ChainID,
			"bls_pub_match": false, "config_pinned": false, "enforced": false,
			"how_to_pin": "python3 trust_pin.py --data <data_root> set <96B P_pub>" +
				" (take P_pub and the fingerprint from the key-issuance receipt, never from the node)"},
		"sig_modes": map[string]any{
			"online":  map[string]any{"alg": "secp256k1", "sig_len": 64},
			"offline": map[string]any{"alg": "bls12-381-ibe", "sig_len": 48, "pk_len": 96}},
		"offline_key_id": map[string]any{
			"format": "the offline address itself: userId~YYYYMMDD~N (e.g. bob~20270204~90); " +
				"key_id = address-YYYYMMDD",
			"example": "bob~20270204~90", "days_ahead": daysAhead,
			"fixed_expiry": fixedExpiry, "revoked": []any{}},
		"offline_nonce": map[string]any{
			"format": "bts(6B, milliseconds) || rand(10B, random)", "bytes": 16,
			"example":   "0193a1b2c3d4a1b2c3d4e5f60718293a",
			"unique_by": "B guarantees it (no duplicate rand for the same payee in the same millisecond)",
			"chain_key": "(addr, nonce): a number is single-use per payee and isolated across payees"},
		"offline_policy": map[string]any{
			"max_amount": 200, "min_balance": 500, "daily_limit": 10,
			"max_expiry_days": 90, "block_time_sec": s.cfg.BlockInterval,
			"expiry_limit_height": s.cycleBlocks() + s.chain.Height()},
		"offline_accounts": oam,
		"offline_sign_flow": map[string]any{
			"order": []string{
				"B issues the number: POST /quote -> {nonce,b_id,b_ts,b_sig}",
				"A verifies B: POST /quote/verify (verify key = P_pub pinned locally on A; without a pin it answers 409 and never accepts bls_pub from the request)",
				"A signs the payment: σ_A = sign(d(a_id), chain||H(B_payload))",
				"B/third party: POST /transfer {decls:[...]} (carrying both signatures)"},
			"b_payload":          "chain‖addr‖amount‖expiry‖nonce‖bts‖H(remark)",
			"a_payload":          "chain||H(b_payload) (A has no ts/remark of its own)",
			"decl_fields":        []string{"nonce", "from_id", "b_id", "b_ts", "b_sig", "signature"},
			"ref_optional":       "ref is optional for offline tickets (bound to the payer account, not to a UTXO); required for online (whole-tx signature)",
			"require_b_sig":      true,
			"both_sigs_required": true,
			"why": "σ_B pins addr/amount/expiry/nonce/bts => A cannot pick its own number, " +
				"cannot swap the payee to grab a number; the b_id subject must also equal addr (keys are issued per subject, so B never gets an id with A's prefix)"},
		"accounts": "userId or a 65B pubkey (isomorphic; from_id = subject + -YYYYMMDD)",
	}, nil
}
func ifStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}
func (s *server) cycleBlocks() int {
	p := s.cfg.Params
	if v, ok := p["offline_cycle_blocks"].(float64); ok && int(v) > 0 {
		return int(v)
	}
	days := 90
	if v, ok := p["offline_max_expiry_days"].(float64); ok {
		days = int(v)
	}
	if days <= 0 {
		return 0
	}
	bts := s.cfg.BlockInterval
	if v, ok := p["block_time_sec"].(float64); ok && v > 0 {
		bts = v
	}
	if bts <= 0 {
		bts = 3.0
	}
	n := int(float64(days) * 86400 / bts)
	if n < 1 {
		n = 1
	}
	return n
}
