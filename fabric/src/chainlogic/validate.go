package chainlogic

import "fabric/headerhash"
import "fmt"
type UTXO struct {
	ChainID string
	TxID    [headerhash.Size]byte
	Index   uint64
	Amount  uint64
	Addr    []byte
	Dst     string
	Slot    uint64
}
func (u *UTXO) Key() string {
	return u.ChainID + "|" + hexHash(u.TxID) + "|" + u64s(u.Index)
}
type TxInFull struct {
	TxIn
	Permit []byte
}
type Tx struct {
	ChainID string
	TS      uint64
	TxID    [headerhash.Size]byte
	Remark  string
	Ins     []TxInFull
	Outs    []TxOut
	Auth    *AuthPayload
	AuthRaw []byte
	AuthYHeight *int64
	AllowSelfSplit bool
}
type View map[string]*UTXO
type Skipped []string
type CodedError struct {
	Code string
	Msg  string
}
func (e *CodedError) Error() string { return e.Msg }
func errCode(code, format string, a ...any) error {
	return &CodedError{Code: code, Msg: fmt.Sprintf(format, a...)}
}
func ValidateTx(tx *Tx, view View, masterDec string) (Skipped, error) {
	var skipped Skipped
	isBurn := tx.Auth != nil && (tx.Auth.Op == "burn" || tx.Auth.Op == "redeem")
	if len(tx.Outs) == 0 && !isBurn {
		return skipped, errCode("SHAPE_OUTPUTS", "tx has no outputs (only burn/redeem allows this)")
	}
	for i, o := range tx.Outs {
		if len(o.Addr) == 0 {
			return skipped, errCode("BAD_REQUEST", "output %d has an empty address", i)
		}
		if o.Dst == "" {
			return skipped, errCode("BAD_REQUEST", "output %d is missing dst", i)
		}
		if o.Amount == 0 {
			return skipped, errCode("BAD_AMOUNT", "output %d has zero amount", i)
		}
	}
	if tx.Auth != nil && tx.Auth.Op == "mint" {
		if len(tx.Ins) != 0 {
			return skipped, errCode("SHAPE_INPUTS", "issue tx must not carry inputs (got %d)", len(tx.Ins))
		}
		var sum uint64
		for _, o := range tx.Outs {
			sum += o.Amount
		}
		if tx.Auth.Amount != sum {
			return skipped, errCode("NOT_CONSERVED", "issue amount %d != total output %d (the authorized amount is the only source of value)",
				tx.Auth.Amount, sum)
		}
	} else if isBurn {
		if len(tx.Ins) == 0 {
			return skipped, errCode("SHAPE_INPUTS", "burn tx must have inputs")
		}
		if len(tx.Outs) != 0 {
			return skipped, errCode("SHAPE_OUTPUTS", "burn tx must not have outputs (got %d)", len(tx.Outs))
		}
	} else if len(tx.Ins) == 0 {
		return skipped, errCode("SHAPE_INPUTS", "non-issue tx must have inputs")
	}
	seen := make(map[string]bool, len(tx.Ins))
	for i := range tx.Ins {
		in := &tx.Ins[i]
		k := in.Src + "|" + hexHash(in.Ref) + "|" + u64s(in.Index)
		if in.Src != tx.ChainID {
			k = "x|" + hexHash(in.Ref) + "|" + u64s(in.Index)
		}
		if seen[k] {
			return skipped, errCode("DUP_INPUT", "duplicate input within the same tx (DUP_INPUT): %s:%d (src=%s)",
				hexHash(in.Ref)[:16], in.Index, in.Src)
		}
		seen[k] = true
	}
	var inLocalSum, inCrossSum uint64
	var localIns []*UTXO
	var crossIn int
	for i := range tx.Ins {
		in := &tx.Ins[i]
		key := in.Src + "|" + hexHash(in.Ref) + "|" + u64s(in.Index)
		if in.Src != tx.ChainID {
			crossIn++
			u, ok := view[key]
			if !ok {
				return skipped, errCode("CCI_MISSING",
					"the imported UTXO referenced by the cross-chain input does not exist (never imported, or already spent): %s/%s:%d",
					in.Src, hexHash(in.Ref)[:16], in.Index)
			}
			if u.Dst != tx.ChainID {
				return skipped, errCode("UTXO_NOT_FOUND", "imported UTXO owner %q != this chain", u.Dst)
			}
			inCrossSum += u.Amount
			continue
		}
		u, ok := view[key]
		if !ok {
			return skipped, errCode("UTXO_NOT_FOUND", "the UTXO referenced by the input does not exist (or is already spent): %s:%d",
				hexHash(in.Ref)[:16], in.Index)
		}
		if u.Dst != tx.ChainID {
			return skipped, errCode("UTXO_NOT_FOUND", "input UTXO owner %q != this chain", u.Dst)
		}
		inLocalSum += u.Amount
		localIns = append(localIns, u)
	}
	var hasCCO, hasCCI bool
	for _, o := range tx.Outs {
		if o.Dst != "" && o.Dst != tx.ChainID {
			hasCCO = true
		}
	}
	hasCCI = crossIn > 0
	if hasCCO && hasCCI {
		return skipped, errCode("SHAPE_1IN", "a cross-chain leg cannot contain both CCO and CCI (no pass-through): one tx has one direction only")
	}
	if hasCCO && len(tx.Ins) != 1 {
		return skipped, errCode("SHAPE_1IN", "a cross-chain output must have exactly 1 in-chain input (got %d)", len(tx.Ins))
	}
	if hasCCO && len(tx.Outs) != 1 {
		return skipped, errCode("SHAPE_1OUT", "a cross-chain output must have exactly 1 output (got %d): for a partial export split it yourself with 1in/2out", len(tx.Outs))
	}
	if hasCCI && len(tx.Ins) != 1 {
		return skipped, errCode("SHAPE_1IN", "a cross-chain input must have exactly 1 input (got %d)", len(tx.Ins))
	}
	if hasCCI && len(tx.Outs) != 1 {
		return skipped, errCode("SHAPE_1OUT", "a cross-chain input must land exactly 1 in-chain output (got %d)", len(tx.Outs))
	}
	if (hasCCO || hasCCI) && tx.Auth != nil {
		return skipped, errCode("BAD_AUTH_KIND", "a cross-chain leg and an issue/redeem authorization are mutually exclusive (one tx cannot be both cross-chain and carry auth)")
	}
	var outSum uint64
	for _, o := range tx.Outs {
		outSum += o.Amount
	}
	_isIssue := tx.Auth != nil && (tx.Auth.Op == "mint" || isBurn)
	if _isIssue {
		skipped = append(skipped, "issue/burn: conservation already checked against the authorized amount")
	} else if inLocalSum+inCrossSum != outSum {
		return skipped, errCode("NOT_CONSERVED", "amount not conserved: input %d (local %d + cross-chain %d) != output %d",
			inLocalSum+inCrossSum, inLocalSum, inCrossSum, outSum)
	}
	if len(tx.Ins) == 1 && len(tx.Outs) == 1 &&
		!(tx.Ins[0].Src != "" && tx.Ins[0].Src != tx.ChainID) &&
		(tx.Outs[0].Dst == "" || tx.Outs[0].Dst == tx.ChainID) {
		if u0 := view[ViewKey(tx.Ins[0].Src, tx.Ins[0].Ref, tx.Ins[0].Index)]; u0 != nil &&
			string(tx.Outs[0].Addr) == string(u0.Addr) && tx.Outs[0].Amount == u0.Amount {
			return skipped, errCode("IDENTITY_REFRESH",
				"\"UTXO identity refresh\" is forbidden (1in/1out, same account, same amount): it only gives the same coin a new txid, "+
					"has no business use case yet burns slots and breaks on-chain linkability; for several coins (e.g. a cross-chain import) "+
					"use bare-input aggregation to merge them")
		}
	}
	if !hasCCI && !hasCCO && len(tx.Ins) > 1 {
		for i := 1; i < len(tx.Ins); i++ {
			if len(tx.Ins[i].Permit) > 0 {
				return skipped, errCode("SHAPE_BARE_ONLY",
					"slot %d can only be the receiver bare input (permit:null): "+
						"a transfer is signed by the sender only; an input carrying a permit outside slot 0 "+
						"will never be verified", i)
			}
		}
	}
	if len(tx.Ins) > 0 && len(localIns) > 0 {
		in0 := &tx.Ins[0]
		isObj := len(in0.Permit) > 0 && in0.Permit[0] == '{'
		if isObj {
			if len(BLSMasterPub) != 96 {
				return skipped, errCode("BLS_UNAVAILABLE", "offline ticket needs the node public bls_pub (96B), which is not set")
			}
			d, err := OfflineDeclFromJSON(in0.Permit)
			if err != nil {
				return skipped, errCode("BAD_PERMIT", "offline ticket declaration parse failed: %v", err)
			}
			if err := VerifyTicket(BLSMasterPub, tx.ChainID, d); err != nil {
				return skipped, err
			}
		} else if len(in0.Permit) == 0 {
			for i := range tx.Ins {
				if len(tx.Ins[i].Permit) > 0 {
					return skipped, errf(
						"invalid input shape: in[0] is a bare input, but in[%d] carries a permit", i)
				}
			}
			skipped = append(skipped, "bare inputs (credit/aggregation) are not signature-checked")
		} else {
			sig, err := hexBytes(string(in0.Permit))
			if err != nil {
				return skipped, errCode("BAD_PERMIT", "permit is not hex: %v", err)
			}
			if len(sig) == 48 {
				if len(BLSMasterPub) != 96 {
					return skipped, errCode("BLS_UNAVAILABLE", "a whole-tx BLS signature needs the node public bls_pub (96B), which is not set")
				}
				owner := string(localIns[0].Addr)
				cur := ParseOfflineAddr(owner)
				if cur == nil {
					return skipped, errCode("BAD_AUTH_KIND", "a whole-tx BLS signature is only allowed for offline-pool renewal (address change): "+
						"input owner %q is not an offline address", owner)
				}
				if RenewTarget(tx, cur) == nil {
					return skipped, errCode("BAD_AUTH_KIND", "a whole-tx BLS signature is only allowed for offline-pool renewal (address change): "+
						"the output must be one in-chain output, same userId, same N, advanced by whole periods to a later period")
				}
				if !BLSVerify(BLSMasterPub, owner, SigMsg(tx.TxID, tx.Remark), sig) {
					return skipped, errCode("BAD_SIGNATURE", "renewal BLS signature verification failed (d(address) does not match txid||H(remark))")
				}
			} else {
				pub, err := ownerPub(localIns[0].Addr, masterDec)
				if err != nil {
					return skipped, err
				}
				if !VerifySig(SigMsg(tx.TxID, tx.Remark), sig, pub) {
					return skipped, errCode("BAD_SIGNATURE", "signature verification failed (address %q)", string(localIns[0].Addr))
				}
			}
		}
	}
	if !hasCCI {
		var bareIdx []int
		for i := range tx.Ins {
			if len(tx.Ins[i].Permit) == 0 && tx.Ins[i].Src == tx.ChainID {
				bareIdx = append(bareIdx, i)
			}
		}
		if len(bareIdx) > 0 {
			owner := ""
			var bareSum uint64
			for _, i := range bareIdx {
				in := &tx.Ins[i]
				u := view[tx.ChainID+"|"+hexHash(in.Ref)+"|"+u64s(in.Index)]
				if u == nil {
					return skipped, errCode("UTXO_NOT_FOUND", "the UTXO referenced by the bare input does not exist: %s:%d",
						hexHash(in.Ref)[:16], in.Index)
				}
				if a := string(u.Addr); owner == "" {
					owner = a
				} else if a != owner {
					return skipped, errCode("BARE_MIXED_OWNER",
						"without a declaration (aggregation) all bare inputs must belong to the same account: %q and %q", owner, a)
				}
				bareSum += u.Amount
			}
			if len(bareIdx) == len(tx.Ins) {
				selfSplit := tx.AllowSelfSplit && len(tx.Ins) == 1 && len(tx.Outs) == 2 &&
					tx.Outs[0].Addr != nil && tx.Outs[1].Addr != nil &&
					string(tx.Outs[0].Addr) == owner && string(tx.Outs[1].Addr) == owner &&
					tx.Outs[0].Dst == tx.ChainID && tx.Outs[1].Dst == tx.ChainID &&
					tx.Outs[0].Amount+tx.Outs[1].Amount == bareSum
				if !selfSplit && (len(tx.Outs) != 1 || string(tx.Outs[0].Addr) != owner ||
					tx.Outs[0].Amount != bareSum) {
					return skipped, errCode("DECL_OUTPUT_MISMATCH",
						"tx shape mismatch: bare inputs must return in full to the same account (expected out=[(%q, %d)], got %d outputs)",
						owner, bareSum, len(tx.Outs))
				}
			} else {
				ok := false
				for _, o := range tx.Outs {
					if string(o.Addr) == owner && o.Amount >= bareSum {
						ok = true
						break
					}
				}
				if !ok {
					return skipped, errCode("DECL_OUTPUT_MISMATCH",
						"tx shape mismatch: the bare-input owner %q must get back at least %d (a bare input cannot move value to someone else)",
						owner, bareSum)
				}
			}
		}
	}
	return skipped, nil
}
func ownerPub(addr []byte, masterDec string) ([]byte, error) {
	if len(addr) == 65 && addr[0] == 0x04 {
		return addr, nil
	}
	if masterDec == "" {
		return nil, errCode("NO_KEY", "deriving the public key of %q requires the chain master key", string(addr))
	}
	return PubFromPriv(DeriveUserPriv(masterDec, string(addr))), nil
}
