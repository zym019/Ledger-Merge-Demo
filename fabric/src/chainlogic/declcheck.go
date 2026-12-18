package chainlogic
import (
	"fmt"
	"time"
)
type TicketSemantics struct {
	SenderAddr []byte
	ToAddr     []byte
	Amount     uint64
	Nonce      []byte
	BID        string
	FromID     string
}
func ValidateTicketOnly(chainID string, d OfflineDecl) error {
	if len(BLSMasterPub) != 96 {
		return errf("offline ticket needs the node public bls_pub (96B), which is not set")
	}
	if err := VerifyTicket(BLSMasterPub, chainID, d); err != nil {
		return err
	}
	subj, ymd, kerr := SplitKeyID(d.FromID)
	if kerr != nil || ymd == "" {
		return errf("from_id must look like `subject-YYYYMMDD` (got %q)", d.FromID)
	}
	_ = subj
	bsubj, bymd, berr := SplitKeyID(d.BID)
	if berr != nil || bymd == "" {
		return errf("b_id must look like `subject-YYYYMMDD` (got %q)", d.BID)
	}
	if !SubjectMatches(string(d.Addr), bsubj) {
		return errf("b_id subject %q != payee %q (issuing against someone else quote)",
			bsubj, string(d.Addr))
	}
	if _, dl, e := KeyIDDeadlineMs(d.BID); e != nil {
		return errf("b_id invalid: %v", e)
	} else if time.Now().UnixMilli() > dl {
		return errf("ticket expired: the key of b_id %q expires at %s (UTC)",
			d.BID, time.UnixMilli(dl).UTC().Format("2006-01-02"))
	}
	return nil
}
func ValidateDeclSemantics(tx *Tx, view View) (*TicketSemantics, error) {
	if len(tx.Ins) == 0 {
		return nil, nil
	}
	in0 := &tx.Ins[0]
	if len(in0.Permit) == 0 || in0.Permit[0] != '{' {
		return nil, nil
	}
	d, err := OfflineDeclFromJSON(in0.Permit)
	if err != nil {
		return nil, errf("offline ticket declaration parse failed: %v", err)
	}
	if len(tx.Ins) > 2 {
		return nil, errf("tx inputs exceed the fixed format: at most 2 (sender + receiver), got %d",
			len(tx.Ins))
	}
	for i := 1; i < len(tx.Ins); i++ {
		if len(tx.Ins[i].Permit) > 0 {
			return nil, errf("slot 1 can only be the receiver bare input (permit:null): "+
				"a transfer is authorized by the sender only (in[%d] carries a permit)", i)
		}
	}
	u0 := view[tx.ChainID+"|"+hexHash(in0.Ref)+"|"+u64s(in0.Index)]
	if u0 == nil {
		return nil, errf("the UTXO referenced by the declaration input does not exist or is already spent")
	}
	sender := u0.Addr
	subj, ymd, kerr := SplitKeyID(d.FromID)
	if kerr != nil || ymd == "" {
		return nil, errf("from_id must look like `subject-YYYYMMDD` (got %q)", d.FromID)
	}
	if !SubjectMatches(string(sender), subj) {
		return nil, errf("from_id subject %q != payer account %q (the ticket was not signed by this account)",
			subj, string(sender))
	}
	bsubj, bymd, berr := SplitKeyID(d.BID)
	if berr != nil || bymd == "" {
		return nil, errf("b_id must look like `subject-YYYYMMDD` (got %q)", d.BID)
	}
	if !SubjectMatches(string(d.Addr), bsubj) {
		return nil, errf("b_id subject %q != payee %q (issuing against someone else quote)",
			bsubj, string(d.Addr))
	}
	if _, dl, e := KeyIDDeadlineMs(d.BID); e != nil {
		return nil, errf("b_id invalid: %v", e)
	} else if time.Now().UnixMilli() > dl {
		return nil, errf("ticket expired: the key of b_id %q expires at %s (UTC)",
			d.BID, time.UnixMilli(dl).UTC().Format("2006-01-02"))
	}
	if d.BTS > 0 {
		if _, dl, e := KeyIDDeadlineMs(d.BID); e == nil && int64(d.BTS) > dl {
			return nil, errf("issue time is later than the key expiry (the ticket is invalid from the moment it is signed)")
		}
	}
	if len(tx.Outs) != 1 && len(tx.Outs) != 2 {
		return nil, errf("output count mismatch: either receiver (1) or receiver+change (2), got %d",
			len(tx.Outs))
	}
	outR := tx.Outs[0]
	if string(outR.Addr) != string(d.Addr) {
		return nil, errf("out[0] must equal the declared to: declared %q != output %q",
			string(d.Addr), string(outR.Addr))
	}
	var change uint64
	if len(tx.Outs) == 2 {
		if string(tx.Outs[1].Addr) != string(sender) {
			return nil, errf("out[1] (change) must return to the sender %q, got %q",
				string(sender), string(tx.Outs[1].Addr))
		}
		change = tx.Outs[1].Amount
		if change == 0 {
			return nil, errf("out[1] must not be created for zero change (a 0-value UTXO is meaningless)")
		}
	}
	if u0.Amount < change {
		return nil, errf("change %d exceeds input %d", change, u0.Amount)
	}
	sent := u0.Amount - change
	if sent == 0 {
		return nil, errf("send amount must be > 0 (change cannot absorb the whole input)")
	}
	if sent != d.Amount {
		return nil, errf("send amount does not match the declaration: %d != %d (change %d)", sent, d.Amount, change)
	}
	var bareSum uint64
	for i := 1; i < len(tx.Ins); i++ {
		u := view[tx.ChainID+"|"+hexHash(tx.Ins[i].Ref)+"|"+u64s(tx.Ins[i].Index)]
		if u == nil {
			return nil, errf("the UTXO referenced by the receiver bare input does not exist")
		}
		if string(u.Addr) != string(d.Addr) {
			return nil, errf("the offline payee must agree in three places: declared to=%q, "+
				"owner of in[1]=%q", string(d.Addr), string(u.Addr))
		}
		bareSum += u.Amount
	}
	if outR.Amount != sent+bareSum {
		return nil, errf("out[0] amount mismatch: %d != send amount %d + credited amount %d",
			outR.Amount, sent, bareSum)
	}
	return &TicketSemantics{SenderAddr: sender, ToAddr: d.Addr, Amount: d.Amount,
		Nonce: d.Nonce, BID: d.BID, FromID: d.FromID}, nil
}
func TicketReplayKey(chainID string, nonce []byte) string {
	return fmt.Sprintf("%s|%x", chainID, nonce)
}
