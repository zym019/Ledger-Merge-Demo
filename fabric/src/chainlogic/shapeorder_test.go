package chainlogic
import (
	"encoding/hex"
	"testing"
)
func TestShapeBareOnly(t *testing.T) {
	ua, refA := gateUTXO(1, "alice", 100)
	ub, refB := gateUTXO(2, "bob", 50)
	view := View{ua.Key(): ua, ub.Key(): ub}
	ra := mustTxid(t, refA)
	rb := mustTxid(t, refB)
	tx := &Tx{ChainID: "x1", Remark: "shape-order",
		Ins: []TxInFull{
			{TxIn: TxIn{Ref: ra, Index: 0, Src: "x1"}},
			{TxIn: TxIn{Ref: rb, Index: 0, Src: "x1"}, Permit: []byte("deadbeef")},
		},
		Outs: []TxOut{{Amount: 150, Addr: []byte("alice"), Dst: "x1"}}}
	_, err := ValidateTx(tx, view, gateMaster)
	if err == nil {
		t.Fatal("in[1] carrying a permit should be rejected (SHAPE_BARE_ONLY) but was let through -- " +
			"that permit would never be verified, yet the amount still counts toward conservation")
	}
	ce, ok := err.(*CodedError)
	if !ok {
		t.Fatalf("expected a CodedError (with a business code), got %T: %v", err, err)
	}
	if ce.Code != "SHAPE_BARE_ONLY" {
		t.Fatalf("business code should be SHAPE_BARE_ONLY, got %q (%s)", ce.Code, ce.Msg)
	}
}
func TestIdentityRefresh(t *testing.T) {
	ua, refA := gateUTXO(3, "alice", 100)
	view := View{ua.Key(): ua}
	ra := mustTxid(t, refA)
	tx := &Tx{ChainID: "x1", Remark: "refresh",
		Ins:  []TxInFull{{TxIn: TxIn{Ref: ra, Index: 0, Src: "x1"}}},
		Outs: []TxOut{{Amount: 100, Addr: []byte("alice"), Dst: "x1"}}}
	_, err := ValidateTx(tx, view, gateMaster)
	if err == nil {
		t.Fatal("1in/1out same account same amount should be rejected (IDENTITY_REFRESH)")
	}
	if ce, ok := err.(*CodedError); !ok || ce.Code != "IDENTITY_REFRESH" {
		t.Fatalf("business code should be IDENTITY_REFRESH, got %v", err)
	}
}
func mustTxid(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("txid invalid: %q", s)
	}
	var out [32]byte
	copy(out[:], b)
	return out
}
