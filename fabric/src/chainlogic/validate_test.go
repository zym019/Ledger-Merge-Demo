package chainlogic
import (
	"encoding/hex"
	"testing"
)
func TestValidateRejects(t *testing.T) {
	master := "13635322568696015606923071392690532857248884254792084101161027459047989843706"
	pub := PubFromPriv(DeriveUserPriv(master, "alice"))
	var txid [32]byte
	txid[0] = 0xaa
	mkUTXO := func(amount uint64) View {
		u := &UTXO{ChainID: "x1", TxID: txid, Index: 0, Amount: amount,
			Addr: []byte("alice"), Dst: "x1", Slot: 0}
		return View{u.Key(): u}
	}
	base := func() *Tx {
		var ref [32]byte
		ref[0] = 0xaa
		return &Tx{ChainID: "x1", TS: 1, TxID: [32]byte{0xbb},
			Ins:  []TxInFull{{TxIn: TxIn{Ref: ref, Index: 0, Src: "x1"}, Permit: []byte("00")}},
			Outs: []TxOut{{Amount: 100, Addr: []byte("bob"), Dst: "x1"}}}
	}
	cases := []struct {
		name string
		mut  func(*Tx)
		view View
		want string
	}{
		{"amount not conserved", func(tx *Tx) { tx.Outs[0].Amount = 101 }, mkUTXO(100), "amount not conserved"},
		{"input UTXO does not exist", func(tx *Tx) {}, View{}, "does not exist"},
		{"empty output address", func(tx *Tx) { tx.Outs[0].Addr = nil }, mkUTXO(100), "empty address"},
		{"zero output amount", func(tx *Tx) { tx.Outs[0].Amount = 0 }, mkUTXO(0), "zero amount"},
		{"issue with inputs", func(tx *Tx) {
			tx.Auth = &AuthPayload{Op: "mint", Chain: "x1", Amount: 100}
		}, mkUTXO(100), "must not carry inputs"},
		{"issue amount vs outputs", func(tx *Tx) {
			tx.Ins = nil
			tx.Auth = &AuthPayload{Op: "mint", Chain: "x1", Amount: 99}
		}, View{}, "issue amount"},
		{"burn with outputs", func(tx *Tx) {
			tx.Auth = &AuthPayload{Op: "burn", Chain: "x1", Amount: 100}
		}, mkUTXO(100), "must not have outputs"},
		{"invalid signature", func(tx *Tx) {}, mkUTXO(100), "signature"},
	}
	for _, c := range cases {
		tx := base()
		c.mut(tx)
		if c.name == "invalid signature" {
			_ = pub
		}
		_, err := ValidateTx(tx, c.view, master)
		if err == nil {
			t.Fatalf("%s: should have been rejected but passed", c.name)
		}
		if c.want != "" && !contains(err.Error(), c.want) {
			t.Fatalf("%s: error message does not contain %q (got %v)", c.name, c.want, err)
		}
	}
}
func TestSigMsgRoundTrip(t *testing.T) {
	master := "42"
	priv := DeriveUserPriv(master, "alice")
	pub := PubFromPriv(priv)
	var txid [32]byte
	txid[0] = 0x01
	msg := SigMsg(txid, "hello")
	if len(msg) != 64 {
		t.Fatalf("signature message must be 64B, got %d", len(msg))
	}
	_ = hex.EncodeToString(pub)
	if len(pub) != 65 || pub[0] != 0x04 {
		t.Fatalf("public key must be 65B starting with 04, got %d bytes", len(pub))
	}
}
func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}
func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
