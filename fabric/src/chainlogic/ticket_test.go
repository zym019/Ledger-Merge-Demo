package chainlogic
import (
	"encoding/hex"
	"testing"
)
func TestTicketPayloadsMatchPython(t *testing.T) {
	const chain = "x1"
	nonce, _ := hex.DecodeString("01a1ea23233c77d598633e6d5b7bf8db")
	addr := []byte("bob")
	const amount = uint64(100)
	const bts = uint64(1794929533756)
	const remark = "ui-offline"
	wantQuote := "78636861696e2d71756f74652d76317c000278310003626f62000000000000006401a1ea23233c77d598633e6d5b7bf8db000001a1ea23233c0d8740d19ef5fe727d584e78e4164dbe33363f87abf23dc16e7395f4287898a6"
	wantDecl := "78636861696e2d6465636c6172652d76327c000278315a1a9c5dd623f0d9042150569cb888687f7dcb3bf9e7a9e980f5f69a810a6f23"
	q := QuotePayload(chain, addr, amount, nonce, bts, remark)
	if got := hex.EncodeToString(q); got != wantQuote {
		t.Fatalf("quote mismatch:\n got %s\nwant %s", got, wantQuote)
	}
	d := DeclPayloadV2(chain, sha256sum(q))
	if got := hex.EncodeToString(d); got != wantDecl {
		t.Fatalf("decl mismatch:\n got %s\nwant %s", got, wantDecl)
	}
}
func TestVerifyTicketPythonVectors(t *testing.T) {
	const pubHex = "a16fdb17af5b4b152134e4d95e09642f9aaafa83e7361a3f2daa3f0cff437b071b69ab4ab0c4e30f522f16c9ac5b138613202c706a246be38c9789e1b7c57e597bed6cb951228e4b6e7cbcfe2cbd510e5e2709cda9cc7dc59744e47f8de78fc6"
	pub, _ := hex.DecodeString(pubHex)
	nonce, _ := hex.DecodeString("01a1ea23233c77d598633e6d5b7bf8db")
	bsig, _ := hex.DecodeString("ad773119cda01d27f5d41288d3f6d65e5fe11a51305e4bf64426669ea38e421a8f7eb7b8b4cd5b31cd14a1c7b36db92b")
	asig, _ := hex.DecodeString("b97f1907dfd89cd79889b8c613cb414952526afa36da69f21de39bf486a6d297200d4b3395f9c9ae5186b0c3224afa87")
	d := OfflineDecl{Addr: []byte("bob"), Amount: 100, Nonce: nonce,
		BTS: 1794929533756, Remark: "ui-offline",
		FromID: "alice-20271117", BID: "bob-20271117", BSig: bsig, ASig: asig}
	if err := VerifyTicket(pub, "x1", d); err != nil {
		t.Fatalf("a ticket Python accepted was rejected by Go: %v", err)
	}
	bad := d
	bad.Amount = 99
	if err := VerifyTicket(pub, "x1", bad); err == nil {
		t.Fatal("tampered amount must be rejected")
	}
	bad = d
	bad.FromID = "bob-20271117"
	if err := VerifyTicket(pub, "x1", bad); err == nil {
		t.Fatal("swapped payer identity must be rejected")
	}
}
