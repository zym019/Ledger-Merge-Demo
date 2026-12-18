package chainlogic

import "fabric/headerhash"
import (
	"crypto/sha256"
	"math/big"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/decred/dcrd/dcrec/secp256k1/v4/ecdsa"
)
var N = func() *big.Int {
	n, _ := new(big.Int).SetString(
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	return n
}()
func DeriveUserPriv(masterDec, userID string) *big.Int {
	h := sha256.Sum256([]byte(masterDec + ":uid:" + userID))
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, N)
	if d.Sign() == 0 {
		d = big.NewInt(1)
	}
	return d
}
func PubFromPriv(d *big.Int) []byte {
	var b [32]byte
	d.FillBytes(b[:])
	priv := secp256k1.PrivKeyFromBytes(b[:])
	return priv.PubKey().SerializeUncompressed()
}
func VerifySig(msg, sig, pub []byte) bool {
	if len(sig) != 64 || len(pub) != 65 || pub[0] != 0x04 {
		return false
	}
	pk, err := secp256k1.ParsePubKey(pub)
	if err != nil {
		return false
	}
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(N) >= 0 || s.Cmp(N) >= 0 {
		return false
	}
	var rs, ss secp256k1.ModNScalar
	if rs.SetByteSlice(r.Bytes()) || ss.SetByteSlice(s.Bytes()) {
		return false
	}
	sum := sha256.Sum256(msg)
	return ecdsa.NewSignature(&rs, &ss).Verify(sum[:], pk)
}
func SigMsg(txid [headerhash.Size]byte, remark string) []byte {
	h := sha256.Sum256([]byte(remark))
	msg := make([]byte, 0, 64)
	msg = append(msg, txid[:]...)
	return append(msg, h[:]...)
}
