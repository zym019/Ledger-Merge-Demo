package chainlogic
import (
	"crypto/sha256"
	"fmt"
	"math/big"
	blst "github.com/supranational/blst/bindings/go"
)
const (
	blsSigDST = "XCHAIN_IDKEY_SIG_V2_"
	blsQDom   = "XCHAIN_IDKEY_Q_V2_"
	blsRHex      = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001"
)
var blsR = func() *big.Int {
	n, _ := new(big.Int).SetString(blsRHex, 16)
	return n
}()
func BLSQOf(identity string) *big.Int {
	h := sha256.Sum256([]byte(blsQDom + identity))
	q := new(big.Int).SetBytes(h[:])
	q.Mod(q, blsR)
	if q.Sign() == 0 {
		q.SetInt64(1)
	}
	return q
}
func BLSIdentityPriv(masterPriv *big.Int, identity string) []byte {
	d := new(big.Int).Mul(BLSQOf(identity), masterPriv)
	d.Mod(d, blsR)
	return d.FillBytes(make([]byte, 32))
}
func BLSSignWithIdentityPriv(dBytes, msg []byte) ([]byte, error) {
	if len(dBytes) != 32 {
		return nil, fmt.Errorf("d(id) must be a 32B scalar, got %d", len(dBytes))
	}
	d := new(big.Int).SetBytes(dBytes)
	d.Mod(d, blsR)
	if d.Sign() == 0 {
		return nil, fmt.Errorf("d(id) must not be zero")
	}
	return blsSignScalar(d, msg), nil
}
func BLSSign(masterPriv *big.Int, identity string, msg []byte) []byte {
	d := new(big.Int).Mul(BLSQOf(identity), masterPriv)
	d.Mod(d, blsR)
	return blsSignScalar(d, msg)
}
func blsSignScalar(d *big.Int, msg []byte) []byte {
	hm := blst.HashToG1(msg, []byte(blsSigDST))
	sc := new(blst.Scalar).FromBEndian(d.FillBytes(make([]byte, 32)))
	return hm.Mult(sc).ToAffine().Compress()
}
func BLSMasterFromSeed(seed []byte) *big.Int {
	h := sha256.Sum256(seed)
	d := new(big.Int).SetBytes(h[:])
	d.Mod(d, blsR)
	if d.Sign() == 0 {
		d.SetInt64(1)
	}
	return d
}
func BLSPubOfMaster(masterPriv *big.Int) []byte {
	sc := new(blst.Scalar).FromBEndian(masterPriv.FillBytes(make([]byte, 32)))
	return blst.P2Generator().Mult(sc).ToAffine().Compress()
}
func BLSVerify(pubMaster []byte, identity string, msg, sig []byte) bool {
	if len(pubMaster) != 96 || len(sig) != 48 {
		return false
	}
	sigP := new(blst.P1Affine).Uncompress(sig)
	pubP := new(blst.P2Affine).Uncompress(pubMaster)
	if sigP == nil || pubP == nil {
		return false
	}
	hm := blst.HashToG1(msg, []byte(blsSigDST))
	q := BLSQOf(identity)
	sc := new(blst.Scalar).FromBEndian(q.FillBytes(make([]byte, 32)))
	gen := blst.P2Generator().ToAffine()
	rhsP := hm.Mult(sc).ToAffine()
	lhs := blst.Fp12MillerLoop(gen, sigP)
	lhs.FinalExp()
	rhs := blst.Fp12MillerLoop(pubP, rhsP)
	rhs.FinalExp()
	return lhs.Equals(rhs)
}
func BLSVerifyHex(pubHex, identity, msgHex, sigHex string) (bool, error) {
	pub, err := hexDecode(pubHex)
	if err != nil {
		return false, fmt.Errorf("pub: %w", err)
	}
	msg, err := hexDecode(msgHex)
	if err != nil {
		return false, fmt.Errorf("msg: %w", err)
	}
	sig, err := hexDecode(sigHex)
	if err != nil {
		return false, fmt.Errorf("sig: %w", err)
	}
	return BLSVerify(pub, identity, msg, sig), nil
}
