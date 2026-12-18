package chainlogic
import (
	"crypto/sha256"
	"encoding/hex"
	"math/big"
)
const (
	TagBalSalt    = "pocdemo/bal_salt/v1"
	TagNode       = "pocdemo/node/v1"
	TagAccount    = "pocdemo/account/v1"
	TagUserMaster = "pocdemo/user-master/v1"
	TagBLSMaster  = "pocdemo/bls-master/v1"
)
func Tagged(tag, saltHex string, parts ...string) ([]byte, error) {
	saltB, err := hexBytes(saltHex)
	if err != nil {
		return nil, errf("node_salt is not hex: %v", err)
	}
	if len(saltB) != 32 {
		return nil, errf("node_salt must be 32-byte hex (64 chars), got %d bytes", len(saltB))
	}
	out := make([]byte, 0, len(tag)+32+16*len(parts))
	out = append(out, []byte(tag)...)
	out = append(out, saltB...)
	for _, p := range parts {
		for i := 0; i < len(p); i++ {
			if p[i] == 0 {
				return nil, errf("domain dimension must not contain NUL")
			}
		}
		out = append(out, 0)
		out = append(out, []byte(p)...)
	}
	return out, nil
}
func sha256Sum(b []byte) [32]byte { return sha256.Sum256(b) }
func modFromDigest(seed []byte, order *big.Int) *big.Int {
	d := sha256Sum(seed)
	v := new(big.Int).SetBytes(d[:])
	v.Mod(v, order)
	if v.Sign() == 0 {
		v.SetInt64(1)
	}
	return v
}
func DeriveNodePriv(saltHex, nodeID string) (*big.Int, error) {
	seed, err := Tagged(TagNode, saltHex, nodeID)
	if err != nil {
		return nil, err
	}
	return modFromDigest(seed, N), nil
}
func DeriveUserMasterPriv(saltHex string) (*big.Int, error) {
	seed, err := Tagged(TagUserMaster, saltHex)
	if err != nil {
		return nil, err
	}
	return modFromDigest(seed, N), nil
}
func DeriveAccountPriv(saltHex, nodeID, account string) (*big.Int, error) {
	seed, err := Tagged(TagAccount, saltHex, nodeID, account)
	if err != nil {
		return nil, err
	}
	return modFromDigest(seed, N), nil
}
func DeriveBalSalt(saltHex string) (string, error) {
	seed, err := Tagged(TagBalSalt, saltHex)
	if err != nil {
		return "", err
	}
	d := sha256Sum(seed)
	return hex.EncodeToString(d[:]), nil
}
func DeriveBLSSeed(saltHex string) ([]byte, error) {
	return Tagged(TagBLSMaster, saltHex)
}
