package chainlogic

import "fabric/headerhash"
import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)
func errf(format string, args ...any) error { return fmt.Errorf(format, args...) }
func lower(s string) string { return strings.ToLower(s) }
func hex32(b [32]byte) string { return hex.EncodeToString(b[:]) }
func hexHash(b [headerhash.Size]byte) string { return hex.EncodeToString(b[:]) }
func to32(b [headerhash.Size]byte) [32]byte { var o [32]byte; copy(o[:], b[:]); return o }
func from32(b [32]byte) [headerhash.Size]byte { var o [headerhash.Size]byte; copy(o[:], b[:]); return o }
func u64s(v uint64) string { return strconv.FormatUint(v, 10) }
func hexBytes(s string) ([]byte, error) { return hex.DecodeString(s) }
func hexDecode(s string) ([]byte, error) { return hex.DecodeString(s) }
func sha256sum(b []byte) [32]byte { return sha256.Sum256(b) }
