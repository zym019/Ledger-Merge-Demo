package chainlogic
import (
	"fmt"
	"strconv"
	"strings"
	"time"
)
const (
	OfflineSep = "~"
	OfflineNDefault = 90
	OfflineNMax = 3650
)
type OfflineRule struct {
	Addr     string
	Main     string
	TimeYMD  string
	NDays    int
	ExpiryMs int64
	SweepMs  int64
}
func ParseOfflineAddr(addr string) *OfflineRule {
	s := strings.TrimSpace(addr)
	parts := strings.Split(s, OfflineSep)
	if len(parts) != 3 {
		return nil
	}
	main, ymd, ns := parts[0], parts[1], parts[2]
	if main == "" || (main[0] >= '0' && main[0] <= '9') {
		return nil
	}
	if len(ymd) != 8 || !allDigits(ymd) {
		return nil
	}
	if ns == "" || len(ns) > 4 || !allDigits(ns) {
		return nil
	}
	n, err := strconv.Atoi(ns)
	if err != nil || n < 1 || n > OfflineNMax {
		return nil
	}
	exp, err := expiryMsOfYMD(ymd)
	if err != nil {
		return nil
	}
	return &OfflineRule{Addr: s, Main: main, TimeYMD: ymd, NDays: n,
		ExpiryMs: exp, SweepMs: exp + int64(n)*86400000}
}
func OfflineAddrOf(main, ymd string, nDays int) (string, error) {
	m := strings.TrimSpace(main)
	if m == "" {
		return "", fmt.Errorf("offline main must not be empty")
	}
	if m[0] >= '0' && m[0] <= '9' {
		return "", fmt.Errorf("offline main must not start with a digit (digit prefixes are reserved for public-key hex): %q", m)
	}
	if strings.Contains(m, OfflineSep) {
		return "", fmt.Errorf("offline main must not contain %q: %q", OfflineSep, m)
	}
	if nDays < 1 || nDays > OfflineNMax {
		return "", fmt.Errorf("offline N must be within [1, %d] days: %d", OfflineNMax, nDays)
	}
	if ymd == "" {
		ymd = time.Now().UTC().AddDate(0, 0, nDays).Format("20060102")
	}
	if len(ymd) != 8 || !allDigits(ymd) {
		return "", fmt.Errorf("offline date must be 8-digit YYYYMMDD: %q", ymd)
	}
	if _, err := expiryMsOfYMD(ymd); err != nil {
		return "", fmt.Errorf("offline date invalid: %q (%v)", ymd, err)
	}
	addr := m + OfflineSep + ymd + OfflineSep + strconv.Itoa(nDays)
	if ParseOfflineAddr(addr) == nil {
		return "", fmt.Errorf("the constructed address cannot parse itself back: %q", addr)
	}
	return addr, nil
}
func NextOfflineAddr(cur *OfflineRule) (string, error) {
	if cur == nil {
		return "", fmt.Errorf("not an offline address")
	}
	nxt := time.UnixMilli(cur.ExpiryMs + int64(cur.NDays)*86400000 - 86400000).UTC()
	return OfflineAddrOf(cur.Main, nxt.Format("20060102"), cur.NDays)
}
func expiryMsOfYMD(ymd string) (int64, error) {
	t, err := time.ParseInLocation("20060102", ymd, time.UTC)
	if err != nil {
		return 0, err
	}
	return t.AddDate(0, 0, 1).UnixMilli(), nil
}
func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
func RenewTarget(tx *Tx, cur *OfflineRule) *OfflineRule {
	if cur == nil || tx == nil || len(tx.Outs) != 1 {
		return nil
	}
	o := tx.Outs[0]
	if o.Dst != "" && o.Dst != tx.ChainID {
		return nil
	}
	tgt := ParseOfflineAddr(string(o.Addr))
	if tgt == nil {
		return nil
	}
	if tgt.Main != cur.Main || tgt.NDays != cur.NDays {
		return nil
	}
	if tgt.ExpiryMs <= cur.ExpiryMs {
		return nil
	}
	nms := int64(cur.NDays) * 86400000
	if (tgt.ExpiryMs-cur.ExpiryMs)%nms != 0 {
		return nil
	}
	return tgt
}
