package chainlogic
import (
	"fmt"
	"strings"
	"time"
)
const (
	KeyIDDateLen = 8
	KeyIDSep = "-"
)
func SplitKeyID(keyID string) (subject, ymd string, err error) {
	s := strings.TrimSpace(keyID)
	if len(s) <= KeyIDDateLen+1 {
		return s, "", nil
	}
	tail := s[len(s)-(KeyIDDateLen+1):]
	if tail[:1] != KeyIDSep {
		return s, "", nil
	}
	body := tail[1:]
	for _, c := range body {
		if c < '0' || c > '9' {
			return s, "", nil
		}
	}
	subject = s[:len(s)-(KeyIDDateLen+1)]
	if subject == "" {
		return s, "", fmt.Errorf("identity key is missing the subject (should look like subject-YYYYMMDD)")
	}
	return subject, body, nil
}
func KeyIDDeadlineMs(keyID string) (string, int64, error) {
	subject, ymd, err := SplitKeyID(keyID)
	if err != nil {
		return "", 0, err
	}
	if ymd == "" {
		return "", 0, fmt.Errorf("identity key must carry an expiry suffix (form bob-20271231): " +
			"without a date there is no way to bound the usable window after a key leak")
	}
	t, perr := time.ParseInLocation("20060102", ymd, time.UTC)
	if perr != nil {
		return "", 0, fmt.Errorf("identity key date invalid: %q", ymd)
	}
	return subject, t.AddDate(0, 0, 1).UnixMilli(), nil
}
func DefaultKeyExpiry(days int) string {
	return time.Now().UTC().AddDate(0, 0, days).Format("20060102")
}
func SubjectMatches(handle, subject string) bool {
	if len(handle) == 130 {
		return strings.EqualFold(subject, handle)
	}
	return subject == handle
}
