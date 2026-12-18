package teec
import (
	"os"
	"path/filepath"
	"testing"
)
func TestStorePerChainIsolation(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	if err := s.AppendDelta("t1", "x1", []byte("d-x1")); err != nil {
		t.Fatalf("append x1:%v", err)
	}
	if err := s.AppendDelta("t1", "x2", []byte("d-x2")); err != nil {
		t.Fatalf("append x2:%v", err)
	}
	for _, p := range []string{"state_t1_x1.wal", "state_t1_x2.wal"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err != nil {
			t.Fatalf("missing file %s: %v", p, err)
		}
	}
	if err := s.CommitSnapshot("t1", "x1", []byte("SN-x1"), true); err != nil {
		t.Fatalf("commit x1:%v", err)
	}
	snap1, d1, err := s.Load("t1", "x1")
	if err != nil {
		t.Fatalf("load x1:%v", err)
	}
	if string(snap1) != "SN-x1" || len(d1) != 0 {
		t.Errorf("after loading, x1 should be (snapshot SN-x1, 0 deltas), got (%q, %d)",
			string(snap1), len(d1))
	}
	snap2, d2, err := s.Load("t1", "x2")
	if err != nil {
		t.Fatalf("load x2:%v", err)
	}
	if snap2 != nil {
		t.Errorf("x2 must not have a snapshot, got %q", string(snap2))
	}
	if len(d2) != 1 || string(d2[0]) != "d-x2" {
		t.Errorf("the WAL of x2 was wiped: %q (this is exactly the bug of one file per member)", d2)
	}
}
func TestStoreMembersIsolated(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	_ = s.AppendDelta("t1", "x1", []byte("m1"))
	_ = s.AppendDelta("t2", "x1", []byte("m2"))
	_, d1, _ := s.Load("t1", "x1")
	_, d2, _ := s.Load("t2", "x1")
	if len(d1) != 1 || string(d1[0]) != "m1" {
		t.Errorf("t1 delta wrong: %q", d1)
	}
	if len(d2) != 1 || string(d2[0]) != "m2" {
		t.Errorf("t2 delta wrong: %q", d2)
	}
}
func TestStoreTruncatedTailTolerated(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	_ = s.AppendDelta("t1", "x1", []byte("good"))
	f, err := os.OpenFile(s.WalPath("t1", "x1"), os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatalf("open:%v", err)
	}
	_, _ = f.Write([]byte{0x00, 0x00, 0x00})
	_, _ = f.Write([]byte("half"))
	_ = f.Close()
	_, d, err := s.Load("t1", "x1")
	if err != nil {
		t.Fatalf("load:%v", err)
	}
	if len(d) != 1 || string(d[0]) != "good" {
		t.Errorf("a half record at the tail must be dropped and complete records kept, got %q", d)
	}
}
