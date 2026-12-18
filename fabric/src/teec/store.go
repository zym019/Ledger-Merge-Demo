package teec
import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)
type Store struct {
	Root string
}
func NewStore(root string) *Store {
	_ = os.MkdirAll(root, 0o755)
	return &Store{Root: root}
}
func (s *Store) SnapshotPath(member, chain string) string {
	return filepath.Join(s.Root, "state_"+member+"_"+chain+".sealed")
}
func (s *Store) WalPath(member, chain string) string {
	return filepath.Join(s.Root, "state_"+member+"_"+chain+".wal")
}
func (s *Store) AppendDelta(member, chain string, blob []byte) error {
	f, err := os.OpenFile(s.WalPath(member, chain), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	var head [4]byte
	binary.BigEndian.PutUint32(head[:], uint32(len(blob)))
	if _, err := f.Write(head[:]); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(blob); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
func (s *Store) CommitSnapshot(member, chain string, blob []byte, dropWAL bool) error {
	p := s.SnapshotPath(member, chain)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.Write(blob); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	if dropWAL {
		_ = os.Remove(s.WalPath(member, chain))
	}
	return nil
}
func (s *Store) Load(member, chain string) (snap []byte, deltas [][]byte, err error) {
	if b, e := os.ReadFile(s.SnapshotPath(member, chain)); e == nil {
		snap = b
	} else if !os.IsNotExist(e) {
		return nil, nil, e
	}
	f, e := os.Open(s.WalPath(member, chain))
	if os.IsNotExist(e) {
		return snap, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	defer f.Close()
	for {
		var head [4]byte
		if _, e := io.ReadFull(f, head[:]); e != nil {
			break
		}
		n := binary.BigEndian.Uint32(head[:])
		if n == 0 || n > 512*1024*1024 {
			break
		}
		body := make([]byte, n)
		if _, e := io.ReadFull(f, body); e != nil {
			break
		}
		deltas = append(deltas, body)
	}
	return snap, deltas, nil
}
func (s *Store) LegacyFiles(member string) []string {
	var out []string
	for _, suf := range []string{".sealed", ".wal"} {
		p := filepath.Join(s.Root, "state_"+member+suf)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}
func (s *Store) Stats(member, chain string) (int, int) {
	snap, deltas, err := s.Load(member, chain)
	if err != nil {
		return 0, 0
	}
	return len(snap), len(deltas)
}
func (s *Store) String() string { return fmt.Sprintf("StateStore(%s)", s.Root) }
