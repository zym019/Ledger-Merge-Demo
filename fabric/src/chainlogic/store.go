package chainlogic
import (
	"encoding/binary"
	"fmt"
	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"
)
type Store struct {
	db *leveldb.DB
}
func OpenStore(dir string) (*Store, error) {
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		return nil, fmt.Errorf("open leveldb(%s): %w", dir, err)
	}
	return &Store{db: db}, nil
}
func (s *Store) Close() error { return s.db.Close() }
func heightKey(h uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, h)
	return append([]byte("h/"), b...)
}
func UTXOKey(txid []byte, idx uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, idx)
	return append(append([]byte("u/"), []byte(fmt.Sprintf("%x/", txid))...), b...)
}
func (s *Store) Meta(k string) ([]byte, error) {
	v, err := s.db.Get([]byte("meta/"+k), nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	return v, err
}
func (s *Store) SetMeta(k string, v []byte) error {
	return s.db.Put([]byte("meta/"+k), v, nil)
}
func (s *Store) PutBlockImmutable(h uint64, blob []byte) error {
	k := heightKey(h)
	if _, err := s.db.Get(k, nil); err == nil {
		return fmt.Errorf("block h%d already exists, refusing to overwrite (append-only)", h)
	} else if err != leveldb.ErrNotFound {
		return err
	}
	return s.db.Put(k, blob, nil)
}
func (s *Store) GetBlock(h uint64) ([]byte, error) {
	v, err := s.db.Get(heightKey(h), nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	return v, err
}
func (s *Store) PutUTXO(txid []byte, idx uint32, rec []byte) error {
	return s.db.Put(UTXOKey(txid, idx), rec, nil)
}
func (s *Store) DelUTXO(txid []byte, idx uint32) error {
	return s.db.Delete(UTXOKey(txid, idx), nil)
}
func (s *Store) ListUTXO(fn func(key, val []byte) error) error {
	it := s.db.NewIterator(util.BytesPrefix([]byte("u/")), nil)
	defer it.Release()
	for it.Next() {
		if err := fn(it.Key(), it.Value()); err != nil {
			return err
		}
	}
	return it.Error()
}
func (s *Store) PutExternal(hashHex string, blob []byte) error {
	k := []byte("x/" + hashHex)
	if _, err := s.db.Get(k, nil); err == nil {
		return nil
	}
	return s.db.Put(k, blob, nil)
}
func (s *Store) GetExternal(hashHex string) ([]byte, error) {
	v, err := s.db.Get([]byte("x/"+hashHex), nil)
	if err == leveldb.ErrNotFound {
		return nil, nil
	}
	return v, err
}
func (s *Store) ListExternal(prefix string, fn func(key, val []byte) error) error {
	it := s.db.NewIterator(util.BytesPrefix([]byte("x/"+prefix)), nil)
	defer it.Release()
	for it.Next() {
		k := it.Key()
		if err := fn(k[2:], it.Value()); err != nil {
			return err
		}
	}
	return it.Error()
}
func (s *Store) DelExternal(key string) error {
	return s.db.Delete([]byte("x/"+key), nil)
}
func (s *Store) ListMetaPrefix(prefix string) ([]string, error) {
	it := s.db.NewIterator(util.BytesPrefix([]byte("meta/"+prefix)), nil)
	defer it.Release()
	var out []string
	for it.Next() {
		k := it.Key()
		out = append(out, string(k[5:]))
	}
	return out, it.Error()
}
type BlockWrite struct {
	Height uint64
	Blob   []byte
	Put    map[string][]byte
	Del    [][]byte
}
func (s *Store) WriteBlockAtomic(w BlockWrite) error {
	k := heightKey(w.Height)
	if _, err := s.db.Get(k, nil); err == nil {
		return fmt.Errorf("block h%d already exists, refusing to overwrite (append-only)", w.Height)
	} else if err != leveldb.ErrNotFound {
		return err
	}
	b := new(leveldb.Batch)
	b.Put(k, w.Blob)
	hb := make([]byte, 8)
	binary.BigEndian.PutUint64(hb, w.Height)
	b.Put([]byte("meta/height"), hb)
	for kk, vv := range w.Put {
		b.Put([]byte(kk), vv)
	}
	for _, kk := range w.Del {
		b.Delete(kk)
	}
	return s.db.Write(b, nil)
}
