package main
import (
	"errors"
	"fmt"
	"fabric/chainlogic"
	"os"
	"path/filepath"
	"strings"
)
const formatMarker = "FORMAT"
func detectStorageFormat(dir string) string {
	if b, err := os.ReadFile(filepath.Join(dir, formatMarker)); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" {
			return s
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "keydb", "CURRENT")); err == nil {
		return "go-keydb"
	}
	if _, err := os.Stat(filepath.Join(dir, "CURRENT")); err == nil {
		return "go-leveldb"
	}
	if m, _ := filepath.Glob(filepath.Join(dir, "MANIFEST-*")); len(m) > 0 {
		return "go-leveldb"
	}
	if _, err := os.Stat(filepath.Join(dir, "header", "0.json")); err == nil {
		return "python-json"
	}
	for _, p := range []string{"header/0.json", "blocks/0.json", "state.json"} {
		if _, err := os.Stat(filepath.Join(dir, p)); err == nil {
			return "python-json"
		}
	}
	return ""
}
func initKeyDB(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	st, err := chainlogic.OpenStore(filepath.Join(dir, "keydb"))
	if err != nil {
		return err
	}
	_ = st.Close()
	return os.WriteFile(filepath.Join(dir, formatMarker), []byte("go-keydb\n"), 0o644)
}
func ensureStorageFormat(dir string) error {
	got := detectStorageFormat(dir)
	switch got {
	case "":
		return initKeyDB(dir)
	case "go-keydb", "go-leveldb":
		if _, err := os.Stat(filepath.Join(dir, "keydb", "CURRENT")); err != nil {
			return initKeyDB(dir)
		}
		return nil
	default:
		return errors.New(fmt.Sprintf(
			"data dir %s was written by **%s**, incompatible with this implementation (go-keydb key-value store)\n"+
				"      - keep the Go build: bash run.sh stop && rm -rf data/*   then start again\n"+
				"      - go back to the Python build: use run.sh start (Python rebuilds its own JSON data)\n"+
				"      * the two storage formats are **incompatible by design**; switching requires wiping the data", dir, got))
	}
}
