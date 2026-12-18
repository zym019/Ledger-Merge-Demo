package main
import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"fabric/chainlogic"
)
func main() {
	cfgPath := flag.String("config", "config.x1.json", "node config file (relative to cwd, or absolute)")
	listen := flag.String("listen", "", "listen address (defaults to bind:port from the config file)")
	webDir := flag.String("web", "", "static page directory (defaults to <config root>/chain)")
	hashWidth := flag.Bool("hashwidth", false, "print the hash width this binary was built for and exit")
	implVersion := flag.Bool("implversion", false, "print the circuit implementation digest baked into this binary and exit")
	flag.Parse()
	if *hashWidth {
		fmt.Println(chainlogic.HashWidthLabel)
		return
	}
	if *implVersion {
		fmt.Println(chainlogic.ZKImplDigest())
		return
	}
	cfg, err := LoadNodeConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if err := chainlogic.SetBLSMasterPub(cfg.BLSPub); err != nil {
		log.Fatalf("BLS master public key: %v", err)
	}
	if err := chainlogic.InitHashFromEnv(); err != nil {
		log.Fatalf("hash variant: %v", err)
	}
	if chainlogic.ZKImplDigest() == "" && os.Getenv("POC_ALLOW_UNSTAMPED") != "1" {
		log.Fatalf("this binary carries no circuit implementation digest (built without " +
			"-ldflags -X fabric/chainlogic.zkImplDigest=...): every proof would be rejected as " +
			"circuit_id mismatch. build with: bash fabric/build.sh [all|256|384|512]")
	}
	if err := ensureStorageFormat(cfg.DataDir); err != nil {
		fmt.Fprintln(os.Stderr, "[storage] "+err.Error())
		os.Exit(2)
	}
	if *webDir == "" {
		*webDir = filepath.Join(cfg.Root, "chain")
	}
	if *listen == "" {
		*listen = fmt.Sprintf("%s:%d", cfg.BindHost, cfg.Port)
	}
	srv, err := newServer(cfg, *webDir)
	if err != nil {
		log.Fatalf("ledger load: %v", err)
	}
	go func() {
		for i := 0; ; i++ {
			v, err := srv.register()
			if err == nil {
				vm, _ := v.(map[string]any)
				if okv, _ := vm["ok"].(bool); okv {
					log.Printf("[%s] registered with y (%s)", cfg.ChainID, cfg.SelfURL)
					return
				}
				if code, _ := vm["code"].(string); code == "CHAIN_URL_CONFLICT" {
					log.Printf("[%s] ✗ %v", cfg.ChainID, vm["error"])
					return
				}
				if i == 0 || i%12 == 0 {
					log.Printf("[%s] registration with y incomplete (will retry): %v", cfg.ChainID, v)
				}
			} else if i == 0 || i%12 == 0 {
				log.Printf("[%s] registration with y failed (will retry): %v", cfg.ChainID, err)
			}
			time.Sleep(5 * time.Second)
		}
	}()
	go func() {
		fails := 0
		for {
			time.Sleep(3 * time.Second)
			n, err := srv.SubmitTick()
			if n > 0 {
				log.Printf("[%s] submitted %d blocks to y (checkpoint advanced)", cfg.ChainID, n)
				fails = 0
			}
			if err != nil {
				fails++
				if fails%10 == 1 {
					log.Printf("[%s] submission to y incomplete (will retry): %v", cfg.ChainID, err)
				}
			}
		}
	}()
	go func() {
		for {
			time.Sleep(10 * time.Second)
			if n, f := srv.sweepPendingClaims(); n > 0 || f > 0 {
				log.Printf("[%s] CCI self-heal: replayed %d claims (%d failed)", cfg.ChainID, n, f)
			}
		}
	}()
	go func() {
		for {
			time.Sleep(5 * time.Second)
			sent, tried := srv.PushTick()
			if sent > 0 || tried > 0 {
				log.Printf("[%s] cross-chain push: %d succeeded / %d attempted", cfg.ChainID, sent, tried)
			}
		}
	}()
	if cfg.BlockInterval > 0 {
		iv := time.Duration(cfg.BlockInterval * float64(time.Second))
		go func() {
			for {
				time.Sleep(300 * time.Millisecond)
				if _, err := srv.chain.MinerTick(iv); err != nil {
					log.Printf("[%s] consolidation/block production failed (tick skipped): %v", cfg.ChainID, err)
				}
			}
		}()
		log.Printf("[%s] block policy: pack %gs after the first tx (auto consolidation enabled)",
			cfg.ChainID, cfg.BlockInterval)
	}
	rt := routeTable(srv)
	byKey := map[string]route{}
	for _, r := range rt {
		byKey[r.Method+" "+r.Path] = r
	}
	log.Printf("[%s] circuit_id=%s", cfg.ChainID, chainlogic.DefaultZKParams().CircuitID())
	log.Printf("[%s] xchain listening on %s (data %s, y %s, hash=%s, %d routes)",
		cfg.ChainID, *listen, cfg.DataDir, cfg.YURL, chainlogic.HashVariant(), len(rt))
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		rt0, ok := byKey[key]
		if !ok {
			jsonErr(w, 404, "no route: "+key, "NOT_FOUND")
			return
		}
		if rt0.Internal && !isLoopback(r.RemoteAddr) &&
			os.Getenv("DEMO_INTERNAL_GUARD") != "0" {
			jsonErr(w, 403, "this endpoint only accepts loopback clients: "+r.URL.Path, "LOOPBACK_ONLY")
			return
		}
		c := &reqCtx{w: w, r: r, srv: srv, remote: r.RemoteAddr,
			q: map[string]string{}}
		for k, v := range r.URL.Query() {
			if len(v) > 0 {
				c.q[k] = v[0]
			}
		}
		if r.Method == "POST" {
			var body map[string]any
			dec := json.NewDecoder(r.Body)
			if err := dec.Decode(&body); err != nil && err.Error() != "EOF" {
				jsonErr(w, 400, "request body is not valid JSON: "+err.Error(), "BAD_JSON")
				return
			}
			if body == nil {
				body = map[string]any{}
			}
			c.body = body
		}
		v, err := rt0.H(c)
		if err != nil {
			var ce *ChainError
			if e, ok := err.(*ChainError); ok {
				ce = e
			} else {
				ce = &ChainError{Status: 500, Code: "INTERNAL", Msg: err.Error()}
			}
			jsonErr(w, ce.Status, ce.Msg, ce.Code)
			return
		}
		if v == nil {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	if err := http.ListenAndServe(*listen, h); err != nil {
		log.Fatal(err)
	}
}
func blockSummaries(dir string) ([]map[string]any, error) {
	hs, err := loadHeaders(dir)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(hs))
	for _, h := range hs {
		txs, err := blockTxFiles(dir, h.Height)
		if err != nil {
			return nil, err
		}
		row := map[string]any{"height": h.Height, "hash": h.Hash, "prev": h.Prev,
			"remarks": []string{}, "txs": []string{}}
		for i := range txs {
			row["txs"] = append(row["txs"].([]string), txs[i].TxID)
			row["remarks"] = append(row["remarks"].([]string), txs[i].Remark)
		}
		out = append(out, row)
	}
	return out, nil
}
func txSummaries(dir string) ([]map[string]any, error) {
	hs, err := loadHeaders(dir)
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0)
	for k := len(hs) - 1; k >= 0; k-- {
		h := hs[k]
		txs, err := blockTxFiles(dir, h.Height)
		if err != nil {
			return nil, err
		}
		for j := range txs {
			t := &txs[j]
			outs := make([][]any, 0, len(t.Out))
			for _, o := range t.Out {
				outs = append(outs, []any{o.Amount, o.Addr})
			}
			out = append(out, map[string]any{"height": h.Height, "index": j,
				"txid": t.TxID, "remark": t.Remark, "outs": outs})
		}
	}
	return out, nil
}
func toU64Strict(v any) (uint64, bool) {
	switch n := v.(type) {
	case uint64:
		return n, true
	case int:
		if n < 0 {
			return 0, false
		}
		return uint64(n), true
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n != math.Trunc(n) {
			return 0, false
		}
		return uint64(n), true
	case json.Number:
		i, err := n.Int64()
		if err != nil || i < 0 {
			return 0, false
		}
		return uint64(i), true
	case string:
		u, err := strconv.ParseUint(strings.TrimSpace(n), 10, 64)
		if err != nil {
			return 0, false
		}
		return u, true
	}
	return 0, false
}
func toU64(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case int:
		if n < 0 {
			return 0
		}
		return uint64(n)
	case float64:
		if n <= 0 || n != n {
			return 0
		}
		return uint64(n)
	case json.Number:
		i, _ := n.Int64()
		if i < 0 {
			return 0
		}
		return uint64(i)
	}
	return 0
}
