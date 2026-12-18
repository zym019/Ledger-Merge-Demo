package main
import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)
func accountView(s *server, hist int) (map[string]any, error) {
	dir := s.dir
	type tf struct{ h, j uint64 }
	var files []tf
	txBlobs := map[[2]uint64][]byte{}
	st, serr := openStoreIfExists(dir)
	if serr != nil || st == nil {
		return nil, fmt.Errorf("data dir %s has no keydb/ (the Go build does not use data/*.json)", dir)
	}
	for h := uint64(0); ; h++ {
		blob, err := st.GetBlock(h)
		if err != nil || blob == nil {
			break
		}
		var wrap struct {
			Txs []json.RawMessage `json:"txs"`
		}
		if json.Unmarshal(blob, &wrap) != nil {
			break
		}
		for j := range wrap.Txs {
			files = append(files, tf{h, uint64(j)})
			txBlobs[[2]uint64{h, uint64(j)}] = wrap.Txs[j]
		}
	}
	utxos := map[string]map[string]any{}
	history := map[string][]any{}
	for _, f := range files {
		b, ok := txBlobs[[2]uint64{f.h, f.j}]
		if !ok {
			continue
		}
		var t TxFile
		if err := json.Unmarshal(b, &t); err != nil {
			continue
		}
		inBy, outBy := map[string]uint64{}, map[string]uint64{}
		crossIn, crossOut := false, false
		for _, in := range t.In {
			if in.Src != t.ChainID {
				crossIn = true
				continue
			}
			k := t.ChainID + "|" + in.Ref + "|" + strconv.FormatUint(in.Index, 10)
			if u, ok := utxos[k]; ok {
				a := fmt.Sprint(u["addr"])
				inBy[a] += toU64(u["amount"])
				delete(utxos, k)
			}
		}
		for i, o := range t.Out {
			if o.Dst != t.ChainID {
				crossOut = true
				continue
			}
			k := t.ChainID + "|" + t.TxID + "|" + strconv.Itoa(i)
			utxos[k] = map[string]any{"chain_id": t.ChainID, "txid": t.TxID,
				"index": i, "amount": o.Amount, "addr": o.Addr, "dst": o.Dst}
			outBy[o.Addr] += o.Amount
		}
		accts := map[string]bool{}
		for a := range inBy {
			accts[a] = true
		}
		for a := range outBy {
			accts[a] = true
		}
		for a := range accts {
			iAmt, oAmt := inBy[a], outBy[a]
			d := int64(oAmt) - int64(iAmt)
			var kind string
			switch {
			case iAmt == 0:
				if len(t.In) == 0 {
					kind = "mint"
				} else if crossIn {
					kind = "cross_in"
				} else {
					kind = "transfer_in"
				}
			case oAmt == 0:
				if len(t.Out) == 0 {
					kind = "burn"
				} else if crossOut {
					kind = "cross_out"
				} else {
					kind = "transfer_out"
				}
			case d == 0:
				if strings.HasPrefix(t.Remark, "consolidate:") {
					kind = "consolidate"
				} else {
					kind = "transfer"
				}
			case d > 0:
				kind = "transfer_in"
			default:
				kind = "transfer_out"
			}
			var cp any
			if strings.HasPrefix(kind, "transfer") && len(accts) == 2 {
				for other := range accts {
					if other != a {
						cp = other
					}
				}
			}
			amount := d
			if amount < 0 {
				amount = -amount
			}
			if amount == 0 {
				amount = int64(iAmt)
			}
			ev := map[string]any{"height": f.h, "txid": t.TxID, "kind": kind,
				"delta": d, "amount": amount, "in": iAmt, "out": oAmt,
				"counterparty": cp, "remark": t.Remark, "ts": t.TS}
			lst := append(history[a], ev)
			if len(lst) > 10 {
				lst = lst[len(lst)-10:]
			}
			history[a] = lst
		}
	}
	byAcct := map[string][]map[string]any{}
	snapshot := s.chain.UTXOSnapshot()
	for _, u := range snapshot {
		a := fmt.Sprint(u["addr"])
		byAcct[a] = append(byAcct[a], u)
	}
	names := make([]string, 0, len(byAcct)+len(history))
	seen := map[string]bool{}
	for a := range byAcct {
		names, seen[a] = append(names, a), true
	}
	for a := range history {
		if !seen[a] {
			names, seen[a] = append(names, a), true
		}
	}
	sort.Strings(names)
	rows := make([]map[string]any, 0, len(names))
	for _, a := range names {
		us := byAcct[a]
		if us == nil {
			us = []map[string]any{}
		}
		sort.Slice(us, func(i, k int) bool {
			return toU64(us[i]["slot"]) < toU64(us[k]["slot"])
		})
		var bal uint64
		for _, u := range us {
			bal += toU64(u["amount"])
		}
		var uid, first any
		if len(us) > 0 {
			uid = fmt.Sprint(us[0]["txid"]) + ":" + fmt.Sprint(us[0]["index"])
			first = us[0]
		}
		kind := "userid"
		if len(a) == 130 && strings.HasPrefix(a, "04") {
			kind = "pubkey"
		}
		hlist := make([]any, 0)
		if hl := history[a]; len(hl) > 0 {
			for i := len(hl) - 1; i >= 0 && len(hlist) < hist; i-- {
				hlist = append(hlist, hl[i])
			}
		}
		rows = append(rows, map[string]any{"account": a, "kind": kind,
			"balance": bal, "utxo_count": len(us), "local_utxo_count": len(us),
			"single": len(us) <= 1, "utxo_id": uid, "utxo": first, "utxos": us,
			"history": hlist})
	}
	sort.Slice(rows, func(i, k int) bool {
		bi, bk := toU64(rows[i]["balance"]), toU64(rows[k]["balance"])
		if bi != bk {
			return bi > bk
		}
		return fmt.Sprint(rows[i]["account"]) < fmt.Sprint(rows[k]["account"])
	})
	hs, _ := loadHeaders(dir)
	return map[string]any{"chain_id": s.cfg.ChainID, "height": len(hs),
		"utxo_count": len(snapshot), "count": len(rows),
		"single_utxo_all": true, "accounts": rows}, nil
}
