package main
import (
	"fmt"
	"log"
	"strings"
	"fabric/teec"
)
func (s *server) memberCursorHash(member string) (string, error) {
	cli, err := s.chain.teeClientLazy()
	if err != nil {
		return "", err
	}
	r, err := cli.MemberVerified(member, s.chain.cfg.ChainID)
	if err != nil {
		return "", err
	}
	h, _ := r["x_hash"].(string)
	if h == "" {
		h, _ = r["verified_hash"].(string)
	}
	return strings.ToLower(strings.TrimPrefix(h, "0x")), nil
}
func (s *server) resyncTEEMember(member string) (int, error) {
	c := s.chain
	cli, err := c.teeClientLazy()
	if err != nil {
		return 0, err
	}
	cur, err := s.memberCursorHash(member)
	if err != nil {
		return 0, fmt.Errorf("failed to query the cursor of member %s: %w", member, err)
	}
	if cur == "" {
		return 0, fmt.Errorf("member %s is empty (needs EnsureLoaded/restart, cannot be backfilled block by block)", member)
	}
	c.mu.Lock()
	start, tip := -1, len(c.headers)-1
	for i := range c.headers {
		h := strings.ToLower(strings.TrimPrefix(c.headers[i].Hash, "0x"))
		if h != "" && h == cur {
			start = int(c.headers[i].Height) + 1
			break
		}
	}
	c.mu.Unlock()
	if start < 0 {
		return 0, fmt.Errorf("member %s cursor %s... is not in this chain's block headers (needs a full rebuild)", member, cur[:16])
	}
	if start > tip {
		return 0, nil
	}
	ycur, ok := cli.MemberYChain(member, c.cfg.ChainID)
	if !ok {
		return 0, fmt.Errorf("cannot find the y-prefix cursor for member %s (is the member unreachable?)", member)
	}
	n := 0
	for h := start; h <= tip; h++ {
		bd, err := c.blockData(uint64(h))
		if err != nil {
			return n, fmt.Errorf("failed to rebuild block_data for h%d: %w", h, err)
		}
		in, need, err := c.buildTEEInput(bd)
		if err != nil {
			return n, fmt.Errorf("h%d failed to assemble the TEE input: %w", h, err)
		}
		seg := []any{}
		if need > ycur {
			for from := ycur + 1; from <= need; from += 4096 {
				to := from + 4095
				if to > need {
					to = need
				}
				part, err := c.yHeadersSeg(from, to)
				if err != nil {
					return n, fmt.Errorf("h%d failed to fetch header range [%d,%d] from y: %w", h, from, to, err)
				}
				seg = append(seg, part...)
			}
			ycur = need
		}
		in.YChainNew = seg
		blockData, mark, err := teec.BuildBlockData(*in)
		if err != nil {
			return n, fmt.Errorf("h%d failed to assemble block_data: %w", h, err)
		}
		if err := cli.SignOne(member, c.cfg.ChainID, blockData, mark); err != nil {
			return n, fmt.Errorf("h%d backfill rejected: %w", h, err)
		}
		n++
	}
	return n, nil
}
func (s *server) tryResyncTEEMembers() {
	cfg, err := s.chain.loadTEEConfig()
	if err != nil {
		return
	}
	for _, m := range cfg.Members {
		n, err := s.resyncTEEMember(m)
		if err != nil {
			log.Printf("[teec] backfill for %s incomplete: %v", m, err)
			continue
		}
		if n > 0 {
			log.Printf("[teec] backfilled %s: %d blocks (signatures discarded)", m, n)
		}
	}
}
