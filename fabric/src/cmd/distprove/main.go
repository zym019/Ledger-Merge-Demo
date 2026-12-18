package main
import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"fabric/chainlogic"
)
func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}
func main() {
	var payloadPath, hosts, workdir, remoteBin, transport string
	var sshOpts []string
	pieces, par, chunk := 0, 0, 64
	verify, keep := false, false
	args := os.Args[1:]
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--payload":
			i++
			payloadPath = args[i]
		case "--pieces":
			i++
			pieces, _ = strconv.Atoi(args[i])
		case "--par":
			i++
			par, _ = strconv.Atoi(args[i])
		case "--chunk":
			i++
			chunk, _ = strconv.Atoi(args[i])
		case "--hosts":
			i++
			hosts = args[i]
		case "--remote-bin":
			i++
			remoteBin = args[i]
		case "--transport":
			i++
			transport = args[i]
		case "--ssh-opt":
			i++
			sshOpts = append(sshOpts, args[i])
		case "--workdir":
			i++
			workdir = args[i]
		case "--keep":
			keep = true
		case "--verify":
			verify = true
		case "-h", "--help":
			fmt.Println("usage: distprove --payload p.json [--pieces N] [--chunk N] " +
				"[--par N] | [--hosts h1,h2,...] [--remote-bin path] [--ssh-opt option] [--workdir d] [--keep] [--verify]")
			return
		}
	}
	if payloadPath == "" {
		fmt.Fprintln(os.Stderr, "missing --payload")
		os.Exit(2)
	}
	raw, err := os.ReadFile(payloadPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read payload: ", err)
		os.Exit(1)
	}
	var p chainlogic.ZKPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		fmt.Fprintln(os.Stderr, "parse payload: ", err)
		os.Exit(1)
	}
	if len(p.States) != len(p.Steps) {
		fmt.Fprintf(os.Stderr, "payload is missing states (%d/%d): the client must compute the state chain first, "+
			"do not rely on the prover to evaluate it\n", len(p.States), len(p.Steps))
		os.Exit(1)
	}
	var hostList []string
	for _, h := range strings.Split(hosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hostList = append(hostList, h)
		}
	}
	if keep && workdir == "" {
		workdir = filepath.Join(os.TempDir(), fmt.Sprintf("distprove_%d", os.Getpid()))
	}
	pf, err := chainlogic.DistProve(&p, chainlogic.DistOptions{
		Pieces: pieces, Chunk: chunk, Par: par, Verify: verify,
		WorkDir: workdir, Hosts: hostList, RemoteBin: remoteBin, Keep: keep,
		SSHOpts: sshOpts, Transport: transport,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "distributed proving failed: ", err)
		os.Exit(1)
	}
	out := payloadPath + ".proof.json"
	b, _ := json.MarshalIndent(pf, "", " ")
	if err := os.WriteFile(out, b, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "write proof: ", err)
		os.Exit(1)
	}
	where := "local multi-process"
	if len(hostList) > 0 {
		where = fmt.Sprintf("%d machines", len(hostList))
	}
	fmt.Printf("ok  chunks=%d num_steps=%d(%s)→ %s\n", len(pf.Chunks), pf.NumSteps, where, out)
	if workdir != "" && keep {
		fmt.Printf("intermediate files: %s\n", workdir)
	}
}
