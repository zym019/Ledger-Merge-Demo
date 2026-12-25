mod chip;
mod circuit;
mod gadget;
mod witness;
use std::collections::HashMap;
use std::time::Instant;
use binius_core::word::Word;
use binius_hash::sha256::Sha256HashSuite;
use binius_verifier::config::StdChallenger;
use binius_verifier::transcript::{ProverTranscript, VerifierTranscript};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use circuit::{Params, Z_LEN};
const VERSION_TAG: &str = "pocdemo/zk_binius/v2-zk";
fn max_chunk() -> usize {
    crate::gadget::max_chunk()
}
fn env_chunk_default() -> usize {
    match std::env::var("ZK_CHUNK").ok().map(|v| v.trim().to_string()) {
        Some(v) if v.eq_ignore_ascii_case("auto") => usize::MAX,
        Some(v) if !v.is_empty() && !v.eq_ignore_ascii_case("dynamic") => match v.parse::<usize>() {
            Ok(n) if n > 0 => n,
            _ => {
                eprintln!("[chip] WARN ZK_CHUNK={v} invalid (must be dynamic|auto|a positive integer), falling back to {}", max_chunk());
                max_chunk()
            }
        },
        _ => max_chunk(),
    }
}
fn hash_label() -> &'static str {
    crate::gadget::hash_tag()
}
fn warn_chunk_oversize(chunk: usize) {
    let cap = max_chunk();
    if chunk != usize::MAX && chunk > cap {
        eprintln!(
            "[chip] WARN piece length {} exceeds the suggested cap {} steps for this variant (hash={}):\n\
             [chip]   per-piece memory ~ 200B x ANDs/piece x steps, may OOM beyond that;\n\
             [chip]   with limited memory use --chunk dynamic (default {}) or --chunk auto (derived from ZK_MEM_MB).",
            chunk, cap, hash_label(), cap,
        );
    }
}
#[derive(Deserialize)]
struct ProveReq {
    circuit_id: String,
    z0: Vec<String>,
    #[serde(default)]
    zn: Vec<String>,
    steps: Vec<HashMap<String, String>>,
    #[serde(default)]
    params: Option<Value>,
    #[serde(default)]
    states: Vec<Vec<String>>,
    #[serde(default)]
    #[allow(dead_code)]
    chip: bool,
    #[serde(default)]
    #[allow(dead_code)]
    chunk: String,
    #[serde(default)]
    hash: String,
    #[serde(default)]
    #[allow(dead_code)]
    want_vk: bool,
}
#[derive(Deserialize)]
struct VerifyReq {
    circuit_id: String,
    proof_b64: String,
    z0: Vec<String>,
    #[serde(default)]
    zn: Vec<String>,
    num_steps: usize,
    #[serde(default)]
    circuit_digest: String,
    #[serde(default)]
    vk_digest: String,
    #[serde(default)]
    #[allow(dead_code)]
    chunks: Vec<ChunkProof>,
    #[serde(default)]
    #[allow(dead_code)]
    n_chips: usize,
    #[serde(default)]
    #[allow(dead_code)]
    vk_b64: String,
    #[serde(default)]
    #[allow(dead_code)]
    vk_path: String,
    #[serde(default)]
    #[allow(dead_code)]
    expect_circuit_digest: String,
    #[serde(default)]
    #[allow(dead_code)]
    allow_inline_vk: bool,
}
#[derive(Serialize, Default)]
struct Resp {
    ok: bool,
    msg: String,
    #[serde(default)]
    proof_b64: String,
    #[serde(default)]
    vk_b64: String,
    #[serde(default)]
    num_steps: usize,
    #[serde(default)]
    zn: Vec<String>,
    #[serde(default)]
    circuit_digest: String,
    #[serde(default)]
    vk_digest: String,
}
impl Resp {
    fn err(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            msg: msg.into(),
            ..Default::default()
        }
    }
}
#[derive(Serialize, Deserialize, Default)]
struct ProofFile {
    ok: bool,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    n_chips: usize,
    #[serde(default)]
    backend: String,
    #[serde(default)]
    circuit_id: String,
    #[serde(default)]
    circuit_digest: String,
    #[serde(default)]
    vk_digest: String,
    #[serde(default)]
    num_steps: usize,
    #[serde(default)]
    proof_b64: String,
    #[serde(default)]
    vk_b64: String,
    #[serde(default)]
    zn: Vec<String>,
    #[serde(default)]
    chunks: Vec<ChunkProof>,
    #[serde(default)]
    msg: String,
}
#[derive(Serialize, Deserialize, Default, Clone)]
struct ChunkProof {
    proof_b64: String,
    z0: Vec<String>,
    zn: Vec<String>,
    num_steps: usize,
    #[serde(default)]
    n_chips: usize,
    #[serde(default)]
    circuit_digest: String,
    #[serde(default)]
    vk_digest: String,
}
fn params_from(args: &[String]) -> Result<Params, String> {
    let depths = get_opt(args, "--depths")
        .or_else(|| std::env::var("ZK_DEPTHS").ok())
        .unwrap_or_else(|| "62,64,16,12,32".to_string());
    let ds: Vec<usize> = depths
        .split(',')
        .map(|s| s.trim().parse::<usize>())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("--depths parse failed: {e}"))?;
    if ds.len() != 5 {
        return Err("--depths needs 5 values: KDEPTH,DEPTH,TXDEPTH,YDEPTH,TREE_Y".into());
    }
    let chains = get_opt(args, "--chains")
        .or_else(|| std::env::var("ZK_CHAINS").ok())
        .unwrap_or_else(|| {
            (1..=254).map(|i| format!("x{i}")).collect::<Vec<_>>().join(",")
        });
    let ch: Vec<u64> = chains
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(circuit::fq_str)
        .collect();
    if ch.is_empty() {
        return Err("--chains must not be empty".into());
    }
    let mut k_tag = 1usize;
    while (1usize << k_tag) < ch.len() + 2 {
        k_tag += 1;
    }
    Ok(Params {
        kdepth: ds[0],
        depth: ds[1],
        txdepth: ds[2],
        ydepth: ds[3],
        tree_y: ds[4],
        chains: ch,
        k_tag,
    })
}
fn get_opt(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}
fn sha256_hex(parts: &[&[u8]]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}
fn circuit_digest(id: &str, p: &Params, n_steps: usize) -> String {
    sha256_hex(&[
        VERSION_TAG.as_bytes(),
        b"|cd|",
        id.as_bytes(),
        b"|",
        p.sig().as_bytes(),
        b"|",
        format!("{n_steps}").as_bytes(),
    ])
}
fn check_params(p: &Params, v: &Value) -> Result<(), String> {
    let Some(obj) = v.as_object() else {
        return Err("payload.params is not an object".into());
    };
    let pairs = [
        ("kdepth", p.kdepth),
        ("depth", p.depth),
        ("txdepth", p.txdepth),
        ("ydepth", p.ydepth),
        ("tree_y", p.tree_y),
    ];
    for (k, want) in pairs {
        if let Some(got) = obj.get(k).and_then(|x| x.as_u64()) {
            if got as usize != want {
                return Err(format!("parameter mismatch: payload.{k}={got}, local={want}"));
            }
        }
    }
    Ok(())
}
fn state_words(z: &[String], what: &str) -> Result<Vec<Word>, String> {
    if z.len() != Z_LEN {
        return Err(format!("{what} length {} != {Z_LEN}", z.len()));
    }
    let mut out = Vec::with_capacity(Z_LEN * 4);
    for (i, s) in z.iter().enumerate() {
        let v = gadget::hex_to_val(s).map_err(|e| format!("{what}[{i}] invalid: {e}"))?;
        for w in v.iter() {
            out.push(Word(*w));
        }
    }
    Ok(out)
}
fn b64_encode(input: &[u8]) -> String {
    const C: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len() * 4 / 3 + 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 { chunk[1] as usize } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as usize } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(C[(n >> 18) & 63] as char);
        out.push(C[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 {
            C[(n >> 6) & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 { C[n & 63] as char } else { '=' });
    }
    out
}
fn b64_decode(input: &str) -> Option<Vec<u8>> {
    fn rev(c: u8) -> i16 {
        match c {
            b'A'..=b'Z' => (c - b'A') as i16,
            b'a'..=b'z' => (c - b'a' + 26) as i16,
            b'0'..=b'9' => (c - b'0' + 52) as i16,
            b'+' => 62,
            b'/' => 63,
            _ => -1,
        }
    }
    let bytes: Vec<u8> = input.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4 + 3);
    let mut i = 0;
    while i + 1 < bytes.len() {
        let c0 = rev(bytes[i]);
        let c1 = rev(bytes[i + 1]);
        if c0 < 0 || c1 < 0 {
            return None;
        }
        out.push((((c0 as u32) << 2) | ((c1 as u32) >> 4)) as u8);
        if i + 2 < bytes.len() && bytes[i + 2] != b'=' {
            let c2 = rev(bytes[i + 2]);
            if c2 < 0 {
                return None;
            }
            out.push(((((c1 as u32) & 0x0f) << 4) | ((c2 as u32) >> 2)) as u8);
            if i + 3 < bytes.len() && bytes[i + 3] != b'=' {
                let c3 = rev(bytes[i + 3]);
                if c3 < 0 {
                    return None;
                }
                out.push(((((c2 as u32) & 0x03) << 6) | (c3 as u32)) as u8);
            }
        }
        i += 4;
    }
    Some(out)
}
fn read_json<T: for<'de> Deserialize<'de>>(path: &str) -> Result<T, String> {
    let s = if path == "-" {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf)
            .map_err(|e| format!("reading stdin failed: {e}"))?;
        buf
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("reading {path} failed: {e}"))?
    };
    serde_json::from_str(&s).map_err(|e| format!("{path} JSON parse failed: {e}"))
}
fn cmd_prove(args: &[String]) -> i32 {
    let payload = match get_opt(args, "--payload") {
        Some(p) => p,
        None => {
            eprintln!("prove is missing --payload <payload.json>");
            return 2;
        }
    };
    let out = get_opt(args, "--out").unwrap_or_else(|| "proof.json".to_string());
    let params = match params_from(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let req: ProveReq = match read_json(&payload) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if let Some(v) = &req.params {
        if let Err(e) = check_params(&params, v) {
            println!("{}", serde_json::to_string(&Resp::err(e)).unwrap());
            return 1;
        }
    }
    if !req.hash.is_empty() && req.hash != crate::gadget::hash_tag() {
        eprintln!(
            "[hash={}] the payload hash variant is {}, this binary is {}:\n  -> rebuild with the matching variant, or regenerate the payload with POC_HASH={}.",
            crate::gadget::hash_tag(),
            req.hash,
            crate::gadget::hash_tag(),
            crate::gadget::hash_tag()
        );
        return 1;
    }
    {
        let nchips = get_opt(args, "--chips").and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
        let chunk = match get_opt(args, "--chunk").as_deref() {
            Some("auto") => usize::MAX,
            Some("dynamic") | None => env_chunk_default(),
            Some(v) => v.parse::<usize>().unwrap_or(0),
        };
        warn_chunk_oversize(chunk);
        let mem_mb = get_opt(args, "--mem-mb")
            .and_then(|v| v.parse::<u64>().ok())
            .or_else(|| std::env::var("ZK_MEM_MB").ok().and_then(|v| v.parse().ok()))
            .unwrap_or(6144);
        return match prove_chip(&params, &req, nchips, chunk, mem_mb) {
            Ok(pf) => {
                if out == "-" {
                    const B: &str = "===BEGIN-ZK-PROOF===";
                    const E: &str = "===END-ZK-PROOF===";
                    match serde_json::to_string_pretty(&pf) {
                        Ok(j) => {
                            println!("{B}");
                            println!("{j}");
                            println!("{E}");
                        }
                        Err(e) => {
                            eprintln!("serializing the proof failed: {e}");
                            return 1;
                        }
                    }
                    eprintln!(
                        "[prove] ok num_steps={} chunks={} -> stdout (not written to disk)",
                        pf.num_steps,
                        pf.chunks.len()
                    );
                    return 0;
                }
                if let Ok(j) = serde_json::to_string_pretty(&pf) {
                    let _ = std::fs::write(&out, j);
                }
                println!(
                    "{}",
                    serde_json::to_string(&serde_json::json!({
                        "ok": true, "msg": pf.msg, "num_steps": pf.num_steps,
                        "circuit_digest": pf.circuit_digest, "vk_digest": pf.vk_digest,
                        "zn": pf.zn,
                    }))
                    .unwrap()
                );
                0
            }
            Err(e) => {
                println!("{}", serde_json::to_string(&Resp::err(e)).unwrap());
                1
            }
        };
    }
}
fn cmd_verify(args: &[String]) -> i32 {
    let proof_path = match get_opt(args, "--proof") {
        Some(p) => p,
        None => {
            eprintln!("verify is missing --proof <proof.json>");
            return 2;
        }
    };
    let payload_path = match get_opt(args, "--payload") {
        Some(p) => p,
        None => {
            eprintln!("verify is missing --payload <payload.json> (needs z0/zn/num_steps)");
            return 2;
        }
    };
    let params = match params_from(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let pf: ProofFile = match read_json(&proof_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    #[derive(Deserialize)]
    struct ZReq {
        #[serde(default)]
        circuit_id: String,
        z0: Vec<String>,
        #[serde(default)]
        zn: Vec<String>,
        #[serde(default)]
        num_steps: usize,
    }
    let zr: ZReq = match read_json(&payload_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let zr_zn = zr.zn.clone();
    let pf_n_chips = pf.n_chips;
    let pf_chunks = pf.chunks.clone();
    let req = VerifyReq {
        circuit_id: if pf.circuit_id.is_empty() {
            zr.circuit_id
        } else {
            pf.circuit_id
        },
        proof_b64: pf.proof_b64,
        z0: zr.z0,
        zn: if pf.zn.is_empty() { zr.zn } else { pf.zn },
        num_steps: if pf.num_steps == 0 {
            zr.num_steps
        } else {
            pf.num_steps
        },
        circuit_digest: pf.circuit_digest,
        vk_digest: pf.vk_digest,
        vk_b64: String::new(),
        vk_path: String::new(),
        expect_circuit_digest: String::new(),
        allow_inline_vk: false,
        n_chips: pf_n_chips,
        chunks: pf_chunks.clone(),
    };
    if !zr_zn.is_empty() && !req.zn.is_empty() && zr_zn != req.zn {
        println!(
            "{}",
            serde_json::to_string(&Resp::err("payload zn does not match the zn declared by the proof (rejecting)")).unwrap()
        );
        return 1;
    }
    {
        let nchips = if pf_n_chips == 0 { 1 } else { pf_n_chips };
        return match verify_chip(&params, &req, nchips, &pf_chunks) {
            Ok(r) => {
                println!("{}", serde_json::to_string(&r).unwrap());
                0
            }
            Err(e) => {
                println!("{}", serde_json::to_string(&Resp::err(e)).unwrap());
                1
            }
        };
    }
}
fn cmd_hash(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "--digest") {
        return match shape_json() {
            Ok(v) => {
                println!("{}", serde_json::to_string(&v).unwrap());
                0
            }
            Err(e) => {
                println!("{}", serde_json::to_string(&Resp::err(e)).unwrap());
                1
            }
        };
    }
    let csv = match get_opt(args, "--inputs") {
        Some(p) => p,
        None => {
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "ok": true,
                    "hash_variant": crate::gadget::hash_tag(),
                    "width_bits": crate::gadget::WIDTH_BITS,
                    "hash_bytes": crate::gadget::HASH_BYTES,
                    "supported": crate::gadget::SUPPORTED,
                }))
                .unwrap()
            );
            return 0;
        }
    };
    let mut parts = Vec::new();
    for item in csv.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        match gadget::hex_to_val(item) {
            Ok(v) => parts.push(v),
            Err(e) => {
                println!("{}", serde_json::to_string(&Resp::err(e)).unwrap());
                return 1;
            }
        }
    }
    let h = gadget::native_hash(&parts);
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "ok": true, "hash": gadget::val_to_hex(&h), "empty_tx_root_12": gadget::val_to_hex(&gadget::native_empty_root(12))
        }))
        .unwrap()
    );
    0
}
fn shape_json() -> Result<Value, String> {
    let p = params_from(&[])?;
    let names = circuit::STATE_NAMES.join(",");
    let sig = p.sig();
    let digest = sha256_hex(&[
        VERSION_TAG.as_bytes(),
        b"|shape|",
        Z_LEN.to_string().as_bytes(),
        b"|",
        names.as_bytes(),
        b"|",
        sig.as_bytes(),
        b"|",
        crate::gadget::hash_tag().as_bytes(),
    ]);
    Ok(serde_json::json!({
        "ok": true,
        "version_tag": VERSION_TAG,
        "z_len": Z_LEN,
        "z_names": circuit::STATE_NAMES,
        "params": sig,
        "hash_variant": crate::gadget::hash_tag(),
        "shape_digest": digest,
    }))
}
fn cmd_bench(args: &[String]) -> i32 {
    let txs = get_opt(args, "--txs")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16);
    let n_hash = txs * 450;
    let t0 = Instant::now();
    let b = binius_frontend::CircuitBuilder::new();
    let mut slots: Vec<(Vec<binius_frontend::Wire>, Vec<binius_frontend::Wire>)> = Vec::new();
    for _ in 0..n_hash {
        let msg: Vec<binius_frontend::Wire> =
            (0..16).map(|_| b.add_witness()).collect();
        let d = binius_circuits::sha256::sha256_fixed(&b, &msg, 64);
        let out: Vec<binius_frontend::Wire> = (0..8).map(|_| b.add_inout()).collect();
        for j in 0..8 {
            b.assert_eq(format!("d{j}"), d[j], out[j]);
        }
        slots.push((msg, out));
    }
    let circuit = b.build();
    let build = t0.elapsed();
    let cs = circuit.constraint_system().clone();
    println!(
        "build: {:?}  n_and={}  (~{} txs)",
        build,
        cs.and_constraints.len(),
        txs
    );
    let t1 = Instant::now();
    let mut filler = circuit.new_witness_filler();
    for (i, (msg, out)) in slots.iter().enumerate() {
        for (j, w) in msg.iter().enumerate() {
            filler[*w] = Word(((i * 16 + j) as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        for w in out.iter() {
            filler[*w] = Word(((i as u64) << 32) | 0x5A5A);
        }
    }
    if let Err(e) = circuit.populate_wire_witness(&mut filler) {
        println!("witness: {:?} (digests are placeholders, populate is expected to fail: {e:.80})", t1.elapsed());
    }
    println!(
        "note: for provable throughput use e2e_binius.py; this command measures \"build memory + size\","
    );
    println!("      and confirms that binius64 works on machines without Python.");
    let rss = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l.to_string())
        })
        .unwrap_or_default();
    println!("peakRSS: {}", rss.trim());
    0
}
fn vk_digest_chip(id: &str, p: &Params, n: usize, main_and: usize, chip_and: usize) -> String {
    sha256_hex(&[
        VERSION_TAG.as_bytes(),
        b"|vk|chip|",
        id.as_bytes(),
        b"|",
        p.sig().as_bytes(),
        b"|",
        format!("{n}").as_bytes(),
        b"|",
        format!("main={main_and},chip={chip_and}").as_bytes(),
    ])
}
fn cmd_stats_mono(args: &[String]) -> i32 {
    let params = match params_from(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let n = get_opt(args, "--steps")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let t = Instant::now();
    let b = binius_frontend::CircuitBuilder::new();
    let mut ctx = circuit::Ctx::new(&b, params.clone());
    let empty = crate::gadget::native_empty_root(params.txdepth);
    let mut z: [crate::gadget::Val; Z_LEN] =
        std::array::from_fn(|_| std::array::from_fn(|_| b.add_inout()));
    for i in 0..n {
        ctx.step_idx = i;
        z = circuit::step(&mut ctx, z, empty);
    }
    let circuit = b.build();
    let build_ms = t.elapsed().as_millis();
    let cs = circuit.constraint_system();
    let n_and = cs.and_constraints.len();
    let n_zero = cs.zero_constraints.len();
    let n_imul = cs.imul_constraints.len();
    let n_hidden = cs.n_hidden_words(binius_core::constraint_system::InoutSegment::Public);
    let log_pub = cs.log_public_words(binius_core::constraint_system::InoutSegment::Public);
    let log_wit = cs.log_witness_words(binius_core::constraint_system::InoutSegment::Public);
    let log_cp = cs
        .log_zero_constraints()
        .into_iter()
        .chain(cs.log_and_constraints())
        .chain(cs.log_imul_constraints())
        .chain(cs.log_bmul_constraints())
        .max()
        .unwrap_or(0);
    let wiring_bits = 22 + log_pub.max(log_wit) + log_cp;
    let rss = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).map(|l| l.to_string()))
        .unwrap_or_default();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": wiring_bits <= 63, "mode": "mono", "params": params.sig(), "n_steps": n,
            "n_and": n_and, "n_zero": n_zero, "n_imul": n_imul,
            "n_hidden_words": n_hidden,
            "log_witness": log_wit, "log_constraint_point": log_cp,
            "wiring_bits": wiring_bits, "wiring_bits_limit": 63,
            "hash": crate::gadget::hash_tag(),
            "build_ms": build_ms, "peak": rss.trim(),
        }))
        .unwrap()
    );
    0
}
fn cmd_stats_chip(args: &[String]) -> i32 {
    let params = match params_from(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let n = get_opt(args, "--steps")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1);
    let t = Instant::now();
    let nchips = get_opt(args, "--chips").and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
    let bc = crate::chip::build_block_chip_n(params.clone(), n, nchips);
    let build_ms = t.elapsed().as_millis();
    let cs = bc.circuit.to_constraint_system();
    let main_and = cs.main.cs.and_constraints.len();
    let chip_and: usize = cs.chips.iter().map(|(c, _)| c.cs.and_constraints.len()).sum();
    let wiring_bits = |c: &binius_core::constraint_system::ConstraintSystem| -> usize {
        let log_term_bits = 22usize;
        let log_public = c.log_public_words(binius_core::constraint_system::InoutSegment::Hidden);
        let log_witness = c.log_witness_words(binius_core::constraint_system::InoutSegment::Hidden);
        let log_segment_words = log_public.max(log_witness);
        let log_constraint_point = c
            .log_zero_constraints()
            .into_iter()
            .chain(c.log_and_constraints())
            .chain(c.log_imul_constraints())
            .chain(c.log_bmul_constraints())
            .max()
            .unwrap_or(0);
        log_term_bits + log_segment_words + log_constraint_point
    };
    let chip_wiring_bits = cs
        .chips
        .iter()
        .map(|(c, _)| wiring_bits(&c.cs))
        .max()
        .unwrap_or(0);
    let chip_wit_words = cs
        .chips
        .iter()
        .map(|(c, _)| c.cs.n_hidden_words(binius_core::constraint_system::InoutSegment::Hidden))
        .max()
        .unwrap_or(0);
    let chip_log_wit = cs
        .chips
        .iter()
        .map(|(c, _)| c.cs.log_witness_words(binius_core::constraint_system::InoutSegment::Hidden))
        .max()
        .unwrap_or(0);
    let rss_kb = || -> u64 {
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("VmRSS:"))
                    .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok()))
            })
            .unwrap_or(0)
    };
    let mut probe = serde_json::json!({ "enabled": false });
    if std::env::var("ZK_PROBE_SETUP").is_ok() {
        let r0 = rss_kb();
        let v = binius_m4_verifier::VerifierM4::<Sha256HashSuite>::setup(&cs, log_inv_rate())
            .expect("probe verifier setup");
        let r1 = rss_kb();
        let pv = binius_m4_prover::ProverM4::<binius_prover::OptimalPackedB128, Sha256HashSuite>::setup(&v);
        let r2 = rss_kb();
        std::hint::black_box(&pv);
        probe = serde_json::json!({
            "enabled": true,
            "rss_before_mb": r0 / 1024,
            "verifier_mb": r1.saturating_sub(r0) / 1024,
            "prover_mb": r2.saturating_sub(r1) / 1024,
            "total_extra_mb": r2.saturating_sub(r0) / 1024,
        });
    }
    let rss = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmHWM:")).map(|l| l.to_string()))
        .unwrap_or_default();
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "ok": true, "mode": "chip", "params": params.sig(), "n_steps": n,
            "n_and_main": main_and, "n_and_chip": chip_and,
            "n_chip_inout": bc.n_chip_inout, "n_names": bc.names.len(),
            "n_chip_witness_words": chip_wit_words,
            "n_chip_private_words": chip_wit_words.saturating_sub(bc.n_chip_inout),
            "log_chip_witness": chip_log_wit,
            "setup_probe": probe,
            "chip_wiring_bits": chip_wiring_bits, "wiring_bits_limit": 63,
            "hash": crate::gadget::hash_tag(),
            "build_ms": build_ms, "peak": rss.trim(),
        }))
        .unwrap()
    );
    0
}
struct SegCtx {
    n_steps: usize,
    n_chips: usize,
    bc: crate::chip::ChipBlock,
    cs: binius_core::constraint_system::m4::ConstraintSystemM4,
    prover: binius_m4_prover::zk_config::ZKProverM4<
        binius_prover::OptimalPackedB128,
        Sha256HashSuite,
    >,
}
impl SegCtx {
    fn build(p: &Params, n_steps: usize, n_chips: usize) -> Result<Self, String> {
        let t = Instant::now();
        let bc = crate::chip::build_block_chip_n(p.clone(), n_steps, n_chips);
        let cs_for_setup = bc.circuit.to_constraint_system();
        let verifier = binius_m4_verifier::zk_config::ZKVerifierM4::<Sha256HashSuite>::setup(
            cs_for_setup,
            log_inv_rate(),
        )
        .map_err(|e| format!("M4 ZK verifier setup failed: {e}"))?;
        let prover = binius_m4_prover::zk_config::ZKProverM4::<
            binius_prover::OptimalPackedB128,
            Sha256HashSuite,
        >::setup(&verifier);
        drop(verifier);
        let cs = bc.circuit.to_constraint_system();
        if std::env::var("ZK_PHASE").is_ok() {
            eprintln!(
                "[cache] rebuilt segment context n={n_steps} chips={n_chips} ({:.3}s)",
                t.elapsed().as_secs_f64()
            );
        }
        Ok(Self {
            n_steps,
            n_chips,
            bc,
            cs,
            prover,
        })
    }
}
fn prove_segment(
    p: &Params,
    z0: &[String],
    zn: &[String],
    states: &[Vec<String>],
    steps: &[HashMap<String, String>],
    n_chips: usize,
    ctx: &mut Option<SegCtx>,
) -> Result<(Vec<u8>, usize, usize), String> {
    let n = steps.len();
    if ctx
        .as_ref()
        .map_or(true, |c| c.n_steps != n || c.n_chips != n_chips)
    {
        *ctx = Some(SegCtx::build(p, n, n_chips)?);
    }
    let seg = ctx.as_ref().expect("SegCtx built");
    let w = seg.bc.witness(z0, zn, states, steps)?;
    if std::env::var("ZK_SKIP_WCHECK").is_err() {
        w.verify(&seg.cs)
            .map_err(|e| format!("M4 witness self-check failed: {e}"))?;
    }
    let mut pt = ProverTranscript::new(StdChallenger::default());
    let mut rng = zk_rng();
    seg.prover
        .prove(&w, &mut rng, &mut pt)
        .map_err(|e| format!("M4 ZK prove failed: {e}"))?;
    let proof = pt.finalize();
    let main_and = seg.cs.main.cs.and_constraints.len();
    let chip_and: usize = seg
        .cs
        .chips
        .iter()
        .map(|(x, _)| x.cs.and_constraints.len())
        .sum();
    Ok((proof, main_and, chip_and))
}
fn prove_chip(
    p: &Params,
    req: &ProveReq,
    n_chips: usize,
    chunk: usize,
    mem_budget_mb: u64,
) -> Result<ProofFile, String> {
    let n = req.steps.len();
    if n == 0 {
        return Err("steps is empty".into());
    }
    let computed_states: Vec<Vec<String>>;
    let t_states = Instant::now();
    let states: &[Vec<String>] = if req.states.is_empty() {
        computed_states = crate::chip::eval_states(p, &req.z0, &req.steps)?;
        &computed_states
    } else {
        if req.states.len() != n {
            return Err(format!(
                "chip mode state count mismatch: expected {n} (or leave it empty for Rust to compute), got {}",
                req.states.len()
            ));
        }
        &req.states
    };
    eprintln!(
        "[chip] states ready: {:?} (source: {}, {} steps)",
        t_states.elapsed(),
        if req.states.is_empty() { "Rust eval_states" } else { "payload" },
        n
    );
    if let Ok(path) = std::env::var("ZK_DUMP_STATES") {
        let arr: Vec<Vec<String>> = states.iter().cloned().collect();
        let _ = std::fs::write(&path, serde_json::json!({"ok": true, "states": arr}).to_string());
    }
    eprintln!(
        "[hash={}] [chip] sharding policy: {} (cap per piece {}), {n} txs in this block",
        hash_label(),
        if chunk == usize::MAX { "auto/memory-budget" } else { "dynamic/fixed piece length" },
        if chunk == usize::MAX { "memory-budget".to_string() } else { chunk.to_string() }
    );
    let cs_size = if chunk == usize::MAX {
        let one = crate::chip::build_block_chip_n(p.clone(), 1, n_chips);
        let cs1 = one.circuit.to_constraint_system();
        let and1: usize = cs1
            .chips
            .iter()
            .map(|(c, _)| c.cs.and_constraints.len())
            .sum::<usize>()
            + cs1.main.cs.and_constraints.len();
        drop(one);
        const ZK_RSS_BASE_B: u64 = 1_200_000_000;
        const ZK_RSS_PER_AND_STEP_B: u64 = 256;
        let budget = mem_budget_mb as u64 * 1_000_000;
        let per_step = ZK_RSS_PER_AND_STEP_B * and1.max(1) as u64;
        let raw = (budget.saturating_sub(ZK_RSS_BASE_B) / per_step).max(1) as usize;
        let k = if raw.is_power_of_two() {
            raw
        } else {
            (1usize << (usize::BITS - 1 - raw.leading_zeros())) as usize
        };
        eprintln!(
            "[hash={}] [chip] auto sharding: budget {mem_budget_mb} MB, {and1} gates/piece ~ {} MB/step, the budget allows {raw} steps \
             => rounding down to a power of two: {k} steps (M4 pads instances to powers of two)",
            hash_label(),
            per_step / 1_000_000
        );
        k.min(n)
    } else if chunk == 0 {
        n
    } else {
        chunk.max(1)
    };
    let n_pieces = n.div_ceil(cs_size);
    let mut pieces: Vec<ChunkProof> = Vec::with_capacity(n_pieces);
    let (mut main_and, mut chip_and, mut total_proof) = (0usize, 0usize, 0usize);
    let t_all = Instant::now();
    let mut ctx: Option<SegCtx> = None;
    let mut a = 0usize;
    while a < n {
        let b = (a + cs_size).min(n);
        let cz0 = if a == 0 {
            req.z0.clone()
        } else {
            states[a - 1].clone()
        };
        let czn = states[b - 1].clone();
        let t = Instant::now();
        let (proof, ma, ca) = prove_segment(
            p,
            &cz0,
            &czn,
            &states[a..b],
            &req.steps[a..b],
            n_chips,
            &mut ctx,
        )?;
        main_and = ma;
        chip_and = ca;
        total_proof += proof.len();
        eprintln!(
            "[chip] piece {}/{}: steps {}..{} ({} steps) {:?}  proof {} KB",
            pieces.len() + 1,
            n_pieces,
            a,
            b,
            b - a,
            t.elapsed(),
            proof.len() / 1024
        );
        pieces.push(ChunkProof {
            proof_b64: b64_encode(&proof),
            z0: cz0,
            zn: czn,
            num_steps: b - a,
            n_chips,
            circuit_digest: circuit_digest(&req.circuit_id, p, b - a),
            vk_digest: vk_digest_chip(&req.circuit_id, p, b - a, ma, ca),
        });
        a = b;
    }
    let single = pieces.len() == 1;
    eprintln!(
        "[chip] total {:?}, {} pieces, proof {} KB in total",
        t_all.elapsed(),
        pieces.len(),
        total_proof / 1024
    );
    let msg = if single {
        format!("chip proof generated num_steps={n}")
    } else {
        format!(
            "chip sharded proof generated num_steps={n} pieces={} (zn->z0 chained across pieces)",
            pieces.len()
        )
    };
    Ok(ProofFile {
        ok: true,
        mode: if single { "chip" } else { "chip-chunked" }.into(),
        n_chips,
        backend: "binius64-sha256-m4".into(),
        circuit_id: req.circuit_id.clone(),
        circuit_digest: circuit_digest(&req.circuit_id, p, n),
        vk_digest: vk_digest_chip(&req.circuit_id, p, n, main_and, chip_and),
        num_steps: n,
        proof_b64: if single {
            pieces[0].proof_b64.clone()
        } else {
            String::new()
        },
        chunks: if single { Vec::new() } else { pieces },
        vk_b64: String::new(),
        zn: req.zn.clone(),
        msg,
    })
}
/// Fills a 32-byte RNG seed from the OS.
///
/// `ZK_RNG_SEED` is a TEST-ONLY override: with it set the proof masks are deterministic, which
/// destroys zero-knowledge. Never set it in production.
fn zk_seed_bytes() -> [u8; 32] {
    if let Ok(v) = std::env::var("ZK_RNG_SEED") {
        if let Ok(x) = v.trim().parse::<u64>() {
            let mut seed = [0u8; 32];
            seed[..8].copy_from_slice(&x.to_le_bytes());
            return seed;
        }
    }
    use std::io::Read;
    let mut seed = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut seed).is_ok() {
            return seed;
        }
    }
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9e37_79b9_7f4a_7c15);
    let pid = std::process::id() as u64;
    for i in 0..4 {
        let v = t.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(pid.wrapping_add(i as u64));
        seed[i * 8..(i + 1) * 8].copy_from_slice(&v.to_le_bytes());
    }
    seed
}

fn zk_rng() -> binius_m4_prover::zk_config::rand::rngs::StdRng {
    use binius_m4_prover::zk_config::rand::SeedableRng;
    binius_m4_prover::zk_config::rand::rngs::StdRng::from_seed(zk_seed_bytes())
}

fn log_inv_rate() -> usize {
    std::env::var("ZK_LOG_INV_RATE")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(2)
}
struct VerCtx {
    n_steps: usize,
    n_chips: usize,
    main_and: usize,
    chip_and: usize,
    verifier: binius_m4_verifier::zk_config::ZKVerifierM4<Sha256HashSuite>,
}
impl VerCtx {
    fn build(p: &Params, n_steps: usize, n_chips: usize) -> Result<Self, String> {
        let bc = crate::chip::build_block_chip_n(p.clone(), n_steps, n_chips);
        let cs = bc.circuit.to_constraint_system();
        let main_and = cs.main.cs.and_constraints.len();
        let chip_and: usize = cs
            .chips
            .iter()
            .map(|(c, _)| c.cs.and_constraints.len())
            .sum();
        let verifier = binius_m4_verifier::zk_config::ZKVerifierM4::<Sha256HashSuite>::setup(
            cs,
            log_inv_rate(),
        )
        .map_err(|e| format!("M4 ZK verifier setup failed: {e}"))?;
        Ok(Self {
            n_steps,
            n_chips,
            main_and,
            chip_and,
            verifier,
        })
    }
}
fn verify_segment(
    p: &Params,
    req: &VerifyReq,
    n_chips: usize,
    ctx: &mut Option<VerCtx>,
) -> Result<Resp, String> {
    if ctx
        .as_ref()
        .map_or(true, |c| c.n_steps != req.num_steps || c.n_chips != n_chips)
    {
        *ctx = Some(VerCtx::build(p, req.num_steps, n_chips)?);
    }
    let seg = ctx.as_ref().expect("VerCtx built");
    let main_and = seg.main_and;
    let chip_and = seg.chip_and;
    let want_cd = circuit_digest(&req.circuit_id, p, req.num_steps);
    let want_vk = vk_digest_chip(&req.circuit_id, p, req.num_steps, main_and, chip_and);
    if req.circuit_digest.is_empty() || req.circuit_digest != want_cd {
        return Err(format!(
            "circuit_digest missing or mismatched (chip circuit mismatch): proof={} local={want_cd}",
            req.circuit_digest
        ));
    }
    if req.vk_digest.is_empty() || req.vk_digest != want_vk {
        return Err(format!(
            "vk_digest missing or mismatched (chip size swapped): proof={} local={want_vk}",
            req.vk_digest
        ));
    }
    if !req.expect_circuit_digest.is_empty() && req.expect_circuit_digest != want_cd {
        return Err(format!(
            "expect_circuit_digest does not match the local circuit: {} != {want_cd}",
            req.expect_circuit_digest
        ));
    }
    let verifier = &seg.verifier;
    let mut inout = state_words(&req.z0, "z0")?;
    inout.extend(state_words(&req.zn, "zn")?);
    let proof = b64_decode(&req.proof_b64).ok_or_else(|| "proof base64 decode failed".to_string())?;
    let mut vt = VerifierTranscript::new(StdChallenger::default(), proof);
    verifier
        .verify(&inout, &mut vt)
        .map_err(|e| format!("verification failed: {e}"))?;
    vt.finalize().map_err(|e| format!("verification failed: {e}"))?;
    Ok(Resp {
        ok: true,
        msg: "chip verification passed".into(),
        num_steps: req.num_steps,
        circuit_digest: want_cd,
        vk_digest: want_vk,
        zn: req.zn.clone(),
        ..Default::default()
    })
}
fn verify_chip(
    p: &Params,
    req: &VerifyReq,
    n_chips: usize,
    chunks: &[ChunkProof],
) -> Result<Resp, String> {
    if chunks.is_empty() {
        let mut ctx: Option<VerCtx> = None;
        return verify_segment(p, req, n_chips, &mut ctx);
    }
    let top_cd = circuit_digest(&req.circuit_id, p, req.num_steps);
    if req.circuit_digest.is_empty() || req.circuit_digest != top_cd {
        return Err(format!(
            "top-level circuit_digest missing or mismatched: proof={} local={top_cd}",
            req.circuit_digest
        ));
    }
    {
        let _last = chunks.last().unwrap();
        let _lnc = if _last.n_chips == 0 { n_chips } else { _last.n_chips };
        let _lbc = crate::chip::build_block_chip_n(p.clone(), _last.num_steps, _lnc);
        let _lcs = _lbc.circuit.to_constraint_system();
        let _lma = _lcs.main.cs.and_constraints.len();
        let _lca: usize = _lcs.chips.iter()
            .map(|(c, _)| c.cs.and_constraints.len()).sum();
        let _top_vk = vk_digest_chip(&req.circuit_id, p, req.num_steps, _lma, _lca);
        if req.vk_digest.is_empty() || req.vk_digest != _top_vk {
            return Err(format!(
                "top-level vk_digest missing or mismatched (chip size swapped): proof={} local={_top_vk}",
                req.vk_digest
            ));
        }
    }
    if chunks[0].z0 != req.z0 {
        return Err("the first piece z0 does not match the requested z0".into());
    }
    let mut prev_zn: Option<&Vec<String>> = None;
    let mut done = 0usize;
    let mut vctx: Option<VerCtx> = None;
    for (i, c) in chunks.iter().enumerate() {
        if let Some(pz) = prev_zn {
            if pz != &c.z0 {
                return Err(format!("z0 of piece {i} does not match zn of the previous piece (the state chain is broken)"));
            }
        }
        let nc = if c.n_chips == 0 { n_chips } else { c.n_chips };
        let vreq = VerifyReq {
            circuit_id: req.circuit_id.clone(),
            proof_b64: c.proof_b64.clone(),
            z0: c.z0.clone(),
            zn: c.zn.clone(),
            num_steps: c.num_steps,
            circuit_digest: c.circuit_digest.clone(),
            vk_digest: c.vk_digest.clone(),
            vk_b64: String::new(),
            vk_path: String::new(),
            expect_circuit_digest: String::new(),
            allow_inline_vk: false,
            n_chips: 0,
            chunks: Vec::new(),
        };
        verify_segment(p, &vreq, nc, &mut vctx)
            .map_err(|e| format!("piece {i} verification failed: {e}"))?;
        eprintln!("[chip] piece {i} passed ({} steps)", c.num_steps);
        prev_zn = Some(&c.zn);
        done += c.num_steps;
    }
    if done != req.num_steps {
        return Err(format!("piece step total {done} != the declared {}", req.num_steps));
    }
    let last = chunks.last().unwrap();
    if !req.zn.is_empty() && last.zn != req.zn {
        return Err("the last piece zn does not match the requested zn".into());
    }
    Ok(Resp {
        ok: true,
        msg: format!("chip sharded verification passed ({} pieces / {done} steps)", chunks.len()),
        num_steps: req.num_steps,
        circuit_digest: circuit_digest(&req.circuit_id, p, req.num_steps),
        vk_digest: last.vk_digest.clone(),
        zn: req.zn.clone(),
        ..Default::default()
    })
}
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("");
    let rc = match sub {
        "prove" => cmd_prove(&args),
        "verify" => cmd_verify(&args),
        "hash" => cmd_hash(&args),
        "gensteps" => {
            let p = get_opt(&args, "--input").unwrap_or_default();
            if p.is_empty() { eprintln!("gensteps --input <input.json>"); 2 }
            else { witness::cmd_gensteps(&p) }
        }
        "witness" => {
            let p = get_opt(&args, "--vectors").unwrap_or_default();
            if p.is_empty() { eprintln!("witness --vectors <vectors.json>"); 2 }
            else { witness::cmd_witness(&p) }
        }
        "replay" => {
            let p = get_opt(&args, "--payload").unwrap_or_default();
            let out = get_opt(&args, "--out").unwrap_or_default();
            if p.is_empty() { eprintln!("replay --payload <payload.json> [--out <states.json>]"); 2 }
            else { witness::cmd_replay(&p, &out) }
        }
        "z0" => {
            let p = get_opt(&args, "--input").unwrap_or_default();
            if p.is_empty() { eprintln!("z0 --input <input.json>"); 2 }
            else { witness::cmd_z0(&p) }
        }
        "payload" => {
            let p = get_opt(&args, "--input").unwrap_or_default();
            if p.is_empty() { eprintln!("payload --input <input.json>"); 2 }
            else { witness::cmd_payload(&p) }
        }
        "stats-chip" => cmd_stats_chip(&args),
        "stats-mono" => cmd_stats_mono(&args),
        "bench" => cmd_bench(&args),
        _ => {
            eprintln!("zk_binius (binius64, chip/M4 mode)");
            eprintln!("  prove  --payload p.json [--out proof.json] [--depths k,d,t,y,ty] [--chains x1,x2,x3]");
            eprintln!("         [--chips K] [--chunk N|auto] [--mem-mb MB]");
            eprintln!("  verify --proof proof.json --payload p.json");
            eprintln!("  hash   --inputs hex[,hex...]");
            eprintln!("  hash   --digest                        # compile-time circuit shape digest (used by the startup self-check)");
            eprintln!("  stats-chip [--steps N] [--chips K]   # circuit size and wiring address budget");
            eprintln!("  stats-mono [--steps N]                 # size and wiring budget of the single (non-M4) circuit");
            eprintln!("  bench  [--txs N]   # Rust-only throughput/memory benchmark (N txs ~ N*450 SHA-256 compressions)");
            2
        }
    };
    std::process::exit(rc);
}


#[cfg(test)]
mod g2_link_tests {
    use super::*;
    use binius_core::constraint_system::m4::WitnessM4;

    fn load(path: &str) -> ProveReq {
        let raw = std::fs::read_to_string(path).expect("payload file");
        serde_json::from_str::<ProveReq>(&raw).expect("payload json")
    }

    fn prove_zk(
        prover: &binius_m4_prover::zk_config::ZKProverM4<
            binius_prover::OptimalPackedB128,
            Sha256HashSuite,
        >,
        w: &WitnessM4,
        seed: u64,
    ) -> Vec<u8> {
        use binius_m4_prover::zk_config::rand::SeedableRng;
        let mut pt = ProverTranscript::new(StdChallenger::default());
        let mut rng = binius_m4_prover::zk_config::rand::rngs::StdRng::seed_from_u64(seed);
        prover.prove(w, &mut rng, &mut pt).expect("zk prove");
        pt.finalize()
    }

    fn verify_zk(
        verifier: &binius_m4_verifier::zk_config::ZKVerifierM4<Sha256HashSuite>,
        proof: Vec<u8>,
        inout: &[Word],
    ) -> bool {
        let mut vt = VerifierTranscript::new(StdChallenger::default(), proof);
        verifier.verify(inout, &mut vt).is_ok() && vt.finalize().is_ok()
    }

    #[test]
    fn chip_link_rejects_spliced_block_witness() {
        let (Ok(pa), Ok(pb)) = (std::env::var("SPLICE_A"), std::env::var("SPLICE_B")) else {
            eprintln!("skipping: set SPLICE_A and SPLICE_B to two one-step block payloads");
            return;
        };
        let ra = load(&pa);
        let rb = load(&pb);
        let p = params_from(&[]).expect("params");
        let bc = crate::chip::build_block_chip_n(p.clone(), 1, 1);
        let wa = bc.witness(&ra.z0, &ra.zn, &ra.states, &ra.steps).expect("wa");
        let wb = bc.witness(&rb.z0, &rb.zn, &rb.states, &rb.steps).expect("wb");
        let cs = bc.circuit.to_constraint_system();
        assert!(wa.verify(&cs).is_ok(), "honest A must satisfy cs");
        assert!(wb.verify(&cs).is_ok(), "honest B must satisfy cs");

        let verifier = binius_m4_verifier::zk_config::ZKVerifierM4::<Sha256HashSuite>::setup(
            bc.circuit.to_constraint_system(),
            log_inv_rate(),
        )
        .expect("zk verifier setup");
        let prover = binius_m4_prover::zk_config::ZKProverM4::<
            binius_prover::OptimalPackedB128,
            Sha256HashSuite,
        >::setup(&verifier);

        let mut inout_a = state_words(&ra.z0, "z0").expect("z0");
        inout_a.extend(state_words(&ra.zn, "zn").expect("zn"));

        let ok_honest = verify_zk(&verifier, prove_zk(&prover, &wa, 11), &inout_a);
        assert!(ok_honest, "honest A with matching chip table must verify");

        let WitnessM4 { main: main_a, tables: _ } = wa;
        let WitnessM4 { main: _, tables: tables_b } = wb;
        let spliced = WitnessM4 { main: main_a, tables: tables_b };
        assert!(spliced.verify(&cs).is_err(), "cs check rejects spliced witness");

        // The honest prover refuses to finish the outer proof when the linkage claim is non-zero
        // (the outer circuit asserts claim == 0), so rejection may surface as a panic in the
        // prover; if a proof is produced, verification must reject it.
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let spliced_result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify_zk(&verifier, prove_zk(&prover, &spliced, 13), &inout_a)
        }));
        std::panic::set_hook(prev_hook);
        match spliced_result {
            Err(_) => {
                eprintln!("spliced witness rejected: ZK prover refused to finish the outer proof");
            }
            Ok(ok) => assert!(
                !ok,
                "spliced main(A)+chips(B) must be rejected by the chip-link relation"
            ),
        }
    }
}
