use crate::gadget;
use serde_json::Value;
use std::collections::HashMap;
pub type Val = [u64; crate::gadget::VAL_WORDS];
fn zero() -> Val { [0u64; crate::gadget::VAL_WORDS] }
#[allow(dead_code)]
fn one() -> Val { let mut v = zero(); v[0] = 1; v }
fn from_u64(x: u64) -> Val { let mut v = zero(); v[0] = x; v }
fn hv(s: &str) -> Result<Val, String> { gadget::hex_to_val(s) }
fn vh(v: &Val) -> String { gadget::val_to_hex(v) }
fn val_low_bits(v: &Val, bits: usize) -> u64 {
    if bits >= 64 { v[0] } else { v[0] & ((1u64 << bits) - 1) }
}
fn chain_id(s: &str) -> Result<Val, String> {
    if s.len() > 8 {
        return Err(format!("chain_id exceeds 8 bytes (the circuit only takes word0): {:?}", s));
    }
    let mut buf = [0u8; crate::gadget::HASH_BYTES];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    Ok(val_from_bytes_le(&buf))
}
fn val_from_bytes_le(b: &[u8; crate::gadget::HASH_BYTES]) -> Val {
    let mut v = [0u64; crate::gadget::VAL_WORDS];
    for j in 0..crate::gadget::VAL_WORDS {
        let mut a = [0u8; 8];
        a.copy_from_slice(&b[j * 8..(j + 1) * 8]);
        v[j] = u64::from_le_bytes(a);
    }
    v
}
#[allow(dead_code)]
fn val_to_bytes(v: &Val) -> [u8; crate::gadget::HASH_BYTES] {
    let mut b = [0u8; crate::gadget::HASH_BYTES];
    for j in 0..crate::gadget::VAL_WORDS {
        b[j * 8..(j + 1) * 8].copy_from_slice(&v[j].to_le_bytes());
    }
    b
}
fn blake3_bytes(data: &[u8]) -> Val {
    if data.is_empty() {
        return gadget::native_hash(&[zero()]);
    }
    let mut parts = Vec::new();
    parts.push(from_u64(data.len() as u64));
    for chunk in data.chunks(crate::gadget::HASH_BYTES) {
        let mut buf = [0u8; crate::gadget::HASH_BYTES];
        buf[..chunk.len()].copy_from_slice(chunk);
        parts.push(val_from_bytes_le(&buf));
    }
    gadget::native_hash(&parts)
}
fn addr_elem(pub_bytes: &[u8]) -> Val { blake3_bytes(pub_bytes) }
fn hash_elems(parts: &[Val]) -> Val { gadget::native_hash(parts) }
fn utxo_key(txid: &Val, idx: u64, amt: u64) -> Val {
    hash_elems(&[*txid, from_u64(idx), from_u64(amt)])
}
fn src_tag_bits(nchains: usize) -> usize {
    let n = nchains.max(1);
    let mut k = 1;
    while (1usize << k) < n + 2 { k += 1; }
    k
}
fn src_tag(src: &str, chains: &[String]) -> Option<u64> {
    chains.iter().position(|c| c == src).map(|i| i as u64)
}
fn src_tag_elem(v: &Val, chains: &[String]) -> Option<u64> {
    chains.iter().position(|c| chain_id(c).ok().as_ref() == Some(v)).map(|i| i as u64)
}
fn slot_with_tag(key: &Val, tag: u64, depth: usize, nchains: usize, who: &str) -> Result<u64, String> {
    let k = src_tag_bits(nchains);
    if depth < k {
        return Err(format!("{}: depth {} < k {} (not deep enough for the tag partition)", who, depth, k));
    }
    if depth > 64 {
        return Err(format!("{}: depth {} > 64 (slots are u64, inner has at most 64 bits)", who, depth));
    }
    let inner = depth - k;
    Ok((tag << inner) | val_low_bits(key, inner))
}
#[allow(dead_code)]
fn slot_of(key: &Val, src: &str, depth: usize, chains: &[String]) -> Result<u64, String> {
    let tag = src_tag(src, chains).ok_or_else(|| format!("unknown source chain: {}", src))?;
    slot_with_tag(key, tag, depth, chains.len(), "slot_of")
}
fn slot_of_elem(key: &Val, src_elem: &Val, depth: usize, chains: &[String]) -> Result<u64, String> {
    let tag = src_tag_elem(src_elem, chains)
        .ok_or_else(|| format!("source chain id is not in the whitelist: {}", vh(src_elem)))?;
    slot_with_tag(key, tag, depth, chains.len(), "slot_of")
}
fn xout_slot(key: &Val, depth: usize, chains: &[String]) -> Result<u64, String> {
    slot_with_tag(key, chains.len() as u64, depth, chains.len(), "xout_slot")
}
fn auth_slot(key: &Val, depth: usize, chains: &[String]) -> Result<u64, String> {
    slot_with_tag(key, chains.len() as u64 + 1, depth, chains.len(), "auth_slot")
}
fn zero_subtree_root(depth: usize) -> Val {
    gadget::native_empty_root(depth)
}
struct SparseTree {
    depth: usize,
    leaves: HashMap<u64, Val>,
    nodes: HashMap<(usize, u64), Val>,
    occ: HashMap<(usize, u64), bool>,
}
impl SparseTree {
    fn new(leaves: HashMap<u64, Val>, depth: usize) -> Self {
        let mut occ = HashMap::new();
        for &l in leaves.keys() {
            for level in 0..=depth {
                occ.insert((level, occ_shift(l, level)), true);
            }
        }
        Self { depth, leaves, nodes: HashMap::new(), occ }
    }
    #[allow(dead_code)]
    fn root(&mut self) -> Val {
        let d = self.depth;
        self.build(d, 0)
    }
    fn build(&mut self, level: usize, idx: u64) -> Val {
        if let Some(v) = self.nodes.get(&(level, idx)) { return *v; }
        let r = if level == 0 {
            *self.leaves.get(&idx).unwrap_or(&zero())
        } else if !self.occ.contains_key(&(level, idx)) {
            zero_subtree_root(level)
        } else {
            let left = self.build(level - 1, idx << 1);
            let right = self.build(level - 1, (idx << 1) | 1);
            let z = zero_subtree_root(level - 1);
            if left == z && right == z { zero_subtree_root(level) }
            else { hash_elems(&[left, right]) }
        };
        self.nodes.insert((level, idx), r);
        r
    }
    fn path(&mut self, idx: u64) -> (Vec<Val>, Vec<u64>) {
        let depth = self.depth;
        let mut sibs = Vec::with_capacity(depth);
        let mut bits = Vec::with_capacity(depth);
        for d in 0..depth {
            let sib_i = (idx >> d) ^ 1;
            sibs.push(self.build(d, sib_i));
            bits.push((idx >> d) & 1);
        }
        (sibs, bits)
    }
    fn insert(&mut self, slot: u64, key: Val) {
        self.leaves.insert(slot, key);
        self.occ.clear(); self.nodes.clear();
        for &l in self.leaves.keys() {
            for level in 0..=self.depth {
                self.occ.insert((level, occ_shift(l, level)), true);
            }
        }
    }
    fn remove(&mut self, slot: u64) {
        self.leaves.remove(&slot);
        self.occ.clear(); self.nodes.clear();
        for &l in self.leaves.keys() {
            for level in 0..=self.depth {
                self.occ.insert((level, occ_shift(l, level)), true);
            }
        }
    }
}
fn tree_from_json(v: &Value, depth: usize) -> Result<SparseTree, String> {
    let mut leaves = HashMap::new();
    if let Some(obj) = v.get("leaves").and_then(|x| x.as_object()) {
        for (k, val) in obj {
            let slot: u64 = k.parse().map_err(|_| format!("invalid slot: {}", k))?;
            let s = val.as_str().ok_or("leaf is not a string")?;
            if !s.chars().all(|c| c == '0') {
                leaves.insert(slot, hv(s)?);
            }
        }
    }
    Ok(SparseTree::new(leaves, depth))
}
type Vals = HashMap<String, Val>;
fn setv(vals: &mut Vals, name: String, v: Val) { vals.insert(name, v); }
fn setu(vals: &mut Vals, name: String, x: u64) { vals.insert(name, from_u64(x)); }
fn occ_shift(l: u64, level: usize) -> u64 {
    if level >= 64 { 0 } else { l >> level }
}
fn hex_to_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    if s.len() % 2 != 0 { return Err(format!("odd hex length: {}", s)); }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    let nib = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex character: {}", c as char)),
        }
    };
    let mut i = 0;
    while i < b.len() {
        out.push((nib(b[i])? << 4) | nib(b[i + 1])?);
        i += 2;
    }
    Ok(out)
}
fn addr_elem_str(s: &str) -> Result<Val, String> {
    let t = s.trim();
    let t = if t.starts_with("0x") || t.starts_with("0X") { &t[2..] } else { t };
    if t.is_empty() { return Ok(addr_elem(&[])); }
    if t.as_bytes()[0].is_ascii_digit() {
        let b = hex_to_bytes(t)?;
        if b.len() != 65 || b[0] != 0x04 {
            return Err(format!(
                "an address starting with a digit must be 65B public-key hex (04...), got {}B: {:?}", b.len(), t));
        }
        return Ok(addr_elem(&b));
    }
    Ok(addr_elem(t.as_bytes()))
}
#[allow(clippy::too_many_arguments)]
fn fill_group(
    vals: &mut Vals,
    prefix: &str,
    fields: &[&str],
    key_fn: &dyn Fn(&[Val]) -> Val,
    tree: &mut SparseTree,
    preimages: &[Vec<Val>],
    nslots: usize,
    spend: bool,
    slots: Option<&[u64]>,
    amounts: Option<&[Val]>,
    depth: usize,
    slot_fn: Option<&dyn Fn(&Val, &[Val]) -> Result<u64, String>>,
    extra_key: Option<Val>,
    extra_slot: Option<u64>,
) -> Result<(), String> {
    if preimages.len() > nslots {
        return Err(format!(
            "{} preimage out of bounds: {} > {} (split the tx or increase K)", prefix, preimages.len(), nslots));
    }
    if let Some(sl) = slots {
        if sl.len() < preimages.len() {
            return Err(format!(
                "{}_slot count insufficient: {} < preimages {} (must align one-to-one)", prefix, sl.len(), preimages.len()));
        }
    }
    for j in 0..nslots {
        if j < preimages.len() {
            let pre = &preimages[j];
            let key = key_fn(pre);
            let slot = if let Some(sl) = slots { sl[j] }
                       else if let Some(f) = slot_fn { f(&key, pre)? }
                       else { val_low_bits(&key, depth) };
            let (sibs, _) = tree.path(slot);
            setu(vals, format!("{}_en_{}", prefix, j), 1);
            for (nm, val) in fields.iter().zip(pre.iter()) {
                setv(vals, format!("{}_{}_{}", prefix, nm, j), *val);
            }
            setv(vals, format!("{}_slot_{}", prefix, j), from_u64(slot));
            if let Some(amts) = amounts {
                setv(vals, format!("{}_amt_{}", prefix, j), amts[j]);
            }
            for d in 0..depth {
                setv(vals, format!("{}_sib_{}_{}", prefix, j, d), sibs[d]);
            }
            if spend { tree.remove(slot); } else { tree.insert(slot, key); }
        } else {
            setu(vals, format!("{}_en_{}", prefix, j), 0);
            for nm in fields { setu(vals, format!("{}_{}_{}", prefix, nm, j), 0); }
            setu(vals, format!("{}_slot_{}", prefix, j), 0);
            setu(vals, format!("{}_amt_{}", prefix, j), 0);
            for d in 0..depth { setu(vals, format!("{}_sib_{}_{}", prefix, j, d), 0); }
        }
    }
    if let Some(ek) = extra_key {
        let es = extra_slot.ok_or("extra_key requires extra_slot")?;
        let (sibs, _) = tree.path(es);
        for d in 0..depth {
            setv(vals, format!("{}_sib_0_{}", prefix, d), sibs[d]);
        }
        tree.insert(es, ek);
    }
    Ok(())
}
fn fill_spv(
    vals: &mut Vals,
    in_spv: Option<&Value>,
    auth_spv: Option<&Value>,
    depths: &Depths,
) -> Result<(), String> {
    const K_IN: usize = 1;
    for j in 0..K_IN {
        let sp = in_spv.and_then(|v| v.as_array()).and_then(|a| a.get(j));
        if let Some(sp) = sp.filter(|v| v.is_object()) {
            setu(vals, format!("xin_spv_en_{}", j), 1);
            for (nm, key) in [("xin_h_c","c"),("xin_h_h","h"),("xin_h_p","p"),
                              ("xin_h_t","t"),("xin_h_k","k")] {
                let s = sp.get(key).and_then(|x| x.as_str()).ok_or("spv is missing fields")?;
                setv(vals, format!("{}_{}", nm, j), hv(s)?);
            }
            let hs = sp.get("h_sib").and_then(|x| x.as_array()).ok_or("missing h_sib")?;
            let hb = sp.get("h_bit").and_then(|x| x.as_array()).ok_or("missing h_bit")?;
            for d in 0..depths.y {
                setv(vals, format!("xin_h_sib_{}_{}", j, d), hv(hs[d].as_str().unwrap())?);
                setu(vals, format!("xin_h_bit_{}_{}", j, d), hb[d].as_u64().unwrap_or(0));
            }
            let ts = sp.get("tx_sib").and_then(|x| x.as_array()).ok_or("missing tx_sib")?;
            let tb = sp.get("tx_bit").and_then(|x| x.as_array()).ok_or("missing tx_bit")?;
            for d in 0..depths.tx {
                setv(vals, format!("xin_tx_sib_{}_{}", j, d), hv(ts[d].as_str().unwrap())?);
                setu(vals, format!("xin_tx_bit_{}_{}", j, d), tb[d].as_u64().unwrap_or(0));
            }
            for (nm, key) in [("yb_c","y_c"),("yb_h","y_h"),("yb_p","y_p"),
                              ("yb_r","y_r"),("yb_t","y_t")] {
                let s = sp.get(key).and_then(|x| x.as_str()).ok_or("spv is missing y fields")?;
                setv(vals, format!("{}_{}", nm, j), hv(s)?);
            }
            setu(vals, format!("height_ge_{}", j), 1);
            let ys = sp.get("ybit_sib").and_then(|x| x.as_array()).ok_or("missing ybit_sib")?;
            let yb = sp.get("ybit_bit").and_then(|x| x.as_array()).ok_or("missing ybit_bit")?;
            for d in 0..depths.tree_y {
                setv(vals, format!("ybit_sib_{}_{}", j, d), hv(ys[d].as_str().unwrap())?);
                setu(vals, format!("ybit_bit_{}_{}", j, d), yb[d].as_u64().unwrap_or(0));
            }
            let se = sp.get("src_elems").and_then(|x| x.as_array());
            let names = ["n_in","n_out","in0_ref","in0_idx","in0_src","in1_ref","in1_idx","in1_src",
                         "lo0_amt","lo0_pub","lo0_dst","lo1_amt","lo1_pub","lo1_dst",
                         "xo_amt","xo_pub","xo_dst","ts","auth"];
            for (i, nm) in names.iter().enumerate() {
                let v = se.and_then(|a| a.get(i + 1)).and_then(|x| x.as_str())
                          .map(hv).transpose()?.unwrap_or(zero());
                setv(vals, format!("xin_src_{}_{}", nm, j), v);
            }
        } else {
            setu(vals, format!("xin_spv_en_{}", j), 0);
            setu(vals, format!("height_ge_{}", j), 0);
            for nm in ["xin_h_c","xin_h_h","xin_h_p","xin_h_t","xin_h_k",
                       "yb_c","yb_h","yb_p","yb_r","yb_t"] {
                setu(vals, format!("{}_{}", nm, j), 0);
            }
            for d in 0..depths.y {
                setu(vals, format!("xin_h_sib_{}_{}", j, d), 0);
                setu(vals, format!("xin_h_bit_{}_{}", j, d), 0);
            }
            for d in 0..depths.tx {
                setu(vals, format!("xin_tx_sib_{}_{}", j, d), 0);
                setu(vals, format!("xin_tx_bit_{}_{}", j, d), 0);
            }
            for d in 0..depths.tree_y {
                setu(vals, format!("ybit_sib_{}_{}", j, d), 0);
                setu(vals, format!("ybit_bit_{}_{}", j, d), 0);
            }
            for nm in ["n_in","n_out"] { setu(vals, format!("xin_src_{}_{}", nm, j), 0); }
            for k in 0..2 {
                for f in ["ref","idx","src"] { setu(vals, format!("xin_src_in{}_{}_{}", k, f, j), 0); }
                for f in ["amt","pub","dst"] { setu(vals, format!("xin_src_lo{}_{}_{}", k, f, j), 0); }
            }
            for f in ["amt","pub","dst"] { setu(vals, format!("xin_src_xo_{}_{}", f, j), 0); }
            setu(vals, format!("xin_src_ts_{}", j), 0);
            setu(vals, format!("xin_src_auth_{}", j), 0);
        }
    }
    if let Some(au) = auth_spv.filter(|v| v.is_object()) {
        setu(vals, "height_ge_0".into(), 1);
        for (nm, key) in [("yb_c","y_c"),("yb_h","y_h"),("yb_p","y_p"),
                          ("yb_r","y_r"),("yb_t","y_t")] {
            let s = au.get(key).and_then(|x| x.as_str()).ok_or("auth_spv is missing fields")?;
            setv(vals, format!("{}_0", nm), hv(s)?);
        }
        let hs = au.get("h_sib").and_then(|x| x.as_array()).ok_or("missing h_sib")?;
        let hb = au.get("h_bit").and_then(|x| x.as_array()).ok_or("missing h_bit")?;
        for d in 0..depths.y {
            setv(vals, format!("xin_h_sib_0_{}", d), hv(hs[d].as_str().unwrap())?);
            setu(vals, format!("xin_h_bit_0_{}", d), hb[d].as_u64().unwrap_or(0));
        }
        let ys = au.get("ybit_sib").and_then(|x| x.as_array()).ok_or("missing ybit_sib")?;
        let yb = au.get("ybit_bit").and_then(|x| x.as_array()).ok_or("missing ybit_bit")?;
        for d in 0..depths.tree_y {
            setv(vals, format!("ybit_sib_0_{}", d), hv(ys[d].as_str().unwrap())?);
            setu(vals, format!("ybit_bit_0_{}", d), yb[d].as_u64().unwrap_or(0));
        }
    }
    Ok(())
}
#[derive(Clone, Copy)]
struct Depths { k: usize, d: usize, tx: usize, y: usize, tree_y: usize }
impl Depths {
    fn from_json(v: &Value) -> Result<Self, String> {
        let g = |k: &str| v.get(k).and_then(|x| x.as_u64())
            .map(|x| x as usize).ok_or_else(|| format!("missing depths.{}", k));
        Ok(Self { k: g("k")?, d: g("d")?, tx: g("tx")?, y: g("y")?, tree_y: g("tree_y")? })
    }
}
fn preimages(rows: Option<&Value>, types: &[&str]) -> Result<Vec<Vec<Val>>, String> {
    let mut out = Vec::new();
    if let Some(arr) = rows.and_then(|v| v.as_array()) {
        for row in arr {
            let cols = row.as_array().ok_or("preimage row is not an array")?;
            if cols.len() < types.len() { return Err("not enough preimage columns".into()); }
            let mut r = Vec::new();
            for (t, c) in types.iter().zip(cols.iter()) {
                let v = match *t {
                    "hex" => hv(c.as_str().ok_or("hex is not a string")?)?,
                    "u64" => from_u64(c.as_u64().ok_or("u64 is not an integer")?),
                    "chain" => chain_id(c.as_str().ok_or("chain is not a string")?)?,
                    "pub" => addr_elem_str(c.as_str().ok_or("pub is not a string")?)?,
                    _ => return Err(format!("unknown column type {}", t)),
                };
                r.push(v);
            }
            out.push(r);
        }
    }
    Ok(out)
}
fn u64_list(v: Option<&Value>) -> Result<Vec<u64>, String> {
    Ok(v.and_then(|x| x.as_array()).map(|a| a.iter().map(|x| x.as_u64().unwrap_or(0)).collect())
       .unwrap_or_default())
}
fn val_list(v: Option<&Value>) -> Result<Vec<Val>, String> {
    let mut out = Vec::new();
    if let Some(a) = v.and_then(|x| x.as_array()) {
        for x in a { out.push(hv(x.as_str().ok_or("val is not a string")?)?); }
    }
    Ok(out)
}
#[allow(clippy::too_many_arguments)]
fn make_tx_vals(
    step: &Value,
    uniq_tree: &mut SparseTree,
    utxo_tree: &mut SparseTree,
    chains: &[String],
    depths: &Depths,
    nchains: usize,
    hy_run: &mut u64,
) -> Result<Vals, String> {
    let mut vals = Vals::new();
    let tx_chain_s = step.get("tx_chain").and_then(|x| x.as_str()).ok_or("missing tx_chain")?;
    let tx_chain = chain_id(tx_chain_s)?;
    let out_pre = preimages(step.get("out_pre"), &["hex", "chain", "u64", "pub"])?;
    let out_amts: Vec<Val> = out_pre.iter().map(|p| p[2]).collect();
    let chains_arc = chains.to_vec();
    let xk2 = |p: &[Val]| -> Val { hash_elems(&[p[0], p[1]]) };
    let xs = |key: &Val, _p: &[Val]| -> Result<u64, String> { xout_slot(key, depths.k, &chains_arc) };
    fill_group(&mut vals, "xout", &["txid","dst","amt","pub"], &xk2,
               uniq_tree, &out_pre, 1, false, None, Some(&out_amts),
               depths.k, Some(&xs), None, None)?;
    let in_pre = preimages(step.get("in_pre"), &["hex", "u64", "chain"])?;
    let in_amts = val_list(step.get("in_amts"))?;
    let xin_key_fn = |p: &[Val]| -> Val { hash_elems(&[p[0], tx_chain]) };
    let sf = |key: &Val, p: &[Val]| -> Result<u64, String> {
        slot_of_elem(key, &p[2], depths.k, chains)
    };
    let auth_en = step.get("auth_en").and_then(|x| x.as_u64()).unwrap_or(0);
    let auth_hash = step.get("auth_hash").and_then(|x| x.as_str()).map(hv).transpose()?.unwrap_or(zero());
    let (ek, es) = if auth_en == 1 {
        (Some(auth_hash), Some(auth_slot(&auth_hash, depths.k, chains)?))
    } else { (None, None) };
    fill_group(&mut vals, "xin", &["ref","idx","src"], &xin_key_fn,
               uniq_tree, &in_pre, 1, false, None, Some(&in_amts),
               depths.k, Some(&sf), ek, es)?;
    fill_spv(&mut vals, step.get("in_spv"), step.get("auth_spv"), depths)?;
    let us_pre = preimages(step.get("uspend_pre"), &["hex", "u64", "u64", "chain"])?;
    let us_slots = u64_list(step.get("us_slots"))?;
    let uk = |p: &[Val]| -> Val { utxo_key(&p[0], p[1][0], p[2][0]) };
    fill_group(&mut vals, "us", &["txid","idx","amt","src"], &uk,
               utxo_tree, &us_pre, 2, true, Some(&us_slots), None,
               depths.d, None, None, None)?;
    let uc_pre = preimages(step.get("ucreate_pre"), &["hex", "u64", "u64", "pub", "chain"])?;
    let uc_slots = u64_list(step.get("uc_slots"))?;
    let uk2 = |p: &[Val]| -> Val { utxo_key(&p[0], p[1][0], p[2][0]) };
    fill_group(&mut vals, "uc", &["txid","idx","amt","pub","dst"], &uk2,
               utxo_tree, &uc_pre, 2, false, Some(&uc_slots), None,
               depths.d, None, None, None)?;
    if let Some(tp) = step.get("tx_path").filter(|v| v.is_object()) {
        let sib = tp.get("sibs").and_then(|x| x.as_array()).ok_or("missing sibs")?;
        let bit = tp.get("bits").and_then(|x| x.as_array()).ok_or("missing bits")?;
        for d in 0..depths.tx {
            setv(&mut vals, format!("tx_sib_{}", d), hv(sib[d].as_str().unwrap())?);
            setu(&mut vals, format!("tx_bit_{}", d), bit[d].as_u64().unwrap_or(0));
        }
    } else {
        for d in 0..depths.tx {
            setu(&mut vals, format!("tx_sib_{}", d), 0);
            setu(&mut vals, format!("tx_bit_{}", d), 0);
        }
    }
    setu(&mut vals, "auth_en".into(), auth_en);
    setu(&mut vals, "auth_amt".into(), step.get("auth_amt").and_then(|x| x.as_u64()).unwrap_or(0));
    setu(&mut vals, "auth_burn".into(), step.get("auth_burn").and_then(|x| x.as_u64()).unwrap_or(0));
    let ae = step.get("auth_elems").and_then(|x| x.as_array());
    let ae_names = ["auth_op","auth_chain","auth_el_amount","auth_expiry","auth_nonce"];
    for (i, nm) in ae_names.iter().enumerate() {
        let v = ae.and_then(|a| a.get(i)).and_then(|x| x.as_str()).map(hv).transpose()?.unwrap_or(zero());
        setv(&mut vals, (*nm).into(), v);
    }
    setv(&mut vals, "txid_self".into(),
         step.get("txid_self").and_then(|x| x.as_str()).map(hv).transpose()?.unwrap_or(zero()));
    setv(&mut vals, "tx_chain".into(), tx_chain);
    setv(&mut vals, "auth_hash".into(), auth_hash);
    setu(&mut vals, "tx_ts".into(), step.get("tx_ts").and_then(|x| x.as_u64()).unwrap_or(0));
    for nm in ["bal_plain", "bal_salt", "height", "block_ts", "prev_block_hash"] {
        let x = step.get(nm).ok_or_else(|| format!(
            "missing block-level constant {} (required every step: bal_plain/bal_salt/height/block_ts/prev_block_hash)", nm))?;
        let v = if let Some(s) = x.as_str() { hv(s)? }
                else if let Some(n) = x.as_u64() { from_u64(n) }
                else { return Err(format!("block-level constant {} is neither 32B hex nor u64", nm)); };
        setv(&mut vals, nm.into(), v);
    }
    let has_cci = vals.get("xin_en_0").map(|v| v[0]).unwrap_or(0) != 0
               || vals.get("auth_en").map(|v| v[0]).unwrap_or(0) != 0;
    if has_cci {
        let yh = vals.get("yb_h_0").map(|v| v[0]).unwrap_or(0);
        let ge = if yh >= *hy_run { 1u64 } else { 0 };
        setu(&mut vals, "height_ge_0".into(), ge);
        if ge == 1 { *hy_run = yh; }
    }
    let _ = nchains;
    Ok(vals)
}
fn load_chains(doc: &Value) -> Result<Vec<String>, String> {
    if let Some(arr) = doc.get("chains").and_then(|x| x.as_array()) {
        let mut out = Vec::with_capacity(arr.len());
        for v in arr {
            let s = v.as_str().ok_or("chains contains a non-string")?;
            chain_id(s)?;
            out.push(s.to_string());
        }
        if out.is_empty() { return Err("chains must not be empty".into()); }
        return Ok(out);
    }
    if let Some(n) = doc.get("params").and_then(|p| p.get("n_src")).and_then(|x| x.as_u64()) {
        let n = n.max(1) as usize;
        return Ok((1..=n).map(|i| format!("x{}", i)).collect());
    }
    Err("missing the chains array (or params.n_src); it must be in the same order as model.SRC_CHAINS".into())
}
pub fn cmd_witness(input_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"reading vectors failed: {}\"}}", e); return 1; }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"JSON parse failed: {}\"}}", e); return 1; }
    };
    let depths = match Depths::from_json(doc.get("depths").unwrap_or(&Value::Null)) {
        Ok(d) => d,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"{}\"}}", e); return 1; }
    };
    let chains: Vec<String> = match load_chains(&doc) {
        Ok(c) => c,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("chains: {}", e)})); return 1; }
    };
    let wit_names: Vec<String> = doc.get("wit_names").and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let mut results = Vec::new();
    let mut total_mismatch = 0usize;
    if let Some(vecs) = doc.get("vectors").and_then(|x| x.as_array()) {
        for vec in vecs {
            let name = vec.get("name").and_then(|x| x.as_str()).unwrap_or("?").to_string();
            let trees = vec.get("trees").unwrap_or(&Value::Null);
            let mut uniq = match tree_from_json(trees.get("uniq").unwrap_or(&Value::Null), depths.k) {
                Ok(t) => t, Err(e) => { println!("{{\"ok\":false,\"msg\":\"uniq tree: {}\"}}", e); return 1; }
            };
            let mut utxo = match tree_from_json(trees.get("utxo").unwrap_or(&Value::Null), depths.d) {
                Ok(t) => t, Err(e) => { println!("{{\"ok\":false,\"msg\":\"utxo tree: {}\"}}", e); return 1; }
            };
            let mut mismatch = Vec::new();
            let steps = vec.get("steps").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let expected = vec.get("expected").and_then(|x| x.as_array()).cloned().unwrap_or_default();
            let mut hy_run = 0u64;
            for (si, step) in steps.iter().enumerate() {
                let vals = match make_tx_vals(step, &mut uniq, &mut utxo, &chains, &depths, chains.len(), &mut hy_run) {
                    Ok(v) => v,
                    Err(e) => {
                        results.push(serde_json::json!({"vector":name,"step":si,"error":e}));
                        total_mismatch += 1;
                        break;
                    }
                };
                let exp = expected.get(si).cloned().unwrap_or(Value::Null);
                for nm in &wit_names {
                    let got = vh(vals.get(nm).unwrap_or(&zero()));
                    let want = exp.get(nm).and_then(|x| x.as_str()).unwrap_or("");
                    if got != want {
                        mismatch.push(serde_json::json!({"field":nm,"got":got,"want":want}));
                    }
                }
            }
            total_mismatch += mismatch.len();
            results.push(serde_json::json!({
                "vector": name, "mismatches": mismatch.len(),
                "first": mismatch.iter().take(5).cloned().collect::<Vec<_>>()
            }));
        }
    }
    println!("{}", serde_json::json!({"ok": total_mismatch == 0,
        "total_mismatch": total_mismatch, "results": results}));
    if total_mismatch == 0 { 0 } else { 1 }
}
fn build_z0(block: &Value, depths: &Depths) -> Result<Vec<String>, String> {
    let hs = |k: &str| -> Result<Val, String> {
        block.get(k).and_then(|x| x.as_str()).ok_or_else(|| format!("missing block.{}", k))
            .and_then(hv)
    };
    let u = |k: &str| -> Result<u64, String> {
        block.get(k).and_then(|x| x.as_u64()).ok_or_else(|| format!("missing block.{} (integer)", k))
    };
    let xo_root = hs("xout_root")?;
    let xi_root = hs("xin_root")?;
    let utxo_root = hs("utxo_root")?;
    let balance_in = u("balance_in")?;
    let bal_salt = hs("bal_salt")?;
    let tree_y = hs("tree_y")?;
    let chain = chain_id(block.get("chain_id").and_then(|x| x.as_str()).ok_or("missing chain_id")?)?;
    let next_idx = u("next_idx")?;
    let balance_commit = hash_elems(&[from_u64(balance_in), bal_salt]);
    let v_in = if balance_in > 0 { 2u64 } else { 3u64 };
    let empty_tx_root = gadget::native_empty_root(depths.tx);
    let prev_hash = hs("prev_block_hash")?;
    let prev_height = u("prev_height")?;
    let prev_ts = u("prev_ts")?;
    let z: [Val; 19] = [
        xo_root, xi_root, utxo_root,
        balance_commit,
        from_u64(v_in),
        empty_tx_root,
        tree_y,
        zero(), zero(),
        chain,
        from_u64(next_idx),
        zero(), zero(), zero(), zero(),
        prev_hash,
        from_u64(prev_height),
        from_u64(prev_ts),
        xo_root,
    ];
    Ok(z.iter().map(vh).collect())
}
pub fn cmd_z0(input_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("reading input failed: {}", e)})); return 1; }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("JSON: {}", e)})); return 1; }
    };
    let depths = match Depths::from_json(doc.get("depths").unwrap_or(&Value::Null)) {
        Ok(d) => d,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e})); return 1; }
    };
    let z0 = match build_z0(doc.get("block").unwrap_or(&Value::Null), &depths) {
        Ok(z) => z,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e})); return 1; }
    };
    let mismatch = if let Some(exp) = doc.get("expected_z0").and_then(|x| x.as_array()) {
        let mut n = 0;
        for (i, (got, want)) in z0.iter().zip(exp.iter()).enumerate() {
            if got != want.as_str().unwrap_or("") {
                n += 1;
                println!("{}", serde_json::json!({"z0_mismatch":i,"got":got,"want":want}));
            }
        }
        n
    } else { 0 };
    println!("{}", serde_json::json!({"ok": mismatch == 0, "z0": z0, "mismatch": mismatch}));
    if mismatch == 0 { 0 } else { 1 }
}
pub fn cmd_payload(input_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"reading input failed: {}\"}}", e); return 1; }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"JSON parse failed: {}\"}}", e); return 1; }
    };
    let depths = match Depths::from_json(doc.get("depths").unwrap_or(&Value::Null)) {
        Ok(d) => d,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"{}\"}}", e); return 1; }
    };
    let chains: Vec<String> = match load_chains(&doc) {
        Ok(c) => c,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("chains: {}", e)})); return 1; }
    };
    let z0 = match build_z0(doc.get("block").unwrap_or(&Value::Null), &depths) {
        Ok(z) => z,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"z0: {}\"}}", e); return 1; }
    };
    let trees = doc.get("trees").unwrap_or(&Value::Null);
    let mut uniq = match tree_from_json(trees.get("uniq").unwrap_or(&Value::Null), depths.k) {
        Ok(t) => t, Err(e) => { println!("{{\"ok\":false,\"msg\":\"uniq tree: {}\"}}", e); return 1; }
    };
    let mut utxo = match tree_from_json(trees.get("utxo").unwrap_or(&Value::Null), depths.d) {
        Ok(t) => t, Err(e) => { println!("{{\"ok\":false,\"msg\":\"utxo tree: {}\"}}", e); return 1; }
    };
    let mut steps_hex: Vec<HashMap<String, String>> = Vec::new();
    let mut hy_run = 0u64;
    if let Some(steps) = doc.get("steps").and_then(|x| x.as_array()) {
        for step in steps {
            let vals = match make_tx_vals(step, &mut uniq, &mut utxo, &chains, &depths, chains.len(), &mut hy_run) {
                Ok(v) => v,
                Err(e) => { println!("{{\"ok\":false,\"msg\":\"step witness: {}\"}}", e); return 1; }
            };
            steps_hex.push(vals.iter().map(|(k, v)| (k.clone(), vh(v))).collect());
        }
    }
    let params = match crate::params_from(&args_params_from_doc(&doc)) {
        Ok(p) => p,
        Err(e) => { println!("{{\"ok\":false,\"msg\":\"params: {}\"}}", e); return 1; }
    };
    let states = match crate::chip::eval_states(&params, &z0, &steps_hex) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("eval_states: {}", e)})); return 1; }
    };
    let zn = states.last().cloned().unwrap_or_else(|| z0.clone());
    let circuit_id = doc.get("circuit_id").and_then(|x| x.as_str()).unwrap_or("x_step").to_string();
    println!("{}", serde_json::json!({
        "ok": true,
        "z0": z0,
        "zn": zn,
        "circuit_id": circuit_id,
        "num_steps": steps_hex.len(),
        "steps": steps_hex,
        "chip": true
    }));
    0
}
fn args_params_from_doc(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let prm = doc.get("params").unwrap_or(&Value::Null);
    let getn = |k: &str| -> Option<u64> { prm.get(k).and_then(|x| x.as_u64()) };
    if let (Some(k), Some(d), Some(tx), Some(y)) =
        (getn("kdepth"), getn("depth"), getn("txdepth"), getn("ydepth")) {
        let ty = getn("tree_y").unwrap_or(32);
        out.push("--depths".into());
        out.push(format!("{},{},{},{},{}", k, d, tx, y, ty));
        let n = getn("n_src").unwrap_or(3) as usize;
        let chains = (1..=n).map(|i| format!("x{}", i)).collect::<Vec<_>>().join(",");
        out.push("--chains".into()); out.push(chains);
        return out;
    }
    if let Some(d) = doc.get("depths") {
        let parts = ["k", "d", "tx", "y", "tree_y"].iter()
            .filter_map(|k| d.get(*k).and_then(|x| x.as_u64()).map(|v| v.to_string()))
            .collect::<Vec<_>>().join(",");
        out.push("--depths".into()); out.push(parts);
    }
    if let Some(c) = doc.get("chains").and_then(|x| x.as_array()) {
        let s = c.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(",");
        out.push("--chains".into()); out.push(s);
    }
    out
}
pub fn cmd_replay(input_path: &str, out_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e.to_string()})); return 1; }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e.to_string()})); return 1; }
    };
    let z0: Vec<String> = doc.get("z0").and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    let steps: Vec<HashMap<String, String>> = match serde_json::from_value(
        doc.get("steps").cloned().unwrap_or(Value::Null)) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("steps: {}", e)})); return 1; }
    };
    let params = match crate::params_from(&args_params_from_doc(&doc)) {
        Ok(p) => p,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("params: {}", e)})); return 1; }
    };
    let states = match crate::chip::eval_states(&params, &z0, &steps) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("eval_states: {}", e)})); return 1; }
    };
    let want_zn: Vec<String> = doc.get("zn").and_then(|x| x.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    let got_zn = states.last().cloned().unwrap_or_default();
    let mut mismatches = Vec::new();
    for i in 0..19 {
        let g = got_zn.get(i).map(|s| s.as_str()).unwrap_or("");
        let w = want_zn.get(i).map(|s| s.as_str()).unwrap_or("");
        if g != w { mismatches.push(serde_json::json!({"i":i,"got":g,"want":w})); }
    }
    if !out_path.is_empty() {
        let dump = serde_json::json!({
            "ok": mismatches.is_empty(), "states": states, "num_steps": steps.len(),
            "zn_ok": mismatches.is_empty(), "mismatches": mismatches.len(),
        });
        if let Err(e) = std::fs::write(out_path, dump.to_string()) {
            println!("{}", serde_json::json!({"ok": false, "msg": format!("writing {out_path} failed: {e}")}));
            return 1;
        }
        println!("{}", serde_json::json!({
            "ok": mismatches.is_empty(), "zn_ok": mismatches.is_empty(),
            "states_written": out_path, "num_steps": steps.len(),
        }));
        return if mismatches.is_empty() { 0 } else { 1 };
    }
    println!("{}", serde_json::json!({"ok": mismatches.is_empty(),
        "mismatches": mismatches.len(),
        "first": mismatches.iter().take(5).cloned().collect::<Vec<_>>(),
        "num_steps": steps.len()}));
    if mismatches.is_empty() { 0 } else { 1 }
}
pub fn cmd_gensteps(input_path: &str) -> i32 {
    let raw = match std::fs::read_to_string(input_path) {
        Ok(s) => s,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e.to_string()})); return 1; }
    };
    let doc: Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e.to_string()})); return 1; }
    };
    let depths = match Depths::from_json(doc.get("depths").unwrap_or(&Value::Null)) {
        Ok(d) => d,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e})); return 1; }
    };
    let chains: Vec<String> = match load_chains(&doc) {
        Ok(c) => c,
        Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("chains: {}", e)})); return 1; }
    };
    let trees = doc.get("trees").unwrap_or(&Value::Null);
    let mut uniq = match tree_from_json(trees.get("uniq").unwrap_or(&Value::Null), depths.k) {
        Ok(t) => t, Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e})); return 1; }
    };
    let mut utxo = match tree_from_json(trees.get("utxo").unwrap_or(&Value::Null), depths.d) {
        Ok(t) => t, Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":e})); return 1; }
    };
    let mut out_steps: Vec<serde_json::Map<String, Value>> = Vec::new();
    let mut tree_states: Vec<serde_json::Value> = Vec::new();
    let leaves_json = |t: &SparseTree| -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (&slot, v) in &t.leaves { m.insert(slot.to_string(), Value::String(vh(v))); }
        serde_json::Value::Object(m)
    };
    if let Some(steps) = doc.get("steps").and_then(|x| x.as_array()) {
        let mut hy_run = 0u64;
        for step in steps {
            let vals = match make_tx_vals(step, &mut uniq, &mut utxo, &chains, &depths, chains.len(), &mut hy_run) {
                Ok(v) => v,
                Err(e) => { println!("{}", serde_json::json!({"ok":false,"msg":format!("step: {}", e)})); return 1; }
            };
            let mut m = serde_json::Map::new();
            if let Some(names) = doc.get("wit_names").and_then(|x| x.as_array()) {
                for nm in names.iter().filter_map(|v| v.as_str()) {
                    m.insert(nm.to_string(), Value::String(vh(vals.get(nm).unwrap_or(&zero()))));
                }
            } else {
                for (k, v) in vals { m.insert(k, Value::String(vh(&v))); }
            }
            out_steps.push(m);
            let ul = leaves_json(&uniq);
            let tl = leaves_json(&utxo);
            let ur = vh(&uniq.root());
            let tr = vh(&utxo.root());
            tree_states.push(serde_json::json!({
                "uniq_leaves": ul,
                "utxo_leaves": tl,
                "uniq_root": ur,
                "utxo_root": tr
            }));
        }
    }
    uniq.occ.clear(); uniq.nodes.clear();
    for &l in uniq.leaves.keys() { for level in 0..=uniq.depth { uniq.occ.insert((level, occ_shift(l, level)), true); } }
    utxo.occ.clear(); utxo.nodes.clear();
    for &l in utxo.leaves.keys() { for level in 0..=utxo.depth { utxo.occ.insert((level, occ_shift(l, level)), true); } }
    println!("{}", serde_json::json!({
        "ok": true,
        "steps": out_steps,
        "tree_states": tree_states,
        "final_uniq_root": vh(&uniq.root()),
        "final_utxo_root": vh(&utxo.root())
    }));
    0
}
