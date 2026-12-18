use std::collections::{BTreeMap, HashSet};
use binius_frontend::{CircuitBuilder, Wire};
use crate::gadget::*;
#[allow(dead_code)]
pub const K_OUT: usize = 1;
#[allow(dead_code)]
pub const K_IN: usize = 1;
pub const K_USPEND: usize = 2;
pub const K_UCREATE: usize = 2;
pub const S_XOUT: usize = 0;
pub const S_XIN: usize = 1;
pub const S_UTXO: usize = 2;
pub const S_BAL: usize = 3;
pub const S_V: usize = 4;
pub const S_TXROOT: usize = 5;
pub const S_TREE_Y: usize = 6;
pub const S_HASH_Y: usize = 7;
pub const S_HEIGHT_Y: usize = 8;
pub const S_CHAIN: usize = 9;
pub const S_NEXT_IDX: usize = 10;
pub const S_TX_COUNT: usize = 11;
pub const S_AUTH_ACC: usize = 12;
pub const S_MINT: usize = 13;
pub const S_BURN: usize = 14;
pub const S_BLOCK_HASH: usize = 15;
pub const S_PREV_HEIGHT: usize = 16;
pub const S_PREV_TS: usize = 17;
pub const S_AUTH_ROOT: usize = 18;
pub const Z_LEN: usize = 19;
#[allow(dead_code)]
pub const STATE_NAMES: [&str; Z_LEN] = [
    "xout_root",
    "xin_root",
    "utxo_root",
    "balance",
    "v",
    "txroot",
    "tree_y",
    "hash_y",
    "height_y",
    "chain_id",
    "next_idx",
    "tx_count",
    "auth_acc",
    "auth_mint_sum",
    "auth_burn_sum",
    "block_hash",
    "prev_height",
    "prev_ts",
    "auth_root",
];
#[derive(Clone, Debug)]
pub struct Params {
    pub kdepth: usize,
    pub depth: usize,
    pub txdepth: usize,
    pub ydepth: usize,
    pub tree_y: usize,
    pub chains: Vec<u64>,
    pub k_tag: usize,
}
impl Params {
    pub fn xout_tag(&self) -> u64 {
        self.chains.len() as u64
    }
    pub fn auth_tag(&self) -> u64 {
        self.chains.len() as u64 + 1
    }
    pub fn sig(&self) -> String {
        format!(
            "k{}_d{}_t{}_y{}_ty{}_n{}",
            self.kdepth,
            self.depth,
            self.txdepth,
            self.ydepth,
            self.tree_y,
            self.chains.len()
        )
    }
}
pub fn fq_str(s: &str) -> u64 {
    debug_assert!(s.len() <= 8, "chain name exceeds 8 bytes, the circuit only takes word0: {s}");
    let mut v: u64 = 0;
    for (i, byte) in s.as_bytes().iter().enumerate().take(8) {
        v |= (*byte as u64) << (8 * i);
    }
    v
}
pub struct Ctx<'a> {
    pub b: &'a CircuitBuilder,
    pub p: Params,
    pub step_idx: usize,
    pub inout_mode: bool,
    pub order: Vec<(String, Val)>,
    pub vals: BTreeMap<(usize, String), Val>,
    fixed: HashSet<(usize, String)>,
}
impl<'a> Ctx<'a> {
    pub fn new(b: &'a CircuitBuilder, p: Params) -> Self {
        Self {
            b,
            p,
            step_idx: 0,
            inout_mode: false,
            order: Vec::new(),
            vals: BTreeMap::new(),
            fixed: HashSet::new(),
        }
    }
    pub fn w(&mut self, name: &str) -> Val {
        let key = (self.step_idx, name.to_owned());
        if let Some(v) = self.vals.get(&key) {
            return *v;
        }
        let v: Val = if self.inout_mode {
            std::array::from_fn(|_| self.b.add_inout())
        } else {
            std::array::from_fn(|_| self.b.add_witness())
        };
        if self.step_idx == 0 {
            self.order.push((name.to_owned(), v));
        }
        self.vals.insert(key, v);
        v
    }
    pub fn scalar(&mut self, name: &str) -> Wire {
        let v = self.w(name);
        if self.fixed.insert((self.step_idx, format!("{name}#u64"))) {
            let z = zero(self.b);
            self.b.assert_eq(format!("{name}.hi1"), v[1], z);
            self.b.assert_eq(format!("{name}.hi2"), v[2], z);
            self.b.assert_eq(format!("{name}.hi3"), v[3], z);
        }
        v[0]
    }
    pub fn bit(&mut self, name: &str) -> Wire {
        let w = self.scalar(name);
        if self.fixed.insert((self.step_idx, format!("{name}#bool"))) {
            let m = self.b.band(w, k(self.b, 1));
            self.b.assert_eq(format!("{name}.bool"), m, w);
        }
        w
    }
    pub fn eq(&self, name: &str, a: Val, c: Val) {
        for i in 0..4 {
            self.b.assert_eq(format!("{name}[{i}]"), a[i], c[i]);
        }
    }
    pub fn eq_cond(&self, name: &str, a: Val, c: Val, cond: Wire) {
        for i in 0..4 {
            self.b
                .assert_eq_cond(format!("{name}[{i}]"), a[i], c[i], cond);
        }
    }
    #[allow(dead_code)]
    pub fn assert_scalar(&self, name: &str, v: Val) {
        let z = zero(self.b);
        self.b.assert_eq(format!("{name}.s1"), v[1], z);
        self.b.assert_eq(format!("{name}.s2"), v[2], z);
        self.b.assert_eq(format!("{name}.s3"), v[3], z);
    }
}
#[inline]
fn msb(b: &CircuitBuilder, bit: Wire) -> Wire {
    b.shl(bit, 63)
}
#[inline]
fn alwaystrue(b: &CircuitBuilder) -> Wire {
    k(b, 1u64 << 63)
}
#[inline]
fn b01(b: &CircuitBuilder, x: Wire) -> Wire {
    b.shr(x, 63)
}
#[inline]
fn not01(b: &CircuitBuilder, bit: Wire) -> Wire {
    b.isub_bin_bout(one(b), bit, zero(b)).0
}
#[inline]
fn sub1(b: &CircuitBuilder, a: Wire, c: Wire) -> Wire {
    b.isub_bin_bout(a, c, zero(b)).0
}
#[inline]
fn add1(b: &CircuitBuilder, a: Wire, c: Wire) -> Wire {
    b.iadd_cin_cout(a, c, zero(b)).0
}
#[inline]
fn mux01(b: &CircuitBuilder, en: Wire, x: Wire) -> Wire {
    let mask = b.isub_bin_bout(zero(b), en, zero(b)).0;
    b.band(mask, x)
}
#[inline]
fn acc_add(b: &CircuitBuilder, lo: Wire, hi: Wire, x: Wire) -> (Wire, Wire) {
    let lo2 = b.iadd_cin_cout(lo, x, zero(b)).0;
    let carry = b01(b, b.icmp_ult(lo2, lo));
    (lo2, add1(b, hi, carry))
}
fn assert_no_overflow(b: &CircuitBuilder, name: &str, hi: Wire) {
    b.assert_eq(format!("{name}.hi0"), hi, zero(b));
}
fn range32(b: &CircuitBuilder, name: &str, x: Wire) {
    b.assert_eq(format!("{name}.r32"), b.shr(x, 32), zero(b));
}
fn bxor_val(b: &CircuitBuilder, a: Val, c: Val) -> Val {
    let mut out = [a[0]; crate::gadget::VAL_WORDS];
    for i in 0..crate::gadget::VAL_WORDS {
        out[i] = b.bxor(a[i], c[i]);
    }
    out
}
fn gated_insert(
    b: &CircuitBuilder,
    root_prev: Val,
    key: Val,
    sibs: &[Val],
    bits: &[Wire],
    en: Wire,
) -> Val {
    let empty_root = merkle(b, zero_val(b), sibs, bits);
    for i in 0..4 {
        b.assert_eq_cond(
            format!("gi.empty[{i}]"),
            empty_root[i],
            root_prev[i],
            msb(b, en),
        );
    }
    let key_root = merkle(b, key, sibs, bits);
    select_val(b, msb(b, en), key_root, root_prev)
}
fn gated_spend(
    b: &CircuitBuilder,
    root_prev: Val,
    key: Val,
    sibs: &[Val],
    bits: &[Wire],
    en: Wire,
) -> Val {
    let key_root = merkle(b, key, sibs, bits);
    for i in 0..4 {
        b.assert_eq_cond(format!("gs.key[{i}]"), key_root[i], root_prev[i], msb(b, en));
    }
    let del_root = merkle(b, zero_val(b), sibs, bits);
    select_val(b, msb(b, en), del_root, root_prev)
}
fn bit_of(b: &CircuitBuilder, v: Val, d: usize) -> Wire {
    let w = v[d / 64];
    b.band(b.shr(w, (d % 64) as u32), k(b, 1))
}
pub(crate) fn step(
    ctx: &mut Ctx,
    z: [Val; Z_LEN],
    empty_tx_root: [u64; crate::gadget::VAL_WORDS],
) -> [Val; Z_LEN] {
    let b = ctx.b;
    let p = ctx.p.clone();
    let xout_en = ctx.bit("xout_en_0");
    let xin_en = ctx.bit("xin_en_0");
    let us_en = [ctx.bit("us_en_0"), ctx.bit("us_en_1")];
    let uc_en = [ctx.bit("uc_en_0"), ctx.bit("uc_en_1")];
    let auth_en = ctx.bit("auth_en");
    let auth_burn = ctx.bit("auth_burn");
    let height_ge = ctx.bit("height_ge_0");
    let tx_bits: Vec<Wire> = (0..p.txdepth)
        .map(|d| ctx.bit(&format!("tx_bit_{d}")))
        .collect();
    let xin_h_bits: Vec<Wire> = (0..p.ydepth)
        .map(|d| ctx.bit(&format!("xin_h_bit_0_{d}")))
        .collect();
    let xin_tx_bits: Vec<Wire> = (0..p.txdepth)
        .map(|d| ctx.bit(&format!("xin_tx_bit_0_{d}")))
        .collect();
    let ybit_bits: Vec<Wire> = (0..p.tree_y)
        .map(|d| ctx.bit(&format!("ybit_bit_0_{d}")))
        .collect();
    let mut uniq_root = z[S_XOUT];
    for _i in 0..4 {
        b.assert_eq(&format!("uniq.xin_eq_xout{_i}"), z[S_XIN][_i], z[S_XOUT][_i]);
        b.assert_eq(&format!("uniq.auth_eq_xout{_i}"), z[S_AUTH_ROOT][_i], z[S_XOUT][_i]);
    }
    let mut utxo_root = z[S_UTXO];
    let chain = z[S_CHAIN][0];
    let height = ctx.scalar("height");
    let next_idx = z[S_NEXT_IDX][0];
    let txroot_in = z[S_TXROOT];
    let tree_y = z[S_TREE_Y];
    let at_first01 = b01(b, is_zero_val(b, u64val(b, z[S_TX_COUNT][0])));
    ctx.eq_cond("hash_y.in0", z[S_HASH_Y], zero_val(b), msb(b, at_first01));
    ctx.eq_cond("height_y.in0", u64val(b, z[S_HEIGHT_Y][0]), zero_val(b),
                msb(b, at_first01));
    let height_y_0 = z[S_HEIGHT_Y][0];
    let block_hash_in = z[S_BLOCK_HASH];
    let prev_height_w = z[S_PREV_HEIGHT][0];
    range32(b, "prev_height", prev_height_w);
    let prev_bh = ctx.w("prev_block_hash");
    let block_ts_w = ctx.scalar("block_ts");
    let prev_ts_w = z[S_PREV_TS][0];
    let first_h01 = b01(b, is_zero_val(b, u64val(b, height)));
    let cond_first = msb(b, at_first01);
    let cond_genesis = msb(b, b.band(at_first01, first_h01));
    let nz01 = b.band(at_first01, not01(b, first_h01));
    let cond_nz = msb(b, nz01);
    ctx.eq_cond("prev_bh.first", prev_bh, block_hash_in, cond_first);
    ctx.eq_cond("height.prev1", u64val(b, height),
                u64val(b, add1(b, prev_height_w, k(b, 1))), cond_nz);
    ctx.eq_cond("prev_height.genesis", u64val(b, prev_height_w), zero_val(b),
                cond_genesis);
    ctx.eq_cond("block_hash.genesis", block_hash_in, zero_val(b),
                cond_genesis);
    let ts_left = sub1(b, sub1(b, block_ts_w, prev_ts_w), one(b));
    range32(b, "ts.mono", mux01(b, nz01, ts_left));
    ctx.eq_cond("prev_ts.genesis", u64val(b, prev_ts_w), zero_val(b),
                cond_genesis);
    let balance_in = ctx.scalar("bal_plain");
    let bal_salt = ctx.w("bal_salt");
    let bal_commit = hash_parts(b, &[u64val(b, balance_in), bal_salt]);
    ctx.eq("bal_commit", bal_commit, z[S_BAL]);
    let no_cci = is_zero_val(b, tree_y);
    ctx.eq_cond("hash_y.zero", z[S_HASH_Y], zero_val(b), no_cci);
    ctx.eq_cond("height_y.zero", u64val(b, z[S_HEIGHT_Y][0]), zero_val(b), no_cci);
    ctx.eq_cond(
        "no_cci=>0",
        u64val(b, b01(b, no_cci)),
        zero_val(b),
        msb(b, xin_en),
    );
    let auth_op = ctx.scalar("auth_op");
    let auth_chain = ctx.w("auth_chain");
    let auth_el_amount = ctx.scalar("auth_el_amount");
    let auth_expiry = ctx.scalar("auth_expiry");
    let auth_nonce = ctx.w("auth_nonce");
    let auth_hash_c = hash_parts(
        b,
        &[
            u64val(b, auth_op),
            auth_chain,
            u64val(b, auth_el_amount),
            u64val(b, auth_expiry),
            auth_nonce,
        ],
    );
    let auth_hash = ctx.w("auth_hash");
    let auth_amt = ctx.scalar("auth_amt");
    b.assert_eq("auth*xin", b.band(auth_en, xin_en), zero(b));
    b.assert_eq("xout*xin", b.band(xout_en, xin_en), zero(b));
    b.assert_eq("xout*auth", b.band(xout_en, auth_en), zero(b));
    let xin_src = ctx.scalar("xin_src_0");
    let tag_src = b.select(msb(b, xin_en), xin_src, chain);
    let mut sels = Vec::new();
    for c in p.chains.iter() {
        let d = sub1(b, tag_src, k(b, *c));
        sels.push(b01(b, is_zero_val(b, u64val(b, d))));
    }
    let mut sel_sum = zero(b);
    for s in sels.iter() {
        sel_sum = add1(b, sel_sum, *s);
    }
    b.assert_eq("tag.onehot", sel_sum, one(b));
    let mut xin_tag_bits: Vec<Wire> = Vec::new();
    for t in 0..p.k_tag {
        let mut acc = zero(b);
        for (i, s) in sels.iter().enumerate() {
            if (i >> t) & 1 == 1 {
                acc = add1(b, acc, *s);
            }
        }
        b.assert_eq(&format!("tag.bool{t}"), b.band(acc, k(b, 1)), acc);
        xin_tag_bits.push(acc);
    }
    let txid_self = ctx.w("txid_self");
    let xout_txid = ctx.w("xout_txid_0");
    ctx.eq_cond("xout.txid_is_self", xout_txid, txid_self, msb(b, xout_en));
    let xout_dst = ctx.w("xout_dst_0");
    let xout_key = hash_parts(b, &[xout_txid, xout_dst]);
    let xin_ref = ctx.w("xin_ref_0");
    let xin_src_xo_dst = ctx.w("xin_src_xo_dst_0");
    let xin_key = hash_parts(b, &[xin_ref, xin_src_xo_dst]);
    let key_m = select_val(
        b, msb(b, auth_en), auth_hash_c,
        select_val(b, msb(b, xout_en), xout_key, xin_key));
    let mut tag_m: Vec<Wire> = Vec::new();
    for t in 0..p.k_tag {
        let a = k(b, (p.auth_tag() >> t) & 1);
        let x = k(b, (p.xout_tag() >> t) & 1);
        let xb = if t < xin_tag_bits.len() { xin_tag_bits[t] } else { zero(b) };
        tag_m.push(b.select(msb(b, auth_en), a,
                            b.select(msb(b, xout_en), x, xb)));
    }
    let xout_sibs: Vec<Val> = (0..p.kdepth)
        .map(|d| ctx.w(&format!("xout_sib_0_{d}")))
        .collect();
    let xin_sibs: Vec<Val> = (0..p.kdepth)
        .map(|d| ctx.w(&format!("xin_sib_0_{d}")))
        .collect();
    let sibs_m: Vec<Val> = (0..p.kdepth)
        .map(|d| select_val(b, msb(b, xout_en), xout_sibs[d], xin_sibs[d]))
        .collect();
    let mut bits_m: Vec<Wire> = (0..p.kdepth - p.k_tag)
        .map(|d| msb(b, bit_of(b, key_m, d)))
        .collect();
    for t in tag_m.iter() {
        bits_m.push(msb(b, *t));
    }
    let en_m = b.bxor(b.bxor(xout_en, xin_en), auth_en);
    uniq_root = gated_insert(b, uniq_root, key_m, &sibs_m, &bits_m, en_m);
    let xin_h_c = ctx.scalar("xin_h_c_0");
    let xin_h_h = ctx.scalar("xin_h_h_0");
    let xin_h_p = ctx.w("xin_h_p_0");
    let xin_h_t = ctx.w("xin_h_t_0");
    let xin_h_k = ctx.w("xin_h_k_0");
    let yb_c = ctx.scalar("yb_c_0");
    let yb_h = ctx.scalar("yb_h_0");
    let yb_p = ctx.w("yb_p_0");
    let yb_r = ctx.w("yb_r_0");
    let yb_t = ctx.scalar("yb_t_0");
    let en_y = b.bxor(xin_en, auth_en);
    let src_hdr = hash_parts(
        b,
        &[
            u64val(b, xin_h_c),
            u64val(b, xin_h_h),
            xin_h_p,
            xin_h_t,
            xin_h_k,
        ],
    );
    let y_leaf = select_val(b, msb(b, auth_en), auth_hash_c, src_hdr);
    let h_sibs: Vec<Val> = (0..p.ydepth)
        .map(|d| ctx.w(&format!("xin_h_sib_0_{d}")))
        .collect();
    let h_bits: Vec<Wire> = xin_h_bits.iter().map(|x| msb(b, *x)).collect();
    let r_y = merkle(b, y_leaf, &h_sibs, &h_bits);
    ctx.eq_cond("spv.root_y", r_y, yb_r, msb(b, en_y));
    let y_hdr = hash_parts(
        b,
        &[u64val(b, yb_c), u64val(b, yb_h), yb_p, yb_r, u64val(b, yb_t)],
    );
    let y_sibs: Vec<Val> = (0..p.tree_y)
        .map(|d| ctx.w(&format!("ybit_sib_0_{d}")))
        .collect();
    let y_bits: Vec<Wire> = ybit_bits.iter().map(|x| msb(b, *x)).collect();
    let r_tree = merkle(b, y_hdr, &y_sibs, &y_bits);
    ctx.eq_cond("spv.tree_y", r_tree, tree_y, msb(b, en_y));
    let mut ybit_idx = zero(b);
    for d in 0..p.tree_y {
        ybit_idx = add1(b, ybit_idx, mux01(b, ybit_bits[d], k(b, 1u64 << d)));
    }
    ctx.eq_cond(
        "spv.slot==height",
        u64val(b, ybit_idx),
        u64val(b, yb_h),
        msb(b, en_y),
    );
    let diff = sub1(b, yb_h, height_y_0);
    let gate = b.band(height_ge, en_y);
    range32(b, "roll.forward", mux01(b, gate, diff));
    let back = sub1(b, height_y_0, yb_h);
    range32(b, "roll.backward", mux01(b, not01(b, gate), back));
    let height_y = b.select(msb(b, gate), yb_h, height_y_0);
    let mut hash_y = z[S_HASH_Y];
    hash_y = select_val(b, msb(b, gate), y_hdr, hash_y);
    ctx.eq_cond(
        "spv.src==hdr.chain",
        u64val(b, xin_src),
        u64val(b, xin_h_c),
        msb(b, xin_en),
    );
    ctx.eq_cond(
        "spv.dst==self",
        xin_src_xo_dst,
        u64val(b, chain),
        msb(b, xin_en),
    );
    let is_self = is_zero_val(b, u64val(b, sub1(b, xin_src, chain)));
    ctx.eq_cond(
        "spv.src!=self",
        u64val(b, b01(b, is_self)),
        zero_val(b),
        msb(b, xin_en),
    );
    let tx_sibs: Vec<Val> = (0..p.txdepth)
        .map(|d| ctx.w(&format!("xin_tx_sib_0_{d}")))
        .collect();
    let txb: Vec<Wire> = xin_tx_bits.iter().map(|x| msb(b, *x)).collect();
    let r_tx = merkle(b, xin_ref, &tx_sibs, &txb);
    ctx.eq_cond("spv.tx@txroot", r_tx, xin_h_t, msb(b, xin_en));
    let n_in_src = ctx.scalar("xin_src_n_in_0");
    let n_out_src = ctx.scalar("xin_src_n_out_0");
    let in_ref = [ctx.w("xin_src_in0_ref_0"), ctx.w("xin_src_in1_ref_0")];
    let in_idx = [
        ctx.scalar("xin_src_in0_idx_0"),
        ctx.scalar("xin_src_in1_idx_0"),
    ];
    let in_src = [ctx.w("xin_src_in0_src_0"), ctx.w("xin_src_in1_src_0")];
    let lo_amt = [
        ctx.scalar("xin_src_lo0_amt_0"),
        ctx.scalar("xin_src_lo1_amt_0"),
    ];
    let lo_pub = [ctx.w("xin_src_lo0_pub_0"), ctx.w("xin_src_lo1_pub_0")];
    let lo_dst = [ctx.w("xin_src_lo0_dst_0"), ctx.w("xin_src_lo1_dst_0")];
    let xo_amt = ctx.scalar("xin_src_xo_amt_0");
    let xo_pub = ctx.w("xin_src_xo_pub_0");
    let xo_dst = ctx.w("xin_src_xo_dst_0");
    let src_ts = ctx.scalar("xin_src_ts_0");
    let src_auth = ctx.w("xin_src_auth_0");
    let src_txid = hash_parts(
        b,
        &[
            u64val(b, xin_src),
            u64val(b, n_in_src),
            u64val(b, n_out_src),
            in_ref[0],
            u64val(b, in_idx[0]),
            in_src[0],
            in_ref[1],
            u64val(b, in_idx[1]),
            in_src[1],
            u64val(b, lo_amt[0]),
            lo_pub[0],
            lo_dst[0],
            u64val(b, lo_amt[1]),
            lo_pub[1],
            lo_dst[1],
            u64val(b, xo_amt),
            xo_pub,
            xo_dst,
            u64val(b, src_ts),
            src_auth,
        ],
    );
    ctx.eq_cond("cci.src_txid", src_txid, xin_ref, msb(b, xin_en));
    let xin_amt = ctx.scalar("xin_amt_0");
    ctx.eq_cond(
        "cci.src_amount",
        u64val(b, xin_amt),
        u64val(b, xo_amt),
        msb(b, xin_en),
    );
    let names_out = [
        "xout_txid_0",
        "xout_dst_0",
        "xout_amt_0",
        "xout_pub_0",
    ];
    let names_xin = ["xin_ref_0", "xin_idx_0", "xin_src_0", "xin_amt_0"];
    let names_yhdr = [
        "xin_h_c_0",
        "xin_h_h_0",
        "xin_h_p_0",
        "xin_h_t_0",
        "xin_h_k_0",
    ];
    let names_yb = ["yb_c_0", "yb_h_0", "yb_p_0", "yb_r_0", "yb_t_0"];
    let names_src = [
        "xin_src_n_in_0",
        "xin_src_n_out_0",
        "xin_src_ts_0",
        "xin_src_auth_0",
        "xin_src_in0_ref_0",
        "xin_src_in0_idx_0",
        "xin_src_in0_src_0",
        "xin_src_in1_ref_0",
        "xin_src_in1_idx_0",
        "xin_src_in1_src_0",
        "xin_src_lo0_amt_0",
        "xin_src_lo0_pub_0",
        "xin_src_lo0_dst_0",
        "xin_src_lo1_amt_0",
        "xin_src_lo1_pub_0",
        "xin_src_lo1_dst_0",
        "xin_src_xo_amt_0",
        "xin_src_xo_pub_0",
        "xin_src_xo_dst_0",
    ];
    let names_auth = [
        "auth_amt",
        "auth_burn",
        "auth_op",
        "auth_chain",
        "auth_el_amount",
        "auth_expiry",
        "auth_nonce",
    ];
    let g_out = not01(b, xout_en);
    let g_xin = not01(b, xin_en);
    let g_y = not01(b, en_y);
    let g_auth = not01(b, auth_en);
    for nm in names_out.iter() {
        let v = ctx.w(nm);
        ctx.eq_cond(&format!("mz.{nm}"), v, zero_val(b), msb(b, g_out));
    }
    for nm in names_xin.iter() {
        let v = ctx.w(nm);
        ctx.eq_cond(&format!("mz.{nm}"), v, zero_val(b), msb(b, g_xin));
    }
    for nm in names_yhdr.iter().chain(names_yb.iter()) {
        let v = ctx.w(nm);
        ctx.eq_cond(&format!("mz.{nm}"), v, zero_val(b), msb(b, g_y));
    }
    for nm in names_src.iter() {
        let v = ctx.w(nm);
        ctx.eq_cond(&format!("mz.{nm}"), v, zero_val(b), msb(b, g_xin));
    }
    for nm in names_auth.iter() {
        let v = ctx.w(nm);
        ctx.eq_cond(&format!("mz.{nm}"), v, zero_val(b), msb(b, g_auth));
    }
    for j in 0..K_USPEND {
        let g = not01(b, us_en[j]);
        for f in ["txid", "idx", "slot", "amt", "src"] {
            let v = ctx.w(&format!("us_{f}_{j}"));
            ctx.eq_cond(&format!("mz.us_{f}_{j}"), v, zero_val(b), msb(b, g));
        }
    }
    for j in 0..K_UCREATE {
        let g = not01(b, uc_en[j]);
        for f in ["txid", "idx", "slot", "amt", "pub", "dst"] {
            let v = ctx.w(&format!("uc_{f}_{j}"));
            ctx.eq_cond(&format!("mz.uc_{f}_{j}"), v, zero_val(b), msb(b, g));
        }
    }
    ctx.eq_cond(
        "mz.height_ge",
        u64val(b, height_ge),
        zero_val(b),
        msb(b, g_y),
    );
    let spv_en = ctx.scalar("xin_spv_en_0");
    b.assert_eq("spv_en==xin_en", spv_en, xin_en);
    for nm in ["us_en_0", "us_en_1", "xout_en_0", "uc_en_1"] {
        let v = ctx.scalar(nm);
        ctx.eq_cond(&format!("shape.cci.{nm}"), u64val(b, v), zero_val(b), msb(b, xin_en));
    }
    for nm in ["us_en_1", "uc_en_0", "uc_en_1"] {
        let v = ctx.scalar(nm);
        ctx.eq_cond(&format!("shape.cco.{nm}"), u64val(b, v), zero_val(b), msb(b, xout_en));
    }
    let uc_amt = [ctx.scalar("uc_amt_0"), ctx.scalar("uc_amt_1")];
    let xout_amt = ctx.scalar("xout_amt_0");
    let us_amt = [ctx.scalar("us_amt_0"), ctx.scalar("us_amt_1")];
    let us_slot = [ctx.scalar("us_slot_0"), ctx.scalar("us_slot_1")];
    let uc_slot = [ctx.scalar("uc_slot_0"), ctx.scalar("uc_slot_1")];
    let us_txid = [ctx.w("us_txid_0"), ctx.w("us_txid_1")];
    let us_idx = [ctx.scalar("us_idx_0"), ctx.scalar("us_idx_1")];
    let us_src = [ctx.w("us_src_0"), ctx.w("us_src_1")];
    let uc_txid = [ctx.w("uc_txid_0"), ctx.w("uc_txid_1")];
    let uc_idx = [ctx.scalar("uc_idx_0"), ctx.scalar("uc_idx_1")];
    let uc_pub = [ctx.w("uc_pub_0"), ctx.w("uc_pub_1")];
    let uc_dst = [ctx.w("uc_dst_0"), ctx.w("uc_dst_1")];
    let xout_pub = ctx.w("xout_pub_0");
    let xout_dst = ctx.w("xout_dst_0");
    ctx.eq_cond(
        "cci.one_out",
        u64val(b, uc_en[0]),
        u64val(b, one(b)),
        msb(b, xin_en),
    );
    ctx.eq_cond(
        "cci.amt",
        u64val(b, xin_amt),
        u64val(b, uc_amt[0]),
        msb(b, xin_en),
    );
    ctx.eq_cond(
        "cco.one_in",
        u64val(b, us_en[0]),
        u64val(b, one(b)),
        msb(b, xout_en),
    );
    ctx.eq_cond(
        "cco.amt",
        u64val(b, us_amt[0]),
        u64val(b, xout_amt),
        msb(b, xout_en),
    );
    let ab = b.band(auth_en, auth_burn);
    let g_mint = b.bxor(auth_en, ab);
    for j in 1..K_UCREATE {
        ctx.eq_cond(
            &format!("mint.uc{j}"),
            u64val(b, uc_en[j]),
            zero_val(b),
            msb(b, g_mint),
        );
    }
    for j in 1..K_USPEND {
        ctx.eq_cond(
            &format!("burn.us{j}"),
            u64val(b, us_en[j]),
            zero_val(b),
            msb(b, ab),
        );
    }
    for j in 0..K_UCREATE {
        ctx.eq_cond(
            &format!("uc.dst==chain.{j}"),
            uc_dst[j],
            u64val(b, chain),
            msb(b, uc_en[j]),
        );
    }
    let xo_self = is_zero_val(b, u64val(b, sub1(b, xout_dst[0], chain)));
    ctx.eq_cond(
        "xout.dst!=chain",
        u64val(b, b01(b, xo_self)),
        zero_val(b),
        msb(b, xout_en),
    );
    for j in 0..K_USPEND {
        ctx.eq_cond(
            &format!("us.src==chain.{j}"),
            us_src[j],
            u64val(b, chain),
            msb(b, us_en[j]),
        );
    }
    for j in 0..K_UCREATE {
        ctx.eq_cond(
            &format!("uc.txid==self.{j}"),
            uc_txid[j],
            txid_self,
            msb(b, uc_en[j]),
        );
    }
    ctx.eq_cond("uc.idx0", u64val(b, uc_idx[0]), zero_val(b), msb(b, uc_en[0]));
    ctx.eq_cond(
        "uc.idx1",
        u64val(b, uc_idx[1]),
        u64val(b, one(b)),
        msb(b, uc_en[1]),
    );
    ctx.eq_cond(
        "uc.en1=>en0",
        u64val(b, uc_en[0]),
        u64val(b, one(b)),
        msb(b, uc_en[1]),
    );
    let xin_idx = ctx.scalar("xin_idx_0");
    ctx.eq_cond(
        "xin.idx==n_out-1",
        u64val(b, xin_idx),
        u64val(b, sub1(b, n_out_src, one(b))),
        msb(b, xin_en),
    );
    for j in 0..K_USPEND {
        let key = hash_parts(
            b,
            &[us_txid[j], u64val(b, us_idx[j]), u64val(b, us_amt[j])],
        );
        let sibs: Vec<Val> = (0..p.depth)
            .map(|d| ctx.w(&format!("us_sib_{j}_{d}")))
            .collect();
        let bits: Vec<Wire> = (0..p.depth)
            .map(|d| msb(b, bit_of(b, u64val(b, us_slot[j]), d)))
            .collect();
        utxo_root = gated_spend(b, utxo_root, key, &sibs, &bits, us_en[j]);
    }
    for j in 0..K_UCREATE {
        let key = hash_parts(
            b,
            &[uc_txid[j], u64val(b, uc_idx[j]), u64val(b, uc_amt[j])],
        );
        let sibs: Vec<Val> = (0..p.depth)
            .map(|d| ctx.w(&format!("uc_sib_{j}_{d}")))
            .collect();
        let bits: Vec<Wire> = (0..p.depth)
            .map(|d| msb(b, bit_of(b, u64val(b, uc_slot[j]), d)))
            .collect();
        utxo_root = gated_insert(b, utxo_root, key, &sibs, &bits, uc_en[j]);
    }
    ctx.eq_cond(
        "next_idx.slot0",
        u64val(b, uc_slot[0]),
        u64val(b, next_idx),
        msb(b, uc_en[0]),
    );
    ctx.eq_cond(
        "next_idx.slot1",
        u64val(b, uc_slot[1]),
        u64val(b, add1(b, next_idx, uc_en[0])),
        msb(b, uc_en[1]),
    );
    let next_idx_out = add1(b, add1(b, next_idx, uc_en[0]), uc_en[1]);
    let tx_chain = ctx.scalar("tx_chain");
    let tx_ts = ctx.scalar("tx_ts");
    let n_in = add1(b, add1(b, xin_en, us_en[0]), us_en[1]);
    let n_out = add1(b, add1(b, uc_en[0], uc_en[1]), xout_en);
    let in0_ref = bxor_val(b, us_txid[0], xin_ref);
    let in0_idx = u64val(b, add1(b, us_idx[0], xin_idx));
    let in0_src = bxor_val(b, us_src[0], u64val(b, xin_src));
    let txid_c = hash_parts(
        b,
        &[
            u64val(b, tx_chain),
            u64val(b, n_in),
            u64val(b, n_out),
            in0_ref,
            in0_idx,
            in0_src,
            us_txid[1],
            u64val(b, us_idx[1]),
            us_src[1],
            u64val(b, uc_amt[0]),
            uc_pub[0],
            uc_dst[0],
            u64val(b, uc_amt[1]),
            uc_pub[1],
            uc_dst[1],
            u64val(b, xout_amt),
            xout_pub,
            xout_dst,
            u64val(b, tx_ts),
            auth_hash,
        ],
    );
    ctx.eq("txid.self", txid_c, txid_self);
    ctx.eq_cond(
        "tx.chain==chain",
        u64val(b, tx_chain),
        u64val(b, chain),
        alwaystrue(b),
    );
    ctx.eq_cond(
        "auth_hash.zero",
        auth_hash,
        zero_val(b),
        msb(b, g_auth),
    );
    ctx.eq_cond(
        "auth.amount==amt",
        u64val(b, auth_el_amount),
        u64val(b, auth_amt),
        msb(b, auth_en),
    );
    ctx.eq_cond(
        "auth.chain==chain",
        auth_chain,
        u64val(b, chain),
        msb(b, auth_en),
    );
    ctx.eq_cond("auth.hash", auth_hash_c, auth_hash, msb(b, auth_en));
    ctx.eq_cond(
        "auth.op==1+burn",
        u64val(b, auth_op),
        u64val(b, add1(b, one(b), auth_burn)),
        msb(b, auth_en),
    );
    let exp_left = sub1(b, sub1(b, auth_expiry, height), one(b));
    range32(b, "auth.expiry", mux01(b, auth_en, exp_left));
    let auth_acc = z[S_AUTH_ACC];
    let auth_fold = hash_parts(b, &[auth_acc, auth_hash]);
    let auth_acc_out = select_val(b, msb(b, auth_en), auth_fold, auth_acc);
    let ab_amt = mux01(b, auth_burn, auth_amt);
    let mint_add = sub1(b, auth_amt, ab_amt);
    let mint_out = add1(b, z[S_MINT][0], mint_add);
    let burn_out = add1(b, z[S_BURN][0], ab_amt);
    for j in 0..K_UCREATE {
        let z0 = is_zero_val(b, u64val(b, uc_amt[j]));
        ctx.eq_cond(
            &format!("uc.amt!=0.{j}"),
            u64val(b, b01(b, z0)),
            zero_val(b),
            msb(b, uc_en[j]),
        );
    }
    {
        let z0 = is_zero_val(b, u64val(b, xout_amt));
        ctx.eq_cond(
            "xout.amt!=0",
            u64val(b, b01(b, z0)),
            zero_val(b),
            msb(b, xout_en),
        );
        let z1 = is_zero_val(b, xout_dst);
        ctx.eq_cond(
            "xout.dst!=0",
            u64val(b, b01(b, z1)),
            zero_val(b),
            msb(b, xout_en),
        );
        let z2 = is_zero_val(b, u64val(b, auth_amt));
        ctx.eq_cond(
            "auth.amt!=0",
            u64val(b, b01(b, z2)),
            zero_val(b),
            msb(b, auth_en),
        );
    }
    let sel = |en: Wire, amt: Wire| mux01(b, en, amt);
    let (mut lo_l, mut hi_l) = (zero(b), zero(b));
    for j in 0..K_USPEND {
        let (a, c) = acc_add(b, lo_l, hi_l, sel(us_en[j], us_amt[j]));
        lo_l = a;
        hi_l = c;
    }
    let (a, c) = acc_add(b, lo_l, hi_l, sel(xin_en, xin_amt));
    lo_l = a;
    hi_l = c;
    let auth_src = mux01(b, auth_en, sub1(b, auth_amt, ab_amt));
    let auth_sink = mux01(b, auth_en, ab_amt);
    let (a, c) = acc_add(b, lo_l, hi_l, auth_src);
    lo_l = a;
    hi_l = c;
    let (mut lo_r, mut hi_r) = (zero(b), zero(b));
    for j in 0..K_UCREATE {
        let (a, c) = acc_add(b, lo_r, hi_r, sel(uc_en[j], uc_amt[j]));
        lo_r = a;
        hi_r = c;
    }
    let (a, c) = acc_add(b, lo_r, hi_r, sel(xout_en, xout_amt));
    lo_r = a;
    hi_r = c;
    let (a, c) = acc_add(b, lo_r, hi_r, auth_sink);
    lo_r = a;
    hi_r = c;
    assert_no_overflow(b, "conservation.l", hi_l);
    assert_no_overflow(b, "conservation.r", hi_r);
    b.assert_eq("conservation.sum", lo_l, lo_r);
    let (mut lo_in, mut hi_in) = (zero(b), zero(b));
    let (a, c) = acc_add(b, lo_in, hi_in, balance_in);
    lo_in = a;
    hi_in = c;
    let (a, c) = acc_add(b, lo_in, hi_in, sel(xin_en, xin_amt));
    lo_in = a;
    hi_in = c;
    let (a, c) = acc_add(b, lo_in, hi_in, auth_src);
    lo_in = a;
    hi_in = c;
    assert_no_overflow(b, "balance.in", hi_in);
    let (mut lo_out, mut hi_out) = (zero(b), zero(b));
    let (a, c) = acc_add(b, lo_out, hi_out, sel(xout_en, xout_amt));
    lo_out = a;
    hi_out = c;
    let (a, c) = acc_add(b, lo_out, hi_out, auth_sink);
    lo_out = a;
    hi_out = c;
    assert_no_overflow(b, "balance.out", hi_out);
    b.assert_true("balance.nonneg", b.icmp_uge(lo_in, lo_out));
    let balance_out = b.isub_bin_bout(lo_in, lo_out, zero(b)).0;
    let bal_commit_out = hash_parts(b, &[u64val(b, balance_out), bal_salt]);
    let bal_nz_out = is_zero_val(b, u64val(b, balance_out));
    let v_out = add1(b, k(b, 2), b01(b, bal_nz_out));
    let bal_nz_in = is_zero_val(b, u64val(b, balance_in));
    let tx_count = z[S_TX_COUNT][0];
    let first = b01(b, is_zero_val(b, u64val(b, tx_count)));
    ctx.eq_cond(
        "v.entry",
        z[S_V],
        u64val(b, add1(b, k(b, 2), b01(b, bal_nz_in))),
        msb(b, first),
    );
    ctx.eq_cond(
        "txroot.first",
        txroot_in,
        cval(b, empty_tx_root),
        msb(b, first),
    );
    let tx_sib_root: Vec<Val> = (0..p.txdepth)
        .map(|d| ctx.w(&format!("tx_sib_{d}")))
        .collect();
    let txb_msb: Vec<Wire> = tx_bits.iter().map(|x| msb(b, *x)).collect();
    let r_empty = merkle(b, zero_val(b), &tx_sib_root, &txb_msb);
    ctx.eq("txroot.cont", r_empty, txroot_in);
    let txroot_out = merkle(b, txid_self, &tx_sib_root, &txb_msb);
    let mut tx_idx = zero(b);
    for d in 0..p.txdepth {
        tx_idx = add1(b, tx_idx, mux01(b, tx_bits[d], k(b, 1u64 << d)));
    }
    b.assert_eq("tx.slot==count", tx_idx, tx_count);
    let tx_count_out = add1(b, tx_count, one(b));
    [
        uniq_root,
        uniq_root,
        utxo_root,
        bal_commit_out,
        u64val(b, v_out),
        txroot_out,
        tree_y,
        hash_y,
        u64val(b, height_y),
        u64val(b, chain),
        u64val(b, next_idx_out),
        u64val(b, tx_count_out),
        auth_acc_out,
        u64val(b, mint_out),
        u64val(b, burn_out),
        hash_parts(b, &[u64val(b, chain), u64val(b, height), prev_bh,
                        txroot_out, u64val(b, block_ts_w)]),
        u64val(b, height),
        u64val(b, block_ts_w),
        uniq_root,
    ]
}
