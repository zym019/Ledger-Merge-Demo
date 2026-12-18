use std::sync::OnceLock;
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), not(any(feature = "hash-sha256", feature = "hash-sha3"))))]
use binius_circuits::blake3::blake3_fixed;
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha256"))]
use binius_circuits::sha256::sha256_fixed;
#[cfg(feature = "width-384")]
use binius_circuits::sha3::fixed_length::sha3_384;
#[cfg(feature = "width-512")]
use binius_circuits::sha3::fixed_length::sha3_512;
use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};
#[cfg(all(feature = "hash-sha256", feature = "hash-sha3"))]
compile_error!("hash-sha256 and hash-sha3 are mutually exclusive: one binary carries one hash");
#[cfg(all(any(feature = "hash-sha256", feature = "hash-sha3"), any(feature = "width-384", feature = "width-512")))]
compile_error!("hash-sha256/hash-sha3 apply to the 256-bit width only; width-384/width-512 already fix sha3-384/sha3-512");
#[cfg(all(not(feature = "width-384"), not(feature = "width-512")))]
pub const VAL_WORDS: usize = 4;
#[cfg(feature = "width-384")]
pub const VAL_WORDS: usize = 6;
#[cfg(feature = "width-512")]
pub const VAL_WORDS: usize = 8;
pub const HASH_BYTES: usize = VAL_WORDS * 8;
pub type Val = [Wire; VAL_WORDS];
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), not(any(feature = "hash-sha256", feature = "hash-sha3"))))]
pub const HASH_TAG: &str = "blake3";
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha256"))]
pub const HASH_TAG: &str = "sha256";
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha3"))]
pub const HASH_TAG: &str = "sha3";
#[cfg(feature = "width-384")]
pub const HASH_TAG: &str = "sha3-384";
#[cfg(feature = "width-512")]
pub const HASH_TAG: &str = "sha3-512";
pub const SUPPORTED: &[&str] = &[HASH_TAG];
#[cfg(all(not(feature = "width-384"), not(feature = "width-512")))]
pub const WIDTH_BITS: usize = 256;
#[cfg(feature = "width-384")]
pub const WIDTH_BITS: usize = 384;
#[cfg(feature = "width-512")]
pub const WIDTH_BITS: usize = 512;
pub fn hash_tag() -> &'static str {
    static CHECK: OnceLock<()> = OnceLock::new();
    CHECK.get_or_init(|| {
        let raw = std::env::var("POC_HASH").unwrap_or_default();
        let v = raw.trim().to_lowercase();
        if !v.is_empty() && v != HASH_TAG {
            panic!(
                "POC_HASH={:?} but this {} bit binary is compiled for {}; \
                 run the matching binary (one binary per hash) or unset POC_HASH",
                raw, WIDTH_BITS, HASH_TAG
            );
        }
    });
    HASH_TAG
}
pub fn max_chunk() -> usize {
    match HASH_TAG {
        "blake3" => 64,
        _ => 16,
    }
}
#[inline]
pub fn k(b: &CircuitBuilder, v: u64) -> Wire {
    b.add_constant_64(v)
}
#[inline]
pub fn zero(b: &CircuitBuilder) -> Wire {
    b.add_constant(Word::ZERO)
}
#[inline]
pub fn one(b: &CircuitBuilder) -> Wire {
    b.add_constant_64(1)
}
#[inline]
pub fn cval(b: &CircuitBuilder, v: [u64; VAL_WORDS]) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    for i in 0..VAL_WORDS {
        out[i] = k(b, v[i]);
    }
    out
}
#[inline]
pub fn zero_val(b: &CircuitBuilder) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    for i in 0..VAL_WORDS {
        out[i] = zero(b);
    }
    out
}
#[inline]
pub fn u64val(b: &CircuitBuilder, x: Wire) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    out[0] = x;
    out
}
pub fn bswap32(b: &CircuitBuilder, x: Wire) -> Wire {
    let x = b.band(x, k(b, 0xFFFF_FFFF));
    let b0 = b.shl(b.band(x, k(b, 0xFF)), 24);
    let b1 = b.shl(b.band(x, k(b, 0x0000_FF00)), 8);
    let b2 = b.shr(b.band(x, k(b, 0x00FF_0000)), 8);
    let b3 = b.shr(b.band(x, k(b, 0xFF00_0000)), 24);
    b.bxor_multi(&[b0, b1, b2, b3])
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512")))]
pub fn digest_to_val(b: &CircuitBuilder, d: [Wire; 8]) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    for j in 0..VAL_WORDS {
        let lo = bswap32(b, d[2 * j]);
        let hi = bswap32(b, d[2 * j + 1]);
        out[j] = b.bxor(lo, b.shl(hi, 32));
    }
    out
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512")))]
pub fn digest_to_val_le(b: &CircuitBuilder, d: [Wire; 8]) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    for j in 0..VAL_WORDS {
        let lo = b.band(d[2 * j], k(b, 0xFFFF_FFFF));
        let hi = b.band(d[2 * j + 1], k(b, 0xFFFF_FFFF));
        out[j] = b.bxor(lo, b.shl(hi, 32));
    }
    out
}
pub fn hash_parts(b: &CircuitBuilder, parts: &[Val]) -> Val {
    #[cfg(all(not(feature = "width-384"), not(feature = "width-512"), not(any(feature = "hash-sha256", feature = "hash-sha3"))))]
    {
        hash_parts_blake3(b, parts)
    }
    #[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha256"))]
    {
        hash_parts_sha256(b, parts)
    }
    #[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha3"))]
    {
        hash_parts_sha3(b, parts)
    }
    #[cfg(feature = "width-384")]
    {
        hash_parts_sha3_384(b, parts)
    }
    #[cfg(feature = "width-512")]
    {
        hash_parts_sha3_512(b, parts)
    }
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), not(any(feature = "hash-sha256", feature = "hash-sha3"))))]
fn hash_parts_blake3(b: &CircuitBuilder, parts: &[Val]) -> Val {
    let mut msg: Vec<Wire> = Vec::with_capacity(parts.len() * 8);
    for p in parts {
        for w in p.iter() {
            msg.push(b.band(*w, k(b, 0xFFFF_FFFF)));
            msg.push(b.shr(*w, 32));
        }
    }
    let d = blake3_fixed(b, &msg, parts.len() * HASH_BYTES);
    digest_to_val_le(b, d)
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha256"))]
pub fn hash_parts_sha256(b: &CircuitBuilder, parts: &[Val]) -> Val {
    let mut msg: Vec<Wire> = Vec::with_capacity(parts.len() * 8);
    for p in parts {
        for w in p.iter() {
            msg.push(bswap32(b, b.band(*w, k(b, 0xFFFF_FFFF))));
            msg.push(bswap32(b, b.shr(*w, 32)));
        }
    }
    let d = sha256_fixed(b, &msg, parts.len() * HASH_BYTES);
    digest_to_val(b, d)
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha3"))]
fn hash_parts_sha3(b: &CircuitBuilder, parts: &[Val]) -> Val {
    let mut msg: Vec<Wire> = Vec::with_capacity(parts.len() * VAL_WORDS);
    for p in parts {
        for w in p.iter() {
            msg.push(*w);
        }
    }
    binius_circuits::sha3::fixed_length::sha3_256(b, &msg, parts.len() * HASH_BYTES)
}
#[cfg(feature = "width-384")]
fn hash_parts_sha3_384(b: &CircuitBuilder, parts: &[Val]) -> Val {
    let mut msg: Vec<Wire> = Vec::with_capacity(parts.len() * VAL_WORDS);
    for p in parts {
        for w in p.iter() {
            msg.push(*w);
        }
    }
    sha3_384(b, &msg, parts.len() * HASH_BYTES)
}
#[cfg(feature = "width-512")]
fn hash_parts_sha3_512(b: &CircuitBuilder, parts: &[Val]) -> Val {
    let mut msg: Vec<Wire> = Vec::with_capacity(parts.len() * VAL_WORDS);
    for p in parts {
        for w in p.iter() {
            msg.push(*w);
        }
    }
    sha3_512(b, &msg, parts.len() * HASH_BYTES)
}
pub fn select_val(b: &CircuitBuilder, cond: Wire, t: Val, f: Val) -> Val {
    let mut out = [zero(b); VAL_WORDS];
    for i in 0..VAL_WORDS {
        out[i] = b.select(cond, t[i], f[i]);
    }
    out
}
pub fn is_zero_val(b: &CircuitBuilder, v: Val) -> Wire {
    let z = zero(b);
    let mut eqs = [zero(b); VAL_WORDS];
    for i in 0..VAL_WORDS {
        eqs[i] = b.icmp_eq(v[i], z);
    }
    let mut n = VAL_WORDS;
    while n > 1 {
        let half = n / 2;
        for i in 0..half {
            eqs[i] = b.band(eqs[2 * i], eqs[2 * i + 1]);
        }
        if n % 2 == 1 {
            eqs[half] = eqs[n - 1];
            n = half + 1;
        } else {
            n = half;
        }
    }
    eqs[0]
}
pub fn merkle(b: &CircuitBuilder, leaf: Val, sibs: &[Val], bits: &[Wire]) -> Val {
    let mut cur = leaf;
    for (s, bit) in sibs.iter().zip(bits.iter()) {
        let left = select_val(b, *bit, *s, cur);
        let right = select_val(b, *bit, cur, *s);
        cur = hash_parts(b, &[left, right]);
    }
    cur
}
pub fn native_hash(parts: &[[u64; VAL_WORDS]]) -> [u64; VAL_WORDS] {
    let mut buf = Vec::with_capacity(parts.len() * HASH_BYTES);
    for p in parts {
        for w in p.iter() {
            buf.extend_from_slice(&w.to_le_bytes());
        }
    }
    let d = native_digest(&buf);
    let mut v = [0u64; VAL_WORDS];
    for j in 0..VAL_WORDS {
        let mut b8 = [0u8; 8];
        b8.copy_from_slice(&d[8 * j..8 * j + 8]);
        v[j] = u64::from_le_bytes(b8);
    }
    v
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), not(any(feature = "hash-sha256", feature = "hash-sha3"))))]
fn native_digest(buf: &[u8]) -> [u8; HASH_BYTES] {
    *blake3::hash(buf).as_bytes()
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha256"))]
fn native_digest(buf: &[u8]) -> [u8; HASH_BYTES] {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(buf);
    h.finalize().into()
}
#[cfg(all(not(feature = "width-384"), not(feature = "width-512"), feature = "hash-sha3"))]
fn native_digest(buf: &[u8]) -> [u8; HASH_BYTES] {
    use sha3::Digest;
    let mut h = sha3::Sha3_256::new();
    h.update(buf);
    h.finalize().into()
}
#[cfg(feature = "width-384")]
fn native_digest(buf: &[u8]) -> [u8; HASH_BYTES] {
    use sha3::Digest;
    let mut h = sha3::Sha3_384::new();
    h.update(buf);
    h.finalize().into()
}
#[cfg(feature = "width-512")]
fn native_digest(buf: &[u8]) -> [u8; HASH_BYTES] {
    use sha3::Digest;
    let mut h = sha3::Sha3_512::new();
    h.update(buf);
    h.finalize().into()
}
pub fn native_empty_root(depth: usize) -> [u64; VAL_WORDS] {
    let mut cur = [0u64; VAL_WORDS];
    for _ in 0..depth {
        cur = native_hash(&[cur, cur]);
    }
    cur
}
pub fn hex_to_val(s: &str) -> Result<[u64; VAL_WORDS], String> {
    let s = s.trim();
    let bytes = hex_decode(s)?;
    if bytes.len() != HASH_BYTES {
        return Err(format!(
            "expected {} bytes ({} hex), got {}",
            HASH_BYTES,
            HASH_BYTES * 2,
            bytes.len()
        ));
    }
    let mut v = [0u64; VAL_WORDS];
    for j in 0..VAL_WORDS {
        let mut b8 = [0u8; 8];
        b8.copy_from_slice(&bytes[j * 8..(j + 1) * 8]);
        v[j] = u64::from_le_bytes(b8);
    }
    Ok(v)
}
pub fn val_to_hex(v: &[u64; VAL_WORDS]) -> String {
    let mut out = String::with_capacity(HASH_BYTES * 2);
    for w in v.iter() {
        for byte in w.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return Err("hex length is odd".into());
    }
    let mut out = Vec::with_capacity(b.len() / 2);
    let mut i = 0;
    while i < b.len() {
        let hi = hex_nib(b[i])?;
        let lo = hex_nib(b[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}
fn hex_nib(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex character: {}", c as char)),
    }
}
