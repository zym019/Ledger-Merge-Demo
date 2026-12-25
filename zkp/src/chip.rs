use std::collections::HashMap;
use binius_core::constraint_system::m4::WitnessM4;
use binius_frontend::{CircuitBuilder, CircuitM4, Wire};
use crate::circuit::{step, Ctx, Params, Z_LEN};
use crate::gadget::Val;
use crate::gadget::{native_empty_root, val_to_hex};
fn alloc_vec(b: &CircuitBuilder) -> Val {
    std::array::from_fn(|_| b.add_inout())
}
fn alloc_wit(b: &CircuitBuilder) -> Val {
    std::array::from_fn(|_| b.add_witness())
}
pub struct StepChip {
    pub chip: CircuitM4,
    pub names: Vec<String>,
}
pub fn build_step_chip(p: Params) -> StepChip {
    let b = CircuitBuilder::new();
    let mut ctx = Ctx::new(&b, p.clone());
    ctx.inout_mode = true;
    let z_in: [Val; Z_LEN] = std::array::from_fn(|_| alloc_vec(&b));
    let z_out: [Val; Z_LEN] = std::array::from_fn(|_| alloc_vec(&b));
    let empty = native_empty_root(p.txdepth);
    let zc = step(&mut ctx, z_in, empty);
    for i in 0..Z_LEN {
        for j in 0..crate::gadget::VAL_WORDS {
            b.assert_eq(format!("out[{i}][{j}]"), zc[i][j], z_out[i][j]);
        }
    }
    let names: Vec<String> = ctx.order.iter().map(|(n, _)| n.clone()).collect();
    StepChip {
        chip: b.build_m4(),
        names,
    }
}
pub struct ChipBlock {
    pub circuit: CircuitM4,
    pub names: Vec<String>,
    pub z0: [Val; Z_LEN],
    pub zn: [Val; Z_LEN],
    pub states: Vec<[Val; Z_LEN]>,
    pub named: Vec<Vec<Val>>,
    pub p: Params,
    pub n_steps: usize,
    pub n_chip_inout: usize,
    /// (link wire, source argument wire) pairs: the linkage segment at the tail of main's
    /// private segment copies the arguments the calls pass to their chips.
    pub link_src: Vec<(Wire, Wire)>,
}
pub fn build_block_chip_n(p: Params, n_steps: usize, n_chips: usize) -> ChipBlock {
    let n_chips = n_chips.max(1);
    let sc = build_step_chip(p.clone());
    let names = sc.names.clone();
    let n_chip_inout = Z_LEN * 2 * crate::gadget::VAL_WORDS + names.len() * crate::gadget::VAL_WORDS;
    let b = CircuitBuilder::new();
    let chip0 = b.add_chip(sc.chip);
    let mut chip_refs = vec![chip0];
    for _ in 1..n_chips {
        chip_refs.push(b.add_chip(build_step_chip(p.clone()).chip));
    }
    let z0: [Val; Z_LEN] = std::array::from_fn(|_| alloc_vec(&b));
    let zn: [Val; Z_LEN] = std::array::from_fn(|_| alloc_vec(&b));
    let mut states: Vec<[Val; Z_LEN]> = vec![z0];
    let mut named_all: Vec<Vec<Val>> = Vec::with_capacity(n_steps);
    let mut call_args: Vec<Vec<Wire>> = Vec::with_capacity(n_steps);
    for i in 0..n_steps {
        let next: [Val; Z_LEN] = std::array::from_fn(|_| alloc_wit(&b));
        let named: Vec<Val> = (0..names.len()).map(|_| alloc_wit(&b)).collect();
        let mut wires: Vec<Wire> = Vec::with_capacity(n_chip_inout);
        for v in states.last().unwrap().iter() {
            wires.extend_from_slice(v);
        }
        for v in next.iter() {
            wires.extend_from_slice(v);
        }
        for v in named.iter() {
            wires.extend_from_slice(v);
        }
        assert_eq!(wires.len(), n_chip_inout, "the number of call arguments does not match the sub-circuit inout");
        b.call_chip(chip_refs[i % n_chips], &wires);
        call_args.push(wires);
        states.push(next);
        named_all.push(named);
    }
    let last = *states.last().unwrap();
    for i in 0..Z_LEN {
        for j in 0..4 {
            b.assert_eq(format!("zn[{i}][{j}]"), last[i][j], zn[i][j]);
        }
    }
    // Chip-call linkage segments, appended at the tail of main's private segment.
    // One segment per chip in chip-id order; segment k has `n_chip_inout << log_instances_k`
    // words, ordered wire-major with the instance index low, copying the arguments every call
    // passes to that chip. Padding instances repeat the last active call, which is the same
    // convention witness generation uses. The IOP linkage check binds these words to the chip's
    // committed inout rows.
    let mut chip_calls: Vec<Vec<&Vec<Wire>>> = vec![Vec::new(); n_chips];
    for (step, args) in call_args.iter().enumerate() {
        chip_calls[step % n_chips].push(args);
    }
    let mut link_src: Vec<(Wire, Wire)> = Vec::new();
    for (chip_k, calls) in chip_calls.iter().enumerate() {
        if calls.is_empty() {
            continue;
        }
        let n_active = calls.len();
        let n_instances = n_active.next_power_of_two();
        for word in 0..n_chip_inout {
            for inst in 0..n_instances {
                let src = calls[inst.min(n_active - 1)][word];
                let link = b.add_witness();
                b.assert_eq(format!("link[{chip_k}][{word}][{inst}]"), link, src);
                link_src.push((link, src));
            }
        }
    }
    let circuit = b.build_m4();
    ChipBlock {
        circuit,
        names,
        z0,
        zn,
        states,
        named: named_all,
        p,
        n_steps,
        n_chip_inout,
        link_src,
    }
}
pub fn eval_states(
    p: &Params,
    z0: &[String],
    steps: &[HashMap<String, String>],
) -> Result<Vec<Vec<String>>, String> {
    if z0.len() != Z_LEN {
        return Err(format!("z0 length {} != {Z_LEN}", z0.len()));
    }
    let mut opts = binius_frontend::Options::default();
    opts.enable_scratch_pooling = false;
    opts.enable_algebraic_folding = false;
    opts.enable_gate_fusion = false;
    opts.enable_common_subexpression_elimination = false;
    opts.enable_dead_code_elimination = false;
    let b = CircuitBuilder::with_opts(opts);
    let mut ctx = Ctx::new(&b, p.clone());
    ctx.inout_mode = true;
    let z_in: [Val; Z_LEN] = std::array::from_fn(|_| alloc_vec(&b));
    let empty = native_empty_root(p.txdepth);
    let z_out = step(&mut ctx, z_in, empty);
    let k = b.add_constant_64(0x9e37_79b9_7f4a_7c15);
    let outs: [Val; Z_LEN] = std::array::from_fn(|i| {
        std::array::from_fn(|j| {
            let t = b.bxor(z_out[i][j], k);
            let g = b.bxor(t, k);
            b.mark_inout(g);
            g
        })
    });
    let names: Vec<String> = ctx.order.iter().map(|(n, _)| n.clone()).collect();
    let wires: Vec<Val> = ctx.order.iter().map(|(_, v)| *v).collect();
    let circuit = b.build();
    let mut cur = [0u64; Z_LEN * crate::gadget::VAL_WORDS];
    for (i, s) in z0.iter().enumerate() {
        let v = hex_val(s, "z0")?;
        cur[i * crate::gadget::VAL_WORDS..(i + 1) * crate::gadget::VAL_WORDS].copy_from_slice(&v);
    }
    let mut out: Vec<Vec<String>> = Vec::with_capacity(steps.len());
    let mut f = circuit.new_witness_filler();
    for (si, st) in steps.iter().enumerate() {
        for i in 0..Z_LEN {
            for j in 0..crate::gadget::VAL_WORDS {
                f[z_in[i][j]] = binius_core::word::Word(cur[i * crate::gadget::VAL_WORDS + j]);
            }
        }
        for (k, name) in names.iter().enumerate() {
            let Some(hex) = st.get(name) else { continue };
            let v = hex_val(hex, name)?;
            for j in 0..crate::gadget::VAL_WORDS {
                f[wires[k][j]] = binius_core::word::Word(v[j]);
            }
        }
        circuit
            .populate_wire_witness(&mut f)
            .map_err(|e| format!("computing the final state of step {si} failed (inconsistent witness): {e}"))?;
        let mut one = Vec::with_capacity(Z_LEN);
        for i in 0..Z_LEN {
            let mut v = [0u64; crate::gadget::VAL_WORDS];
            for j in 0..crate::gadget::VAL_WORDS {
                v[j] = f[outs[i][j]].0;
                cur[i * crate::gadget::VAL_WORDS + j] = v[j];
            }
            one.push(val_to_hex(&v));
        }
        out.push(one);
    }
    Ok(out)
}
fn hex_val(s: &str, what: &str) -> Result<[u64; crate::gadget::VAL_WORDS], String> {
    crate::gadget::hex_to_val(s).map_err(|e| format!("{what} invalid: {e}"))
}
impl ChipBlock {
    pub fn witness(
        &self,
        z0: &[String],
        zn: &[String],
        states_hex: &[Vec<String>],
        steps: &[HashMap<String, String>],
    ) -> Result<WitnessM4, String> {
        if z0.len() != Z_LEN {
            return Err(format!("z0 length {} != {Z_LEN}", z0.len()));
        }
        if steps.len() != self.n_steps {
            return Err(format!("steps length {} != {}", steps.len(), self.n_steps));
        }
        let computed: Vec<Vec<String>>;
        let states_hex: &[Vec<String>] = if states_hex.is_empty() {
            computed = eval_states(&self.p, z0, steps)?;
            &computed
        } else {
            if states_hex.len() != self.n_steps {
                return Err(format!(
                    "states length {} != n_steps {} (or leave it empty and let Rust compute it)",
                    states_hex.len(),
                    self.n_steps
                ));
            }
            states_hex
        };
        let w = self.circuit.generate_witness(|f| {
            for (i, s) in z0.iter().enumerate() {
                if let Ok(v) = hex_val(s, "z0") {
                    for (k, word) in self.z0[i].iter().enumerate() {
                        f[*word] = binius_core::word::Word(v[k]);
                    }
                }
            }
            for (i, s) in zn.iter().enumerate() {
                if i >= Z_LEN {
                    break;
                }
                if let Ok(v) = hex_val(s, "zn") {
                    for (k, word) in self.zn[i].iter().enumerate() {
                        f[*word] = binius_core::word::Word(v[k]);
                    }
                }
            }
            for i in 0..self.n_steps {
                let st = &states_hex[i];
                for (k, s) in st.iter().enumerate() {
                    if k >= Z_LEN {
                        break;
                    }
                    if let Ok(v) = hex_val(s, "states") {
                        for (j, word) in self.states[i + 1][k].iter().enumerate() {
                            f[*word] = binius_core::word::Word(v[j]);
                        }
                    }
                }
                for (k, name) in self.names.iter().enumerate() {
                    let Some(hex) = steps[i].get(name) else {
                        continue;
                    };
                    if let Ok(v) = hex_val(hex, name) {
                        for (j, word) in self.named[i][k].iter().enumerate() {
                            f[*word] = binius_core::word::Word(v[j]);
                        }
                    }
                }
            }
            // Linkage segment: copy each call argument onto its link wire.
            for &(link, src) in &self.link_src {
                let v = f[src];
                f[link] = v;
            }
        });
        w.map_err(|e| {
            format!("M4 witness generation failed (sub-circuit constraints unsatisfied or calls mismatched): {e}")
        })
    }
}
