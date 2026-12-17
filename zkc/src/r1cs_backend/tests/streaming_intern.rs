use super::*;

#[test]
fn assert_eq_keeps_constraint_for_used_or_public_lhs() {
    let mut used_prog: IrProgram = IrProgram::new();
    let x = used_prog.fresh_var();
    used_prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    let y = used_prog.fresh_var();
    used_prog.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: IrVisibility::Witness,
    });
    let first_product = used_prog.fresh_var();
    used_prog.push(Instruction::Mul {
        result: first_product,
        lhs: x,
        rhs: y,
    });
    let eq = used_prog.fresh_var();
    used_prog.push(Instruction::AssertEq {
        result: eq,
        lhs: x,
        rhs: y,
        message: None,
    });

    let mut used_compiler = R1CSCompiler::<Bn254Fr>::new();
    used_compiler.compile_ir(&used_prog).unwrap();
    assert_eq!(
        used_compiler.cs.num_constraints(),
        2,
        "lhs already used by a prior expression must keep its equality constraint"
    );

    let mut public_prog: IrProgram = IrProgram::new();
    let out = public_prog.fresh_var();
    public_prog.push(Instruction::Input {
        result: out,
        name: "out".into(),
        visibility: IrVisibility::Public,
    });
    let y = public_prog.fresh_var();
    public_prog.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: IrVisibility::Witness,
    });
    let eq = public_prog.fresh_var();
    public_prog.push(Instruction::AssertEq {
        result: eq,
        lhs: out,
        rhs: y,
        message: None,
    });

    let mut public_compiler = R1CSCompiler::<Bn254Fr>::new();
    public_compiler.compile_ir(&public_prog).unwrap();
    assert_eq!(
        public_compiler.cs.num_constraints(),
        1,
        "public lhs must stay constrained to preserve the public interface"
    );
}

#[test]
fn assert_eq_chains_keep_every_equality_and_reject_forged_witnesses() {
    // 1. Double AssertEq on a private wire: `AssertEq(x, y); AssertEq(x, z)`.
    //    Both equalities must be enforced so `y == z` is implied.
    let mut double_prog: IrProgram = IrProgram::new();
    let x = double_prog.fresh_var();
    let y = double_prog.fresh_var();
    let z = double_prog.fresh_var();
    let e1 = double_prog.fresh_var();
    let e2 = double_prog.fresh_var();
    double_prog.push(Instruction::Input {
        result: y,
        name: "y".into(),
        visibility: IrVisibility::Public,
    });
    double_prog.push(Instruction::Input {
        result: z,
        name: "z".into(),
        visibility: IrVisibility::Public,
    });
    double_prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    double_prog.push(Instruction::AssertEq {
        result: e1,
        lhs: x,
        rhs: y,
        message: None,
    });
    double_prog.push(Instruction::AssertEq {
        result: e2,
        lhs: x,
        rhs: z,
        message: None,
    });

    let mut double_rc = R1CSCompiler::<Bn254Fr>::new();
    double_rc.compile_ir(&double_prog).unwrap();
    assert_eq!(
        double_rc.cs.num_constraints(),
        2,
        "both AssertEq rows on the same private wire must be emitted"
    );
    // Forged witness with y = 1, z = 2 MUST be rejected!
    let forged = vec![
        FieldElement::ONE,
        FieldElement::from_u64(1),
        FieldElement::from_u64(2),
        FieldElement::from_u64(1),
    ];
    assert!(
        double_rc.cs.verify(&forged).is_err(),
        "double AssertEq must reject y != z"
    );

    // 2. Mul output followed by AssertEq(m, pub_out): `m`'s wire is already constrained
    //    in `a * b = m`; the equality `m == pub_out` must be kept (the zero-rhs
    //    `Mul + AssertEq` peephole does not apply to a non-zero rhs).
    let mut mul_prog: IrProgram = IrProgram::new();
    let out = mul_prog.fresh_var();
    let a = mul_prog.fresh_var();
    let b = mul_prog.fresh_var();
    let m = mul_prog.fresh_var();
    let eq = mul_prog.fresh_var();
    mul_prog.push(Instruction::Input {
        result: out,
        name: "out".into(),
        visibility: IrVisibility::Public,
    });
    mul_prog.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: IrVisibility::Witness,
    });
    mul_prog.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: IrVisibility::Witness,
    });
    mul_prog.push(Instruction::Mul {
        result: m,
        lhs: a,
        rhs: b,
    });
    mul_prog.push(Instruction::AssertEq {
        result: eq,
        lhs: m,
        rhs: out,
        message: None,
    });

    let mut mul_rc = R1CSCompiler::<Bn254Fr>::new();
    mul_rc.compile_ir(&mul_prog).unwrap();
    assert_eq!(
        mul_rc.cs.num_constraints(),
        2,
        "AssertEq(Mul(..), out) must keep both the product and the equality row"
    );
    // Forged witness with a=2, b=3, m=6, out=999 MUST be rejected!
    let forged_mul = vec![
        FieldElement::ONE,
        FieldElement::from_u64(999),
        FieldElement::from_u64(2),
        FieldElement::from_u64(3),
        FieldElement::from_u64(6),
    ];
    assert!(
        mul_rc.cs.verify(&forged_mul).is_err(),
        "AssertEq(Mul(a,b), out) must reject a*b != out"
    );

    // 3. Pass-through alias: `r = AssertEq(fresh_w, pub_y); AssertEq(r, pub_z)`.
    //    `r` aliases `pub_y`, so the second AssertEq must enforce `py == pz`.
    let mut alias_prog: IrProgram = IrProgram::new();
    let py = alias_prog.fresh_var();
    let pz = alias_prog.fresh_var();
    let fw = alias_prog.fresh_var();
    let r1 = alias_prog.fresh_var();
    let r2 = alias_prog.fresh_var();
    alias_prog.push(Instruction::Input {
        result: py,
        name: "py".into(),
        visibility: IrVisibility::Public,
    });
    alias_prog.push(Instruction::Input {
        result: pz,
        name: "pz".into(),
        visibility: IrVisibility::Public,
    });
    alias_prog.push(Instruction::Input {
        result: fw,
        name: "fw".into(),
        visibility: IrVisibility::Witness,
    });
    alias_prog.push(Instruction::AssertEq {
        result: r1,
        lhs: fw,
        rhs: py,
        message: None,
    });
    alias_prog.push(Instruction::AssertEq {
        result: r2,
        lhs: r1,
        rhs: pz,
        message: None,
    });

    let mut alias_rc = R1CSCompiler::<Bn254Fr>::new();
    alias_rc.compile_ir(&alias_prog).unwrap();
    assert_eq!(
        alias_rc.cs.num_constraints(),
        2,
        "AssertEq on pass-through alias r1 must emit py == pz"
    );
    // Forged witness with py = 1, pz = 2, fw = 1 MUST be rejected!
    let forged_alias = vec![
        FieldElement::ONE,
        FieldElement::from_u64(1),
        FieldElement::from_u64(2),
        FieldElement::from_u64(1),
    ];
    assert!(
        alias_rc.cs.verify(&forged_alias).is_err(),
        "aliased AssertEq chain must reject py != pz"
    );
}

#[test]
fn bitwidth_and_divmod_overflow_guards_reject_unsound_parameters() {
    use memory::field::GoldilocksFr;

    // 1. RangeCheck(x, 254) on BN254 (2^254 > p) must be rejected.
    let mut rc_prog: IrProgram<Bn254Fr> = IrProgram::new();
    let x = rc_prog.fresh_var();
    let r = rc_prog.fresh_var();
    rc_prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    rc_prog.push(Instruction::RangeCheck {
        result: r,
        operand: x,
        bits: 254,
    });
    let mut rc = R1CSCompiler::<Bn254Fr>::new();
    assert!(
        rc.compile_ir(&rc_prog).is_err(),
        "RangeCheck(254) on BN254 must fail because 2^254 > p"
    );

    // 2. Decompose(x, 254) on BN254 and mismatched bit_results length must be rejected.
    let mut dec_prog: IrProgram<Bn254Fr> = IrProgram::new();
    let dx = dec_prog.fresh_var();
    let dr = dec_prog.fresh_var();
    let b0 = dec_prog.fresh_var();
    dec_prog.push(Instruction::Input {
        result: dx,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    dec_prog.push(Instruction::Decompose {
        result: dr,
        bit_results: vec![b0],
        operand: dx,
        num_bits: 4, // mismatched len 1 != 4
    });
    let mut dec_rc = R1CSCompiler::<Bn254Fr>::new();
    assert!(
        dec_rc.compile_ir(&dec_prog).is_err(),
        "Decompose with bit_results.len() != num_bits must fail"
    );

    // 3. IsLtBounded(a, b, 253) on BN254 (2^254 > p) must be rejected.
    let mut cmp_prog: IrProgram<Bn254Fr> = IrProgram::new();
    let ca = cmp_prog.fresh_var();
    let cb = cmp_prog.fresh_var();
    let cr = cmp_prog.fresh_var();
    cmp_prog.push(Instruction::Input {
        result: ca,
        name: "a".into(),
        visibility: IrVisibility::Witness,
    });
    cmp_prog.push(Instruction::Input {
        result: cb,
        name: "b".into(),
        visibility: IrVisibility::Witness,
    });
    cmp_prog.push(Instruction::IsLtBounded {
        result: cr,
        lhs: ca,
        rhs: cb,
        bitwidth: 253,
    });
    let mut cmp_rc = R1CSCompiler::<Bn254Fr>::new();
    assert!(
        cmp_rc.compile_ir(&cmp_prog).is_err(),
        "IsLtBounded(253) on BN254 must fail because 2^254 > p"
    );

    // 4. IntDiv(a, b, 127) on BN254 (2^(2*127+1) = 2^255 > p) must be rejected;
    //    IntDiv(a, b, 126) succeeds.
    let make_div_prog = |max_bits: u32| {
        let mut p: IrProgram<Bn254Fr> = IrProgram::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let q = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: IrVisibility::Witness,
        });
        p.push(Instruction::Input {
            result: b,
            name: "b".into(),
            visibility: IrVisibility::Witness,
        });
        p.push(Instruction::IntDiv {
            result: q,
            lhs: a,
            rhs: b,
            max_bits,
        });
        p
    };
    let mut div_bad = R1CSCompiler::<Bn254Fr>::new();
    assert!(
        div_bad.compile_ir(&make_div_prog(127)).is_err(),
        "IntDiv(max_bits=127) on BN254 must fail"
    );
    let mut div_ok = R1CSCompiler::<Bn254Fr>::new();
    assert!(
        div_ok.compile_ir(&make_div_prog(126)).is_ok(),
        "IntDiv(max_bits=126) on BN254 must succeed"
    );

    // 5. Goldilocks (64-bit prime): IntMod(max_bits=32) fails, IntMod(max_bits=31) succeeds.
    let make_gl_mod = |max_bits: u32| {
        let mut p: IrProgram<GoldilocksFr> = IrProgram::new();
        let a = p.fresh_var();
        let b = p.fresh_var();
        let r = p.fresh_var();
        p.push(Instruction::Input {
            result: a,
            name: "a".into(),
            visibility: IrVisibility::Witness,
        });
        p.push(Instruction::Input {
            result: b,
            name: "b".into(),
            visibility: IrVisibility::Witness,
        });
        p.push(Instruction::IntMod {
            result: r,
            lhs: a,
            rhs: b,
            max_bits,
        });
        p
    };
    let mut gl_bad = R1CSCompiler::<GoldilocksFr>::new();
    gl_bad.prime_id = memory::field::PrimeId::Goldilocks;
    assert!(gl_bad.compile_ir(&make_gl_mod(32)).is_err());
    let mut gl_ok = R1CSCompiler::<GoldilocksFr>::new();
    gl_ok.prime_id = memory::field::PrimeId::Goldilocks;
    assert!(gl_ok.compile_ir(&make_gl_mod(31)).is_ok());

    // 6. Unbounded IsLt after RangeCheck(a, 253) on BN254 MUST enforce 252-bit range on `a`
    //    (cannot reuse unsafe 253-bit bound).
    let mut wide_lt_prog: IrProgram<Bn254Fr> = IrProgram::new();
    let wa = wide_lt_prog.fresh_var();
    let wb = wide_lt_prog.fresh_var();
    let wra = wide_lt_prog.fresh_var();
    let wlt = wide_lt_prog.fresh_var();
    let weq = wide_lt_prog.fresh_var();
    let wone = wide_lt_prog.fresh_var();
    wide_lt_prog.push(Instruction::Input {
        result: wa,
        name: "a".into(),
        visibility: IrVisibility::Witness,
    });
    wide_lt_prog.push(Instruction::Input {
        result: wb,
        name: "b".into(),
        visibility: IrVisibility::Witness,
    });
    wide_lt_prog.push(Instruction::RangeCheck {
        result: wra,
        operand: wa,
        bits: 253,
    });
    wide_lt_prog.push(Instruction::IsLt {
        result: wlt,
        lhs: wa,
        rhs: wb,
    });
    wide_lt_prog.push(Instruction::Const {
        result: wone,
        value: FieldElement::ONE,
    });
    wide_lt_prog.push(Instruction::AssertEq {
        result: weq,
        lhs: wlt,
        rhs: wone,
        message: None,
    });
    let mut wide_rc = R1CSCompiler::<Bn254Fr>::new();
    wide_rc.compile_ir(&wide_lt_prog).unwrap();
    // 253-bit RangeCheck (254) + 252-bit range on a (253) + 252-bit range on b (253)
    // + 253-bit diff decomp (254) + AssertEq (1) = 1015 constraints (would be 762 if `a` skipped!).
    assert!(
        wide_rc.cs.num_constraints() >= 1015,
        "IsLt with prior 253-bit RangeCheck on a must re-enforce 252-bit range on a, got {}",
        wide_rc.cs.num_constraints()
    );
}
#[test]
fn compile_instructions_streaming_resolves_operands_across_batches() {
    // Pin: `compile_instructions_streaming` does NOT clear the
    // per-program operand-lookup caches between calls, so an
    // operand defined in an earlier batch remains resolvable in a
    // later batch. A chunked interner-to-R1CS bridge relies
    // on this: a `Mul` (or any operand-taking instruction) sealed
    // into chunk N may reference an SsaVar first emitted in chunk
    // M<N when the interner's dedup tiers return a cross-chunk
    // `NodeId`. Wipe the cache per chunk and the cross-chunk
    // operand lookup fails.
    //
    // The companion `compile_instructions_does_clear_caches_*` test
    // below shows the dual: feeding the same batched stream through
    // the single-batch `compile_instructions` entry point fails on
    // the second batch because its operands look up wires the
    // entry point cleared.
    let build_prog = || {
        let mut prog: IrProgram = IrProgram::new();
        let x = prog.fresh_var();
        prog.push(Instruction::Input {
            result: x,
            name: "x".into(),
            visibility: IrVisibility::Witness,
        });
        let c = prog.fresh_var();
        prog.push(Instruction::Const {
            result: c,
            value: FieldElement::<Bn254Fr>::from_u64(5),
        });
        let y = prog.fresh_var();
        prog.push(Instruction::Mul {
            result: y,
            lhs: x,
            rhs: c,
        });
        let out = prog.fresh_var();
        prog.push(Instruction::Input {
            result: out,
            name: "out".into(),
            visibility: IrVisibility::Public,
        });
        let assertion = prog.fresh_var();
        prog.push(Instruction::AssertEq {
            result: assertion,
            lhs: y,
            rhs: out,
            message: None,
        });
        prog
    };

    // Reference path: single eager `compile_ir` call.
    let mut eager = R1CSCompiler::<Bn254Fr>::new();
    eager.compile_ir(&build_prog()).unwrap();

    // Subject path: split the same program across three batches.
    // Batch 1 defines `x` (Input) and `c` (Const).
    // Batch 2 has `Mul y = x * c` — operands cross the batch
    //   boundary; both `x` and `c` were defined in batch 1.
    // Batch 3 defines `out` (Input) and asserts `y == out` —
    //   the AssertEq references `y` from batch 2 and `out` from
    //   batch 3, exercising both cross-batch and within-batch
    //   operand lookup on the same call.
    let instrs: Vec<_> = build_prog().into_instructions();
    let batch1: Vec<_> = instrs[0..2].to_vec();
    let batch2: Vec<_> = instrs[2..3].to_vec();
    let batch3: Vec<_> = instrs[3..].to_vec();

    let mut streaming = R1CSCompiler::<Bn254Fr>::new();
    streaming.compile_instructions_streaming(batch1).unwrap();
    streaming.compile_instructions_streaming(batch2).unwrap();
    streaming.compile_instructions_streaming(batch3).unwrap();

    assert_eq!(eager.cs.num_constraints(), streaming.cs.num_constraints());
    assert_eq!(eager.cs.num_variables(), streaming.cs.num_variables());
    assert_eq!(eager.cs.num_pub_inputs(), streaming.cs.num_pub_inputs());
    assert_eq!(eager.public_inputs, streaming.public_inputs);
    assert_eq!(eager.witnesses, streaming.witnesses);
}

#[test]
fn compile_instructions_clears_caches_so_batched_operand_lookup_fails() {
    // Dual of the streaming pin: feeding the SAME batched stream
    // through the single-batch `compile_instructions` entry point
    // fails on the second batch because the entry point clears
    // `lc_map` on every call. Pinning this guards against an
    // accidental removal of the clearing semantics from
    // `compile_instructions` proper — that entry point IS the
    // "fresh compiler per program" boundary; the streaming entry
    // point is the explicit opt-in to no-clear behavior.
    let mut prog: IrProgram = IrProgram::new();
    let x = prog.fresh_var();
    prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    let c = prog.fresh_var();
    prog.push(Instruction::Const {
        result: c,
        value: FieldElement::<Bn254Fr>::from_u64(5),
    });
    let y = prog.fresh_var();
    prog.push(Instruction::Mul {
        result: y,
        lhs: x,
        rhs: c,
    });
    let instrs: Vec<_> = prog.into_instructions();
    let batch1: Vec<_> = instrs[0..2].to_vec();
    let batch2: Vec<_> = instrs[2..].to_vec();

    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_instructions(batch1).unwrap();
    // Batch 2 references `x` and `c` from batch 1; the entry
    // point cleared `lc_map` on entry, so lookup fails.
    let err = compiler.compile_instructions(batch2).unwrap_err();
    assert!(
        matches!(err, R1CSError::UnsupportedOperation(_, _)),
        "expected undefined-SSA-variable error, got {err:?}"
    );
}

/// Build an `IrProgram` that emits two `WitnessCall`s. Each call
/// declares one fresh input and one fresh output; `program_bytes`
/// per call is supplied by the caller. The bytecode is opaque to
/// `compile_ir` — it is only stored, never decoded.
fn build_two_witness_call_prog(bytes_a: Vec<u8>, bytes_b: Vec<u8>) -> IrProgram {
    use ir::types::WitnessCallBody;

    let mut prog: IrProgram = IrProgram::new();
    let in_a = prog.fresh_var();
    prog.push(Instruction::Input {
        result: in_a,
        name: "in_a".into(),
        visibility: IrVisibility::Witness,
    });
    let in_b = prog.fresh_var();
    prog.push(Instruction::Input {
        result: in_b,
        name: "in_b".into(),
        visibility: IrVisibility::Witness,
    });
    let out_a = prog.fresh_var();
    prog.push(Instruction::WitnessCall(Box::new(WitnessCallBody {
        outputs: vec![out_a],
        inputs: vec![in_a],
        program_bytes: bytes_a,
    })));
    let out_b = prog.fresh_var();
    prog.push(Instruction::WitnessCall(Box::new(WitnessCallBody {
        outputs: vec![out_b],
        inputs: vec![in_b],
        program_bytes: bytes_b,
    })));
    prog
}

#[test]
fn artik_intern_shares_arc_for_identical_payloads() {
    // Pin: two `WitnessCall`s carrying byte-identical `program_bytes`
    // collapse to a single `Arc<[u8]>` in the intern table, and the
    // resulting `WitnessOp::ArtikCall` entries share the same pointer.
    let payload = vec![0x01, 0x02, 0x03, 0x04, 0x05];
    let prog = build_two_witness_call_prog(payload.clone(), payload.clone());

    let mut c = R1CSCompiler::<Bn254Fr>::new();
    c.compile_ir(&prog).unwrap();

    assert_eq!(
        c.artik_program_intern_len(),
        1,
        "byte-identical payloads must collapse to a single intern entry"
    );

    let artik_ops: Vec<&WitnessOp<_>> = c
        .witness_ops
        .iter()
        .filter(|op| matches!(op, WitnessOp::ArtikCall(_)))
        .collect();
    assert_eq!(artik_ops.len(), 2, "expected two ArtikCall entries");
    let (a, b) = match (&artik_ops[0], &artik_ops[1]) {
        (WitnessOp::ArtikCall(op_a), WitnessOp::ArtikCall(op_b)) => {
            (&op_a.program_bytes, &op_b.program_bytes)
        }
        _ => unreachable!(),
    };
    assert!(
        Arc::ptr_eq(a, b),
        "intern table must hand out the same Arc to identical payloads"
    );
}

#[test]
fn artik_intern_survives_across_streaming_batches() {
    // Pin: the intern table is owned by the compiler, not by a
    // single `compile_ir` call, so two `compile_instructions_streaming`
    // batches that each carry a byte-identical `WitnessCall` payload
    // still collapse to a single `Arc<[u8]>`. The chunk-drain entry
    // point relies on this — it routes each sealed chunk through
    // `compile_instructions_streaming` against the same compiler,
    // so intern hits must accumulate across chunks.
    use ir::types::WitnessCallBody;

    let payload = vec![0xDE, 0xAD, 0xBE, 0xEF];

    let mut prog: IrProgram = IrProgram::new();
    let in_a = prog.fresh_var();
    prog.push(Instruction::Input {
        result: in_a,
        name: "in_a".into(),
        visibility: IrVisibility::Witness,
    });
    let out_a = prog.fresh_var();
    prog.push(Instruction::WitnessCall(Box::new(WitnessCallBody {
        outputs: vec![out_a],
        inputs: vec![in_a],
        program_bytes: payload.clone(),
    })));
    let in_b = prog.fresh_var();
    prog.push(Instruction::Input {
        result: in_b,
        name: "in_b".into(),
        visibility: IrVisibility::Witness,
    });
    let out_b = prog.fresh_var();
    prog.push(Instruction::WitnessCall(Box::new(WitnessCallBody {
        outputs: vec![out_b],
        inputs: vec![in_b],
        program_bytes: payload.clone(),
    })));

    let instrs: Vec<_> = prog.into_instructions();
    let batch1: Vec<_> = instrs[0..2].to_vec();
    let batch2: Vec<_> = instrs[2..].to_vec();

    let mut c = R1CSCompiler::<Bn254Fr>::new();
    c.compile_instructions_streaming(batch1).unwrap();
    c.compile_instructions_streaming(batch2).unwrap();

    assert_eq!(
        c.artik_program_intern_len(),
        1,
        "intern table must persist across streaming batches"
    );
    let artik_ops: Vec<&WitnessOp<_>> = c
        .witness_ops
        .iter()
        .filter(|op| matches!(op, WitnessOp::ArtikCall(_)))
        .collect();
    assert_eq!(artik_ops.len(), 2);
    let (a, b) = match (&artik_ops[0], &artik_ops[1]) {
        (WitnessOp::ArtikCall(op_a), WitnessOp::ArtikCall(op_b)) => {
            (&op_a.program_bytes, &op_b.program_bytes)
        }
        _ => unreachable!(),
    };
    assert!(
        Arc::ptr_eq(a, b),
        "Arc identity must hold across streaming batch boundaries"
    );
}

#[test]
fn artik_intern_keeps_distinct_arcs_for_different_payloads() {
    // Pin: payloads that differ in even a single byte get distinct
    // intern entries and distinct `Arc`s — the secondary slice
    // equality check guards against any `u64` hash collision aliasing
    // the two programs.
    let prog = build_two_witness_call_prog(vec![0xAA, 0xBB], vec![0xAA, 0xCC]);

    let mut c = R1CSCompiler::<Bn254Fr>::new();
    c.compile_ir(&prog).unwrap();

    assert_eq!(
        c.artik_program_intern_len(),
        2,
        "byte-distinct payloads must occupy distinct intern entries"
    );

    let artik_ops: Vec<&WitnessOp<_>> = c
        .witness_ops
        .iter()
        .filter(|op| matches!(op, WitnessOp::ArtikCall(_)))
        .collect();
    let (a, b) = match (&artik_ops[0], &artik_ops[1]) {
        (WitnessOp::ArtikCall(op_a), WitnessOp::ArtikCall(op_b)) => {
            (&op_a.program_bytes, &op_b.program_bytes)
        }
        _ => unreachable!(),
    };
    assert!(
        !Arc::ptr_eq(a, b),
        "distinct payloads must NOT share an Arc"
    );
    assert_eq!(a.as_ref(), &[0xAA, 0xBB][..]);
    assert_eq!(b.as_ref(), &[0xAA, 0xCC][..]);
}

#[test]
fn named_input_witness_constraints_survive_and_reject_forged_witness() {
    use std::collections::HashMap;

    // Regression: `AssertEq(x, out)` on a named `Input(Witness)` wire must
    // reach `cs.enforce_equal` as a real row, so `x_wire` is either present
    // in `cs.constraints()` or eliminated through a substitution map — never
    // silently detached from the named binding.
    let mut prog: IrProgram = IrProgram::new();
    let out = prog.fresh_var();
    prog.push(Instruction::Input {
        result: out,
        name: "out".into(),
        visibility: IrVisibility::Public,
    });
    let x = prog.fresh_var();
    prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    let eq = prog.fresh_var();
    prog.push(Instruction::AssertEq {
        result: eq,
        lhs: x,
        rhs: out,
        message: None,
    });

    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.compile_ir(&prog).expect("compile_ir");
    let x_wire = compiler.bindings["x"].index();
    assert_eq!(compiler.cs.num_constraints(), 1);
    let (_, collapse_subs) = crate::test_support::incremental_collapse(&compiler.cs);
    assert!(
        collapse_subs.contains_key(&x_wire),
        "named Input(Witness) wire must reach ConstraintSystem/IncrementalCollapse"
    );
    compiler.optimize_r1cs();
    assert!(
        compiler
            .substitution_map
            .as_ref()
            .is_some_and(|subs| subs.contains_key(&x_wire)),
        "named Input(Witness) wire must reach ConstraintSystem/optimize_linear"
    );

    // Also verify end-to-end witness verification with a concrete constraint
    // linking witness `x` to public `out`: x == 42 and x == out.
    let mut prog2: IrProgram = IrProgram::new();
    let out2 = prog2.fresh_var();
    prog2.push(Instruction::Input {
        result: out2,
        name: "out".into(),
        visibility: IrVisibility::Public,
    });
    let x2 = prog2.fresh_var();
    prog2.push(Instruction::Input {
        result: x2,
        name: "x".into(),
        visibility: IrVisibility::Witness,
    });
    let c42 = prog2.fresh_var();
    prog2.push(Instruction::Const {
        result: c42,
        value: FieldElement::<Bn254Fr>::from_u64(42),
    });
    let eq1 = prog2.fresh_var();
    prog2.push(Instruction::AssertEq {
        result: eq1,
        lhs: x2,
        rhs: c42,
        message: None,
    });
    let eq2 = prog2.fresh_var();
    prog2.push(Instruction::AssertEq {
        result: eq2,
        lhs: x2,
        rhs: out2,
        message: None,
    });

    let mut c2 = R1CSCompiler::<Bn254Fr>::new();
    c2.compile_ir(&prog2).expect("compile_ir");
    c2.optimize_r1cs();

    let mut honest = HashMap::new();
    honest.insert("out".to_string(), FieldElement::<Bn254Fr>::from_u64(42));
    honest.insert("x".to_string(), FieldElement::<Bn254Fr>::from_u64(42));
    let w_ok = c2.fill_witness(&honest).expect("honest fill");
    c2.cs
        .verify(&w_ok)
        .expect("honest witness out=42, x=42 must verify");

    let mut forged = HashMap::new();
    forged.insert("out".to_string(), FieldElement::<Bn254Fr>::from_u64(99));
    forged.insert("x".to_string(), FieldElement::<Bn254Fr>::from_u64(99));
    // The forged witness must be rejected: either by the fill, which checks
    // the eliminated `x == 42` against the supplied `x = 99` instead of
    // overwriting it, or by `cs.verify` on the reduced system.
    match c2.fill_witness(&forged) {
        Ok(w_bad) => assert!(
            c2.cs.verify(&w_bad).is_err(),
            "forged public out=99 must be rejected"
        ),
        Err(error) => assert!(
            matches!(error, crate::error::R1CSError::WitnessVerification(_)),
            "forged witness must fail verification, got: {error}"
        ),
    }
}

#[test]
fn prover_peephole_mul_assert_eq_zero_preserves_soundness_and_downstream_uses() {
    // Case 1: `m = a * b; assert_eq(m, 0)` with `%m` dead -> collapses to 1 constraint.
    let mut prog: IrProgram<Bn254Fr> = IrProgram::new();
    let a = prog.fresh_var();
    let b = prog.fresh_var();
    let zero = prog.fresh_var();
    let m = prog.fresh_var();
    let eq = prog.fresh_var();
    prog.push(Instruction::Input {
        result: a,
        name: "a".into(),
        visibility: IrVisibility::Witness,
    });
    prog.push(Instruction::Input {
        result: b,
        name: "b".into(),
        visibility: IrVisibility::Witness,
    });
    prog.push(Instruction::Const {
        result: zero,
        value: FieldElement::<Bn254Fr>::zero(),
    });
    prog.push(Instruction::Mul {
        result: m,
        lhs: a,
        rhs: b,
    });
    prog.push(Instruction::AssertEq {
        result: eq,
        lhs: m,
        rhs: zero,
        message: None,
    });

    let mut prover = R1CSCompiler::<Bn254Fr>::new();
    prover.compile_ir(&prog).expect("prover compile");
    assert_eq!(
        prover.cs.num_constraints(),
        1,
        "Mul + AssertEq(m, 0) must collapse into a single constraint in new()"
    );

    let mut honest = HashMap::new();
    honest.insert("a".to_string(), FieldElement::<Bn254Fr>::from_u64(0));
    honest.insert("b".to_string(), FieldElement::<Bn254Fr>::from_u64(7));
    let w_ok = prover.fill_witness(&honest).expect("honest fill");
    prover.cs.verify(&w_ok).expect("honest witness must verify");

    let mut forged = HashMap::new();
    forged.insert("a".to_string(), FieldElement::<Bn254Fr>::from_u64(3));
    forged.insert("b".to_string(), FieldElement::<Bn254Fr>::from_u64(7));
    let w_bad = prover.fill_witness(&forged).expect("forged fill");
    assert!(
        prover.cs.verify(&w_bad).is_err(),
        "non-zero product must be rejected after Mul+AssertEq(m,0) collapse"
    );

    // Case 2: `%m` IS reused downstream (`out = m + b; assert_eq(out, b)`) ->
    // `lc_map[m]` is rebound to `Const(0)` so downstream uses remain sound.
    let out = prog.fresh_var();
    let sum = prog.fresh_var();
    let eq2 = prog.fresh_var();
    prog.push(Instruction::Input {
        result: out,
        name: "out".into(),
        visibility: IrVisibility::Public,
    });
    prog.push(Instruction::Add {
        result: sum,
        lhs: m,
        rhs: b,
    });
    prog.push(Instruction::AssertEq {
        result: eq2,
        lhs: sum,
        rhs: out,
        message: None,
    });

    let mut prover2 = R1CSCompiler::<Bn254Fr>::new();
    prover2.compile_ir(&prog).expect("prover2 compile");
    honest.insert("out".to_string(), FieldElement::<Bn254Fr>::from_u64(7));
    let w2_ok = prover2.fill_witness(&honest).expect("honest2 fill");
    prover2
        .cs
        .verify(&w2_ok)
        .expect("downstream use of collapsed %m must verify");

    let mut forged_out = honest.clone();
    forged_out.insert("out".to_string(), FieldElement::<Bn254Fr>::from_u64(8));
    let w2_bad = prover2.fill_witness(&forged_out).expect("forged2 fill");
    assert!(
        prover2.cs.verify(&w2_bad).is_err(),
        "mismatched downstream output must be rejected"
    );
}

#[test]
fn r1cs_compiler_rejects_mismatched_prime_id() {
    use memory::field::PrimeId;

    let mut prog: IrProgram<Bn254Fr> = IrProgram::new();
    let x = prog.fresh_var();
    prog.push(Instruction::Input {
        result: x,
        name: "x".into(),
        visibility: IrVisibility::Public,
    });

    let mut compiler = R1CSCompiler::<Bn254Fr>::new();
    compiler.prime_id = PrimeId::Bls12_381;
    let err = compiler
        .compile_ir(&prog)
        .expect_err("compile_ir must fail closed when prime_id != F::PRIME_ID");
    assert!(
        format!("{err}").contains("does not match field backend"),
        "unexpected error: {err}"
    );
}
