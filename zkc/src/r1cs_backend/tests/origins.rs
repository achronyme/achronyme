use super::*;

#[test]
fn compile_instructions_matches_compile_ir_on_mixed_circuit() {
    // Pin: the streaming `compile_instructions` entry point and
    // the eager `compile_ir(&IrProgram)` entry point produce
    // byte-identical R1CS output (same constraint count, same
    // per-constraint LC terms, same witness ops and wire
    // allocation) on a representative mixed circuit.
    let build_prog = || {
        let mut prog: IrProgram = IrProgram::new();
        let v0 = prog.fresh_var();
        prog.push(Instruction::Input {
            result: v0,
            name: "x".into(),
            visibility: IrVisibility::Witness,
        });
        let v1 = prog.fresh_var();
        prog.push(Instruction::Input {
            result: v1,
            name: "y".into(),
            visibility: IrVisibility::Witness,
        });
        let v2 = prog.fresh_var();
        prog.push(Instruction::Mul {
            result: v2,
            lhs: v0,
            rhs: v1,
        });
        let v3 = prog.fresh_var();
        prog.push(Instruction::PoseidonHash {
            result: v3,
            left: v0,
            right: v1,
        });
        let v4 = prog.fresh_var();
        prog.push(Instruction::AssertEq {
            result: v4,
            lhs: v0,
            rhs: v1,
            message: None,
        });
        prog
    };

    let mut eager = R1CSCompiler::new();
    eager.compile_ir(&build_prog()).unwrap();

    let mut streaming = R1CSCompiler::new();
    streaming
        .compile_instructions(build_prog().into_instructions())
        .unwrap();

    assert_eq!(eager.cs.num_constraints(), streaming.cs.num_constraints());
    assert!(eager.cs.num_constraints() > 0);
    assert_eq!(eager.cs.num_variables(), streaming.cs.num_variables());
    assert_eq!(eager.witness_ops.len(), streaming.witness_ops.len());
    for (a, b) in eager
        .cs
        .constraints()
        .iter()
        .zip(streaming.cs.constraints().iter())
    {
        assert_eq!(a.a.terms(), b.a.terms(), "constraint.a terms diverged");
        assert_eq!(a.b.terms(), b.b.terms(), "constraint.b terms diverged");
        assert_eq!(a.c.terms(), b.c.terms(), "constraint.c terms diverged");
    }
}

#[test]
fn compiler_keeps_input_metadata_and_witness_ops() {
    let mut prog: IrProgram = IrProgram::new();
    let pub_var = prog.fresh_var();
    prog.push(Instruction::Input {
        result: pub_var,
        name: "public_out".into(),
        visibility: IrVisibility::Public,
    });
    let witness_var = prog.fresh_var();
    prog.push(Instruction::Input {
        result: witness_var,
        name: "private_in".into(),
        visibility: IrVisibility::Witness,
    });
    let product = prog.fresh_var();
    prog.push(Instruction::Mul {
        result: product,
        lhs: pub_var,
        rhs: witness_var,
    });

    let mut compiler = R1CSCompiler::new();
    compiler.compile_ir(&prog).unwrap();

    // ONE + public_out + private_in + product
    assert_eq!(compiler.cs.num_variables(), 4);
    assert_eq!(compiler.cs.num_pub_inputs(), 1);
    assert_eq!(compiler.cs.num_constraints(), 1);
    assert_eq!(compiler.witness_ops.len(), 1);
    assert_eq!(compiler.bindings.len(), 2);
    assert_eq!(compiler.public_inputs, vec!["public_out"]);
    assert_eq!(compiler.witnesses, vec!["private_in"]);
    assert_eq!(compiler.input_counts(), (1, 1));
}
