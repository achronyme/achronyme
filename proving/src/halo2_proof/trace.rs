//! Read-only Halo2 synthesis tracer for certified Lean 4 translation validation
//! (`plonk-check`).
//!
//! Runs the exact production `AchronymePlonkishCircuit` (`configure_with_params` +
//! `SimpleFloorPlanner::synthesize`) against an `Assignment<Fr>` collector so every
//! gate, lookup, permutation column, selector, fixed/advice assignment, copy
//! constraint, and `constrain_instance` call that reaches Halo2 is exported verbatim.

use std::sync::Arc;

use halo2_proofs::circuit::{SimpleFloorPlanner, Value};
use halo2_proofs::halo2curves::bn256::Fr;
use halo2_proofs::halo2curves::ff::PrimeField;
use halo2_proofs::plonk::{
    Advice, Any, Assigned, Assignment, Challenge, Circuit, Column as H2Column, ConstraintSystem,
    Error as H2Error, Expression as H2ExprRaw, Fixed, FloorPlanner, Instance, Selector,
};
use memory::FieldElement;
use zkc::plonkish_backend::PlonkishCompiler;

use super::{AchronymePlonkishCircuit, CircuitParams};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Halo2ColKind {
    Fixed,
    Advice,
    Instance,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Halo2CellRef {
    pub kind: Halo2ColKind,
    pub col: usize,
    pub row: usize,
}

#[derive(Clone, Debug)]
pub enum Halo2Expr {
    Constant(FieldElement),
    Selector(usize),
    Fixed(usize, i32),
    Advice(usize, i32),
    Instance(usize, i32),
    Neg(Box<Halo2Expr>),
    Sum(Box<Halo2Expr>, Box<Halo2Expr>),
    Product(Box<Halo2Expr>, Box<Halo2Expr>),
    Scaled(Box<Halo2Expr>, FieldElement),
}

#[derive(Clone, Debug)]
pub struct Halo2GateTrace {
    pub name: String,
    pub poly: Halo2Expr,
}

#[derive(Clone, Debug)]
pub struct Halo2LookupTrace {
    pub name: String,
    pub inputs: Vec<Halo2Expr>,
    pub tables: Vec<Halo2Expr>,
}

#[derive(Clone, Debug)]
pub struct Halo2SynthesisTrace {
    pub num_rows: usize,
    pub bridge_rows: usize,
    pub k: u32,
    pub col_constant: usize,
    pub col_zero: usize,
    pub col_advice: [usize; 4],
    pub col_instance: usize,
    /// `(bits, h2_sel_fixed_col, h2_table_fixed_col)`
    pub range_cols: Vec<(u32, usize, usize)>,
    pub perm_cols: Vec<(Halo2ColKind, usize)>,
    pub gates: Vec<Halo2GateTrace>,
    pub lookups: Vec<Halo2LookupTrace>,
    pub selectors: Vec<Vec<bool>>,
    pub fixed: Vec<Vec<FieldElement>>,
    pub advice: Vec<Vec<FieldElement>>,
    pub copies: Vec<(Halo2CellRef, Halo2CellRef)>,
    pub instance_copies: Vec<(Halo2CellRef, usize, usize)>,
}

fn fr_to_fe(fr: &Fr) -> FieldElement {
    let repr = fr.to_repr();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(repr.as_ref());
    FieldElement::from_le_bytes(&bytes).expect("valid BN254 Fr")
}

fn assigned_to_fe(v: Value<Assigned<Fr>>) -> FieldElement {
    let mut out = FieldElement::ZERO;
    v.map(|a| {
        out = fr_to_fe(&a.evaluate());
    });
    out
}

fn convert_h2_expr(expr: &H2ExprRaw<Fr>, s_arith: Selector) -> Result<Halo2Expr, String> {
    match expr {
        H2ExprRaw::Constant(c) => Ok(Halo2Expr::Constant(fr_to_fe(c))),
        H2ExprRaw::Selector(s) => {
            if *s == s_arith {
                Ok(Halo2Expr::Selector(0))
            } else {
                Err("unexpected non-s_arith selector in halo2 expression".to_string())
            }
        }
        H2ExprRaw::Fixed(q) => Ok(Halo2Expr::Fixed(q.column_index(), q.rotation().0)),
        H2ExprRaw::Advice(q) => Ok(Halo2Expr::Advice(q.column_index(), q.rotation().0)),
        H2ExprRaw::Instance(q) => Ok(Halo2Expr::Instance(q.column_index(), q.rotation().0)),
        H2ExprRaw::Challenge(_) => Err("unexpected challenge in halo2 expression".to_string()),
        H2ExprRaw::Negated(e) => Ok(Halo2Expr::Neg(Box::new(convert_h2_expr(e, s_arith)?))),
        H2ExprRaw::Sum(a, b) => Ok(Halo2Expr::Sum(
            Box::new(convert_h2_expr(a, s_arith)?),
            Box::new(convert_h2_expr(b, s_arith)?),
        )),
        H2ExprRaw::Product(a, b) => Ok(Halo2Expr::Product(
            Box::new(convert_h2_expr(a, s_arith)?),
            Box::new(convert_h2_expr(b, s_arith)?),
        )),
        H2ExprRaw::Scaled(e, c) => Ok(Halo2Expr::Scaled(
            Box::new(convert_h2_expr(e, s_arith)?),
            fr_to_fe(c),
        )),
    }
}

fn h2_col_kind(any: &Any) -> Halo2ColKind {
    match any {
        Any::Fixed => Halo2ColKind::Fixed,
        Any::Advice(_) => Halo2ColKind::Advice,
        Any::Instance => Halo2ColKind::Instance,
    }
}

struct TraceCollector {
    s_arith: Selector,
    num_rows: usize,
    total_rows: usize,
    selectors: Vec<Vec<bool>>,
    fixed: Vec<Vec<FieldElement>>,
    advice: Vec<Vec<FieldElement>>,
    copies: Vec<(Halo2CellRef, Halo2CellRef)>,
    instance_copies: Vec<(Halo2CellRef, usize, usize)>,
}

impl TraceCollector {
    fn new(
        s_arith: Selector,
        num_fixed: usize,
        num_advice: usize,
        num_rows: usize,
        total_rows: usize,
    ) -> Self {
        Self {
            s_arith,
            num_rows,
            total_rows,
            selectors: vec![vec![false; num_rows]],
            fixed: vec![vec![FieldElement::ZERO; num_rows]; num_fixed],
            advice: vec![vec![FieldElement::ZERO; total_rows]; num_advice],
            copies: Vec::new(),
            instance_copies: Vec::new(),
        }
    }
}

impl Assignment<Fr> for TraceCollector {
    fn enter_region<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }

    fn annotate_column<A, AR>(&mut self, _: A, _: H2Column<Any>)
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
    }

    fn exit_region(&mut self) {}

    fn enable_selector<A, AR>(
        &mut self,
        _: A,
        selector: &Selector,
        row: usize,
    ) -> Result<(), H2Error>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        if *selector != self.s_arith || row >= self.num_rows {
            return Err(H2Error::Synthesis);
        }
        self.selectors[0][row] = true;
        Ok(())
    }

    fn query_instance(&self, _: H2Column<Instance>, _: usize) -> Result<Value<Fr>, H2Error> {
        Ok(Value::unknown())
    }

    fn assign_advice<V, VR, A, AR>(
        &mut self,
        _: A,
        column: H2Column<Advice>,
        row: usize,
        to: V,
    ) -> Result<(), H2Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<Fr>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let col = column.index();
        if col >= self.advice.len() || row >= self.total_rows {
            return Err(H2Error::Synthesis);
        }
        self.advice[col][row] = assigned_to_fe(to().map(Into::into));
        Ok(())
    }

    fn assign_fixed<V, VR, A, AR>(
        &mut self,
        _: A,
        column: H2Column<Fixed>,
        row: usize,
        to: V,
    ) -> Result<(), H2Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<Fr>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let col = column.index();
        if col >= self.fixed.len() || row >= self.num_rows {
            return Err(H2Error::Synthesis);
        }
        self.fixed[col][row] = assigned_to_fe(to().map(Into::into));
        Ok(())
    }

    fn copy(
        &mut self,
        left_column: H2Column<Any>,
        left_row: usize,
        right_column: H2Column<Any>,
        right_row: usize,
    ) -> Result<(), H2Error> {
        let l = Halo2CellRef {
            kind: h2_col_kind(left_column.column_type()),
            col: left_column.index(),
            row: left_row,
        };
        let r = Halo2CellRef {
            kind: h2_col_kind(right_column.column_type()),
            col: right_column.index(),
            row: right_row,
        };
        match (l.kind, r.kind) {
            (_, Halo2ColKind::Instance) => {
                self.instance_copies.push((l, r.col, r.row));
            }
            (Halo2ColKind::Instance, _) => {
                self.instance_copies.push((r, l.col, l.row));
            }
            _ => {
                self.copies.push((l, r));
            }
        }
        Ok(())
    }

    fn fill_from_row(
        &mut self,
        column: H2Column<Fixed>,
        row: usize,
        to: Value<Assigned<Fr>>,
    ) -> Result<(), H2Error> {
        let col = column.index();
        if col >= self.fixed.len() {
            return Err(H2Error::Synthesis);
        }
        let fe = assigned_to_fe(to);
        for r in row..self.num_rows {
            self.fixed[col][r] = fe;
        }
        Ok(())
    }

    fn get_challenge(&self, _: Challenge) -> Value<Fr> {
        Value::unknown()
    }

    fn push_namespace<NR, N>(&mut self, _: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
    }

    fn pop_namespace(&mut self, _: Option<String>) {}
}

/// Trace the exact Halo2 configuration and synthesis of `AchronymePlonkishCircuit`
/// for a compiled `PlonkishCompiler`, returning the compiler untouched alongside its trace.
pub fn trace_halo2_circuit(
    compiler: PlonkishCompiler,
) -> Result<(PlonkishCompiler, Halo2SynthesisTrace), String> {
    let instance_bridge_rows = compiler
        .system
        .copies
        .iter()
        .filter(|c| {
            c.left.column == compiler.col_instance && c.right.column == compiler.col_instance
        })
        .count();
    let rows = compiler
        .system
        .num_rows
        .max(compiler.num_circuit_rows())
        .max(compiler.public_inputs.len());
    let total_rows = rows + instance_bridge_rows;
    let k = (((total_rows + 10) as f64).log2().ceil() as u32).max(4);

    let range_table_bits = compiler.range_tables_bits();
    let params = CircuitParams {
        range_table_bits: range_table_bits.clone(),
    };

    let mut cs = ConstraintSystem::<Fr>::default();
    let config = AchronymePlonkishCircuit::configure_with_params(&mut cs, params.clone());

    let compiler_arc = Arc::new(compiler);
    let circuit = AchronymePlonkishCircuit {
        params,
        compiler: Arc::clone(&compiler_arc),
        num_circuit_rows: rows,
        with_witness: true,
    };

    let mut collector = TraceCollector::new(
        config.s_arith,
        cs.num_fixed_columns(),
        cs.num_advice_columns(),
        rows,
        total_rows,
    );
    SimpleFloorPlanner::synthesize(
        &mut collector,
        &circuit,
        config.clone(),
        cs.constants().clone(),
    )
    .map_err(|e| format!("halo2 trace synthesis failed: {e:?}"))?;
    drop(circuit);
    let compiler = Arc::try_unwrap(compiler_arc)
        .map_err(|_| "internal error: unexpected Arc reference to PlonkishCompiler".to_string())?;

    let mut gates = Vec::new();
    for (gi, g) in cs.gates().iter().enumerate() {
        for (pi, poly) in g.polynomials().iter().enumerate() {
            let name = if g.polynomials().len() == 1 {
                format!("gate_{gi}")
            } else {
                format!("gate_{gi}_{pi}")
            };
            gates.push(Halo2GateTrace {
                name,
                poly: convert_h2_expr(poly, config.s_arith)?,
            });
        }
    }

    let mut lookups = Vec::new();
    for (li, l) in cs.lookups().iter().enumerate() {
        let inputs = l
            .input_expressions()
            .iter()
            .map(|e| convert_h2_expr(e, config.s_arith))
            .collect::<Result<Vec<_>, _>>()?;
        let tables = l
            .table_expressions()
            .iter()
            .map(|e| convert_h2_expr(e, config.s_arith))
            .collect::<Result<Vec<_>, _>>()?;
        lookups.push(Halo2LookupTrace {
            name: format!("lookup_{li}"),
            inputs,
            tables,
        });
    }

    let perm_cols = cs
        .permutation()
        .get_columns()
        .into_iter()
        .map(|c| (h2_col_kind(c.column_type()), c.index()))
        .collect();

    let range_cols = range_table_bits
        .into_iter()
        .zip(
            config
                .range_sel_fixed
                .iter()
                .zip(config.range_table_fixed.iter()),
        )
        .map(|(bits, (s, t))| (bits, s.index(), t.index()))
        .collect();

    Ok((
        compiler,
        Halo2SynthesisTrace {
            num_rows: rows,
            bridge_rows: instance_bridge_rows,
            k,
            col_constant: config.col_constant.index(),
            col_zero: config.col_zero.index(),
            col_advice: [
                config.col_a.index(),
                config.col_b.index(),
                config.col_c.index(),
                config.col_d.index(),
            ],
            col_instance: config.col_instance.index(),
            range_cols,
            perm_cols,
            gates,
            lookups,
            selectors: collector.selectors,
            fixed: collector.fixed,
            advice: collector.advice,
            copies: collector.copies,
            instance_copies: collector.instance_copies,
        },
    ))
}
