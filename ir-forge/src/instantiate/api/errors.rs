use ir_core::SsaVar;

use crate::error::ProveIrError;

/// Errors raised by `ProveIR::instantiate` / `ProveIR::instantiate_sink`.
/// Bridges [`ProveIrError`] (the instantiate walk) and
/// [`DirectLowerError`] (interning the walk's emissions) into one
/// type the caller can match against.
#[derive(Debug)]
pub enum InstantiateError {
    /// Instantiate-side error: invalid captures, oversize loop range,
    /// missing array element, etc.
    Instantiate(ProveIrError),
    /// Interning-side error: an emission the direct lowering cannot
    /// resolve (undefined SSA var, non-constant symbolic index, ...).
    Lower(DirectLowerError),
}

impl std::fmt::Display for InstantiateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Instantiate(e) => write!(f, "instantiate: instantiate-side error: {e}"),
            Self::Lower(e) => write!(f, "instantiate: lowering-side error: {e}"),
        }
    }
}

impl std::error::Error for InstantiateError {}

impl From<ProveIrError> for InstantiateError {
    fn from(e: ProveIrError) -> Self {
        Self::Instantiate(e)
    }
}

impl From<DirectLowerError> for InstantiateError {
    fn from(e: DirectLowerError) -> Self {
        Self::Lower(e)
    }
}

/// Errors raised while interning the instantiate walk's emissions
/// (`direct_core` / `direct_symbolic`). The first one is sticky and
/// surfaces after the walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectLowerError {
    /// A `RangeCheck` / `Decompose` / bounded-comparison bit count
    /// exceeded the supported maximum (255 bits).
    OperandOutOfRange {
        kind: &'static str,
        limit: u32,
        got: u32,
    },
    /// An operand referenced an SsaVar that was never produced by an
    /// earlier emission in the walk.
    UndefinedSsaVar(SsaVar),
    /// A symbolic loop's `start` or `end` was negative.
    NegativeLoopBound { start: i64, end: i64 },
    /// A symbolic indexed effect's `index_var` could not be
    /// const-folded to a literal index. The const-folder handles
    /// Add/Sub/Mul/Neg over loop-iter constants; anything outside that
    /// surface is rejected here rather than miscompiled.
    SymbolicIndexedEffectNotEmittable,
    /// A symbolic indexed effect's index const-folded but pointed
    /// outside the resolved `array_slots` (negative or ≥ width).
    SymbolicIndexedEffectIndexOutOfRange { idx: i64, len: usize },
    /// A symbolic indexed effect of kind `Let` carried no value var —
    /// the instantiator promised a value side it didn't supply.
    SymbolicIndexedEffectMissingValue,
    /// A symbolic array read's `index_var` could not be const-folded
    /// to a literal index. Same surface limitation as
    /// [`Self::SymbolicIndexedEffectNotEmittable`].
    SymbolicArrayReadNotEmittable,
    /// A symbolic array read's index const-folded but pointed outside
    /// `array_slots`.
    SymbolicArrayReadIndexOutOfRange { idx: i64, len: usize },
    /// A symbolic shift's `shift_var` could not be const-folded to an
    /// integer. Same surface limitation as
    /// [`Self::SymbolicArrayReadNotEmittable`].
    SymbolicShiftNotEmittable,
    /// A symbolic shift's amount const-folded to a negative integer.
    SymbolicShiftNegativeAmount { shift: i64 },
}

impl std::fmt::Display for DirectLowerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::OperandOutOfRange { kind, limit, got } => {
                write!(f, "`{kind}` operand {got} exceeds the limit of {limit}")
            }
            Self::UndefinedSsaVar(v) => write!(f, "undefined SsaVar {v}"),
            Self::NegativeLoopBound { start, end } => {
                write!(f, "LoopUnroll bounds must be ≥ 0 (got {start}..{end})")
            }
            Self::SymbolicIndexedEffectNotEmittable => f.write_str(
                "SymbolicIndexedEffect index could not be const-folded — only Add/Sub/Mul/Neg over loop-iter constants are supported",
            ),
            Self::SymbolicIndexedEffectIndexOutOfRange { idx, len } => write!(
                f,
                "SymbolicIndexedEffect resolved to index {idx} but array has {len} slots"
            ),
            Self::SymbolicIndexedEffectMissingValue => f.write_str(
                "SymbolicIndexedEffect kind=Let but value_var=None — instantiator bug",
            ),
            Self::SymbolicArrayReadNotEmittable => f.write_str(
                "SymbolicArrayRead index could not be const-folded — only Add/Sub/Mul/Neg over loop-iter constants are supported",
            ),
            Self::SymbolicArrayReadIndexOutOfRange { idx, len } => write!(
                f,
                "SymbolicArrayRead resolved to index {idx} but array has {len} slots"
            ),
            Self::SymbolicShiftNotEmittable => f.write_str(
                "SymbolicShift amount could not be const-folded — only Add/Sub/Mul/Neg over loop-iter constants are supported",
            ),
            Self::SymbolicShiftNegativeAmount { shift } => write!(
                f,
                "SymbolicShift resolved to negative shift amount {shift} — shift amounts must be non-negative"
            ),
        }
    }
}

impl std::error::Error for DirectLowerError {}
