/// Error during witness computation.
#[derive(Debug)]
pub struct WitnessError {
    pub message: String,
}

impl std::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for WitnessError {}

/// Why a hint expression produced no value.
///
/// The hints walk is deliberately lenient about [`HintFault::Unevaluable`]
/// (an unknown name or an off-circuit construct): the node is skipped
/// and a later consumer reports the missing value. Every other variant
/// is a hard arithmetic failure of an expression whose operands were
/// all known — a `<--` hint that hits one aborts the walk with a
/// [`WitnessError`] naming the target, instead of being skipped and
/// resurfacing as a misleading "missing input".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum HintFault {
    /// Unknown variable, unsubstituted placeholder, or a construct that
    /// cannot be evaluated off-circuit.
    Unevaluable,
    /// `\` or `%` with a zero divisor.
    IntDivByZero,
}

pub(super) type HintResult<T> = Result<T, HintFault>;

/// The [`WitnessError`] for a hard [`HintFault`] in `what` (e.g.
/// ``witness hint for `o` ``).
pub(super) fn fault_error(fault: HintFault, what: &str) -> WitnessError {
    let reason = match fault {
        HintFault::IntDivByZero => "integer division by zero (`\\` or `%`)",
        HintFault::Unevaluable => "an operand has no value",
    };
    WitnessError {
        message: format!("{what} failed: {reason}"),
    }
}

/// The [`WitnessError`] for an Artik `WitnessCall` whose execution
/// failed (e.g. `FieldDivByZero` from a lifted `\\`). Like any hard hint
/// fault it must go through [`Speculation::raise`]: inside a
/// both-branch `If` the call may sit on the untaken branch.
pub(super) fn artik_call_error(e: &artik::ArtikError) -> WitnessError {
    WitnessError {
        message: format!("Artik witness call failed: {e:?}"),
    }
}

/// Fault handling for the hints walk, aware of speculative execution.
///
/// An `If` whose condition is not yet evaluable is walked on *both*
/// branches. Inside such a branch a hard fault proves nothing — the
/// branch may be the untaken one (`if (c != 0) { o <-- 10 \ c; }`) —
/// so it is not raised: the node is skipped and the fault is parked.
/// When the walk of the enclosing body finishes, the condition is
/// evaluated again (see [`DeferredIf`]); only if it now selects the
/// faulting branch is the parked fault raised.
///
/// Outside any speculative branch a hard fault aborts the walk at
/// once.
#[derive(Default)]
pub(super) struct Speculation {
    /// Number of enclosing both-branch `If`s.
    depth: u32,
    /// First fault parked in the speculative branch being walked.
    parked: Option<WitnessError>,
}

impl Speculation {
    /// Raise `err`: abort the walk, or park it when speculating.
    pub(super) fn raise(&mut self, err: WitnessError) -> Result<(), WitnessError> {
        if self.depth == 0 {
            return Err(err);
        }
        self.parked.get_or_insert(err);
        Ok(())
    }

    /// Skip-or-fail policy for a `<--` hint: `Ok(None)` when the hint
    /// is merely unevaluable (the walk skips it) or its hard fault was
    /// parked; `Err` on a hard fault outside speculation.
    pub(super) fn hint_value<T>(
        &mut self,
        result: HintResult<T>,
        target: impl FnOnce() -> String,
    ) -> Result<Option<T>, WitnessError> {
        match result {
            Ok(v) => Ok(Some(v)),
            Err(HintFault::Unevaluable) => Ok(None),
            Err(fault) => {
                self.raise(fault_error(
                    fault,
                    &format!("witness hint for `{}`", target()),
                ))?;
                Ok(None)
            }
        }
    }

    /// Enter the both-branch walk of an unresolved `If`. Returns the
    /// state to hand back to [`Self::end`].
    pub(super) fn begin(&mut self) -> Option<WitnessError> {
        self.depth += 1;
        self.parked.take()
    }

    /// The fault parked by the branch just walked, if any.
    pub(super) fn take_branch_fault(&mut self) -> Option<WitnessError> {
        self.parked.take()
    }

    /// Leave the both-branch walk started by [`Self::begin`].
    pub(super) fn end(&mut self, outer: Option<WitnessError>) {
        self.depth -= 1;
        self.parked = outer;
    }
}

/// An `If` that was walked speculatively and parked a fault in at
/// least one branch. `C` is the walker's handle on the condition.
pub(super) struct DeferredIf<C> {
    pub(super) cond: C,
    pub(super) then_fault: Option<WitnessError>,
    pub(super) else_fault: Option<WitnessError>,
}

impl<C> DeferredIf<C> {
    /// `Some` when either branch parked a fault.
    pub(super) fn new(
        cond: C,
        then_fault: Option<WitnessError>,
        else_fault: Option<WitnessError>,
    ) -> Option<Self> {
        (then_fault.is_some() || else_fault.is_some()).then_some(Self {
            cond,
            then_fault,
            else_fault,
        })
    }

    /// Settle against the condition re-evaluated at the end of the
    /// enclosing body. `taken` is `Ok(true)` for the then-branch. The
    /// fault of the branch that turned out to be taken is returned;
    /// the other one never happened. A condition that is still
    /// unevaluable keeps both parked for good — whatever the skipped
    /// hint should have produced then surfaces downstream as a missing
    /// value, exactly like any other skipped node.
    pub(super) fn settle(self, taken: HintResult<bool>) -> Option<WitnessError> {
        match taken {
            Ok(true) => self.then_fault,
            Ok(false) => self.else_fault,
            Err(HintFault::Unevaluable) => None,
            Err(fault) => Some(fault_error(fault, "`if` condition")),
        }
    }
}
