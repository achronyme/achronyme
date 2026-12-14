use rustc_hash::FxHashSet;

use memory::{FieldBackend, FieldElement};

use super::{MIN_OCCURRENCE_LOWER, MIN_OCCURRENCE_UPPER};
use crate::r1cs::{LinearCombination, Variable};

use crate::r1cs_optimize::predicates::VarFreq;
use crate::r1cs_optimize::substitution::{
    cached_inv, solve_for_variable_simplified_with_extra, InvCache,
};
use crate::r1cs_optimize::types::WireSet;

/// Pivot variable selection strategy used by the per-cluster Gaussian
/// solver. Determined by cluster size: clusters in
/// `[MIN_OCCURRENCE_LOWER, MIN_OCCURRENCE_UPPER)` use
/// `MinOccurrence`, others use `MaxFrequency`. Mirrors circom 2.2.x
/// (`circom_algebra/src/simplification_utils.rs`):
/// `apply_less_ocurrences` switches to `take_signal_4` (min-occ)
/// inside the same band.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Picker {
    MaxFrequency,
    MinOccurrence,
}

impl Picker {
    pub(super) fn for_cluster_size(size: usize) -> Self {
        if (MIN_OCCURRENCE_LOWER..MIN_OCCURRENCE_UPPER).contains(&size) {
            Picker::MinOccurrence
        } else {
            Picker::MaxFrequency
        }
    }
}

/// Pick a substitution variable from `lc` according to `picker`.
///
/// `MaxFrequency`: delegates to the existing
/// [`solve_for_variable`] -- pick the non-protected term with the
/// highest occurrence count, tie-break by highest index. This is the
/// achronyme-historical heuristic.
///
/// `MinOccurrence`: pick the non-protected term with the **lowest**
/// occurrence count, tie-break by **highest** index. Mirrors circom
/// 2.2.x's `take_signal_4`
/// (`circom_algebra/src/simplification_utils.rs:380`); the rationale
/// is that substituting a rarely-occurring variable propagates the
/// fewest changes, keeping subsequent rows shorter and reducing
/// overall fill-in.
pub(super) fn solve_for_variable_with_picker<F: FieldBackend, P: WireSet>(
    lc: &LinearCombination<F>,
    protected: &P,
    local_protected: &FxHashSet<usize>,
    var_freq: &VarFreq,
    picker: Picker,
    inv_cache: &mut InvCache<F>,
) -> Option<(Variable, LinearCombination<F>)> {
    match picker {
        Picker::MaxFrequency => solve_for_variable_simplified_with_extra(
            lc,
            protected,
            Some(local_protected),
            var_freq,
            inv_cache,
        ),
        Picker::MinOccurrence => {
            let mut best: Option<(Variable, FieldElement<F>, usize)> = None;
            for (var, coeff) in lc.terms() {
                let var_idx = var.index();
                if var_idx == Variable::ONE.index()
                    || protected.contains_wire(var_idx)
                    || local_protected.contains(&var_idx)
                {
                    continue;
                }
                let freq = var_freq.get(var_idx);
                match &best {
                    None => best = Some((*var, *coeff, freq)),
                    Some((prev_var, _, prev_freq)) => {
                        // pick MIN freq; tie-break by MAX index
                        if freq < *prev_freq || (freq == *prev_freq && var_idx > prev_var.index()) {
                            best = Some((*var, *coeff, freq));
                        }
                    }
                }
            }
            let (target_var, target_coeff, _) = best?;
            let neg_inv = cached_inv(inv_cache, target_coeff.neg())?;
            let mut terms = Vec::with_capacity(lc.terms().len().saturating_sub(1));
            for (var, coeff) in lc.terms() {
                if *var == target_var {
                    continue;
                }
                terms.push((*var, coeff.mul(&neg_inv)));
            }
            Some((target_var, LinearCombination { terms }))
        }
    }
}
