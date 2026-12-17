//! Pinned canonical-multiset baselines for `cross_path_baseline`.
//!
//! Each function returns the frozen literal for one template. Re-pin
//! via the REGEN flow documented in the parent test file.

use zkc::test_support::FrozenBaseline;

// Re-pinned when `R1CSCompiler::new()` absorbed the former `new_prover()`
// behavior: the zero-fill-in `Mul + AssertEq(m, 0)` peephole now collapses
// 8 `out[i] * (out[i] - 1) === 0` rows: pre-O1 25 -> 17, variables 26 -> 18;
// post-O1 count and hash unchanged.
// Verified identical to the pre-unification tree compiled with `new_prover()`.
pub(crate) fn pin_num2bits_8() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            201, 69, 209, 79, 82, 146, 200, 38, 107, 166, 75, 137, 251, 7, 238, 169, 58, 126, 54,
            129, 145, 216, 118, 17, 181, 179, 230, 12, 252, 111, 170, 175,
        ],
        pre_o1_count: 17,
        post_o1_hash: [
            9, 27, 54, 13, 204, 78, 211, 178, 34, 132, 195, 10, 254, 69, 169, 64, 236, 223, 211,
            119, 35, 12, 234, 41, 4, 22, 42, 67, 202, 9, 243, 245,
        ],
        post_o1_count: 9,
        num_variables: 18,
        public_inputs: vec![
            "in".into(),
            "out_0".into(),
            "out_1".into(),
            "out_2".into(),
            "out_3".into(),
            "out_4".into(),
            "out_5".into(),
            "out_6".into(),
            "out_7".into(),
        ],
    }
}

pub(crate) fn pin_iszero() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            52, 44, 65, 177, 195, 202, 234, 59, 202, 203, 18, 224, 74, 209, 11, 144, 20, 106, 123,
            127, 74, 80, 9, 74, 225, 254, 88, 148, 197, 92, 247, 230,
        ],
        pre_o1_count: 4,
        post_o1_hash: [
            217, 70, 234, 155, 128, 234, 125, 16, 14, 196, 247, 114, 143, 130, 24, 228, 234, 171,
            24, 209, 250, 87, 18, 189, 69, 214, 38, 122, 26, 222, 58, 25,
        ],
        post_o1_count: 2,
        num_variables: 6,
        public_inputs: vec!["in".into(), "out".into()],
    }
}

// Re-pinned when `R1CSCompiler::new()` absorbed the former `new_prover()`
// behavior: the zero-fill-in `Mul + AssertEq(m, 0)` peephole now collapses
// 9 Num2Bits(9) bit rows: pre-O1 30 -> 21, variables 33 -> 24; post-O1 count
// unchanged (post-O1 hash moves with the wire renumbering).
// Verified identical to the pre-unification tree compiled with `new_prover()`.
pub(crate) fn pin_lessthan_8() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            144, 119, 42, 8, 246, 53, 248, 235, 31, 90, 58, 207, 58, 125, 50, 220, 163, 36, 20, 59,
            159, 189, 45, 248, 191, 194, 232, 228, 50, 188, 45, 225,
        ],
        pre_o1_count: 21,
        post_o1_hash: [
            243, 87, 248, 254, 224, 62, 28, 228, 162, 54, 68, 7, 55, 30, 137, 116, 41, 161, 39,
            105, 232, 235, 1, 142, 206, 106, 60, 10, 112, 182, 36, 31,
        ],
        post_o1_count: 9,
        num_variables: 24,
        public_inputs: vec!["in_0".into(), "in_1".into(), "out".into()],
    }
}

pub(crate) fn pin_pedersen_8() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            105, 96, 16, 46, 134, 9, 139, 90, 174, 70, 133, 62, 45, 188, 26, 62, 86, 51, 75, 72,
            192, 99, 167, 205, 114, 134, 11, 96, 189, 25, 59, 55,
        ],
        pre_o1_count: 48,
        post_o1_hash: [
            240, 198, 55, 137, 174, 219, 237, 91, 127, 203, 92, 102, 200, 22, 173, 135, 156, 228,
            108, 143, 121, 81, 59, 187, 121, 133, 157, 72, 180, 34, 67, 72,
        ],
        post_o1_count: 13,
        num_variables: 57,
        public_inputs: vec!["out_0".into(), "out_1".into()],
    }
}

pub(crate) fn pin_escalarmulfix_253() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            91, 194, 200, 137, 252, 198, 117, 54, 55, 90, 87, 198, 69, 252, 63, 170, 208, 50, 101,
            210, 201, 194, 138, 228, 149, 180, 18, 152, 105, 46, 33, 239,
        ],
        pre_o1_count: 40,
        post_o1_hash: [
            228, 230, 80, 210, 118, 228, 106, 181, 76, 203, 19, 68, 189, 116, 36, 68, 99, 143, 30,
            104, 138, 44, 36, 236, 246, 150, 16, 56, 131, 216, 21, 117,
        ],
        post_o1_count: 11,
        num_variables: 44,
        public_inputs: vec!["out_0".into(), "out_1".into()],
    }
}

pub(crate) fn pin_escalarmulany_254() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            246, 160, 73, 112, 140, 17, 214, 216, 137, 204, 185, 102, 177, 17, 204, 234, 241, 250,
            51, 134, 191, 164, 218, 93, 148, 62, 7, 122, 165, 211, 205, 231,
        ],
        pre_o1_count: 5325,
        post_o1_hash: [
            170, 59, 95, 44, 114, 177, 134, 98, 20, 201, 138, 61, 6, 235, 142, 86, 11, 12, 35, 78,
            189, 231, 113, 41, 28, 9, 97, 156, 180, 151, 247, 73,
        ],
        post_o1_count: 2310,
        num_variables: 5582,
        public_inputs: vec!["out_0".into(), "out_1".into()],
    }
}

pub(crate) fn pin_poseidon_2() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            10, 36, 63, 36, 171, 14, 78, 202, 254, 82, 238, 72, 249, 65, 129, 161, 53, 175, 58,
            247, 57, 84, 45, 85, 122, 194, 235, 2, 168, 85, 53, 178,
        ],
        pre_o1_count: 491,
        post_o1_hash: [
            155, 15, 251, 46, 236, 19, 201, 89, 251, 223, 195, 198, 231, 90, 74, 111, 143, 180,
            211, 114, 108, 97, 185, 104, 99, 19, 105, 1, 65, 75, 254, 155,
        ],
        post_o1_count: 240,
        num_variables: 494,
        public_inputs: vec!["inputs_0".into(), "inputs_1".into(), "out".into()],
    }
}

/// Re-pinned for PR #124 (review round 2, finding 3 follow-through).
///
/// The previous pin (2581 pre-O1 constraints, 2585 variables) froze a
/// WRONG circuit: `MiMCFeistel`'s round constant `c` is assigned
/// inside an `if`/`else` (`c = c_partial[i - 1]`), and the stale
/// `known_constants["c"] = 0` left by round 0 kept folding `c` to 0
/// at its use site, so all 218 non-zero round constants were dropped.
/// `lower_var_assign` now refreshes an existing `known_constants`
/// entry on every assignment. With that the circuit computes the
/// circomlibjs reference vector — pinned by
/// `e2e_circomlib::hashes::mimcsponge_matches_the_reference_vector`.
pub(crate) fn pin_mimcsponge() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            62, 101, 221, 82, 183, 158, 221, 163, 139, 114, 87, 137, 121, 87, 218, 231, 198, 49,
            68, 92, 241, 68, 145, 252, 51, 28, 232, 179, 131, 18, 242, 164,
        ],
        pre_o1_count: 2639,
        post_o1_hash: [
            170, 108, 255, 78, 116, 134, 57, 1, 238, 97, 216, 28, 34, 79, 79, 95, 191, 178, 221,
            56, 167, 157, 104, 111, 6, 143, 149, 77, 36, 78, 219, 141,
        ],
        post_o1_count: 1317,
        num_variables: 2643,
        public_inputs: vec!["outs_0".into()],
    }
}

pub(crate) fn pin_babyjubjub() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            94, 33, 189, 175, 173, 144, 34, 119, 31, 155, 206, 153, 226, 25, 118, 123, 4, 182, 67,
            196, 110, 107, 245, 62, 191, 106, 20, 136, 13, 177, 210, 48,
        ],
        pre_o1_count: 30,
        post_o1_hash: [
            255, 1, 85, 58, 96, 215, 109, 91, 15, 212, 178, 94, 43, 27, 183, 11, 14, 102, 111, 132,
            199, 103, 30, 0, 105, 117, 224, 248, 152, 95, 24, 38,
        ],
        post_o1_count: 15,
        num_variables: 34,
        public_inputs: vec!["xout".into(), "yout".into()],
    }
}

pub(crate) fn pin_pedersen_old_8() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            211, 50, 45, 195, 124, 51, 201, 112, 210, 13, 114, 37, 146, 153, 121, 4, 236, 197, 96,
            218, 94, 219, 58, 125, 48, 228, 72, 196, 96, 154, 254, 78,
        ],
        pre_o1_count: 37,
        post_o1_hash: [
            167, 177, 144, 32, 220, 107, 139, 158, 58, 130, 88, 180, 64, 88, 177, 232, 121, 185,
            151, 38, 90, 166, 225, 161, 80, 55, 130, 139, 202, 138, 135, 65,
        ],
        post_o1_count: 18,
        num_variables: 46,
        public_inputs: vec!["out_0".into(), "out_1".into()],
    }
}

// Re-pinned when `R1CSCompiler::new()` absorbed the former `new_prover()`
// behavior: the zero-fill-in `Mul + AssertEq(m, 0)` peephole now collapses
// 785 rows: pre-O1 10411 -> 9626, variables 10410 -> 9625; post-O1 count
// unchanged. Shape-only pin (hashes are not compared).
// Verified identical to the pre-unification tree compiled with `new_prover()`.
/// Re-pinned for PR #127 (review round 3, finding 2 follow-through;
/// explicitly approved by the maintainer).
///
/// The previous pin (9626 pre-O1 constraints, 3965 post-O1 constraints,
/// 9625 variables) froze a BROKEN `CompConstant` circuit: inside
/// `MixedSignalVar`, `var sum = 0;` seeded `cte["sum"] = 0`, and when
/// `sum = sum + parts[i];` fell through to runtime lowering the next
/// var-only statement (`b = b - e;`) re-wrote `cte["sum"] = 0` back
/// into `env.known_constants["sum"]`. Iterations `1..126` therefore
/// lowered `sum = 0 + parts[i]`, silently dropping `parts[0..125]`
/// (bits `0..251`, `126 * 2 = 252` constraints: `3965 + 252 = 4217`).
/// With `cte` eviction on fallthrough, `EdDSAPoseidon` now matches
/// `circom 2.2.3 --O2` (`4217` wires / `4217` constraints) and
/// `CompConstant(5)` is pinned by
/// `circom/tests/loop_carry.rs::circomlib_compconstant_sums_every_part`.
pub(crate) fn pin_eddsaposeidon() -> FrozenBaseline {
    FrozenBaseline {
        pre_o1_hash: [
            19, 155, 162, 17, 135, 125, 143, 186, 79, 239, 69, 195, 74, 84, 173, 55, 81, 214, 158,
            111, 221, 169, 7, 8, 23, 55, 0, 194, 164, 93, 100, 83,
        ],
        pre_o1_count: 9969,
        post_o1_hash: [
            130, 5, 106, 30, 127, 66, 22, 123, 231, 181, 63, 118, 59, 39, 205, 23, 143, 234, 113,
            209, 232, 185, 33, 37, 228, 27, 124, 80, 168, 92, 205, 154,
        ],
        post_o1_count: 4217,
        num_variables: 9968,
        public_inputs: vec!["dummy".into()],
    }
}
