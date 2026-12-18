//! 80-bit LFSR used to generate Poseidon round constants per the paper.
//!
//! Retained as reference for auditing. Production BN254 code uses hardcoded
//! circomlibjs constants via [`super::PoseidonParams::bn254_t3`].

use memory::{FieldBackend, FieldElement};

pub(super) struct GrainLfsr {
    state: [bool; 80],
}

impl GrainLfsr {
    /// Initialize from Poseidon parameters.
    /// Encoding: [field_type:2][sbox:4][field_size:12][t:12][R_F:10][R_P:10][padding:30]
    pub(super) fn new(field_size: u16, t: u16, r_f: u16, r_p: u16) -> Self {
        let mut bits = [false; 80];
        let mut pos = 0;

        // Field type: 01 = prime field.
        bits[pos] = false;
        bits[pos + 1] = true;
        pos += 2;

        // S-box type: 0000 = x^alpha (0001 in the Poseidon spec is x^-1).
        for i in 0..4 {
            bits[pos + i] = false;
        }
        pos += 4;

        for i in 0..12 {
            bits[pos + i] = (field_size >> (11 - i)) & 1 == 1;
        }
        pos += 12;

        for i in 0..12 {
            bits[pos + i] = (t >> (11 - i)) & 1 == 1;
        }
        pos += 12;

        for i in 0..10 {
            bits[pos + i] = (r_f >> (9 - i)) & 1 == 1;
        }
        pos += 10;

        for i in 0..10 {
            bits[pos + i] = (r_p >> (9 - i)) & 1 == 1;
        }
        pos += 10;

        for i in 0..30 {
            bits[pos + i] = true;
        }

        let mut lfsr = Self { state: bits };
        for _ in 0..160 {
            lfsr.clock();
        }
        lfsr
    }

    fn clock(&mut self) -> bool {
        let new_bit = self.state[0]
            ^ self.state[13]
            ^ self.state[23]
            ^ self.state[38]
            ^ self.state[51]
            ^ self.state[62];
        for i in 0..79 {
            self.state[i] = self.state[i + 1];
        }
        self.state[79] = new_bit;
        new_bit
    }

    fn next_bit(&mut self) -> bool {
        loop {
            let control = self.clock();
            let candidate = self.clock();
            if control {
                return candidate;
            }
        }
    }

    /// Generate the next random field element (rejection sampling).
    ///
    /// Generic over the field backend: draws `field_size` MSB-first bits,
    /// packs them into an exact `field_size`-bit unsigned integer (no left
    /// pad shift), and checks via `from_le_bytes` that the value is < p.
    pub(super) fn next_field_element<F: FieldBackend>(
        &mut self,
        field_size: usize,
    ) -> FieldElement<F> {
        debug_assert!(field_size <= 256);
        loop {
            let mut bytes = [0u8; 32];
            for bit_idx in 0..field_size {
                if self.next_bit() {
                    let shift = field_size - 1 - bit_idx;
                    bytes[shift / 8] |= 1 << (shift % 8);
                }
            }
            if let Some(fe) = FieldElement::<F>::from_le_bytes(&bytes) {
                return fe;
            }
        }
    }
}
