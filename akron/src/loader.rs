use crate::{CompiledProgram, VM};
use memory::field::PrimeId;
use std::io::Read;

#[derive(Debug)]
pub enum LoaderError {
    Io(std::io::Error),
    Format(String),
    Security(String),
}

impl std::fmt::Display for LoaderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoaderError::Io(e) => write!(f, "I/O error: {e}"),
            LoaderError::Format(msg) => write!(f, "format error: {msg}"),
            LoaderError::Security(msg) => write!(f, "security error: {msg}"),
        }
    }
}

impl std::error::Error for LoaderError {}

impl From<std::io::Error> for LoaderError {
    fn from(e: std::io::Error) -> Self {
        LoaderError::Io(e)
    }
}

impl From<memory::ArenaError> for LoaderError {
    fn from(e: memory::ArenaError) -> Self {
        LoaderError::Security(format!("heap allocation failed: {e}"))
    }
}

/// Validate that canonical limbs `[l0, l1, l2, l3]` are less than the modulus
/// for the given `PrimeId`. Returns `true` if valid.
pub(crate) fn validate_field_limbs(limbs: [u64; 4], prime_id: PrimeId) -> bool {
    use memory::field::FieldBackend;
    let modulus_bytes = match prime_id {
        PrimeId::Bn254 => memory::field::Bn254Fr::modulus_le_bytes(),
        PrimeId::Bls12_381 => memory::field::Bls12_381Fr::modulus_le_bytes(),
        PrimeId::Goldilocks => memory::field::GoldilocksFr::modulus_le_bytes(),
        _ => return true, // Skip validation for backends without an implementation.
    };
    // Convert modulus bytes back to limbs for comparison
    let mut mod_limbs = [0u64; 4];
    for i in 0..4 {
        mod_limbs[i] = u64::from_le_bytes(
            modulus_bytes[i * 8..(i + 1) * 8]
                .try_into()
                .expect("modulus_le_bytes is always 32 bytes"),
        );
    }
    // Compare limbs in big-endian order (most significant first)
    for i in (0..4).rev() {
        if limbs[i] < mod_limbs[i] {
            return true;
        }
        if limbs[i] > mod_limbs[i] {
            return false;
        }
    }
    // Equal to the modulus is invalid because values must be strictly less.
    false
}

impl VM {
    /// Load an executable binary (.achb) into the VM.
    ///
    /// Only the current ACHB container is accepted; images produced by older
    /// toolchains are rejected and must be recompiled from source.
    ///
    /// # Security
    /// The image is fully decoded and validated (including "Allocation Bomb"
    /// bounds) before any VM state is mutated.
    pub fn load_executable<R: Read>(&mut self, reader: &mut R) -> Result<(), LoaderError> {
        let program = CompiledProgram::read_executable(reader)?;
        self.load_program(program)
    }
}

#[cfg(test)]
mod tests;
