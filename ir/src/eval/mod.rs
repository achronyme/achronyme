mod error;
mod int;
mod strict;
mod witness;

#[cfg(test)]
mod tests;

pub use error::EvalError;
pub use strict::evaluate;
