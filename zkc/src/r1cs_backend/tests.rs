use super::lc_map::{LcMap, LcMapEntry, LcMapSegment, LcTag};
use super::*;
use ir::types::{Instruction, IrProgram, SsaVar, Visibility as IrVisibility};

mod maps;
mod origins;
mod streaming_intern;
