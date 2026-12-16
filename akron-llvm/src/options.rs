#[cfg(any(feature = "llvm", feature = "aot", test))]
use akron::compiled::{RuntimeCapabilities, RUNTIME_ABI_SIZE, RUNTIME_ABI_VERSION};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LlvmTierOptions {
    pub fast_poll: bool,
    pub known_calls: bool,
    pub list_specializations: bool,
}

impl LlvmTierOptions {
    pub const fn tier1() -> Self {
        Self {
            fast_poll: false,
            known_calls: false,
            list_specializations: false,
        }
    }

    #[cfg(any(feature = "llvm", feature = "aot", test))]
    pub(crate) const fn runtime_requirement(self) -> RuntimeRequirement {
        let mut bits = RuntimeCapabilities::LLVM_TIER1.bits();
        if self.fast_poll {
            bits |= RuntimeCapabilities::FAST_POLL.bits();
        }
        if self.known_calls {
            bits |= RuntimeCapabilities::KNOWN_CALLS.bits();
        }
        if self.list_specializations {
            bits |= RuntimeCapabilities::LIST_SPECIALIZATION.bits();
        }
        // The runtime table has a single fixed layout; tier options only
        // select which capabilities the lowered code relies on.
        RuntimeRequirement {
            version: RUNTIME_ABI_VERSION,
            size: RUNTIME_ABI_SIZE,
            capabilities: RuntimeCapabilities::from_bits(bits),
        }
    }
}

impl Default for LlvmTierOptions {
    fn default() -> Self {
        Self {
            fast_poll: true,
            known_calls: true,
            list_specializations: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg(any(feature = "llvm", feature = "aot", test))]
pub(crate) struct RuntimeRequirement {
    pub version: u32,
    pub size: u32,
    pub capabilities: RuntimeCapabilities,
}

#[cfg(test)]
mod tests {
    use akron::compiled::{
        runtime_api, RuntimeCapabilities, RUNTIME_ABI_SIZE, RUNTIME_ABI_VERSION,
    };

    use super::LlvmTierOptions;

    fn options(fast_poll: bool, known_calls: bool, list_specializations: bool) -> LlvmTierOptions {
        LlvmTierOptions {
            fast_poll,
            known_calls,
            list_specializations,
        }
    }

    #[test]
    fn runtime_requirements_follow_enabled_capabilities() {
        let tier1 = LlvmTierOptions::tier1().runtime_requirement();
        assert_eq!(tier1.capabilities, RuntimeCapabilities::LLVM_TIER1);

        let fast_only = options(true, false, false).runtime_requirement();
        assert_eq!(
            fast_only.capabilities,
            RuntimeCapabilities::LLVM_TIER1 | RuntimeCapabilities::FAST_POLL
        );

        let known_only = options(false, true, false).runtime_requirement();
        assert_eq!(
            known_only.capabilities,
            RuntimeCapabilities::LLVM_TIER1 | RuntimeCapabilities::KNOWN_CALLS
        );

        let lists_only = options(false, false, true).runtime_requirement();
        assert_eq!(
            lists_only.capabilities,
            RuntimeCapabilities::LLVM_TIER1 | RuntimeCapabilities::LIST_SPECIALIZATION
        );

        let tier2 = LlvmTierOptions::default().runtime_requirement();
        assert_eq!(tier2.capabilities, RuntimeCapabilities::LLVM_TIER2);
    }

    #[test]
    fn every_tier_requires_the_single_current_runtime_abi() {
        for bits in 0u8..8 {
            let requirement =
                options(bits & 1 != 0, bits & 2 != 0, bits & 4 != 0).runtime_requirement();
            assert_eq!(requirement.version, RUNTIME_ABI_VERSION);
            assert_eq!(requirement.version, 7);
            assert_eq!(requirement.size, RUNTIME_ABI_SIZE);
            assert_eq!(
                runtime_api().validate(
                    requirement.version,
                    requirement.size,
                    requirement.capabilities
                ),
                Ok(())
            );
        }
    }
}
