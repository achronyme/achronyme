use super::*;

#[test]
fn effect_display_is_stable_and_ordered() {
    let effects = EffectSet::IO_FILE | EffectSet::IO_CLOCK | EffectSet::VERIFY;
    assert_eq!(effects.to_string(), "io.file,io.clock,verify");
    assert_eq!(EffectSet::empty().to_string(), "pure");
}

#[test]
fn capability_effect_mapping_is_complete() {
    let capabilities =
        CapabilitySet::FILE_READ | CapabilitySet::CONSOLE_WRITE | CapabilitySet::CLOCK;
    assert_eq!(
        capabilities.required_effects(),
        EffectSet::IO_FILE | EffectSet::IO_CONSOLE | EffectSet::IO_CLOCK
    );
}

#[test]
fn capability_display_is_stable_and_ordered() {
    let capabilities = CapabilitySet::RANDOM | CapabilitySet::FILE_READ | CapabilitySet::CLOCK;
    assert_eq!(capabilities.to_string(), "file.read,clock,random");
    assert_eq!(CapabilitySet::empty().to_string(), "none");
}

#[test]
fn unknown_bits_are_rejected() {
    assert!(EffectSet::from_bits(1 << 31).is_none());
    assert!(CapabilitySet::from_bits(1 << 31).is_none());
}

#[test]
fn retired_network_bits_and_names_are_rejected() {
    assert!(EffectSet::from_bits(1 << 3).is_none());
    assert!(CapabilitySet::from_bits(1 << 4).is_none());
    assert!(CapabilitySet::from_bits(1 << 5).is_none());
    assert!(EFFECT_CATALOG.iter().all(|(name, _)| *name != "io.network"));
    assert!(CAPABILITY_CATALOG
        .iter()
        .all(|(name, _)| !name.starts_with("network.")));
}

#[test]
fn retired_task_effect_bit_and_name_are_rejected() {
    assert!(EffectSet::from_bits(1 << 0).is_none());
    assert!(EFFECT_CATALOG.iter().all(|(name, _)| *name != "task"));
    assert!(!EffectSet::FORBIDDEN_IN_CIRCUIT.contains(EffectSet::PROVE));
    assert!(EffectSet::FORBIDDEN_IN_CIRCUIT.contains(EffectSet::HOST_IO));
    assert!(EffectSet::FORBIDDEN_IN_CIRCUIT.contains(EffectSet::UNKNOWN_HOST));
}
