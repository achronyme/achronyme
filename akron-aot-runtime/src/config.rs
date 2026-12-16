use akron::VM;

pub(super) fn apply_environment(vm: &mut VM) -> Result<(), String> {
    if let Ok(value) = std::env::var("AKRON_INSTRUCTION_BUDGET") {
        vm.instruction_budget = value
            .parse()
            .map_err(|_| "AKRON_INSTRUCTION_BUDGET must be an unsigned integer".to_string())?;
    }
    if let Ok(value) = std::env::var("AKRON_MAX_HEAP") {
        let limit = parse_size(&value)
            .ok_or_else(|| "AKRON_MAX_HEAP must be bytes or use K, M, or G".to_string())?;
        vm.heap.set_max_heap_bytes(limit);
    }
    if let Ok(value) = std::env::var("AKRON_STRESS_GC") {
        vm.stress_mode = matches!(value.as_str(), "1" | "true" | "yes");
    }
    if let Some(value) = std::env::var_os("AKRON_ALLOW_READ") {
        for root in std::env::split_paths(&value) {
            vm.host_policy
                .allow_read_root(&root)
                .map_err(|error| format!("invalid AKRON_ALLOW_READ grant: {error}"))?;
        }
    }
    if let Some(value) = std::env::var_os("AKRON_ALLOW_WRITE") {
        for root in std::env::split_paths(&value) {
            vm.host_policy
                .allow_write_root(&root)
                .map_err(|error| format!("invalid AKRON_ALLOW_WRITE grant: {error}"))?;
        }
    }
    Ok(())
}

fn parse_size(value: &str) -> Option<usize> {
    let value = value.trim();
    let (number, multiplier) = match value.as_bytes().last()? {
        b'K' | b'k' => (&value[..value.len() - 1], 1024usize),
        b'M' | b'm' => (&value[..value.len() - 1], 1024 * 1024),
        b'G' | b'g' => (&value[..value.len() - 1], 1024 * 1024 * 1024),
        _ => (value, 1),
    };
    number.parse::<usize>().ok()?.checked_mul(multiplier)
}
