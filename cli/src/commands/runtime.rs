use std::path::PathBuf;

use akron::{HostPolicy, VM};
use anyhow::{Context, Result};

/// Explicit host grants selected for one VM launch.
#[derive(Clone, Debug, Default)]
pub struct RuntimeSecurity {
    pub allow_read: Vec<PathBuf>,
    pub allow_write: Vec<PathBuf>,
}

impl RuntimeSecurity {
    pub fn host_policy(&self) -> Result<HostPolicy> {
        let mut policy = HostPolicy::standard_cli();
        for root in &self.allow_read {
            policy
                .allow_read_root(root)
                .with_context(|| format!("invalid read grant `{}`", root.display()))?;
        }
        for root in &self.allow_write {
            policy
                .allow_write_root(root)
                .with_context(|| format!("invalid write grant `{}`", root.display()))?;
        }
        Ok(policy)
    }

    pub fn apply(&self, vm: &mut VM) -> Result<()> {
        vm.host_policy = self.host_policy()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use akron::specs::CapabilitySet;

    #[test]
    fn default_cli_launch_explicitly_preserves_compatibility_authority() {
        let policy = RuntimeSecurity::default().host_policy().unwrap();
        assert!(policy.granted().contains(CapabilitySet::CONSOLE_READ));
        assert!(policy.granted().contains(CapabilitySet::CONSOLE_WRITE));
        assert!(policy.granted().contains(CapabilitySet::CLOCK));
        assert!(policy.granted().contains(CapabilitySet::RANDOM));
        assert!(!policy.granted().contains(CapabilitySet::FILE_READ));
        assert!(!policy.granted().contains(CapabilitySet::FILE_WRITE));
    }

    #[test]
    fn applies_exact_grants() {
        let directory = tempfile::tempdir().unwrap();
        let mut vm = VM::new();
        RuntimeSecurity {
            allow_read: vec![directory.path().to_path_buf()],
            ..RuntimeSecurity::default()
        }
        .apply(&mut vm)
        .unwrap();

        assert!(vm.host_policy.granted().contains(CapabilitySet::FILE_READ));
        assert!(!vm.host_policy.granted().contains(CapabilitySet::FILE_WRITE));
    }
}
