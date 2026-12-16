use std::fmt::Write as _;

use crate::symbol::Availability;

use super::BuiltinRegistry;

impl BuiltinRegistry {
    /// Render this exact audited registry as a stable Markdown reference.
    ///
    /// Hosts should construct the registry with their extra native metadata
    /// before calling this method so the generated table matches the compiler
    /// and VM surface they ship.
    pub fn markdown_reference(&self) -> String {
        self.audit()
            .expect("cannot render documentation for an invalid builtin registry");
        let mut output = String::from(
            "# Native callable registry\n\n\
             This table is generated from the canonical `BuiltinRegistry`. \
             Do not edit it by hand.\n\n\
             | Name | Arity | Context | Effects | Capabilities |\n\
             | --- | ---: | --- | --- | --- |\n",
        );
        for entry in self.entries() {
            writeln!(
                output,
                "| `{}` | `{}` | `{}` | `{}` | `{}` |",
                entry.name,
                entry.arity.describe(),
                availability_name(entry.availability),
                entry.effects,
                entry.capabilities,
            )
            .expect("writing Markdown to a String cannot fail");
        }
        output
    }
}

fn availability_name(availability: Availability) -> &'static str {
    match availability {
        Availability::Vm => "host",
        Availability::ProveIr => "prove/circuit",
        Availability::Both => "host+prove/circuit",
    }
}
