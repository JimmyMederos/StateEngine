use se_core::ops::CredentialRecoverOutput;
use std::io::{self, Write};

pub(super) fn output(value: &CredentialRecoverOutput, out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "{}", value.detail)?;
    writeln!(out, "Home: {}", value.home)?;
    writeln!(out, "{}", value.next)
}
