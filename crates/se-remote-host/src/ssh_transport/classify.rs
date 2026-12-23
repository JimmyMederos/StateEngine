//! Strict OpenSSH exit-255 client-line failure classification and privacy-preserving messages.
use se_remote::channel::unavailable_with_next_step;
use se_types::{Detail, SeError, details};

/// Distinct OpenSSH client transport/auth/host-key failures, classified only
/// from OpenSSH exit status 255 and client-shaped lines so remote command stderr
/// is never misattributed to the host being powered off.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SshFailure {
    Unreachable(Option<&'static str>),
    ConnectionRefused,
    HostnameUnresolved,
    AuthenticationRefused,
    HostKeyFailed,
}

pub(super) fn failure_rank(failure: SshFailure) -> u8 {
    match failure {
        SshFailure::HostKeyFailed => 5,
        SshFailure::AuthenticationRefused => 4,
        SshFailure::HostnameUnresolved => 3,
        SshFailure::ConnectionRefused => 2,
        SshFailure::Unreachable(Some(_)) => 1,
        SshFailure::Unreachable(None) => 0,
    }
}

fn is_openssh_permission_denied(line: &str) -> bool {
    if line.starts_with("Permission denied (")
        || line.starts_with("Permission denied, please try again")
    {
        return true;
    }
    if let Some((prefix, _)) = line.split_once(": Permission denied (") {
        return !prefix.is_empty()
            && !prefix.contains(char::is_whitespace)
            && !prefix.contains('/')
            && !prefix.contains('\\');
    }
    false
}

fn openssh_transport_detail(line: &str) -> Option<&str> {
    for prefix in [
        "ssh: connect to host ",
        "banner exchange: ",
        "kex_exchange_identification: ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest
                .rsplit_once(": ")
                .map(|(_, detail)| detail)
                .or(Some(rest));
        }
    }
    None
}

pub(super) fn classify_ssh_line(line: &str) -> Option<SshFailure> {
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    if line.starts_with("Host key verification failed") {
        return Some(SshFailure::HostKeyFailed);
    }
    if is_openssh_permission_denied(line) {
        return Some(SshFailure::AuthenticationRefused);
    }
    if line
        .strip_prefix("ssh: ")
        .unwrap_or(line)
        .starts_with("Could not resolve hostname ")
    {
        return Some(SshFailure::HostnameUnresolved);
    }
    let detail = openssh_transport_detail(line)?.trim().trim_end_matches('.');
    if detail.eq_ignore_ascii_case("connection timed out")
        || detail.eq_ignore_ascii_case("operation timed out")
    {
        return Some(SshFailure::Unreachable(Some("connection timed out")));
    }
    if detail.eq_ignore_ascii_case("no route to host") {
        return Some(SshFailure::Unreachable(Some("no route to host")));
    }
    if detail.eq_ignore_ascii_case("host is down") {
        return Some(SshFailure::Unreachable(Some("host is down")));
    }
    if detail.eq_ignore_ascii_case("network is unreachable") {
        return Some(SshFailure::Unreachable(Some("network is unreachable")));
    }
    if detail.eq_ignore_ascii_case("connection refused") {
        return Some(SshFailure::ConnectionRefused);
    }
    None
}

/// Classify OpenSSH client stderr into a fixed static summary without echoing
/// raw stderr. Requires OpenSSH exit status 255 and OpenSSH client line framing.
pub(crate) fn classify_ssh_failure(exit_code: Option<i32>, stderr: &str) -> Option<SshFailure> {
    if exit_code != Some(255) {
        return None;
    }
    let mut best: Option<SshFailure> = None;
    let mut saw_non_empty = false;
    for raw in stderr.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        saw_non_empty = true;
        if let Some(candidate) = classify_ssh_line(line)
            && best.is_none_or(|current| failure_rank(candidate) > failure_rank(current))
        {
            best = Some(candidate);
        }
    }
    if best.is_some() {
        return best;
    }
    (!saw_non_empty).then_some(SshFailure::Unreachable(None))
}

/// Format a privacy-preserving refusal for a classified OpenSSH failure on
/// authorization, bootstrap, or SFTP paths (never echoes raw stderr).
pub(crate) fn classified_unavailable(
    action: &str,
    suffix: &str,
    failure: SshFailure,
    keep_key: bool,
) -> SeError {
    let key_note = if keep_key {
        " Keep the original request key when retrying a send."
    } else {
        ""
    };
    let (reason, next_step) = match failure {
        SshFailure::Unreachable(Some(cause)) => (
            format!(
                "{action} because the remote machine may be powered off or unreachable (SSH reported: {cause}){suffix}"
            ),
            format!(
                "Check that the remote machine is powered on and reachable on the network, and verify the saved SSH destination and machine name.{key_note}"
            ),
        ),
        SshFailure::Unreachable(None) => (
            format!(
                "{action} because the remote machine may be powered off or unreachable{suffix}"
            ),
            format!(
                "Check that the remote machine is powered on and reachable on the network, and verify the saved SSH destination and machine name.{key_note}"
            ),
        ),
        SshFailure::ConnectionRefused => (
            format!(
                "{action} because the remote machine refused the SSH connection (it may be reachable, but the SSH service is not listening on that port or is blocked by a firewall){suffix}"
            ),
            format!(
                "Check that the SSH service is running on the remote machine and listening on the configured port, and verify firewall rules and the saved SSH destination.{key_note}"
            ),
        ),
        SshFailure::HostnameUnresolved => (
            format!("{action} because the remote hostname could not be resolved{suffix}"),
            format!(
                "Check the SSH host name, DNS settings, or destination alias in your SSH configuration.{key_note}"
            ),
        ),
        SshFailure::AuthenticationRefused => (
            format!("{action} because SSH authentication was refused{suffix}"),
            format!(
                "Check the SSH user, private key, and remote authorized_keys for the saved destination.{key_note}"
            ),
        ),
        SshFailure::HostKeyFailed => (
            format!("{action} because SSH host key verification failed{suffix}"),
            format!(
                "Check ~/.ssh/known_hosts and verify the remote host fingerprint before retrying.{key_note}"
            ),
        ),
    };
    unavailable_with_next_step(&reason, &next_step)
}

pub(super) fn hostname_resolution_error(destination: &str) -> SeError {
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: format!("SSH destination {destination}"),
        reason: format!("SSH could not resolve the host name for {destination}"),
        next_step: "Check the SSH host name, DNS settings, or destination alias in your SSH configuration, then retry.".into(),
    }))
}

pub(super) fn forward_ssh_error(destination: &str, failure: SshFailure) -> SeError {
    let (reason, next_step) = match failure {
        SshFailure::Unreachable(Some(cause)) => (
            format!("the remote machine may be powered off or unreachable (SSH reported: {cause})"),
            format!(
                "Check that the remote machine is powered on and reachable on the network, then verify the SSH destination with `ssh {destination} true` before retrying."
            ),
        ),
        SshFailure::Unreachable(None) => (
            "the remote machine may be powered off or unreachable".into(),
            format!(
                "Check that the remote machine is powered on and reachable on the network, then verify the SSH destination with `ssh {destination} true` before retrying."
            ),
        ),
        SshFailure::ConnectionRefused => (
            "the remote machine refused the SSH connection (it may be reachable, but the SSH service is not listening on that port or is blocked by a firewall)".into(),
            format!(
                "Check that the SSH service is running on {destination} and not blocked by a firewall, then verify with `ssh {destination} true` before retrying."
            ),
        ),
        SshFailure::HostnameUnresolved => return hostname_resolution_error(destination),
        SshFailure::AuthenticationRefused => (
            "SSH authentication was refused".into(),
            format!(
                "Check the SSH user, private key, and remote authorized_keys with `ssh {destination} true`, then retry."
            ),
        ),
        SshFailure::HostKeyFailed => (
            "SSH host key verification failed".into(),
            format!(
                "Check ~/.ssh/known_hosts and verify the host fingerprint for {destination} before retrying."
            ),
        ),
    };
    SeError::new(Detail::ListenerUnavailable(details::ListenerUnavailable {
        subject: format!("SSH destination {destination}"),
        reason,
        next_step,
    }))
}

#[cfg(test)]
mod tests {
    use super::{SshFailure, classify_ssh_failure};

    #[test]
    fn classify_ssh_failure_matches_openssh_exit_255_lines() {
        for (stderr, expected) in [
            (
                "ssh: connect to host box.local port 22: Connection timed out",
                Some(SshFailure::Unreachable(Some("connection timed out"))),
            ),
            (
                "ssh: connect to host box.local port 22: Operation timed out",
                Some(SshFailure::Unreachable(Some("connection timed out"))),
            ),
            (
                "ssh: connect to host box.local port 22: No route to host",
                Some(SshFailure::Unreachable(Some("no route to host"))),
            ),
            (
                "ssh: connect to host box.local port 22: Host is down",
                Some(SshFailure::Unreachable(Some("host is down"))),
            ),
            (
                "ssh: connect to host box.local port 22: Network is unreachable",
                Some(SshFailure::Unreachable(Some("network is unreachable"))),
            ),
            (
                "ssh: connect to host box.local port 22: Connection refused",
                Some(SshFailure::ConnectionRefused),
            ),
            (
                "banner exchange: Connection to 127.0.0.1 port 22: Connection refused",
                Some(SshFailure::ConnectionRefused),
            ),
            (
                "ssh: connect to host 127.0.0.1 port 1: Connection refused\nConnection closed\n",
                Some(SshFailure::ConnectionRefused),
            ),
            (
                "kex_exchange_identification: read: Connection timed out",
                Some(SshFailure::Unreachable(Some("connection timed out"))),
            ),
            (
                "user@host: Permission denied (publickey).",
                Some(SshFailure::AuthenticationRefused),
            ),
            (
                "Permission denied (publickey).",
                Some(SshFailure::AuthenticationRefused),
            ),
            (
                "Host key verification failed.",
                Some(SshFailure::HostKeyFailed),
            ),
            (
                "Could not resolve hostname ghost",
                Some(SshFailure::HostnameUnresolved),
            ),
            (
                "ssh: Could not resolve hostname ghost: Name or service not known",
                Some(SshFailure::HostnameUnresolved),
            ),
            ("", Some(SshFailure::Unreachable(None))),
        ] {
            assert_eq!(
                classify_ssh_failure(Some(255), stderr),
                expected,
                "{stderr:?}"
            );
        }
    }

    #[test]
    fn classify_ssh_failure_rejects_remote_command_and_non_255_exits() {
        for (exit_code, stderr) in [
            (
                Some(1),
                "se: cannot reach local host socket: Connection refused (os error 111)",
            ),
            (
                Some(255),
                "se: cannot reach local host socket: Connection refused (os error 111)",
            ),
            (Some(127), "bash: se: command not found"),
            (Some(255), "bash: se: command not found"),
            (
                Some(1),
                "ssh: connect to host box.local port 22: Connection timed out",
            ),
            (Some(1), ""),
            (None, "ssh: connect to host box.local port 22: Host is down"),
        ] {
            assert_eq!(
                classify_ssh_failure(exit_code, stderr),
                None,
                "exit={exit_code:?} stderr={stderr:?}"
            );
        }
    }
}
