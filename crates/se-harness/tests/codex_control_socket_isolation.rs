use se_harness::codex_input::{control_socket, scoped_control_socket};
use std::path::PathBuf;

#[test]
fn scoped_control_socket_isolates_state_homes_and_logins_from_codex_home() {
    let login_a = PathBuf::from("/tmp/codex-login-a");
    let login_b = PathBuf::from("/tmp/codex-login-b");
    let home_a = PathBuf::from("/tmp/se-home-a");
    let home_b = PathBuf::from("/tmp/se-home-b");
    let runtime = PathBuf::from("/tmp/se-run");

    let sock_a1 = scoped_control_socket(&home_a, &runtime, &login_a);
    let sock_a2 = scoped_control_socket(&home_a, &runtime, &login_a);
    let sock_b = scoped_control_socket(&home_b, &runtime, &login_a);
    let sock_other_login = scoped_control_socket(&home_a, &runtime, &login_b);
    let stock_default = control_socket(&login_a);

    assert_eq!(sock_a1, sock_a2, "same (home, login) must be deterministic");
    assert_ne!(
        sock_a1, sock_b,
        "two StateEngine homes sharing one CODEX_HOME must use distinct control sockets"
    );
    assert_ne!(
        sock_a1, sock_other_login,
        "two logins in one StateEngine home must use distinct control sockets"
    );
    assert_ne!(
        sock_a1, stock_default,
        "managed control socket must not collide with stock CODEX_HOME default socket"
    );
    assert!(
        !sock_a1.starts_with(&login_a),
        "managed control socket must not live inside CODEX_HOME"
    );
    assert!(
        sock_a1.starts_with(&home_a),
        "short state home should host its own scoped control socket"
    );
}

#[cfg(unix)]
#[test]
fn deep_state_home_falls_back_within_unix_sun_path_limit_without_colliding() {
    const LIMIT: usize = if cfg!(target_os = "macos") { 103 } else { 107 };
    let login = PathBuf::from("/tmp/codex-login");
    let deep_a = PathBuf::from(format!("/tmp/{}/home-a", "a".repeat(95)));
    let deep_b = PathBuf::from(format!("/tmp/{}/home-b", "a".repeat(95)));
    let short_runtime = PathBuf::from("/tmp/se-rt");
    let deep_runtime = PathBuf::from(format!("/tmp/{}/rt", "r".repeat(95)));

    let via_runtime_a = scoped_control_socket(&deep_a, &short_runtime, &login);
    let via_runtime_b = scoped_control_socket(&deep_b, &short_runtime, &login);
    assert!(via_runtime_a.starts_with(&short_runtime));
    assert!(via_runtime_a.as_os_str().as_encoded_bytes().len() <= LIMIT);
    assert_ne!(via_runtime_a, via_runtime_b);

    let via_short_root_a = scoped_control_socket(&deep_a, &deep_runtime, &login);
    let via_short_root_b = scoped_control_socket(&deep_b, &deep_runtime, &login);
    assert!(via_short_root_a.as_os_str().as_encoded_bytes().len() <= LIMIT);
    assert!(via_short_root_b.as_os_str().as_encoded_bytes().len() <= LIMIT);
    assert_ne!(via_short_root_a, via_short_root_b);
}
