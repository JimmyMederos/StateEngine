//! Verify `--remote-home` pins `--home <PATH>` in saved SSH authorization commands.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use se_remote_host::ssh::authorization_command;

fn decode_sh(cmd: &str) -> String {
    // staging::sh formats `/bin/sh -c '<wrapper>' sh '<base64>'`.
    let b64 = cmd.rsplit('\'').nth(1).unwrap_or_default();
    let bytes = STANDARD.decode(b64).unwrap_or_default();
    String::from_utf8(bytes).unwrap_or_default()
}

#[test]
fn authorization_command_pins_remote_home_for_unix_and_windows() {
    let unix_default = decode_sh(&authorization_command(".stateengine/bin/se", false, None));
    assert!(
        !unix_default.contains("--home"),
        "unexpected --home: {unix_default}"
    );
    assert!(
        unix_default.contains("'remote' '__authorize' '--json'"),
        "missing authorize args: {unix_default}"
    );

    let unix_custom = decode_sh(&authorization_command(
        ".stateengine/bin/se",
        false,
        Some("/srv/qa-home"),
    ));
    assert!(
        unix_custom.contains("'--home' '/srv/qa-home' 'remote' '__authorize' '--json'"),
        "expected pinned --home in Unix auth command: {unix_custom}"
    );

    let win_custom =
        authorization_command(r".stateengine\bin\se.exe", true, Some(r"C:\qa\se-home"));
    let win_default = authorization_command(r".stateengine\bin\se.exe", true, None);
    assert!(win_custom.contains("powershell"));
    assert_ne!(win_custom, win_default);
}
