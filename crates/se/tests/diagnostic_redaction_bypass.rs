//! Real `se diagnostic-bundle` exports of log text whose credentials sit where
//! a line or JSON reader loses them. Each case pairs the secret, which must
//! never be exported, with ordinary text after it, which must survive.
#[path = "../../test-support/directory.rs"]
mod directory;

use serde_json::Value;
use std::{fs, io::Write, path::PathBuf, process::Command};

type Check<T = ()> = Result<T, Box<dyn std::error::Error>>;

const SECRET: &str = "my_secret_123";
const UUID: &str = "0b7c1f5e-4d1a-4c39-9a53-6a1f0c2d9e44";
const BASIC: &str = "dXNlcjpwYXNz";
const KEPT: &str = "ordinary line stays readable";

#[cfg(windows)]
fn private_dir(path: &std::path::Path) -> Check {
    drop(se_proc::NativeStateFiles::create(path)?);
    Ok(())
}
#[cfg(not(windows))]
fn private_dir(path: &std::path::Path) -> Check {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)?;
    Ok(())
}

/// The bundle a real `se` writes when one startup log holds `log`.
fn exported(log: &str) -> Check<String> {
    se_proc::initialize_file_creation_owner()?;
    let root = directory::private_directory()?;
    let home = root.join("state");
    let temp = root.join("exports");
    private_dir(&home)?;
    private_dir(&temp)?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(home.join(format!("runtime-startup-{:032x}.log", 1)))?
        .write_all(log.as_bytes())?;
    let mut command = Command::new(env!("CARGO_BIN_EXE_se"));
    command.env_clear();
    for key in ["PATH", "SystemRoot", "WINDIR", "COMSPEC", "SYSTEMDRIVE"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for key in ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"] {
        command.env(key, &*root);
    }
    for key in ["TMPDIR", "TEMP", "TMP"] {
        command.env(key, &temp);
    }
    let output = command
        .args(["diagnostic-bundle", "--json", "--home"])
        .arg(&home)
        .current_dir(&*root)
        .output()?;
    let receipt: Value = serde_json::from_slice(&output.stdout)
        .map_err(|error| format!("{error}: {}", String::from_utf8_lossy(&output.stderr)))?;
    let path = PathBuf::from(receipt["path"].as_str().ok_or("no exported bundle")?);
    let document: Value = serde_json::from_slice(&fs::read(path)?)?;
    let entries = document["logs"]["entries"]
        .as_array()
        .ok_or("no log entries")?;
    assert_eq!(entries.len(), 1, "the log was not collected: {document}");
    Ok(document.to_string())
}

/// `log` followed by an ordinary line exports the line and none of `secrets`.
fn withholds(log: &str, secrets: &[&str]) -> Check {
    let bundle = exported(&format!("{log}\n{KEPT}\n"))?;
    for secret in secrets {
        assert!(!bundle.contains(secret), "{secret} leaked from {log:?}");
    }
    assert!(bundle.contains(KEPT), "text after {log:?} was lost");
    Ok(())
}

#[test]
fn redacts_a_credential_behind_its_authentication_scheme() -> Check {
    for log in [
        format!("Authorization=Bearer {SECRET}"),
        format!("access_token: Bearer {SECRET}"),
        format!("access_token: Bearer {UUID}"),
        format!("credential=Basic {BASIC}"),
        format!("Authorization:bearer\t{SECRET}"),
        format!("retry with Authorization: ApiKey {UUID} now"),
    ] {
        withholds(&log, &[SECRET, UUID, BASIC])?;
    }
    Ok(())
}

#[test]
fn redacts_a_value_blank_lines_below_its_label_in_truncated_json() -> Check {
    for gap in ["\n\n", "\n\n\n", "\r\n\r\n", "\n  \n\t\n"] {
        let log = format!("{{\"note\":\"x\",\"password\":{gap}\"{SECRET}\"");
        withholds(&log, &[SECRET])?;
    }
    Ok(())
}

#[test]
fn redacts_a_labelled_dump_whose_quoted_string_holds_a_brace() -> Check {
    for log in [
        format!("secret={{'a': '}} {SECRET}'}}"),
        format!("secret=['] {SECRET}']"),
        format!("{{\"a\":\"\nsecret={{\"b\":\"}} {SECRET}\"}}"),
        format!("password={{'a': '\\'}} {SECRET}'}}"),
    ] {
        withholds(&log, &[SECRET])?;
    }
    Ok(())
}

#[test]
fn redacts_a_value_on_the_lines_below_its_label() -> Check {
    for log in [
        format!("password: |\n  {SECRET}"),
        format!("password: >-\n  first\n\n  {SECRET}"),
        format!("outer:\n  password: |2 # note\n    first\n    {SECRET}\n  plain: yes"),
        format!("Authorization: Bearer\n{SECRET}"),
        format!("token=Bearer\r\n  {UUID}"),
    ] {
        withholds(&log, &[SECRET, UUID])?;
    }
    Ok(())
}

#[test]
fn redacts_after_a_stray_quote_without_losing_the_rest() -> Check {
    for log in [
        format!("{{\"note\": \"cut off\npassword=\"{SECRET}\""),
        format!("{{\"a\":[\"b\n{{\"password\":\"{SECRET}\"}}"),
        format!("it said \"stop\n{{\"token\":\"{SECRET}\",\"x\":\"y\"}}"),
    ] {
        withholds(&log, &[SECRET])?;
    }
    // A quote cut off inside a container never pairs with one lines later.
    let bundle = exported(&format!("{{\"size\": 5\" wide\n{KEPT}\n\"}}\n"))?;
    assert!(bundle.contains(KEPT), "a stray quote erased the next line");
    Ok(())
}

#[test]
fn redacts_many_truncated_lines_without_wiping_the_log() -> Check {
    for lines in [65, 400] {
        let mut log = "{\"note\":\"cut\",\"open\":[\n".repeat(lines);
        log.push_str(&format!("password={SECRET}\nAuthorization: Bearer {UUID}"));
        withholds(&log, &[SECRET, UUID])?;
    }
    Ok(())
}

#[test]
fn redacts_only_the_value_before_a_quote_that_opens_no_string() -> Check {
    for log in [
        format!("curl -H 'Authorization: Bearer {SECRET}'"),
        format!("curl -H'Authorization: Bearer {SECRET}' -X GET"),
        format!("curl -H \"Accept: a\" -H \"Authorization: Basic {BASIC}\""),
        format!("curl -H 'X-Api-Key: {SECRET}'"),
        format!("password=hunter's{SECRET}"),
        "expected token: {don't}".into(),
        "expected token: can't be read".into(),
        "{ can't }".into(),
    ] {
        withholds(&log, &[SECRET, BASIC])?;
    }
    for log in [
        format!("{{ can't }}\n{KEPT}\ndon't }}"),
        format!("expected token: {{don't}}\n{KEPT}\nit can't"),
        format!("curl -H 'X-Api-Key: {SECRET}'\n{KEPT}\nit's done"),
    ] {
        let bundle = exported(&format!("{log}\n"))?;
        assert!(bundle.contains(KEPT), "a line was lost from {log:?}");
        assert!(!bundle.contains(SECRET), "leaked from {log:?}");
    }
    Ok(())
}

#[test]
fn redacts_a_string_a_prefix_or_a_value_opens() -> Check {
    for log in [
        format!("secret={{'a': b'}} {SECRET}'}}"),
        format!("secret={{'a': u'don\\'t }} {SECRET}'}}"),
        format!("password=abc'def {SECRET}'"),
        format!("password=$'first\n{SECRET}'"),
        format!("{{'note': 'x', 'password': 'a }} {SECRET}'}}"),
        format!("can't load secret_key=b'\\x8f,{SECRET}'"),
        format!("Can't decrypt: token=b'\\x8f {SECRET}'"),
        format!("can't open secret=Secret('!a {SECRET}')"),
        format!("can't load secret_key=b' {SECRET}'"),
    ] {
        withholds(&log, &[SECRET])?;
    }
    Ok(())
}
