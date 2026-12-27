//! Fixed, account-owned runtime paths; partial uploads never become executable.
// All substituted paths are generated from hexadecimal hashes and nonces.
pub(crate) fn prepare_windows_body(directory: &str) -> String {
    // Refusals print one fixed marker line naming the failing check and
    // the path; the caller parses it.
    // Variables are ${}-delimited: an unbraced $name directly before a
    // colon parses as a drive-qualified reference and fails the whole
    // script. foreign-owner carries the owner SID as a trailing field so
    // both platform producers share one schema.
    // Directories the product creates are hardened to the trusted
    // principals right after creation: inherited ACEs are dropped, never
    // relied on. A directory that already exists is only checked, never
    // repaired. Rules take a SecurityIdentifier object: a bare SID string
    // binds to the account-name constructor and fails translation
    // (issue 421).
    let script = r#"$ErrorActionPreference='Stop';
@INIT@
function Refuse($reason,$p,$extra){ if ($extra) { Write-Output "image-cache-refused:${reason}:${p}:${extra}" } else { Write-Output "image-cache-refused:${reason}:${p}" }; exit 1 }
function Harden($p) {
try {
$i=Get-Item -LiteralPath $p -Force; $a=$i.GetAccessControl('Access');
$a.SetAccessRuleProtection($true,$false);
foreach ($sid in @($me,'S-1-5-18','S-1-5-32-544')) { $a.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule([Security.Principal.SecurityIdentifier]$sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))) };
$i.SetAccessControl($a)
} catch { Refuse 'harden-failed' $p }
}
function Check($p) {
try { $i=Get-Item -LiteralPath $p -Force } catch { Refuse 'stat-failed' $p };
if (-not $i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) {Refuse 'unsafe-path' $p $null};
try {
$a=Get-Acl -LiteralPath $p;
$o=$a.GetOwner([Security.Principal.SecurityIdentifier]).Value;
$rules=$a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
} catch { Refuse 'stat-failed' $p };
if ($o -notin $trusted) {Refuse 'foreign-owner' $p $o};
foreach ($r in $rules) {
if ($r.AccessControlType -eq 'Allow' -and ($r.FileSystemRights -band $writes) -and $r.IdentityReference.Value -notin ($trusted+@('S-1-3-0'))) {Refuse 'foreign-write-access' $p $null}
}
}
Check $HOME;
foreach ($d in @('.stateengine-runtime','@DIR@')) {
$p=Join-Path $HOME $d;
try { $exists=Test-Path -LiteralPath $p } catch { Refuse 'stat-failed' $p };
if (-not $exists) {
try { New-Item -ItemType Directory -Path $p | Out-Null } catch { Refuse 'create-failed' $p };
Harden $p
};
Check $p
}"#;
    script
        .replace("@INIT@", WINDOWS_TRUSTED_INIT)
        .replace("@DIR@", directory)
}

pub(crate) fn prepare_windows(directory: &str) -> String {
    format!("{}; exit 0", prepare_windows_body(directory))
}

pub(crate) fn prepare(directory: &str, windows: bool, apple: bool) -> String {
    if windows {
        powershell(&prepare_windows(directory))
    } else {
        let stat = if apple { "stat -f" } else { "stat -c" };
        let mode = if apple { "%Lp" } else { "%a" };
        // macOS allow entries can override the mode bits. The home
        // directory may grant read access, but the cache must be private.
        let (clear_acl, acl_check) = if apple {
            (
                r#"/bin/chmod -N "$p" || { printf "image-cache-refused:harden-failed:%s\n" "$p"; exit 1; }
"#,
                r#"
acl=$(LC_ALL=C /bin/ls -lden "$p") || { printf "image-cache-refused:stat-failed:%s\n" "$p"; exit 1; }
printf '%s\n' "$acl" | /usr/bin/awk -v path="$p" '
/^[[:space:]]*[0-9]+:/ && $(NF - 1) == "allow" {
    if (path != "." || $NF ~ /(^|,)(write|append|delete|add_file|add_subdirectory|delete_child|writeattr|writeextattr|writesecurity|chown)(,|$)/)
        exit 1
}' || { printf "image-cache-refused:allow-acl:%s\n" "$p"; exit 1; }"#,
            )
        } else {
            ("", "")
        };
        // Creation takes an explicit mode, never the ambient umask: a
        // group-writable umask (002) would otherwise produce a directory
        // this same check then refuses, and the refusal names nothing. A
        // masked -m result is corrected in place before the mode check.
        // Each refusal prints one fixed marker line naming the failing
        // check and the path; the caller parses it.
        format!(
            r#"uid=$(id -u) && for p in . .stateengine-runtime {directory}; do
if ! test -d "$p"; then
if mkdir -m 700 "$p"; then
{clear_acl}cm=$({stat} {mode} "$p") || {{ printf "image-cache-refused:mode-confirm:%s\n" "$p"; exit 1; }}
if test "$cm" != 700; then chmod 700 "$p" || {{ printf "image-cache-refused:mode-confirm:%s\n" "$p"; exit 1; }}; fi
elif ! test -d "$p"; then printf "image-cache-refused:create-failed:%s\n" "$p"; exit 1
fi
fi
if test -L "$p"; then printf "image-cache-refused:symlink:%s\n" "$p"; exit 1; fi
owner=$({stat} %u "$p") && mode=$({stat} {mode} "$p") || {{ printf "image-cache-refused:stat-failed:%s\n" "$p"; exit 1; }}
test "$owner" = "$uid" || {{ printf "image-cache-refused:foreign-owner:%s:%s\n" "$p" "$owner"; exit 1; }}
test "$((0$mode & 022))" -eq 0 || {{ printf "image-cache-refused:group-or-other-writable:%s:%s\n" "$p" "$mode"; exit 1; }}
test "$p" = . || test "$((0$mode & 077))" -eq 0 || {{ printf "image-cache-refused:group-or-other-accessible:%s:%s\n" "$p" "$mode"; exit 1; }}{acl_check}
done"#
        )
    }
}

fn unix_owned_file(path: &str, stat: &str) -> String {
    format!(
        r#"test ! -L {path} && test -f {path} && owner=$({stat} %u {path}) && uid=$(id -u) && test "$owner" = "$uid""#
    )
}

/// Harden this invocation's upload nonce in the prepared private directory.
/// It stays non-executable until the digest has been verified.
pub(crate) fn harden_unix_upload(upload: &str, apple: bool) -> String {
    let stat = if apple { "stat -f" } else { "stat -c" };
    let owned = unix_owned_file(upload, stat);
    format!("{owned} && chmod 600 {upload}")
}

/// The identity checks a staged or published image must hold before it is
/// executed: a regular account-owned file without foreign write access. The
/// digest is a separate, heavier proof; see `verify`.
fn unix_identity(path: &str, apple: bool) -> String {
    let (stat, mode) = if apple {
        ("stat -f", "%Lp")
    } else {
        ("stat -c", "%a")
    };
    let owned = unix_owned_file(path, stat);
    format!(
        r#"{owned} && mode=$({stat} {mode} {path}) || exit 1
if test "$((0$mode & 022))" -ne 0; then printf "unsafe-mode:%s\n" "$mode"; exit 1; fi"#
    )
}

pub(crate) fn windows_acl_guards(fail: &str) -> String {
    format!(
        r#"if ($i.PSIsContainer -or ($i.Attributes -band [IO.FileAttributes]::ReparsePoint)) {{{fail}}};
$a=Get-Acl -LiteralPath $p;
if ($a.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {{{fail}}};
foreach ($r in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {{
if ($r.AccessControlType -eq 'Allow' -and ($r.FileSystemRights -band $writes) -and $r.IdentityReference.Value -notin ($trusted+@('S-1-3-0'))) {{{fail}}}
}};"#
    )
}

pub(crate) const WINDOWS_TRUSTED_INIT: &str = r#"$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value;
$trusted=@($me,'S-1-5-18','S-1-5-32-544');
$writes=[Security.AccessControl.FileSystemRights] 'Write,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership';"#;

fn windows_identity(path: &str) -> String {
    format!(
        r#"$ErrorActionPreference='Stop'; try {{
$p=Join-Path $HOME '{path}'; $i=Get-Item -LiteralPath $p -Force;
{WINDOWS_TRUSTED_INIT}
{}
"#,
        windows_acl_guards("exit 1")
    )
}

pub(crate) fn powershell_b64_expr(value: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let encoded = STANDARD.encode(value.as_bytes());
    format!("[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}'))")
}

/// The identity checks only, no digest proof: a promotion that is a
/// byte-preserving rename of an upload whose bytes were just hash-verified
/// re-proves identity, because only the destination account itself can
/// write inside its own 0700 runtime directory.
pub(crate) fn check(path: &str, windows: bool, apple: bool) -> String {
    if windows {
        powershell(&format!(
            r#"{identity}exit 0
}} catch {{exit 1}}"#,
            identity = windows_identity(path)
        ))
    } else {
        unix_identity(path, apple)
    }
}

/// The identity checks plus the digest proof, for paths whose bytes have not
/// already been hash-verified in this same pairing.
pub(crate) fn verify(path: &str, digest: &str, windows: bool, apple: bool) -> String {
    if windows {
        powershell(&format!(
            r#"{identity}if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne '{digest}') {{exit 1}}; exit 0
}} catch {{exit 1}}"#,
            identity = windows_identity(path)
        ))
    } else {
        let hash = if apple { "shasum -a 256" } else { "sha256sum" };
        let identity = unix_identity(path, apple);
        format!(
            r#"{identity}
hash=$({hash} {path}) && test "${{hash%% *}}" = {digest}"#
        )
    }
}
pub(crate) fn publish(upload: &str, path: &str, windows: bool) -> String {
    if windows {
        powershell(&format!(
            r#"$ErrorActionPreference='Stop';
$d='{path}';
try {{
$s=Join-Path $HOME '{upload}'; $d=Join-Path $HOME $d;
[IO.File]::Move($s,$d); exit 0
}} catch {{
# ERROR_FILE_EXISTS and ERROR_ALREADY_EXISTS allow an incumbent check.
$code=$_.Exception.GetBaseException().HResult -band 0xffff;
$reason=if ($code -in @(80,183)) {{'incumbent'}} else {{'move-failed'}};
Write-Output "image-publish-refused:${{reason}}:${{d}}";
exit 1
}}"#
        ))
    } else {
        // `link(1)` calls link(2) on the exact destination path and never descends
        // into a directory, so a file, directory or symlink already there is
        // refused atomically and nothing is left inside an incumbent directory.
        // `ln` cannot be used: a bare `ln` links INSIDE an incumbent directory and
        // succeeds, and `ln -T` exists on GNU only, so a per-platform split would
        // leave a check-then-link race on macOS. `link` is the same tool on both.
        format!(
            "chmod 700 {upload} && link {upload} {path} || \
{{ printf \"image-publish-refused:link-failed:%s\\n\" {path}; exit 1; }}"
        )
    }
}
pub(crate) fn remove(upload: &str, windows: bool) -> String {
    if windows {
        powershell(&format!(
            "$ErrorActionPreference='Stop'; try {{$p=Join-Path $HOME '{upload}'; if (Test-Path -LiteralPath $p -ErrorAction Stop) {{Remove-Item -LiteralPath $p -Force -ErrorAction Stop}}; exit 0}} catch {{exit 1}}"
        ))
    } else {
        format!("rm -f {upload}")
    }
}
/// SSH passes this command through the remote login shell. Only a fixed
/// wrapper and a Base64 word cross that boundary; POSIX sh parses the decoded
/// script. The decoder's pipe leaves the original stdin for the script.
pub(crate) fn sh(script: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    const WRAPPER: &str = concat!(
        r#"script=$(printf "%s" "$1" | base64 -d 2>/dev/null) || "#,
        r#"script=$(printf "%s" "$1" | base64 -D) || exit 1; "#,
        r#"exec /bin/sh -c "$script""#,
    );
    let encoded = STANDARD.encode(script);
    format!("/bin/sh -c '{WRAPPER}' sh '{encoded}'")
}
pub(crate) fn powershell(script: &str) -> String {
    use base64::Engine as _;
    // Both command-interpreter and PowerShell SSH shells must pass the script
    // unchanged. Quoted -Command text expands variables in the outer shell.
    let setup = "try { [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false) } catch {}; \
                 $ProgressPreference='SilentlyContinue';\n";
    let bytes: Vec<u8> = setup
        .encode_utf16()
        .chain(script.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    format!(
        "powershell.exe -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand {}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}

#[cfg(test)]
#[allow(
    clippy::expect_used,
    reason = "test setup and assertions retain the failing fs operation"
)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn decode_windows(encoded: &str) -> String {
        use base64::Engine as _;
        let b64 = encoded.split(' ').next_back().expect("encoded command");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("b64");
        // -EncodedCommand is UTF-16LE, not UTF-8.
        let units: Vec<u16> = raw
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).expect("utf16")
    }

    #[test]
    fn check_is_the_identity_half_of_verify() {
        let uc = check(".stateengine-runtime/abc", false, false);
        for n in [
            "test ! -L .stateengine-runtime/abc",
            "owner=$(stat -c %u .stateengine-runtime/abc)",
            "0$mode & 022",
            "unsafe-mode:",
        ] {
            assert!(uc.contains(n));
        }
        assert!(!uc.contains("sha256sum") && !uc.contains("shasum"));
        let ac = check(".stateengine-runtime/abc", false, true);
        assert!(ac.contains("stat -f") && !ac.contains("sha256sum"));
        let v = verify(".stateengine-runtime/abc", "deadbeef", false, false);
        assert!(
            v.starts_with(&uc)
                && v.contains("hash=$(sha256sum .stateengine-runtime/abc)")
                && v.contains(r#"test "${hash%% *}" = deadbeef"#)
        );
    }

    #[test]
    fn windows_check_drops_only_the_file_hash() {
        let (wc, wv) = (
            decode_windows(&check("abc", true, false)),
            decode_windows(&verify("abc", "deadbeef", true, false)),
        );
        assert!(wc.contains("Get-Acl -LiteralPath $p") && !wc.contains("Get-FileHash"));
        assert!(
            wv.contains("Get-FileHash -LiteralPath $p -Algorithm SHA256")
                && wv.contains("-ne 'deadbeef'")
        );
        let tail = "exit 0\n} catch {exit 1}";
        assert!(wc.ends_with(tail) && wv.starts_with(&wc[..wc.len() - tail.len()]));
    }
}

#[cfg(all(test, windows))]
#[path = "../../tests/support/windows_staging_execution.rs"]
mod windows_execution;
