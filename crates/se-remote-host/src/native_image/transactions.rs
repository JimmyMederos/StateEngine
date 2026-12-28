//! Fixed Unix and Windows image transactions retain checks while reducing SSH round trips.
use super::staging;

pub const CACHE_PREPARED: &str = "image-cache-prepared";
pub const VERIFY_FAILED: &str = "image-verification-failed";
pub const CLEANUP_FAILED: &str = "image-cleanup-failed";
pub const WINDOWS_COMMAND_MAX_CHARS: usize = 7500;

pub fn cached(directory: &str, path: &str, digest: &str, apple: bool) -> String {
    let prepare = staging::prepare_unix(directory, apple);
    let verify = staging::verify_unix(path, digest, apple);
    staging::sh(&format!(
        "({prepare}) || exit 1\nprintf \"{CACHE_PREPARED}\\n\"\n({verify})"
    ))
}

pub fn cached_windows(directory: &str, path: &str, digest: &str) -> String {
    let prepare = staging::prepare_windows_body(directory);
    let guards = staging::windows_acl_guards("exit 1");
    staging::powershell(&format!(
        "{prepare};\nWrite-Output '{CACHE_PREPARED}';\ntry {{\n\
         $p=Join-Path $HOME '{path}'; $i=Get-Item -LiteralPath $p -Force;\n{guards}\n\
         if ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne '{digest}') {{exit 1}};\n\
         exit 0\n}} catch {{exit 1}}"
    ))
}

pub fn publish(upload: &str, path: &str, digest: &str, apple: bool) -> String {
    let harden = staging::harden_unix_upload(upload, apple);
    let staged = staging::verify_unix(upload, digest, apple);
    let publish = staging::publish_unix(upload, path);
    let promoted = staging::check(path, false, apple);
    let published = staging::verify_unix(path, digest, apple);
    let remove = staging::remove(upload, false);
    // Each verification has its own shell scope: its refusal must not bypass
    // cleanup. A winning link makes the published path the verified upload's
    // own inode, so it re-proves identity only; a losing publisher still
    // verifies the incumbent's bytes before success.
    staging::sh(&format!(
        "se_ok=0\n({harden}) && ({staged}) || se_ok=1\n\
         if test \"$se_ok\" -eq 0; then\nif ({publish}); then\n({promoted}) || se_ok=1\n\
         else\n({published}) || se_ok=1\nfi\nfi\n\
         if test \"$se_ok\" -ne 0; then printf \"{VERIFY_FAILED}\\n\"; fi\n\
         ({remove}) || {{ printf \"{CLEANUP_FAILED}\\n\"; exit 1; }}\nexit \"$se_ok\""
    ))
}

/// Fused Windows publication transaction: verify the uploaded bytes once,
/// promote atomically via `[IO.File]::Move`, treat only ERROR_FILE_EXISTS (80)
/// and ERROR_ALREADY_EXISTS (183) as an incumbent collision to verify, and
/// always clean up the temporary upload before returning.
pub fn publish_windows(upload: &str, path: &str, digest: &str) -> String {
    let init = staging::WINDOWS_TRUSTED_INIT;
    let guards = staging::windows_acl_guards("return $false");
    staging::powershell(&format!(
        "$ErrorActionPreference='Stop';\n{init}\n\
         function Chk($p,$h){{\ntry {{\n$i=Get-Item -LiteralPath $p -Force;\n{guards}\n\
         if ($h -and ((Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant() -ne $h)) {{return $false}};\n\
         return $true\n}} catch {{return $false}}\n}}\n\
         $s=Join-Path $HOME '{upload}'; $d=Join-Path $HOME '{path}';\n\
         $ok=$false; $moved=$false; $moveFail=$false;\n\
         if (Chk $s '{digest}') {{\n\
         try {{ [IO.File]::Move($s,$d); $moved=$true }} catch {{\n\
         $code=$_.Exception.GetBaseException().HResult -band 0xffff;\n\
         if ($code -in @(80,183)) {{ $ok=(Chk $d '{digest}') }}\n\
         else {{ $moveFail=$true; Write-Output \"image-publish-refused:move-failed:${{d}}\" }}\n}};\n\
         if ($moved) {{ $ok=(Chk $d '') }}\n}};\n\
         if (-not $ok -and -not $moveFail) {{ Write-Output '{VERIFY_FAILED}' }};\n\
         $clean=$true;\n\
         try {{ if (Test-Path -LiteralPath $s -ErrorAction Stop) {{ Remove-Item -LiteralPath $s -Force -ErrorAction Stop }} }} catch {{ $clean=$false; Write-Output '{CLEANUP_FAILED}' }};\n\
         if ($ok -and $clean) {{ exit 0 }} else {{ exit 1 }}"
    ))
}

pub fn accept(verify: &str, invoke: &str) -> String {
    staging::sh(&format!(
        "se_detail=$({verify}) || {{ printf \"{VERIFY_FAILED}\\n%s\\n\" \"$se_detail\"; exit 1; }}\n{invoke}"
    ))
}

pub fn accept_windows(remote_bin: &str, args: &[&str]) -> Option<String> {
    let exe_expr = staging::powershell_b64_expr(remote_bin);
    let arg_exprs: Vec<String> = args
        .iter()
        .map(|a| staging::powershell_b64_expr(a))
        .collect();
    let init = staging::WINDOWS_TRUSTED_INIT;
    let fail = format!("Write-Output '{VERIFY_FAILED}'; exit 1");
    let guards = staging::windows_acl_guards(&fail);
    let encoded = staging::powershell(&format!(
        "$ErrorActionPreference='Stop'; try {{\n\
         $p=Join-Path $HOME ({exe_expr}); $i=Get-Item -LiteralPath $p -Force;\n{init}\n{guards}\n\
         }} catch {{{fail}}};\n$ErrorActionPreference='Continue';\n\
         $args=@({}); & $p @args; if (-not $? -and -not $LASTEXITCODE) {{ exit 1 }}; exit $LASTEXITCODE",
        arg_exprs.join(", ")
    ));
    (encoded.len() <= WINDOWS_COMMAND_MAX_CHARS).then_some(encoded)
}

pub fn starts_with_marker(bytes: &[u8], marker: &str) -> bool {
    bytes
        .strip_prefix(marker.as_bytes())
        .is_some_and(|rest| rest.starts_with(b"\n") || rest.starts_with(b"\r\n"))
}

pub fn has_marker(bytes: &[u8], marker: &str) -> bool {
    bytes
        .split(|byte| *byte == b'\n')
        .any(|line| line.strip_suffix(b"\r").unwrap_or(line) == marker.as_bytes())
}
