//! Hold both native images across probing and launch.
use super::bundle;
use super::{incompatible, install, unreadable};
use se_proc::native_ipc::ExecutableStamp;
use se_types::Result;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod image_review;

pub struct Images {
    pub cli: PathBuf,
    pub server: PathBuf,
    pub version: String,
    pub resume_supported: bool,
    cli_pin: se_proc::NativeExecutablePin,
    server_pin: se_proc::NativeExecutablePin,
    cli_digest: [u8; 32],
    server_digest: [u8; 32],
    cli_bytes: u64,
    server_bytes: u64,
    cli_stamp: Option<ExecutableStamp>,
    server_stamp: Option<ExecutableStamp>,
    /// The engine version a versioned installation declares; it then requires
    /// a matching release manifest on every open and reuse.
    installed: Option<String>,
    /// Unified compatibility copies qualified by digest, keyed by native stamp.
    aliases: Vec<(PathBuf, ExecutableStamp, [u8; 32], u64)>,
}
impl Images {
    pub fn cli_invocation(&mut self) -> Result<se_proc::NativeExecutableInvocation> {
        let invocation = self
            .cli_pin
            .prepare()
            .map_err(|e| unreadable("SE Code CLI execution custody", e))?;
        self.validate()?;
        Ok(invocation)
    }
    pub fn server_invocation(&mut self) -> Result<se_proc::NativeExecutableInvocation> {
        let invocation = self
            .server_pin
            .prepare()
            .map_err(|e| unreadable("SE Code server execution custody", e))?;
        self.validate()?;
        Ok(invocation)
    }
    pub fn server_sha256(&self) -> se_types::Sha256 {
        se_types::Sha256::from_bytes(self.server_digest)
    }
    pub fn open(cli: &Path) -> Result<Self> {
        let install::Located {
            cli,
            version: installed,
        } = install::locate(cli)?;
        let parent = cli
            .parent()
            .ok_or_else(|| incompatible("CLI image has no package directory"))?;
        let manifest = bundle::read_for(parent, installed.as_deref())?;
        let server = server_beside(&cli, manifest.as_ref())?;
        let (cli_pin, cli_digest, cli_bytes, cli_stamp) = pin(&cli)?;
        let (server_pin, server_digest, server_bytes, server_stamp) = pin(&server)?;
        let mut images = Self {
            cli,
            server,
            version: String::new(),
            resume_supported: false,
            cli_pin,
            server_pin,
            cli_digest,
            server_digest,
            cli_bytes,
            server_bytes,
            cli_stamp,
            server_stamp,
            installed,
            aliases: Vec::new(),
        };
        images.validate()?;
        if let Some(manifest) = manifest {
            bundle::check(&mut images, &manifest)?;
        }
        Ok(images)
    }
    /// The CLI whose server selection names `server` again: a unified server
    /// pairs with `grapt`; the separate server with `secode`, or with a `grapt`
    /// that selected it because no `secode` sits beside it.
    pub fn cli_for_server(server: &Path) -> Result<PathBuf> {
        let named = |name: &str| server.file_name() == Some(bundle::native(name).as_ref());
        let secode = server.with_file_name(bundle::native("secode"));
        if named("grapt-server") || named("grapt") || !install::present(&secode)? {
            return Ok(server.with_file_name(bundle::native("grapt")));
        }
        Ok(secode)
    }
    pub fn validate(&mut self) -> Result<()> {
        for (pin, expected, stamp) in [
            (
                &mut self.cli_pin,
                (self.cli_digest, self.cli_bytes),
                &mut self.cli_stamp,
            ),
            (
                &mut self.server_pin,
                (self.server_digest, self.server_bytes),
                &mut self.server_stamp,
            ),
        ] {
            pin.validate_path(pin.path())
                .map_err(|e| unreadable("SE Code executable identity", e))?;
            let before = observe_stamp(pin.path())?;
            // The held source still checks parent protection and pathname identity.
            // Native change time also detects in-place edits with restored mtime.
            // Scripts and aliases have no reusable stamp and retain full reads.
            if before.is_some() && before == *stamp {
                continue;
            }
            if digest(pin)? != expected || observe_stamp(pin.path())? != before {
                return Err(incompatible(
                    "a selected SE Code image changed after its probe; retain the original launch identities",
                ));
            }
            *stamp = before;
        }
        Ok(())
    }
    pub fn reusable(&mut self, cli: &Path) -> Result<bool> {
        if self.cli_stamp.is_none() || self.server_stamp.is_none() {
            return Ok(false);
        }
        // An active-version switch selects other images; a broken pointer refuses.
        let located = install::locate(cli)?;
        if located.cli != self.cli
            || located.version != self.installed
            || observe_stamp(&self.cli)? != self.cli_stamp
            || observe_stamp(&self.server)? != self.server_stamp
        {
            return Ok(false);
        }
        self.validate()?;
        // The manifest can change independently of either retained image.
        bundle::verify(self)?;
        Ok(true)
    }
    pub(super) fn installed(&self) -> Option<&str> {
        self.installed.as_deref()
    }
    /// Digest and size of one image in the CLI's directory. The held pins answer
    /// for themselves; another copy is pinned again unless its stamp is unchanged.
    pub(super) fn alias_identity(&mut self, path: &Path) -> Result<([u8; 32], u64)> {
        if path == self.cli {
            return Ok((self.cli_digest, self.cli_bytes));
        }
        if path == self.server {
            return Ok((self.server_digest, self.server_bytes));
        }
        let stamp = observe_stamp(path)?;
        if let Some(stamp) = &stamp
            && let Some((.., digest, bytes)) = self
                .aliases
                .iter()
                .find(|(known, held, ..)| known == path && held == stamp)
        {
            return Ok((*digest, *bytes));
        }
        // The pin refuses links, reparse points and extra hard links.
        let (_pin, digest, bytes, pinned) = pin(path)?;
        self.aliases.retain(|(known, ..)| known != path);
        if let Some(pinned) = pinned.filter(|_| stamp.is_some()) {
            self.aliases.push((path.to_owned(), pinned, digest, bytes));
        }
        Ok((digest, bytes))
    }
    pub(super) fn require_entry(&self, server: bool, value: &serde_json::Value) -> Result<()> {
        let (path, hash, bytes) = if server {
            (&self.server, self.server_digest, self.server_bytes)
        } else {
            (&self.cli, self.cli_digest, self.cli_bytes)
        };
        let binary = if server { "secode-server" } else { "secode" };
        let filename = if cfg!(windows) {
            format!("{binary}.exe")
        } else {
            binary.to_owned()
        };
        if path.file_name().and_then(|s| s.to_str()) != Some(filename.as_str())
            || value["bin"].as_str() != Some(binary)
            || value["sha256"].as_str() != Some(se_types::hex_lower(&hash).as_str())
            || value["bytes"].as_u64() != Some(bytes)
        {
            return Err(incompatible(
                "a bundled native image differs from its manifest path, hash or size",
            ));
        }
        Ok(())
    }
}
/// The server beside `cli`. A `grapt` CLI or a unified bundle prefers the
/// first present of its server names; otherwise the separate server image.
fn server_beside(cli: &Path, manifest: Option<&serde_json::Value>) -> Result<PathBuf> {
    let parent = cli
        .parent()
        .ok_or_else(|| incompatible("CLI image has no package directory"))?;
    let grapt = cli.file_name() == Some(bundle::native("grapt").as_ref());
    if !grapt && !manifest.is_some_and(bundle::unified) {
        return Ok(parent.join(bundle::native("secode-server")));
    }
    for name in ["grapt-server", "secode-server", "grapt"] {
        let path = parent.join(bundle::native(name));
        if install::present(&path)? {
            return Ok(path);
        }
    }
    Err(incompatible(
        "no SE Code server image sits beside the selected CLI",
    ))
}
type PinnedImage = (
    se_proc::NativeExecutablePin,
    [u8; 32],
    u64,
    Option<ExecutableStamp>,
);
fn observe_stamp(path: &Path) -> Result<Option<ExecutableStamp>> {
    ExecutableStamp::observe(path).map_err(|e| unreadable("SE Code executable stamp", e))
}
fn pin(path: &Path) -> Result<PinnedImage> {
    let mut pin = se_proc::NativeExecutablePin::open(path)
        .map_err(|e| unreadable("SE Code image pin", e))?
        .ok_or_else(|| incompatible("a selected SE Code native image is absent"))?;
    let before = observe_stamp(path)?;
    let (digest, bytes) = digest(&mut pin)?;
    if observe_stamp(path)? != before {
        return Err(incompatible(
            "a selected SE Code image changed while its bytes were qualified",
        ));
    }
    Ok((pin, digest, bytes, before))
}
fn digest(pin: &mut se_proc::NativeExecutablePin) -> Result<([u8; 32], u64)> {
    let mut hash = Sha256::new();
    let mut offset = 0;
    const MAXIMUM: u64 = 512 * 1024 * 1024;
    loop {
        let chunk = pin
            .read_at(offset, 256 * 1024)
            .map_err(|e| unreadable("SE Code executable read", e))?;
        offset = chunk.next_offset;
        if offset > MAXIMUM {
            return Err(incompatible("native image exceeds the 512 MiB read bound"));
        }
        hash.update(chunk.bytes);
        if chunk.end_of_file {
            break;
        }
    }
    pin.validate_path(pin.path())
        .map_err(|e| unreadable("SE Code executable readback", e))?;
    Ok((hash.finalize().into(), offset))
}
