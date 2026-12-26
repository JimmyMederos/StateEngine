//! Native provider ancestry for opt-in observation. No caller-selected PID,
//! pathname or environment marker can construct the returned peer proof.
use super::*;

fn changed(detail: &'static str) -> IpcNativeError {
    refuse(IpcNativeErrorCode::PeerChanged, detail)
}
pub fn provider_ancestor(
    peer: &NativeIpcPeer,
    image: &Path,
    bound: &IpcIoBound,
) -> IpcNativeResult<NativeIpcPeer> {
    let expected =
        crate::canonicalize_path(image).map_err(|e| error("resolve provider image", e))?;
    let expected_hash = hash_image(
        image::open_image(&expected).map_err(|e| error("pin provider image", e))?,
        bound,
    )?;
    let mut pid = peer.pid();
    let mut chain: Vec<(u32, Birth, Option<NativeIpcPeer>)> = Vec::new();
    for _ in 0..64 {
        bound
            .remaining()
            .map_err(|e| error("provider ancestry deadline", e))?;
        let (birth, stored, matched) = observe_step(pid, peer, &expected, &expected_hash, bound)?;
        if chain.is_empty()
            && stored
                .as_ref()
                .map_or(&birth.started != peer.started(), |s| !same_birth(s, peer))
        {
            return Err(changed("hook peer incarnation changed"));
        }
        if chain
            .last()
            .is_some_and(|(_, child, _)| !predates(&birth, child))
        {
            return Err(changed("provider parent PID was reused"));
        }
        chain.push((pid, birth, stored));
        if let Some(candidate) = matched {
            // Reobserve every retained birth and edge; a stale parent PID is
            // not ancestry, even when it now names the configured image.
            for (index, (orig_pid, orig, orig_peer)) in chain.iter().enumerate() {
                let birth_ok = match orig_peer {
                    _ if index + 1 == chain.len() => same_birth(
                        &observe(candidate.pid(), peer.principal(), bound)?,
                        &candidate,
                    ),
                    Some(seen) => same_birth(&observe(*orig_pid, peer.principal(), bound)?, seen),
                    None => observe_birth(*orig_pid, peer.principal(), bound)? == *orig,
                };
                let parent_ok = chain
                    .get(index + 1)
                    .is_none_or(|(a, _, _)| parent(*orig_pid).is_ok_and(|p| p == *a));
                if !birth_ok || !parent_ok {
                    return Err(changed("provider ancestry changed"));
                }
            }
            return Ok(candidate);
        }
        pid = parent(pid)?;
        if pid == 0 {
            break;
        }
    }
    Err(refuse(
        IpcNativeErrorCode::UnsafeEndpoint,
        "no same-owner configured native provider ancestor",
    ))
}
type Step = (Birth, Option<NativeIpcPeer>, Option<NativeIpcPeer>);
/// A process's start identity. Windows adds its place in creation order, as the
/// start alone is a wall-clock reading that a clock step can reverse. Linux adds
/// the running image, so an exec between observations is a change.
#[derive(Eq, PartialEq)]
pub(super) struct Birth {
    pub started: se_types::StartIdentity,
    #[cfg(windows)]
    pub order: crate::creation_order::CreationOrder,
    #[cfg(target_os = "linux")]
    pub facts: super::linux::ProcessFacts,
}
fn observe_step(
    pid: u32,
    hook_peer: &NativeIpcPeer,
    expected: &Path,
    expected_hash: &se_types::Sha256,
    bound: &IpcIoBound,
) -> IpcNativeResult<Step> {
    #[cfg(windows)]
    {
        let (principal, birth, path) = super::windows_peer::observe_birth(pid, true)?;
        if &principal != hook_peer.principal() {
            return Err(changed("provider owner differs"));
        }
        let matches_path = |p: &Path| crate::canonicalize_path(p).ok().as_deref() == Some(expected);
        let matched = (pid != hook_peer.pid() && path.as_deref().is_some_and(matches_path))
            .then(|| observe(pid, hook_peer.principal(), bound))
            .transpose()?
            .filter(|c| {
                c.started() == &birth.started
                    && c.image()
                        .to_local()
                        .ok()
                        .as_deref()
                        .is_some_and(matches_path)
                    && c.image_sha256() == *expected_hash
            });
        Ok((birth, None, matched))
    }
    #[cfg(target_os = "linux")]
    {
        // Facts alone rule out the shells and wrappers in between. Only the hook
        // peer and a process running the provider's path need an image digest.
        let birth = observe_birth(pid, hook_peer.principal(), bound)?;
        let hook = pid == hook_peer.pid();
        if !hook && birth.facts.image != expected {
            return Ok((birth, None, None));
        }
        let current = observe(pid, hook_peer.principal(), bound)?;
        if current.started() != &birth.started {
            return Err(changed("provider ancestor changed during its proof"));
        }
        Ok(if hook {
            (birth, Some(current), None)
        } else {
            let matched = current.image_sha256() == *expected_hash
                && current
                    .image()
                    .to_local()
                    .map_err(|e| error("decode provider image", std::io::Error::other(e)))?
                    == expected;
            (birth, None, matched.then_some(current))
        })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (expected, expected_hash);
        observe_birth(pid, hook_peer.principal(), bound).map(|birth| (birth, None, None))
    }
}
fn observe_birth(pid: u32, principal: &IpcPrincipal, bound: &IpcIoBound) -> IpcNativeResult<Birth> {
    bound
        .remaining()
        .map_err(|e| error("provider liveness deadline", e))?;
    #[cfg(windows)]
    {
        let (owner, birth, _) = super::windows_peer::observe_birth(pid, false)?;
        (&owner == principal)
            .then_some(birth)
            .ok_or_else(|| changed("provider owner differs"))
    }
    #[cfg(target_os = "linux")]
    {
        let facts = super::linux::observe_facts(pid, unix_owner(principal)?)?;
        Ok(Birth {
            started: se_types::StartIdentity::Linux {
                start_ticks: facts.start_ticks,
            },
            facts,
        })
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    Ok(Birth {
        started: observe(pid, principal, bound)?.started().clone(),
    })
}
fn same_birth(left: &NativeIpcPeer, right: &NativeIpcPeer) -> bool {
    left.pid() == right.pid()
        && left.started() == right.started()
        && left.image() == right.image()
        && left.image_sha256() == right.image_sha256()
}
#[cfg(windows)]
fn predates(parent: &Birth, child: &Birth) -> bool {
    parent.order.precedes(child.order)
}
#[cfg(not(windows))]
fn predates(parent: &Birth, child: &Birth) -> bool {
    use se_types::StartIdentity as S;
    match (&parent.started, &child.started) {
        (S::Linux { start_ticks: a }, S::Linux { start_ticks: b }) => a <= b,
        _ => false,
    }
}
fn observe(
    pid: u32,
    principal: &IpcPrincipal,
    bound: &IpcIoBound,
) -> IpcNativeResult<NativeIpcPeer> {
    #[cfg(target_os = "linux")]
    let current = super::linux::observe(pid, unix_owner(principal)?, bound)?;
    #[cfg(windows)]
    let current = super::windows_peer::observe(pid, bound)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (pid, principal, bound);
        Err(refuse(
            IpcNativeErrorCode::Unsupported,
            "native provider adoption on Linux or Windows",
        ))
    }
    #[cfg(any(target_os = "linux", windows))]
    {
        if current.principal() != principal {
            return Err(changed("provider owner differs"));
        }
        Ok(current)
    }
}
#[cfg(target_os = "linux")]
fn unix_owner(principal: &IpcPrincipal) -> IpcNativeResult<u32> {
    match principal {
        IpcPrincipal::Unix { uid } => Ok(*uid),
        IpcPrincipal::Windows { .. } => Err(refuse(
            IpcNativeErrorCode::Unsupported,
            "native owner kind differs",
        )),
    }
}
fn parent(pid: u32) -> IpcNativeResult<u32> {
    #[cfg(target_os = "linux")]
    {
        let bytes = std::fs::read(format!("/proc/{pid}/stat"))
            .map_err(|e| error("read provider ancestry", e))?;
        crate::linux_native::ProcStat::parse(&bytes)
            .and_then(|stat| stat.parent())
            .map_err(|_| refuse(IpcNativeErrorCode::Unreadable, "malformed native ancestry"))
    }
    #[cfg(windows)]
    {
        crate::windows_process::parents()
            .map_err(|e| error("read provider ancestry", e.source))?
            .get(&pid)
            .copied()
            .ok_or_else(|| changed("provider ancestor absent"))
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = pid;
        Err(refuse(
            IpcNativeErrorCode::Unsupported,
            "native provider adoption on Linux or Windows",
        ))
    }
}

/// Liveness of the exact retained provider birth, without granting ownership.
/// The image is not compared: an in-place update or rename of the executable
/// changes the path a running provider reports without ending it.
pub fn provider_is_live(provider: &NativeIpcPeer, bound: &IpcIoBound) -> IpcNativeResult<bool> {
    match observe_birth(provider.pid(), provider.principal(), bound) {
        Ok(birth) => Ok(&birth.started == provider.started()),
        Err(error) if error.source.kind() == std::io::ErrorKind::NotFound => Ok(false),
        #[cfg(windows)]
        Err(error)
            if error.code == IpcNativeErrorCode::PeerChanged
                || error.source.raw_os_error() == Some(87) =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}
