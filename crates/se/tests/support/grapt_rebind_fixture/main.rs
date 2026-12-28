//! Native contract fixture used only by the managed restart tests.
mod server;
use std::{
    env,
    error::Error,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    time::Duration,
};
type Check<T = ()> = Result<T, Box<dyn Error>>;

fn value(args: &[String], key: &str) -> Check<String> {
    let i = args
        .iter()
        .position(|arg| arg == key)
        .ok_or_else(|| format!("missing {key}"))?;
    args.get(i + 1)
        .cloned()
        .ok_or_else(|| format!("missing value for {key}").into())
}
fn profile(args: &[String]) -> Check<PathBuf> {
    Ok(PathBuf::from(value(args, "--service")?))
}
fn version() -> Check {
    #[cfg(unix)]
    switch_version_if_requested()?;
    println!("secode contract-fixture");
    Ok(())
}
#[cfg(unix)]
fn switch_version_if_requested() -> Check {
    let executable = env::current_exe()?;
    let marker = executable.with_file_name("switch-active-on-version");
    if !marker.try_exists()? {
        return Ok(());
    }
    let next = fs::read_to_string(&marker)?;
    if next.len() != 40 || !se_types::is_lower_hex(&next) {
        return Err("invalid synthetic installation version".into());
    }
    let prefix = executable
        .ancestors()
        .nth(4)
        .ok_or("fixture prefix missing")?;
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(prefix.join("state.json"))?)?;
    state["previous"] = state["current"].clone();
    state["current"] = next.clone().into();
    fs::write(prefix.join("state.next"), serde_json::to_vec(&state)?)?;
    std::os::unix::fs::symlink(
        Path::new("versions").join(next),
        prefix.join("current.next"),
    )?;
    fs::rename(prefix.join("state.next"), prefix.join("state.json"))?;
    fs::rename(prefix.join("current.next"), prefix.join("current"))?;
    fs::remove_file(marker)?;
    Ok(())
}
fn initialize(path: &Path) -> Check {
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir.mode(0o700);
    }
    dir.create(path)?;
    let files = se_proc::NativeProfileFiles::open(path)?;
    let mut stage = files.create_staging(path)?;
    stage.file.write_all(b"fixture:synthetic-secret\n")?;
    drop(stage.file);
    files.publish_no_replace(&stage.path, &path.join("basic.credential"))?;
    // The driver releases initialization only after observing native custody.
    let executable = env::current_exe()?;
    let directory = executable
        .parent()
        .ok_or("fixture executable has no directory")?;
    fs::write(
        directory.join("bootstrap-pid"),
        std::process::id().to_string(),
    )?;
    let until = std::time::Instant::now() + Duration::from_secs(30);
    while !directory.join("bootstrap-release").exists() {
        if std::time::Instant::now() >= until {
            return Err("bootstrap observation timed out".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}
fn registration(path: &Path) -> Check<serde_json::Value> {
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("fixture-registration.json"))?)?;
    Ok(value)
}
fn run_client(args: &[String]) -> Check {
    let profile = profile(args)?;
    let session = value(args, "--session")?;
    let input = value(args, "--input-id")?;
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text)?;
    let policy: serde_json::Value =
        serde_json::from_slice(&fs::read(profile.join("host-policy.json"))?)?;
    server::initialize_mcp(&policy)?;
    let saved = registration(&profile)?;
    let endpoint = saved["endpoint"]
        .as_str()
        .ok_or("fixture endpoint absent")?;
    server::post(
        endpoint,
        "/fixture/input",
        &serde_json::json!({"session":session,"id":input,"text":text,"image":env::current_exe()?}),
    )?;
    loop {
        std::thread::park_timeout(Duration::from_secs(60));
    }
}
fn retire_service(args: &[String]) -> Check {
    use sha2::{Digest, Sha256};

    let profile = profile(args)?;
    let expected = PathBuf::from(value(args, "--expected-registration")?);
    let mut secret = Vec::new();
    std::io::stdin().take(257).read_to_end(&mut secret)?;
    if secret != b"fixture:synthetic-secret\n" {
        return Err("fixture retirement credential differs".into());
    }
    let readback = |path: &Path| {
        se_proc::OwnedFile::open(path)?.ok_or_else(|| {
            let error: Box<dyn Error> = "fixture retirement record is missing".into();
            error
        })
    };
    let original = readback(&expected)?.read(65536)?;
    let mut registration = readback(&profile.join("registration"))?;
    if registration.read(65536)? != original {
        return Err("fixture retirement registration differs".into());
    }
    let fields = std::str::from_utf8(&original)?
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect::<std::collections::BTreeMap<_, _>>();
    let get = |field| {
        fields
            .get(field)
            .copied()
            .ok_or("fixture retirement field missing")
    };
    let pid = get("pid")?.parse::<u32>()?;
    registration.remove(Sha256::digest(&original).into())?;
    let mut ready = readback(&profile.join("serve-ready.json"))?;
    let bytes = ready.read(65536)?;
    let record: serde_json::Value = serde_json::from_slice(&bytes)?;
    if record["pid"] != pid {
        return Err("fixture retirement readiness differs".into());
    }
    ready.remove(Sha256::digest(&bytes).into())?;
    println!(
        "{}",
        serde_json::json!({
            "schema": "secode.product.service-retirement.v1",
            "outcome": "released", "registration_released": true,
            "service_instance": get("instance")?, "service_slot": get("slot")?,
            "environment": get("environment")?, "endpoint": get("endpoint")?,
            "generation": get("generation")?.parse::<u64>()?, "pid": pid,
        })
    );
    Ok(())
}

fn main_impl() -> Check {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("--version") => version(),
        Some("--external-host-capabilities") => {
            let mut value: serde_json::Value = serde_json::from_str(include_str!(
                "../../judges/grapt_headless_capabilities.json"
            ))?;
            value["service"]["shutdown"] = serde_json::json!(["SIGINT", "Ctrl+C"]);
            println!("{value}");
            Ok(())
        }
        Some("init-profile") => initialize(&profile(&args)?),
        Some("status") => {
            println!("{}", registration(&profile(&args)?)?);
            Ok(())
        }
        Some("serve-service") => {
            let marker = env::current_exe()?.with_file_name("hold-ready");
            if marker.try_exists()? {
                fs::write(
                    marker.with_file_name("waiting-pid"),
                    std::process::id().to_string(),
                )?;
                std::thread::park_timeout(Duration::from_secs(80));
                return Err("fixture never received shutdown".into());
            }
            server::serve(profile(&args)?, false)
        }
        Some("retire-service") => retire_service(&args),
        Some("fixture-restart") => server::serve(profile(&args)?, true),
        Some("run") => run_client(&args),
        _ => Err("unsupported fixture command".into()),
    }
}
fn main() {
    if let Err(error) = main_impl() {
        eprintln!("fixture failed: {error}");
        std::process::exit(1);
    }
}
