// SPDX-License-Identifier: Apache-2.0
//! Translate the native workload spec, never the host's namespace or path names.

use super::internal;
use nix::sys::signal::Signal;
use oci_spec::image::ImageConfiguration;
use oci_spec::runtime::{
    Capability, LinuxBuilder, LinuxCapabilities, LinuxCapabilitiesBuilder,
    LinuxCpu, LinuxMemory, LinuxNamespaceType as Ns, LinuxResources,
    MountBuilder, ProcessBuilder, RootBuilder, Spec, SpecBuilder, User,
    UserBuilder, get_default_mounts, get_default_namespaces,
};
use pathrs::Root;
use pathrs::flags::OpenFlags;
use proto::containers::{ContainerSpec, Resources};
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use tonic::Status;

pub(super) fn validate(
    spec: &ContainerSpec,
    allow_pid: bool,
) -> Result<(), Status> {
    if crate::images::metadata::parse_sha256_hex(&spec.image_id).is_err() {
        return Err(Status::invalid_argument(
            "image_id must be a sha256 config digest",
        ));
    }
    if spec.tty {
        return Err(Status::unimplemented("TTY is not supported"));
    }
    if spec.share_pid && !allow_pid {
        return Err(Status::permission_denied("guest PID sharing is disabled"));
    }
    if spec.uid.is_some() && !spec.username.is_empty() {
        return Err(Status::invalid_argument(
            "choose uid or username, not both",
        ));
    }
    if spec.uid == Some(u32::MAX)
        || spec.gid == Some(u32::MAX)
        || spec.supplemental_groups.contains(&u32::MAX)
    {
        return Err(Status::invalid_argument("invalid uid or gid"));
    }
    if spec.env.iter().any(|(k, v)| {
        k.is_empty() || k.contains(['=', '\0']) || v.contains('\0')
    }) {
        return Err(Status::invalid_argument("invalid environment entry"));
    }
    Ok(())
}

pub(super) fn check_argv(argv: &[String]) -> Result<(), Status> {
    if argv.first().is_none_or(String::is_empty)
        || argv.iter().any(|a| a.contains('\0'))
    {
        return Err(Status::invalid_argument(
            "missing executable or invalid argument",
        ));
    }
    Ok(())
}

pub(super) fn stop_signal(
    number: i32,
    image: &ImageConfiguration,
) -> Result<Signal, Status> {
    let invalid = || Status::invalid_argument("unsupported stop signal");
    if number != 0 {
        return Signal::try_from(number).map_err(|_| invalid());
    }
    let Some(name) = image
        .config()
        .as_ref()
        .and_then(|cfg| cfg.stop_signal().as_deref())
        .filter(|s| !s.is_empty())
    else {
        return Ok(Signal::SIGTERM);
    };
    if let Ok(number) = name.parse::<i32>() {
        return Signal::try_from(number).map_err(|_| invalid());
    }
    let upper = name.to_ascii_uppercase();
    format!("SIG{}", upper.strip_prefix("SIG").unwrap_or(&upper))
        .parse()
        .map_err(|_| invalid())
}

pub(super) fn resources(r: &Resources) -> Result<LinuxResources, Status> {
    if !matches!(r.cpu_period, 0 | 1_000..=1_000_000)
        || !matches!(r.cpu_quota, -1 | 0 | 1_000..)
        || !matches!(r.cpu_shares, 0 | 2..=262_144)
        || !(-1000..=1000).contains(&r.oom_score_adj)
        || r.memory_limit_in_bytes < -1
        || r.memory_swap_limit_in_bytes < -1
        || (r.memory_swap_limit_in_bytes > 0
            && (r.memory_limit_in_bytes <= 0
                || r.memory_swap_limit_in_bytes < r.memory_limit_in_bytes))
    {
        return Err(Status::invalid_argument(
            "invalid CPU, memory, swap or OOM limit",
        ));
    }
    let mut cpu = LinuxCpu::default();
    let _ = cpu.set_shares((r.cpu_shares > 0).then_some(r.cpu_shares as u64));
    let _ = cpu.set_period((r.cpu_period > 0).then_some(r.cpu_period as u64));
    let _ = cpu.set_quota((r.cpu_quota != 0).then_some(r.cpu_quota));
    let _ = cpu
        .set_cpus((!r.cpuset_cpus.is_empty()).then(|| r.cpuset_cpus.clone()));
    let _ = cpu
        .set_mems((!r.cpuset_mems.is_empty()).then(|| r.cpuset_mems.clone()));
    let mut memory = LinuxMemory::default();
    let _ = memory.set_limit(
        (r.memory_limit_in_bytes != 0).then_some(r.memory_limit_in_bytes),
    );
    let _ = memory.set_swap(
        (r.memory_swap_limit_in_bytes != 0)
            .then_some(r.memory_swap_limit_in_bytes),
    );
    let mut limits = LinuxResources::default();
    let _ = limits.set_cpu(Some(cpu)).set_memory(Some(memory));
    Ok(limits)
}

fn capabilities(spec: &ContainerSpec) -> Result<LinuxCapabilities, Status> {
    // No device controller is compiled into the guest runtime. In particular,
    // never grant MKNOD, SYS_ADMIN, or ADD ALL inside the shared guest.
    use Capability::*;
    let allowed = [
        Chown,
        DacOverride,
        Fsetid,
        Fowner,
        NetRaw,
        Setgid,
        Setuid,
        Setfcap,
        Setpcap,
        NetBindService,
        SysChroot,
        Kill,
        AuditWrite,
    ];
    let mut caps = HashSet::from(allowed);
    for (adding, list) in
        [(false, &spec.drop_capabilities), (true, &spec.add_capabilities)]
    {
        for raw in list {
            let upper = raw.to_ascii_uppercase();
            let name = upper.strip_prefix("CAP_").unwrap_or(&upper);
            if name == "ALL" && !adding {
                caps.clear();
                continue;
            }
            let cap = name.parse::<Capability>().map_err(|_| {
                Status::invalid_argument(format!("invalid capability {raw}"))
            })?;
            if !adding {
                let _ = caps.remove(&cap);
            } else if allowed.contains(&cap) {
                let _ = caps.insert(cap);
            } else {
                return Err(Status::permission_denied(format!(
                    "unsupported capability {raw}"
                )));
            }
        }
    }
    LinuxCapabilitiesBuilder::default()
        .bounding(caps.clone())
        .effective(caps.clone())
        .permitted(caps)
        .inheritable(HashSet::new())
        .ambient(HashSet::new())
        .build()
        .map_err(internal)
}

// Resolve through a pinned rootfs, including when the image supplies symlinks.
fn accounts(rootfs: &Path, path: &str) -> Result<String, Status> {
    let root = Root::open(rootfs).map_err(internal)?;
    let handle = match root.resolve(path) {
        Ok(h) => h,
        Err(e)
            if e.kind()
                == pathrs::error::ErrorKind::OsError(Some(
                    nix::libc::ENOENT,
                )) =>
        {
            return Ok(String::new());
        }
        Err(e) => return Err(internal(e)),
    };
    let file = handle
        .reopen(OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK)
        .map_err(internal)?;
    const LIMIT: u64 = 4 * 1024 * 1024;
    if !file.metadata().map_err(internal)?.is_file() {
        return Err(Status::invalid_argument(
            "image account database must be a regular file",
        ));
    }
    let mut contents = String::new();
    if file.take(LIMIT + 1).read_to_string(&mut contents).map_err(internal)?
        as u64
        > LIMIT
    {
        return Err(Status::resource_exhausted(
            "image account database too large",
        ));
    }
    Ok(contents)
}

fn user(
    spec: &ContainerSpec,
    image: Option<&str>,
    root: &Path,
) -> Result<User, Status> {
    let requested = if let Some(uid) = spec.uid {
        uid.to_string()
    } else if !spec.username.is_empty() {
        spec.username.clone()
    } else {
        image.filter(|v| !v.is_empty()).unwrap_or("0:0").to_owned()
    };
    let mut parts = requested.split(':');
    let name = parts.next().unwrap_or_default();
    let group = parts.next().filter(|g| !g.is_empty());
    if name.is_empty() || parts.next().is_some() {
        return Err(Status::invalid_argument("invalid user[:group]"));
    }
    let numeric = name.parse::<u32>().ok();
    let mut uid = numeric;
    let mut gid = 0;
    if numeric.is_none() || (spec.gid.is_none() && group.is_none()) {
        for line in accounts(root, "etc/passwd")?.lines() {
            let mut fields = line.split(':');
            let login = fields.next();
            let id = fields.nth(1).and_then(|s| s.parse::<u32>().ok());
            if numeric.map_or(login == Some(name), |n| id == Some(n)) {
                uid = id;
                gid = fields.next().and_then(|s| s.parse().ok()).ok_or_else(
                    || Status::invalid_argument("invalid passwd gid"),
                )?;
                break;
            }
        }
    }
    let uid =
        uid.ok_or_else(|| Status::invalid_argument("unknown image user"))?;
    if let Some(override_gid) = spec.gid {
        gid = override_gid;
    } else if let Some(group) = group {
        gid = match group.parse() {
            Ok(n) => n,
            Err(_) => accounts(root, "etc/group")?
                .lines()
                .find_map(|line| {
                    let mut fields = line.split(':');
                    (fields.next()? == group).then_some(())?;
                    fields.nth(1)?.parse().ok()
                })
                .ok_or_else(|| {
                    Status::invalid_argument("unknown image group")
                })?,
        };
    }
    if uid == u32::MAX || gid == u32::MAX {
        return Err(Status::invalid_argument("invalid image uid or gid"));
    }
    UserBuilder::default()
        .uid(uid)
        .gid(gid)
        .additional_gids(spec.supplemental_groups.clone())
        .build()
        .map_err(internal)
}

pub(super) fn build(
    spec: &ContainerSpec,
    image: &ImageConfiguration,
    rootfs: PathBuf,
    cgroup: PathBuf,
) -> Result<Spec, Status> {
    let cfg = image.config().as_ref();
    let mut argv = spec
        .command
        .as_ref()
        .map(|s| s.values.clone())
        .or_else(|| cfg.and_then(|c| c.entrypoint().clone()))
        .unwrap_or_default();
    if let Some(args) = &spec.args {
        argv.extend_from_slice(&args.values);
    } else if spec.command.is_none()
        && let Some(cmd) = cfg.and_then(|c| c.cmd().as_ref())
    {
        argv.extend_from_slice(cmd);
    }
    check_argv(&argv)?;
    let cwd = if spec.working_dir.is_empty() {
        cfg.and_then(|c| c.working_dir().as_deref())
            .filter(|s| !s.is_empty())
            .unwrap_or("/")
    } else {
        &spec.working_dir
    };
    if !Path::new(cwd).is_absolute() || cwd.contains('\0') {
        return Err(Status::invalid_argument(
            "expected absolute working directory",
        ));
    }
    let mut env = BTreeMap::from([(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    )]);
    for raw in cfg.and_then(|c| c.env().as_deref()).unwrap_or_default() {
        let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
        if key.is_empty() || raw.contains('\0') {
            return Err(Status::invalid_argument("invalid image environment"));
        }
        let _ = env.insert(key, value);
    }
    env.extend(spec.env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    let mut process = ProcessBuilder::default()
        .terminal(false)
        .args(argv)
        .cwd(cwd)
        .env(
            env.into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>(),
        )
        .user(user(spec, cfg.and_then(|c| c.user().as_deref()), &rootfs)?)
        .capabilities(capabilities(spec)?)
        .no_new_privileges(spec.no_new_privs)
        .build()
        .map_err(internal)?;
    let mut namespaces = get_default_namespaces();
    namespaces.retain(|ns| {
        matches!(ns.typ(), Ns::Mount | Ns::Cgroup)
            || (!spec.share_pid && ns.typ() == Ns::Pid)
    });
    let mut linux =
        LinuxBuilder::default().cgroups_path(cgroup).namespaces(namespaces);
    if let Some(r) = &spec.resources {
        linux = linux.resources(resources(r)?);
        let _ = process.set_oom_score_adj(Some(r.oom_score_adj as i32));
    }
    let mut mounts = get_default_mounts();
    mounts.retain(|m| m.destination() != Path::new("/dev/shm"));
    for path in ["/dev/shm", "/etc/resolv.conf", "/etc/hosts"] {
        let access = if path == "/dev/shm" { "rw" } else { "ro" };
        mounts.push(
            MountBuilder::default()
                .destination(path)
                .typ("bind")
                .source(path)
                .options(
                    ["bind", "rprivate", "nodev", "nosuid", "noexec", access]
                        .map(String::from)
                        .to_vec(),
                )
                .build()
                .map_err(internal)?,
        );
    }
    let root = RootBuilder::default()
        .path(rootfs)
        .readonly(spec.readonly_rootfs)
        .build()
        .map_err(internal)?;
    let mut runtime = SpecBuilder::default()
        .process(process)
        .mounts(mounts)
        .linux(linux.build().map_err(internal)?)
        .root(root)
        .build()
        .map_err(internal)?;
    let _ = runtime.set_hostname(None);
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_image_user_and_shares_only_pod_namespaces() -> anyhow::Result<()>
    {
        let root = tempfile::tempdir()?;
        std::fs::create_dir(root.path().join("etc"))?;
        std::fs::write(
            root.path().join("etc/passwd"),
            "app:x:47:51::/:/bin/sh\n",
        )?;
        let image = serde_json::from_value(serde_json::json!({
            "architecture":"amd64", "os":"linux", "rootfs":{"type":"layers", "diff_ids":[]},
            "config":{"User":"app", "Entrypoint":["app"], "Cmd":["default"], "StopSignal":"SIGINT"}
        }))?;
        let mut spec = ContainerSpec::default();
        for shared in [false, true] {
            spec.share_pid = shared;
            let runtime =
                build(&spec, &image, root.path().into(), "test".into())?;
            let process = runtime.process().as_ref().expect("process");
            assert_eq!((process.user().uid(), process.user().gid()), (47, 51));
            let ns: Vec<_> = runtime
                .linux()
                .as_ref()
                .expect("linux")
                .namespaces()
                .as_ref()
                .expect("namespaces")
                .iter()
                .map(|n| n.typ())
                .collect();
            assert!(ns.contains(&Ns::Mount));
            assert_eq!(ns.contains(&Ns::Pid), !shared);
            assert!(
                !ns.iter()
                    .any(|n| matches!(n, Ns::Network | Ns::Ipc | Ns::Uts))
            );
            assert_eq!(
                process.args().as_ref().expect("args").len(),
                if shared { 1 } else { 2 }
            );
            spec.args = Some(Default::default());
        }
        assert_eq!(stop_signal(0, &image)?, Signal::SIGINT);
        spec.add_capabilities.push("SYS_ADMIN".into());
        assert_eq!(
            capabilities(&spec).expect_err("privileged").code(),
            tonic::Code::PermissionDenied
        );
        Ok(())
    }
}
