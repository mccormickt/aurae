/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██║██║   ██║██╔══██╗██╔══██║██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

//! OCI runtime specification translation for CRI pod sandboxes and workload
//! containers.

#[path = "log.rs"]
pub mod log;

use crate::cri::error::RuntimeServiceError;
use oci_spec::OciSpecError;
use oci_spec::image::ImageConfiguration;
use oci_spec::runtime::{
    Capability, LinuxBuilder, LinuxCapabilities, LinuxCapabilitiesBuilder,
    LinuxCpuBuilder, LinuxDevice, LinuxDeviceBuilder, LinuxDeviceCgroup,
    LinuxDeviceCgroupBuilder, LinuxDeviceType, LinuxHugepageLimitBuilder,
    LinuxIdMappingBuilder, LinuxMemoryBuilder, LinuxNamespace,
    LinuxNamespaceBuilder, LinuxNamespaceType, LinuxResources,
    LinuxResourcesBuilder, Mount, MountBuilder, PosixRlimitBuilder,
    PosixRlimitType, ProcessBuilder, RootBuilder, Spec, SpecBuilder,
    UserBuilder,
};
use pathrs::Root as PathrsRoot;
use pathrs::flags::OpenFlags;
use proto::cri::{
    ContainerConfig, Device as CriDevice, DnsConfig, LinuxContainerResources,
    LinuxContainerSecurityContext, Mount as CriMount, MountPropagation,
    NamespaceMode, NamespaceOption, PodSandboxConfig,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

const OCI_SPEC_VERSION: &str = "1.0.2-dev";
const DEFAULT_PATH_ENV: &str =
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const DEFAULT_TERM_ENV: &str = "TERM=xterm";
const MAX_CPU_WEIGHT: u64 = 10_000;
const MIN_OOM_SCORE_ADJ: i64 = -1000;
const MAX_OOM_SCORE_ADJ: i64 = 1000;

const ALL_CAPABILITIES: &[Capability] = &[
    Capability::AuditControl,
    Capability::AuditRead,
    Capability::AuditWrite,
    Capability::BlockSuspend,
    Capability::Bpf,
    Capability::CheckpointRestore,
    Capability::Chown,
    Capability::DacOverride,
    Capability::DacReadSearch,
    Capability::Fowner,
    Capability::Fsetid,
    Capability::IpcLock,
    Capability::IpcOwner,
    Capability::Kill,
    Capability::Lease,
    Capability::LinuxImmutable,
    Capability::MacAdmin,
    Capability::MacOverride,
    Capability::Mknod,
    Capability::NetAdmin,
    Capability::NetBindService,
    Capability::NetBroadcast,
    Capability::NetRaw,
    Capability::Perfmon,
    Capability::Setgid,
    Capability::Setfcap,
    Capability::Setpcap,
    Capability::Setuid,
    Capability::SysAdmin,
    Capability::SysBoot,
    Capability::SysChroot,
    Capability::SysModule,
    Capability::SysNice,
    Capability::SysPacct,
    Capability::SysPtrace,
    Capability::SysRawio,
    Capability::SysResource,
    Capability::SysTime,
    Capability::SysTtyConfig,
    Capability::Syslog,
    Capability::WakeAlarm,
];

const DEFAULT_CONTAINER_CAPABILITIES: &[Capability] = &[
    Capability::Chown,
    Capability::DacOverride,
    Capability::Fsetid,
    Capability::Fowner,
    Capability::Mknod,
    Capability::NetRaw,
    Capability::Setgid,
    Capability::Setuid,
    Capability::Setfcap,
    Capability::Setpcap,
    Capability::NetBindService,
    Capability::SysChroot,
    Capability::Kill,
    Capability::AuditWrite,
];

const DEFAULT_MASKED_PATHS: &[&str] = &[
    "/proc/acpi",
    "/proc/asound",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
];

const DEFAULT_READONLY_PATHS: &[&str] =
    &["/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"];

/// Host paths and pod sandbox linkage inputs for building a workload container
/// OCI runtime specification.
#[derive(Debug, Clone, Default)]
pub struct ContainerSpecOptions {
    /// Path to the container's root filesystem on the host.
    pub rootfs_path: PathBuf,
    /// Optional cgroup v2 path relative to the cgroup mountpoint.
    pub cgroups_path: Option<PathBuf>,
    /// Shared pod namespace paths to join (for example, `Network`, `Ipc`, `Uts`,
    /// and optionally `Pid`).
    pub pod_namespaces: Vec<(LinuxNamespaceType, PathBuf)>,
    /// Optional host path to the pod's `/etc/resolv.conf`.
    pub resolv_conf_path: Option<PathBuf>,
    /// Optional host path to the pod's `/etc/hosts`.
    pub hosts_path: Option<PathBuf>,
    /// Optional host path to the pod's shared `/dev/shm`.
    pub shm_path: Option<PathBuf>,
    /// Optional hostname inherited from the pod sandbox.
    pub hostname: Option<String>,
}

/// Builder for Aurae OCI runtime specifications supporting both pod sandboxes
/// and CRI workload containers.
#[derive(Debug, Clone)]
pub struct AuraeOCIBuilder {
    spec: Spec,
}

impl Default for AuraeOCIBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl AuraeOCIBuilder {
    /// Creates a new builder pre-populated with Aurae's default pod sandbox
    /// OCI runtime specification.
    pub fn new() -> AuraeOCIBuilder {
        let mut mounts = default_base_mounts(false);
        mounts.push(
            MountBuilder::default()
                .destination("/run")
                .typ("tmpfs")
                .source("tmpfs")
                .options(vec![
                    "nosuid".to_string(),
                    "strictatime".to_string(),
                    "mode=755".to_string(),
                    "size=65536k".to_string(),
                ])
                .build()
                .expect("default oci: mount /run"),
        );
        mounts.push(
            MountBuilder::default()
                .destination("/etc/aurae")
                .typ("bind")
                .source("/etc/aurae")
                .options(vec!["rbind".to_string(), "rw".to_string()])
                .build()
                .expect("default oci: mount /etc/aurae"),
        );

        let default_caps = HashSet::from([
            Capability::AuditWrite,
            Capability::NetBindService,
            Capability::Kill,
        ]);

        let spec = SpecBuilder::default()
            .version(OCI_SPEC_VERSION)
            .root(
                RootBuilder::default()
                    .path("rootfs")
                    .readonly(false)
                    .build()
                    .expect("default oci: root"),
            )
            .mounts(mounts)
            .process(
                ProcessBuilder::default()
                    .terminal(false)
                    .user(
                        UserBuilder::default()
                            .uid(0u32)
                            .gid(0u32)
                            .build()
                            .expect("default oci: process.user"),
                    )
                    .args(vec!["init".to_string()])
                    .env(vec![
                        DEFAULT_PATH_ENV.to_string(),
                        DEFAULT_TERM_ENV.to_string(),
                    ])
                    .cwd("/")
                    .capabilities(
                        LinuxCapabilitiesBuilder::default()
                            .bounding(default_caps.clone())
                            .effective(default_caps.clone())
                            .inheritable(default_caps.clone())
                            .permitted(default_caps.clone())
                            .ambient(default_caps)
                            .build()
                            .expect("default oci: process.capabilities"),
                    )
                    .rlimits(vec![
                        PosixRlimitBuilder::default()
                            .typ(PosixRlimitType::RlimitNofile)
                            .hard(1024u32)
                            .soft(1024u32)
                            .build()
                            .expect("default oci: linux rlimit: RLIMIT_NOFILE"),
                    ])
                    .no_new_privileges(true)
                    .build()
                    .expect("default oci: process"),
            )
            .hostname("aurae")
            .annotations(HashMap::default())
            .linux(
                LinuxBuilder::default()
                    .resources(
                        LinuxResourcesBuilder::default()
                            .devices(vec![
                                LinuxDeviceCgroupBuilder::default()
                                    .allow(false)
                                    .access("rwm".to_string())
                                    .build()
                                    .expect(
                                        "default oci: linux.resources.device",
                                    ),
                            ])
                            .build()
                            .expect("default oci: linux.resources"),
                    )
                    .namespaces(vec![
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Pid)
                            .build()
                            .expect("default oci: linux.namespaces"),
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Network)
                            .build()
                            .expect("default oci: linux.namespaces"),
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Ipc)
                            .build()
                            .expect("default oci: linux.namespaces"),
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Uts)
                            .build()
                            .expect("default oci: linux.namespaces"),
                        LinuxNamespaceBuilder::default()
                            .typ(LinuxNamespaceType::Mount)
                            .build()
                            .expect("default oci: linux.namespaces"),
                    ])
                    .masked_paths(default_masked_paths())
                    .readonly_paths(default_readonly_paths())
                    .build()
                    .expect("default oci: linux"),
            )
            .build()
            .expect("default oci: spec");

        AuraeOCIBuilder { spec }
    }

    /// Applies CRI [`PodSandboxConfig`] settings onto this pod sandbox spec.
    pub fn overload_pod_sandbox_config(
        mut self,
        config: PodSandboxConfig,
    ) -> AuraeOCIBuilder {
        if !config.hostname.is_empty() {
            let _ = self.spec.set_hostname(Some(config.hostname));
        }

        let annotations =
            self.spec.annotations_mut().get_or_insert_with(HashMap::new);
        for (k, v) in config.annotations {
            let _ = annotations.insert(k, v);
        }
        for (k, v) in config.labels {
            let _ = annotations
                .entry(format!("io.kubernetes.cri.sandbox-label.{k}"))
                .or_insert(v);
        }
        if let Some(meta) = config.metadata {
            let _ = annotations
                .entry("io.kubernetes.cri.sandbox-name".to_string())
                .or_insert(meta.name);
            let _ = annotations
                .entry("io.kubernetes.cri.sandbox-uid".to_string())
                .or_insert(meta.uid);
            let _ = annotations
                .entry("io.kubernetes.cri.sandbox-namespace".to_string())
                .or_insert(meta.namespace);
        }
        let _ = annotations
            .entry("io.kubernetes.cri.container-type".to_string())
            .or_insert_with(|| "sandbox".to_string());

        if let Some(linux_cfg) = config.linux {
            let mut oom_score_adj: Option<i32> = None;
            let mut readonly_rootfs = false;
            let mut privileged = false;

            if let Some(linux) = self.spec.linux_mut() {
                if !linux_cfg.cgroup_parent.is_empty() {
                    let _ = linux.set_cgroups_path(Some(PathBuf::from(
                        linux_cfg.cgroup_parent,
                    )));
                }

                if !linux_cfg.sysctls.is_empty() {
                    let sysctl =
                        linux.sysctl_mut().get_or_insert_with(HashMap::new);
                    for (k, v) in linux_cfg.sysctls {
                        let _ = sysctl.insert(k, v);
                    }
                }

                if let Some(res) = linux_cfg.resources
                    && let Ok((mapped_res, oom)) =
                        translate_linux_resources(&res, false, Vec::new())
                {
                    let _ = linux.set_resources(Some(mapped_res));
                    oom_score_adj = oom;
                }

                if let Some(sec) = linux_cfg.security_context {
                    readonly_rootfs = sec.readonly_rootfs;
                    privileged = sec.privileged;

                    if let Some(ns_opts) = sec.namespace_options {
                        apply_sandbox_namespace_options(linux, &ns_opts);
                    }

                    if privileged {
                        let _ = linux.set_masked_paths(Some(Vec::new()));
                        let _ = linux.set_readonly_paths(Some(Vec::new()));
                        let resources = linux
                            .resources_mut()
                            .get_or_insert_with(LinuxResources::default);
                        let _ = resources
                            .set_devices(Some(vec![allow_all_device_cgroup()]));
                    }

                    if let Some(process) = self.spec.process_mut() {
                        let user = process.user_mut();
                        if let Some(uid) = sec.run_as_user
                            && let Ok(u) = u32::try_from(uid.value)
                        {
                            let _ = user.set_uid(u);
                        }
                        if let Some(gid) = sec.run_as_group
                            && let Ok(g) = u32::try_from(gid.value)
                        {
                            let _ = user.set_gid(g);
                        }
                        if !sec.supplemental_groups.is_empty() {
                            let groups: Vec<u32> = sec
                                .supplemental_groups
                                .into_iter()
                                .filter_map(|g| u32::try_from(g).ok())
                                .collect();
                            if !groups.is_empty() {
                                let _ = user.set_additional_gids(Some(groups));
                            }
                        }
                    }
                }
            }

            if readonly_rootfs && let Some(root) = self.spec.root_mut() {
                let _ = root.set_readonly(Some(true));
            }

            if privileged && let Some(mounts) = self.spec.mounts_mut() {
                make_sysfs_mounts_rw(mounts);
            }

            if let Some(oom) = oom_score_adj
                && let Some(process) = self.spec.process_mut()
            {
                let _ = process.set_oom_score_adj(Some(oom));
            }
        }

        self
    }

    /// Bind-mounts a host `resolv.conf` file to `/etc/resolv.conf`.
    pub fn with_resolv_conf(mut self, host_path: PathBuf) -> Self {
        let readonly = self
            .spec
            .root()
            .as_ref()
            .and_then(|r| r.readonly())
            .unwrap_or(false);
        let mount = bind_mount(
            host_path,
            PathBuf::from("/etc/resolv.conf"),
            readonly,
            "rprivate",
        );
        upsert_mount(
            self.spec.mounts_mut().get_or_insert_with(Vec::new),
            mount,
        );
        self
    }

    /// Bind-mounts a host `hosts` file to `/etc/hosts`.
    pub fn with_hosts_file(mut self, host_path: PathBuf) -> Self {
        let readonly = self
            .spec
            .root()
            .as_ref()
            .and_then(|r| r.readonly())
            .unwrap_or(false);
        let mount = bind_mount(
            host_path,
            PathBuf::from("/etc/hosts"),
            readonly,
            "rprivate",
        );
        upsert_mount(
            self.spec.mounts_mut().get_or_insert_with(Vec::new),
            mount,
        );
        self
    }

    /// Replaces `/dev/shm` with a bind mount backed by a shared host directory.
    pub fn with_shared_shm(mut self, host_path: PathBuf) -> Self {
        let mount =
            bind_mount(host_path, PathBuf::from("/dev/shm"), false, "rprivate");
        upsert_mount(
            self.spec.mounts_mut().get_or_insert_with(Vec::new),
            mount,
        );
        self
    }

    /// Sets the cgroup path for this spec.
    pub fn with_cgroups_path(mut self, path: PathBuf) -> Self {
        if let Some(linux) = self.spec.linux_mut() {
            let _ = linux.set_cgroups_path(Some(path));
        }
        self
    }

    /// Sets the rootfs path and read-only flag for this spec.
    pub fn with_rootfs(mut self, path: PathBuf, readonly: bool) -> Self {
        let root = RootBuilder::default()
            .path(path)
            .readonly(readonly)
            .build()
            .expect("oci root");
        let _ = self.spec.set_root(Some(root));
        self
    }

    /// Finalizes and returns the built OCI runtime [`Spec`].
    pub fn build(self) -> Result<Spec, OciSpecError> {
        Ok(self.spec)
    }

    /// Translates CRI [`ContainerConfig`] and optional OCI [`ImageConfiguration`]
    /// into a workload container OCI runtime [`Spec`].
    pub fn build_container_spec(
        container_config: &ContainerConfig,
        image_config: Option<&ImageConfiguration>,
        options: &ContainerSpecOptions,
    ) -> Result<Spec, RuntimeServiceError> {
        let img_cfg = image_config.and_then(|ic| ic.config().as_ref());
        let linux_cfg = container_config.linux.as_ref();
        let sec_ctx = linux_cfg.and_then(|l| l.security_context.as_ref());
        let resources_cfg = linux_cfg.and_then(|l| l.resources.as_ref());

        let privileged = sec_ctx.is_some_and(|s| s.privileged);
        let readonly_rootfs = sec_ctx.is_some_and(|s| s.readonly_rootfs);
        let no_new_privileges = sec_ctx.is_some_and(|s| s.no_new_privs);

        let args = resolve_command_and_args(
            &container_config.command,
            &container_config.args,
            img_cfg.and_then(|c| c.entrypoint().as_deref()),
            img_cfg.and_then(|c| c.cmd().as_deref()),
        )?;

        let env = merge_environment(
            img_cfg.and_then(|c| c.env().as_deref()),
            &container_config.envs,
            container_config.tty,
        );

        let cwd = resolve_working_dir(
            &container_config.working_dir,
            img_cfg.and_then(|c| c.working_dir().as_deref()),
        );

        let user = resolve_user(
            sec_ctx,
            img_cfg.and_then(|c| c.user().as_deref()),
            &options.rootfs_path,
        )?;

        let capabilities = resolve_capabilities(sec_ctx, privileged)?;

        let (devices, device_cgroups) =
            translate_devices(&container_config.devices)?;

        let (resources, oom_score_adj) = match resources_cfg {
            Some(res) => {
                translate_linux_resources(res, privileged, device_cgroups)?
            }
            None => {
                let mut dev_rules = if privileged {
                    vec![allow_all_device_cgroup()]
                } else {
                    vec![deny_all_device_cgroup()]
                };
                if !privileged {
                    dev_rules.extend(device_cgroups);
                }
                (
                    LinuxResourcesBuilder::default()
                        .devices(dev_rules)
                        .build()?,
                    None,
                )
            }
        };

        let mut mounts = default_base_mounts(privileged);
        if let Some(ref shm_path) = options.shm_path {
            upsert_mount(
                &mut mounts,
                bind_mount(
                    shm_path.clone(),
                    PathBuf::from("/dev/shm"),
                    false,
                    "rprivate",
                ),
            );
        }
        if let Some(ref resolv_path) = options.resolv_conf_path {
            upsert_mount(
                &mut mounts,
                bind_mount(
                    resolv_path.clone(),
                    PathBuf::from("/etc/resolv.conf"),
                    readonly_rootfs,
                    "rprivate",
                ),
            );
        }
        if let Some(ref hosts_path) = options.hosts_path {
            upsert_mount(
                &mut mounts,
                bind_mount(
                    hosts_path.clone(),
                    PathBuf::from("/etc/hosts"),
                    readonly_rootfs,
                    "rprivate",
                ),
            );
        }
        for cri_mount in &container_config.mounts {
            let oci_mount = translate_mount(cri_mount)?;
            upsert_mount(&mut mounts, oci_mount);
        }

        let namespaces = resolve_container_namespaces(
            sec_ctx.and_then(|s| s.namespace_options.as_ref()),
            &options.pod_namespaces,
        );

        let masked_paths = if privileged {
            Vec::new()
        } else if let Some(sec) = sec_ctx
            && !sec.masked_paths.is_empty()
        {
            sec.masked_paths.clone()
        } else {
            default_masked_paths()
        };

        let readonly_paths = if privileged {
            Vec::new()
        } else if let Some(sec) = sec_ctx
            && !sec.readonly_paths.is_empty()
        {
            sec.readonly_paths.clone()
        } else {
            default_readonly_paths()
        };

        let mut process_builder = ProcessBuilder::default()
            .terminal(container_config.tty)
            .user(user)
            .args(args)
            .env(env)
            .cwd(cwd)
            .capabilities(capabilities)
            .rlimits(vec![
                PosixRlimitBuilder::default()
                    .typ(PosixRlimitType::RlimitNofile)
                    .hard(1024u32)
                    .soft(1024u32)
                    .build()?,
            ])
            .no_new_privileges(no_new_privileges);

        if let Some(oom) = oom_score_adj {
            process_builder = process_builder.oom_score_adj(oom);
        }

        if let Some(selinux) = sec_ctx.and_then(|s| s.selinux_options.as_ref())
            && (!selinux.user.is_empty()
                || !selinux.role.is_empty()
                || !selinux.r#type.is_empty()
                || !selinux.level.is_empty())
        {
            let label = format!(
                "{}:{}:{}:{}",
                selinux.user, selinux.role, selinux.r#type, selinux.level
            );
            process_builder = process_builder.selinux_label(label);
        }

        let mut linux_builder = LinuxBuilder::default()
            .resources(resources)
            .namespaces(namespaces)
            .masked_paths(masked_paths)
            .readonly_paths(readonly_paths);

        if !devices.is_empty() {
            linux_builder = linux_builder.devices(devices);
        }

        if let Some(ref cgroups_path) = options.cgroups_path {
            linux_builder = linux_builder.cgroups_path(cgroups_path.clone());
        }

        let mut annotations = container_config.annotations.clone();
        if let Some(ref meta) = container_config.metadata {
            let _ = annotations
                .entry("io.kubernetes.cri.container-name".to_string())
                .or_insert_with(|| meta.name.clone());
        }
        let _ = annotations
            .entry("io.kubernetes.cri.container-type".to_string())
            .or_insert_with(|| "container".to_string());

        let root = RootBuilder::default()
            .path(options.rootfs_path.clone())
            .readonly(readonly_rootfs)
            .build()?;

        let mut spec_builder = SpecBuilder::default()
            .version(OCI_SPEC_VERSION)
            .root(root)
            .mounts(mounts)
            .process(process_builder.build()?)
            .annotations(annotations)
            .linux(linux_builder.build()?);

        if let Some(ref hostname) = options.hostname
            && !hostname.is_empty()
        {
            spec_builder = spec_builder.hostname(hostname.clone());
        }

        Ok(spec_builder.build()?)
    }
}

/// Renders a Linux `/etc/resolv.conf` file body from a CRI [`DnsConfig`].
pub fn render_resolv_conf(dns: &DnsConfig) -> String {
    let mut out = String::new();
    for server in &dns.servers {
        if !server.is_empty() {
            out.push_str("nameserver ");
            out.push_str(server);
            out.push('\n');
        }
    }
    if !dns.searches.is_empty() {
        out.push_str("search ");
        out.push_str(&dns.searches.join(" "));
        out.push('\n');
    }
    if !dns.options.is_empty() {
        out.push_str("options ");
        out.push_str(&dns.options.join(" "));
        out.push('\n');
    }
    out
}

/// Converts cgroup v1 `cpu.shares` (`[2, 262144]`, default `1024`) into cgroup
/// v2 `cpu.weight` (`[1, 10000]`, default `100`) using the runc / libcgroups
/// quadratic fit.
pub fn convert_cpu_shares_to_cgroup_v2_weight(shares: u64) -> u64 {
    if shares == 0 {
        return 0;
    }
    const MIN_SHARES: u64 = 2;
    const MAX_SHARES: u64 = 262_144;

    if shares <= MIN_SHARES {
        return 1;
    }
    if shares >= MAX_SHARES {
        return MAX_CPU_WEIGHT;
    }

    let log_shares = (shares as f64).log2();
    let exponent =
        (log_shares * log_shares + 125.0 * log_shares) / 612.0 - 7.0 / 34.0;
    let weight = 10f64.powf(exponent).ceil() as u64;
    weight.clamp(1, MAX_CPU_WEIGHT)
}

fn default_masked_paths() -> Vec<String> {
    DEFAULT_MASKED_PATHS.iter().map(|s| (*s).to_string()).collect()
}

fn default_readonly_paths() -> Vec<String> {
    DEFAULT_READONLY_PATHS.iter().map(|s| (*s).to_string()).collect()
}

fn default_base_mounts(privileged: bool) -> Vec<Mount> {
    let sys_access = if privileged { "rw" } else { "ro" };
    vec![
        MountBuilder::default()
            .destination("/proc")
            .typ("proc")
            .source("proc")
            .build()
            .expect("default oci: mount /proc"),
        MountBuilder::default()
            .destination("/dev")
            .typ("tmpfs")
            .source("tmpfs")
            .options(vec![
                "nosuid".to_string(),
                "strictatime".to_string(),
                "mode=755".to_string(),
                "size=65536k".to_string(),
            ])
            .build()
            .expect("default oci: mount /dev"),
        MountBuilder::default()
            .destination("/dev/pts")
            .typ("devpts")
            .source("devpts")
            .options(vec![
                "nosuid".to_string(),
                "noexec".to_string(),
                "newinstance".to_string(),
                "ptmxmode=0666".to_string(),
                "mode=0620".to_string(),
                "gid=5".to_string(),
            ])
            .build()
            .expect("default oci: mount /dev/pts"),
        MountBuilder::default()
            .destination("/dev/shm")
            .typ("tmpfs")
            .source("shm")
            .options(vec![
                "nosuid".to_string(),
                "noexec".to_string(),
                "nodev".to_string(),
                "mode=1777".to_string(),
                "size=65536k".to_string(),
            ])
            .build()
            .expect("default oci: mount /dev/shm"),
        MountBuilder::default()
            .destination("/dev/mqueue")
            .typ("mqueue")
            .source("mqueue")
            .options(vec![
                "nosuid".to_string(),
                "noexec".to_string(),
                "nodev".to_string(),
            ])
            .build()
            .expect("default oci: mount /dev/mqueue"),
        MountBuilder::default()
            .destination("/sys")
            .typ("sysfs")
            .source("sysfs")
            .options(vec![
                "nosuid".to_string(),
                "noexec".to_string(),
                "nodev".to_string(),
                sys_access.to_string(),
            ])
            .build()
            .expect("default oci: mount /sys"),
        MountBuilder::default()
            .destination("/sys/fs/cgroup")
            .typ("cgroup")
            .source("cgroup")
            .options(vec![
                "nosuid".to_string(),
                "noexec".to_string(),
                "nodev".to_string(),
                "relatime".to_string(),
                sys_access.to_string(),
            ])
            .build()
            .expect("default oci: mount /sys/fs/cgroup"),
    ]
}

fn make_sysfs_mounts_rw(mounts: &mut [Mount]) {
    for mount in mounts {
        let dest = mount.destination().to_string_lossy();
        if (dest == "/sys" || dest == "/sys/fs/cgroup")
            && let Some(opts) = mount.options_mut()
        {
            opts.retain(|o| o != "ro");
            if !opts.iter().any(|o| o == "rw") {
                opts.push("rw".to_string());
            }
        }
    }
}

fn bind_mount(
    source: PathBuf,
    destination: PathBuf,
    readonly: bool,
    propagation: &str,
) -> Mount {
    MountBuilder::default()
        .destination(destination)
        .typ("bind")
        .source(source)
        .options(vec![
            "rbind".to_string(),
            if readonly { "ro" } else { "rw" }.to_string(),
            propagation.to_string(),
        ])
        .build()
        .expect("oci bind mount")
}

fn upsert_mount(mounts: &mut Vec<Mount>, mount: Mount) {
    if let Some(existing) =
        mounts.iter_mut().find(|m| m.destination() == mount.destination())
    {
        *existing = mount;
    } else {
        mounts.push(mount);
    }
}

fn translate_mount(cri_mount: &CriMount) -> Result<Mount, RuntimeServiceError> {
    if cri_mount.host_path.is_empty() {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: "mount host_path must not be empty".to_string(),
        });
    }
    if cri_mount.container_path.is_empty() {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: "mount container_path must not be empty".to_string(),
        });
    }

    let propagation = match MountPropagation::try_from(cri_mount.propagation)
        .map_err(|_| RuntimeServiceError::InvalidConfig {
            reason: format!(
                "unsupported mount propagation value {}",
                cri_mount.propagation
            ),
        })? {
        MountPropagation::PropagationPrivate => "rprivate",
        MountPropagation::PropagationHostToContainer => "rslave",
        MountPropagation::PropagationBidirectional => "rshared",
    };

    Ok(bind_mount(
        PathBuf::from(&cri_mount.host_path),
        PathBuf::from(&cri_mount.container_path),
        cri_mount.readonly,
        propagation,
    ))
}

fn resolve_command_and_args(
    cri_command: &[String],
    cri_args: &[String],
    image_entrypoint: Option<&[String]>,
    image_cmd: Option<&[String]>,
) -> Result<Vec<String>, RuntimeServiceError> {
    let mut resolved = Vec::new();

    if !cri_command.is_empty() {
        resolved.extend(cri_command.iter().cloned());
        resolved.extend(cri_args.iter().cloned());
    } else if !cri_args.is_empty() {
        if let Some(entrypoint) = image_entrypoint {
            resolved.extend(entrypoint.iter().cloned());
        }
        resolved.extend(cri_args.iter().cloned());
    } else {
        if let Some(entrypoint) = image_entrypoint {
            resolved.extend(entrypoint.iter().cloned());
        }
        if let Some(cmd) = image_cmd {
            resolved.extend(cmd.iter().cloned());
        }
    }

    if resolved.is_empty() {
        return Err(RuntimeServiceError::InvalidConfig {
            reason:
                "container command/args and image entrypoint/cmd are all empty"
                    .to_string(),
        });
    }

    Ok(resolved)
}

fn merge_environment(
    image_env: Option<&[String]>,
    cri_envs: &[proto::cri::KeyValue],
    tty: bool,
) -> Vec<String> {
    let mut entries: Vec<(String, String)> = Vec::new();

    if let Some(img_envs) = image_env {
        for raw in img_envs {
            let key = raw
                .split_once('=')
                .map_or(raw.as_str(), |(k, _)| k)
                .to_string();
            upsert_env(&mut entries, key, raw.clone());
        }
    }

    for kv in cri_envs {
        let value = String::from_utf8_lossy(&kv.value);
        let formatted = format!("{}={value}", kv.key);
        upsert_env(&mut entries, kv.key.clone(), formatted);
    }

    if !entries.iter().any(|(k, _)| k == "PATH") {
        entries.insert(0, ("PATH".to_string(), DEFAULT_PATH_ENV.to_string()));
    }

    if tty && !entries.iter().any(|(k, _)| k == "TERM") {
        entries.push(("TERM".to_string(), DEFAULT_TERM_ENV.to_string()));
    }

    entries.into_iter().map(|(_, entry)| entry).collect()
}

fn upsert_env(entries: &mut Vec<(String, String)>, key: String, entry: String) {
    if let Some(existing) = entries.iter_mut().find(|(k, _)| *k == key) {
        existing.1 = entry;
    } else {
        entries.push((key, entry));
    }
}

fn resolve_working_dir(
    cri_working_dir: &str,
    image_working_dir: Option<&str>,
) -> String {
    if !cri_working_dir.is_empty() {
        cri_working_dir.to_string()
    } else if let Some(wd) = image_working_dir
        && !wd.is_empty()
    {
        wd.to_string()
    } else {
        "/".to_string()
    }
}

fn resolve_user(
    sec_ctx: Option<&LinuxContainerSecurityContext>,
    image_user: Option<&str>,
    rootfs_path: &Path,
) -> Result<oci_spec::runtime::User, RuntimeServiceError> {
    let (mut uid, mut gid) = match image_user {
        Some(raw) if !raw.trim().is_empty() => {
            parse_image_user(raw.trim(), rootfs_path)
        }
        _ => (0u32, 0u32),
    };

    let mut additional_gids: Vec<u32> = Vec::new();

    if let Some(sec) = sec_ctx {
        if sec.run_as_user.is_some() && !sec.run_as_username.is_empty() {
            return Err(RuntimeServiceError::InvalidConfig {
                reason:
                    "run_as_user and run_as_username are mutually exclusive"
                        .to_string(),
            });
        }

        if sec.run_as_group.is_some()
            && sec.run_as_user.is_none()
            && sec.run_as_username.is_empty()
        {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: "run_as_group requires run_as_user or run_as_username"
                    .to_string(),
            });
        }

        if let Some(ref run_as_user) = sec.run_as_user {
            uid = parse_id_value("run_as_user", run_as_user.value)?;
            gid = lookup_passwd_uid_gid(rootfs_path, uid).unwrap_or(0);
        } else if !sec.run_as_username.is_empty() {
            let (resolved_uid, resolved_gid) =
                resolve_username_in_rootfs(&sec.run_as_username, rootfs_path)?;
            uid = resolved_uid;
            gid = resolved_gid;
        }

        if let Some(ref run_as_group) = sec.run_as_group {
            gid = parse_id_value("run_as_group", run_as_group.value)?;
        }

        for &group in &sec.supplemental_groups {
            let parsed = parse_id_value("supplemental_groups", group)?;
            if !additional_gids.contains(&parsed) {
                additional_gids.push(parsed);
            }
        }
    }

    let mut builder = UserBuilder::default().uid(uid).gid(gid);
    if !additional_gids.is_empty() {
        builder = builder.additional_gids(additional_gids);
    }

    Ok(builder.build()?)
}

fn parse_id_value(field: &str, value: i64) -> Result<u32, RuntimeServiceError> {
    u32::try_from(value).map_err(|_| RuntimeServiceError::InvalidConfig {
        reason: format!("{field} value {value} is out of valid u32 range"),
    })
}

fn parse_image_user(raw: &str, rootfs_path: &Path) -> (u32, u32) {
    let (user_part, group_part) = match raw.split_once(':') {
        Some((u, g)) => (u.trim(), Some(g.trim())),
        None => (raw.trim(), None),
    };

    let (uid, default_gid) = if let Ok(numeric_uid) = user_part.parse::<u32>() {
        (numeric_uid, 0u32)
    } else if let Ok((resolved_uid, resolved_gid)) =
        lookup_passwd_user(rootfs_path, user_part)
    {
        (resolved_uid, resolved_gid)
    } else {
        return (0, 0);
    };

    let gid = match group_part {
        Some(g) if !g.is_empty() => {
            if let Ok(numeric_gid) = g.parse::<u32>() {
                numeric_gid
            } else {
                lookup_group_gid(rootfs_path, g).unwrap_or(default_gid)
            }
        }
        _ => default_gid,
    };

    (uid, gid)
}

fn resolve_username_in_rootfs(
    raw: &str,
    rootfs_path: &Path,
) -> Result<(u32, u32), RuntimeServiceError> {
    let trimmed = raw.trim();
    if let Some((u, g)) = trimmed.split_once(':') {
        let (uid, fallback_gid) = if let Ok(num) = u.parse::<u32>() {
            (num, 0)
        } else {
            lookup_passwd_user(rootfs_path, u)?
        };
        let gid = if g.is_empty() {
            fallback_gid
        } else if let Ok(num) = g.parse::<u32>() {
            num
        } else {
            lookup_group_gid(rootfs_path, g).ok_or_else(|| {
                RuntimeServiceError::InvalidConfig {
                    reason: format!(
                        "group '{g}' not found in container /etc/group"
                    ),
                }
            })?
        };
        Ok((uid, gid))
    } else if let Ok(num) = trimmed.parse::<u32>() {
        Ok((num, 0))
    } else {
        lookup_passwd_user(rootfs_path, trimmed)
    }
}

fn read_rootfs_file_to_string(
    rootfs_path: &Path,
    rel_path: &str,
) -> std::io::Result<String> {
    let root = PathrsRoot::open(rootfs_path)
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let handle = root
        .resolve(rel_path)
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    let mut file = handle
        .reopen(OpenFlags::O_RDONLY | OpenFlags::O_NONBLOCK)
        .map_err(|err| std::io::Error::other(err.to_string()))?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("{rel_path} is not a regular file"),
        ));
    }
    let mut contents = String::new();
    let _ = file.read_to_string(&mut contents)?;
    Ok(contents)
}

fn lookup_passwd_user(
    rootfs_path: &Path,
    username: &str,
) -> Result<(u32, u32), RuntimeServiceError> {
    let contents = read_rootfs_file_to_string(rootfs_path, "etc/passwd")
        .map_err(|_| RuntimeServiceError::InvalidConfig {
            reason: format!(
                "unable to resolve user '{username}': /etc/passwd in {} not readable",
                rootfs_path.display()
            ),
        })?;

    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != username {
            continue;
        }
        let _password = fields.next();
        let uid = fields.next().and_then(|s| s.parse::<u32>().ok());
        let gid = fields.next().and_then(|s| s.parse::<u32>().ok());
        if let (Some(uid), Some(gid)) = (uid, gid) {
            return Ok((uid, gid));
        }
    }

    Err(RuntimeServiceError::InvalidConfig {
        reason: format!("user '{username}' not found in container /etc/passwd"),
    })
}

fn lookup_passwd_uid_gid(rootfs_path: &Path, target_uid: u32) -> Option<u32> {
    let contents =
        read_rootfs_file_to_string(rootfs_path, "etc/passwd").ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(_name) = fields.next() else {
            continue;
        };
        let Some(_password) = fields.next() else {
            continue;
        };
        let Some(uid) = fields.next().and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        if uid == target_uid {
            return fields.next().and_then(|s| s.parse::<u32>().ok());
        }
    }
    None
}

fn lookup_group_gid(rootfs_path: &Path, group_name: &str) -> Option<u32> {
    let contents = read_rootfs_file_to_string(rootfs_path, "etc/group").ok()?;
    for line in contents.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next() else {
            continue;
        };
        if name != group_name {
            continue;
        }
        let Some(_password) = fields.next() else {
            continue;
        };
        if let Some(gid) = fields.next().and_then(|s| s.parse::<u32>().ok()) {
            return Some(gid);
        }
    }
    None
}

enum ParsedCapability {
    All,
    Single(Capability),
}

fn parse_capability(
    raw: &str,
) -> Result<ParsedCapability, RuntimeServiceError> {
    let upper = raw.trim().to_ascii_uppercase();
    let mut clean = upper.as_str();
    while let Some(stripped) = clean.strip_prefix("CAP_") {
        clean = stripped;
    }

    if clean == "ALL" {
        return Ok(ParsedCapability::All);
    }

    clean.parse::<Capability>().map(ParsedCapability::Single).map_err(|_| {
        RuntimeServiceError::InvalidConfig {
            reason: format!("unknown Linux capability '{raw}'"),
        }
    })
}

fn all_capabilities_set() -> HashSet<Capability> {
    ALL_CAPABILITIES.iter().copied().collect()
}

fn default_container_capabilities_set() -> HashSet<Capability> {
    DEFAULT_CONTAINER_CAPABILITIES.iter().copied().collect()
}

fn resolve_capabilities(
    sec_ctx: Option<&LinuxContainerSecurityContext>,
    privileged: bool,
) -> Result<LinuxCapabilities, RuntimeServiceError> {
    if privileged {
        let all = all_capabilities_set();
        return Ok(LinuxCapabilitiesBuilder::default()
            .bounding(all.clone())
            .effective(all.clone())
            .inheritable(all.clone())
            .permitted(all.clone())
            .ambient(all)
            .build()?);
    }

    let defaults = default_container_capabilities_set();
    let mut bounding = defaults.clone();
    let mut effective = defaults.clone();
    let mut permitted = defaults;
    let mut inheritable: HashSet<Capability> = HashSet::new();
    let mut ambient: HashSet<Capability> = HashSet::new();

    if let Some(caps) = sec_ctx.and_then(|s| s.capabilities.as_ref()) {
        let mut drop_all = false;
        let mut specific_drops = Vec::new();
        for raw in &caps.drop_capabilities {
            match parse_capability(raw)? {
                ParsedCapability::All => drop_all = true,
                ParsedCapability::Single(cap) => specific_drops.push(cap),
            }
        }

        let mut add_all = false;
        let mut specific_adds = Vec::new();
        for raw in &caps.add_capabilities {
            match parse_capability(raw)? {
                ParsedCapability::All => add_all = true,
                ParsedCapability::Single(cap) => specific_adds.push(cap),
            }
        }

        let mut add_ambient_all = false;
        let mut specific_ambient_adds = Vec::new();
        for raw in &caps.add_ambient_capabilities {
            match parse_capability(raw)? {
                ParsedCapability::All => add_ambient_all = true,
                ParsedCapability::Single(cap) => {
                    specific_ambient_adds.push(cap);
                }
            }
        }

        // Step 1: drop ALL.
        if drop_all {
            bounding.clear();
            effective.clear();
            permitted.clear();
            inheritable.clear();
            ambient.clear();
        }

        // Step 2: add ALL and add_ambient ALL.
        if add_all {
            for &cap in ALL_CAPABILITIES {
                let _ = bounding.insert(cap);
                let _ = effective.insert(cap);
                let _ = permitted.insert(cap);
                let _ = inheritable.insert(cap);
            }
        }
        if add_ambient_all {
            for &cap in ALL_CAPABILITIES {
                let _ = bounding.insert(cap);
                let _ = effective.insert(cap);
                let _ = permitted.insert(cap);
                let _ = inheritable.insert(cap);
                let _ = ambient.insert(cap);
            }
        }

        // Step 3: specific drop_capabilities.
        for cap in specific_drops {
            let _ = bounding.remove(&cap);
            let _ = effective.remove(&cap);
            let _ = permitted.remove(&cap);
            let _ = inheritable.remove(&cap);
            let _ = ambient.remove(&cap);
        }

        // Step 4: specific add_capabilities and add_ambient_capabilities.
        for cap in specific_adds {
            let _ = bounding.insert(cap);
            let _ = effective.insert(cap);
            let _ = permitted.insert(cap);
            let _ = inheritable.insert(cap);
        }
        for cap in specific_ambient_adds {
            let _ = bounding.insert(cap);
            let _ = effective.insert(cap);
            let _ = permitted.insert(cap);
            let _ = inheritable.insert(cap);
            let _ = ambient.insert(cap);
        }
    }

    Ok(LinuxCapabilitiesBuilder::default()
        .bounding(bounding)
        .effective(effective)
        .inheritable(inheritable)
        .permitted(permitted)
        .ambient(ambient)
        .build()?)
}

fn translate_devices(
    cri_devices: &[CriDevice],
) -> Result<(Vec<LinuxDevice>, Vec<LinuxDeviceCgroup>), RuntimeServiceError> {
    let mut linux_devices = Vec::with_capacity(cri_devices.len());
    let mut device_cgroups = Vec::with_capacity(cri_devices.len());

    for dev in cri_devices {
        if dev.host_path.is_empty() {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: "device host_path must not be empty".to_string(),
            });
        }

        let container_path = if dev.container_path.is_empty() {
            dev.host_path.as_str()
        } else {
            dev.container_path.as_str()
        };

        let access = if dev.permissions.is_empty() {
            "rwm"
        } else {
            dev.permissions.as_str()
        };
        if !access.chars().all(|c| matches!(c, 'r' | 'w' | 'm')) {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: format!(
                    "invalid device permissions '{}' for '{}'",
                    access, dev.host_path
                ),
            });
        }

        let metadata = fs::metadata(&dev.host_path).map_err(|err| {
            RuntimeServiceError::InvalidConfig {
                reason: format!(
                    "failed to stat host device '{}': {err}",
                    dev.host_path
                ),
            }
        })?;
        let file_type = metadata.file_type();
        let dev_type = if file_type.is_char_device() {
            LinuxDeviceType::C
        } else if file_type.is_block_device() {
            LinuxDeviceType::B
        } else if file_type.is_fifo() {
            LinuxDeviceType::P
        } else {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: format!(
                    "host path '{}' is not a character, block, or FIFO device",
                    dev.host_path
                ),
            });
        };

        let rdev = metadata.rdev();
        let major = linux_dev_major(rdev);
        let minor = linux_dev_minor(rdev);

        let linux_dev = LinuxDeviceBuilder::default()
            .path(PathBuf::from(container_path))
            .typ(dev_type)
            .major(major)
            .minor(minor)
            .file_mode(metadata.mode() & 0o7777)
            .uid(metadata.uid())
            .gid(metadata.gid())
            .build()?;

        let cgroup_rule = LinuxDeviceCgroupBuilder::default()
            .allow(true)
            .typ(dev_type)
            .major(major)
            .minor(minor)
            .access(access.to_string())
            .build()?;

        linux_devices.push(linux_dev);
        device_cgroups.push(cgroup_rule);
    }

    Ok((linux_devices, device_cgroups))
}

fn linux_dev_major(dev: u64) -> i64 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & 0xffff_f000)) as i64
}

fn linux_dev_minor(dev: u64) -> i64 {
    ((dev & 0xff) | ((dev >> 12) & 0xffff_ff00)) as i64
}

fn deny_all_device_cgroup() -> LinuxDeviceCgroup {
    LinuxDeviceCgroupBuilder::default()
        .allow(false)
        .access("rwm".to_string())
        .build()
        .expect("default deny-all device cgroup")
}

fn allow_all_device_cgroup() -> LinuxDeviceCgroup {
    LinuxDeviceCgroupBuilder::default()
        .allow(true)
        .typ(LinuxDeviceType::A)
        .access("rwm".to_string())
        .build()
        .expect("allow-all device cgroup")
}

/// Translates CRI [`LinuxContainerResources`] into OCI [`LinuxResources`] and
/// optional `oom_score_adj` for live cgroup v2 resource updates.
pub(crate) fn translate_resources_for_update(
    res: &LinuxContainerResources,
) -> Result<(LinuxResources, Option<i32>), RuntimeServiceError> {
    let (mut resources, oom_score_adj) =
        translate_linux_resources(res, false, Vec::new())?;
    // Do not overwrite device rules during a resource-only update.
    let _ = resources.set_devices(None);
    Ok((resources, oom_score_adj))
}

fn translate_linux_resources(
    res: &LinuxContainerResources,
    privileged: bool,
    device_cgroups: Vec<LinuxDeviceCgroup>,
) -> Result<(LinuxResources, Option<i32>), RuntimeServiceError> {
    let mut resources_builder = LinuxResourcesBuilder::default();

    let mut devices = if privileged {
        vec![allow_all_device_cgroup()]
    } else {
        vec![deny_all_device_cgroup()]
    };
    if !privileged {
        devices.extend(device_cgroups);
    }
    resources_builder = resources_builder.devices(devices);

    let mut has_cpu = false;
    let mut cpu_builder = LinuxCpuBuilder::default();

    if res.cpu_period < 0 {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: format!("cpu_period must be >= 0, got {}", res.cpu_period),
        });
    }
    if res.cpu_period > 0 {
        cpu_builder = cpu_builder.period(res.cpu_period as u64);
        has_cpu = true;
    }

    if res.cpu_quota != 0 {
        cpu_builder = cpu_builder.quota(res.cpu_quota);
        has_cpu = true;
    }

    if res.cpu_shares < 0 {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: format!("cpu_shares must be >= 0, got {}", res.cpu_shares),
        });
    }
    if res.cpu_shares > 0 {
        cpu_builder = cpu_builder.shares(res.cpu_shares as u64);
        has_cpu = true;
    }

    if !res.cpuset_cpus.is_empty() {
        cpu_builder = cpu_builder.cpus(res.cpuset_cpus.clone());
        has_cpu = true;
    }

    if !res.cpuset_mems.is_empty() {
        cpu_builder = cpu_builder.mems(res.cpuset_mems.clone());
        has_cpu = true;
    }

    if has_cpu {
        resources_builder = resources_builder.cpu(cpu_builder.build()?);
    }

    let mut has_memory = false;
    let mut mem_builder = LinuxMemoryBuilder::default();

    if res.memory_limit_in_bytes < 0 {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: format!(
                "memory_limit_in_bytes must be >= 0, got {}",
                res.memory_limit_in_bytes
            ),
        });
    }
    if res.memory_limit_in_bytes > 0 {
        mem_builder = mem_builder.limit(res.memory_limit_in_bytes);
        has_memory = true;
    }

    if res.memory_swap_limit_in_bytes < 0 {
        return Err(RuntimeServiceError::InvalidConfig {
            reason: format!(
                "memory_swap_limit_in_bytes must be >= 0, got {}",
                res.memory_swap_limit_in_bytes
            ),
        });
    }
    if res.memory_swap_limit_in_bytes > 0 {
        mem_builder = mem_builder.swap(res.memory_swap_limit_in_bytes);
        has_memory = true;
    }

    if has_memory {
        resources_builder = resources_builder.memory(mem_builder.build()?);
    }

    if !res.hugepage_limits.is_empty() {
        let mut limits = Vec::with_capacity(res.hugepage_limits.len());
        for hl in &res.hugepage_limits {
            if hl.page_size.is_empty() {
                return Err(RuntimeServiceError::InvalidConfig {
                    reason: "hugepage_limit page_size must not be empty"
                        .to_string(),
                });
            }
            let limit = i64::try_from(hl.limit).map_err(|_| {
                RuntimeServiceError::InvalidConfig {
                    reason: format!(
                        "hugepage_limit value {} exceeds i64::MAX",
                        hl.limit
                    ),
                }
            })?;
            limits.push(
                LinuxHugepageLimitBuilder::default()
                    .page_size(hl.page_size.clone())
                    .limit(limit)
                    .build()?,
            );
        }
        resources_builder = resources_builder.hugepage_limits(limits);
    }

    let mut unified: HashMap<String, String> = HashMap::new();
    if res.cpu_shares > 0 {
        let weight =
            convert_cpu_shares_to_cgroup_v2_weight(res.cpu_shares as u64);
        let _ = unified.insert("cpu.weight".to_string(), weight.to_string());
    }

    for (key, value) in &res.unified {
        if key.contains('/') || !key.contains('.') || key.starts_with('.') {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: format!(
                    "invalid cgroup v2 unified resource key '{key}': must be CONTROLLER.PARAMETER without '/'"
                ),
            });
        }
        let _ = unified.insert(key.clone(), value.clone());
    }

    if !unified.is_empty() {
        resources_builder = resources_builder.unified(unified);
    }

    let oom_score_adj = if res.oom_score_adj != 0 {
        if !(MIN_OOM_SCORE_ADJ..=MAX_OOM_SCORE_ADJ).contains(&res.oom_score_adj)
        {
            return Err(RuntimeServiceError::InvalidConfig {
                reason: format!(
                    "oom_score_adj {} out of valid range [{MIN_OOM_SCORE_ADJ}, {MAX_OOM_SCORE_ADJ}]",
                    res.oom_score_adj
                ),
            });
        }
        Some(res.oom_score_adj as i32)
    } else {
        None
    };

    Ok((resources_builder.build()?, oom_score_adj))
}

fn apply_sandbox_namespace_options(
    linux: &mut oci_spec::runtime::Linux,
    ns_opts: &NamespaceOption,
) {
    let namespaces = linux.namespaces_mut().get_or_insert_with(Vec::new);

    if NamespaceMode::try_from(ns_opts.network).ok()
        == Some(NamespaceMode::Node)
    {
        namespaces.retain(|ns| {
            ns.typ() != LinuxNamespaceType::Network
                && ns.typ() != LinuxNamespaceType::Uts
        });
    }

    if NamespaceMode::try_from(ns_opts.pid).ok() == Some(NamespaceMode::Node) {
        namespaces.retain(|ns| ns.typ() != LinuxNamespaceType::Pid);
    }

    if NamespaceMode::try_from(ns_opts.ipc).ok() == Some(NamespaceMode::Node) {
        namespaces.retain(|ns| ns.typ() != LinuxNamespaceType::Ipc);
    }

    if let Some(ref userns) = ns_opts.userns_options
        && NamespaceMode::try_from(userns.mode).ok() == Some(NamespaceMode::Pod)
    {
        if !namespaces.iter().any(|ns| ns.typ() == LinuxNamespaceType::User) {
            namespaces.push(
                LinuxNamespaceBuilder::default()
                    .typ(LinuxNamespaceType::User)
                    .build()
                    .expect("user namespace"),
            );
        }
        if !userns.uids.is_empty() {
            let mappings = userns
                .uids
                .iter()
                .map(|m| {
                    LinuxIdMappingBuilder::default()
                        .host_id(m.host_id)
                        .container_id(m.container_id)
                        .size(m.length)
                        .build()
                        .expect("uid mapping")
                })
                .collect();
            let _ = linux.set_uid_mappings(Some(mappings));
        }
        if !userns.gids.is_empty() {
            let mappings = userns
                .gids
                .iter()
                .map(|m| {
                    LinuxIdMappingBuilder::default()
                        .host_id(m.host_id)
                        .container_id(m.container_id)
                        .size(m.length)
                        .build()
                        .expect("gid mapping")
                })
                .collect();
            let _ = linux.set_gid_mappings(Some(mappings));
        }
    }
}

fn resolve_container_namespaces(
    ns_opts: Option<&NamespaceOption>,
    pod_namespaces: &[(LinuxNamespaceType, PathBuf)],
) -> Vec<LinuxNamespace> {
    let pod_ns_map: HashMap<LinuxNamespaceType, &PathBuf> =
        pod_namespaces.iter().map(|(typ, path)| (*typ, path)).collect();

    let net_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.network).ok())
        .unwrap_or(NamespaceMode::Pod);
    let ipc_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.ipc).ok())
        .unwrap_or(NamespaceMode::Pod);
    let pid_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.pid).ok())
        .unwrap_or(NamespaceMode::Pod);

    let mut namespaces = Vec::new();

    // Every workload container gets its own Mount namespace.
    namespaces.push(
        LinuxNamespaceBuilder::default()
            .typ(LinuxNamespaceType::Mount)
            .build()
            .expect("mount namespace"),
    );

    if net_mode != NamespaceMode::Node {
        namespaces.push(build_namespace(
            LinuxNamespaceType::Network,
            pod_ns_map.get(&LinuxNamespaceType::Network).copied(),
        ));
    }

    if ipc_mode != NamespaceMode::Node {
        namespaces.push(build_namespace(
            LinuxNamespaceType::Ipc,
            pod_ns_map.get(&LinuxNamespaceType::Ipc).copied(),
        ));
    }

    if let Some(&uts_path) = pod_ns_map.get(&LinuxNamespaceType::Uts) {
        namespaces
            .push(build_namespace(LinuxNamespaceType::Uts, Some(uts_path)));
    } else if net_mode != NamespaceMode::Node {
        namespaces.push(build_namespace(LinuxNamespaceType::Uts, None));
    }

    match pid_mode {
        NamespaceMode::Node => {}
        NamespaceMode::Container => {
            namespaces.push(build_namespace(LinuxNamespaceType::Pid, None));
        }
        NamespaceMode::Pod | NamespaceMode::Target => {
            namespaces.push(build_namespace(
                LinuxNamespaceType::Pid,
                pod_ns_map.get(&LinuxNamespaceType::Pid).copied(),
            ));
        }
    }

    // Preserve any extra pod namespaces (for example, User, Cgroup, Time).
    for (typ, path) in pod_namespaces {
        if !matches!(
            typ,
            LinuxNamespaceType::Mount
                | LinuxNamespaceType::Network
                | LinuxNamespaceType::Ipc
                | LinuxNamespaceType::Uts
                | LinuxNamespaceType::Pid
        ) {
            namespaces.push(build_namespace(*typ, Some(path)));
        }
    }

    namespaces
}

fn build_namespace(
    typ: LinuxNamespaceType,
    path: Option<&PathBuf>,
) -> LinuxNamespace {
    let mut builder = LinuxNamespaceBuilder::default().typ(typ);
    if let Some(p) = path {
        builder = builder.path(p.clone());
    }
    builder.build().expect("linux namespace")
}

#[cfg(test)]
mod tests {
    use super::*;
    use oci_spec::image::{ConfigBuilder, ImageConfigurationBuilder};
    use proto::cri::{
        Capability as CriCapability, ContainerMetadata, HugepageLimit,
        Int64Value, KeyValue, LinuxContainerConfig, LinuxPodSandboxConfig,
        LinuxSandboxSecurityContext, PodSandboxMetadata, SeLinuxOption,
    };
    use tempfile::TempDir;

    fn sample_image_config(
        entrypoint: Option<Vec<&str>>,
        cmd: Option<Vec<&str>>,
        env: Option<Vec<&str>>,
        working_dir: Option<&str>,
        user: Option<&str>,
    ) -> ImageConfiguration {
        let mut cfg = ConfigBuilder::default();
        if let Some(ep) = entrypoint {
            cfg = cfg.entrypoint(
                ep.into_iter().map(String::from).collect::<Vec<_>>(),
            );
        }
        if let Some(c) = cmd {
            cfg = cfg.cmd(c.into_iter().map(String::from).collect::<Vec<_>>());
        }
        if let Some(e) = env {
            cfg = cfg.env(e.into_iter().map(String::from).collect::<Vec<_>>());
        }
        if let Some(wd) = working_dir {
            cfg = cfg.working_dir(wd.to_string());
        }
        if let Some(u) = user {
            cfg = cfg.user(u.to_string());
        }
        ImageConfigurationBuilder::default()
            .config(cfg.build().expect("image config"))
            .build()
            .expect("image configuration")
    }

    fn base_options() -> ContainerSpecOptions {
        ContainerSpecOptions {
            rootfs_path: PathBuf::from("/var/run/aurae/cri/c1/rootfs"),
            cgroups_path: Some(PathBuf::from("pod-cell/c1")),
            pod_namespaces: vec![
                (LinuxNamespaceType::Network, PathBuf::from("/proc/42/ns/net")),
                (LinuxNamespaceType::Ipc, PathBuf::from("/proc/42/ns/ipc")),
                (LinuxNamespaceType::Uts, PathBuf::from("/proc/42/ns/uts")),
            ],
            resolv_conf_path: Some(PathBuf::from(
                "/var/run/aurae/p1/resolv.conf",
            )),
            hosts_path: Some(PathBuf::from("/var/run/aurae/p1/hosts")),
            shm_path: Some(PathBuf::from("/var/run/aurae/p1/shm")),
            hostname: Some("my-pod".to_string()),
        }
    }

    #[test]
    fn command_and_args_precedence_matrix() {
        let img = sample_image_config(
            Some(vec!["/bin/entry", "--base"]),
            Some(vec!["--default-arg"]),
            None,
            None,
            None,
        );
        let opts = base_options();

        // 1. CRI command + args empty -> image Entrypoint + image Cmd.
        let cfg1 = ContainerConfig::default();
        let spec1 =
            AuraeOCIBuilder::build_container_spec(&cfg1, Some(&img), &opts)
                .expect("case 1");
        assert_eq!(
            spec1
                .process()
                .as_ref()
                .expect("process")
                .args()
                .as_ref()
                .expect("args"),
            &vec!["/bin/entry", "--base", "--default-arg"]
        );

        // 2. CRI command empty, CRI args non-empty -> image Entrypoint + CRI args.
        let cfg2 = ContainerConfig {
            args: vec!["--override".into(), "42".into()],
            ..Default::default()
        };
        let spec2 =
            AuraeOCIBuilder::build_container_spec(&cfg2, Some(&img), &opts)
                .expect("case 2");
        assert_eq!(
            spec2
                .process()
                .as_ref()
                .expect("process")
                .args()
                .as_ref()
                .expect("args"),
            &vec!["/bin/entry", "--base", "--override", "42"]
        );

        // 3. CRI command non-empty, CRI args empty -> CRI command only (ignores image Entrypoint & Cmd).
        let cfg3 = ContainerConfig {
            command: vec!["/bin/custom".into()],
            ..Default::default()
        };
        let spec3 =
            AuraeOCIBuilder::build_container_spec(&cfg3, Some(&img), &opts)
                .expect("case 3");
        assert_eq!(
            spec3
                .process()
                .as_ref()
                .expect("process")
                .args()
                .as_ref()
                .expect("args"),
            &vec!["/bin/custom"]
        );

        // 4. CRI command non-empty + CRI args non-empty -> CRI command + CRI args.
        let cfg4 = ContainerConfig {
            command: vec!["/bin/sh".into()],
            args: vec!["-c".into(), "echo hi".into()],
            ..Default::default()
        };
        let spec4 =
            AuraeOCIBuilder::build_container_spec(&cfg4, Some(&img), &opts)
                .expect("case 4");
        assert_eq!(
            spec4
                .process()
                .as_ref()
                .expect("process")
                .args()
                .as_ref()
                .expect("args"),
            &vec!["/bin/sh", "-c", "echo hi"]
        );

        // 5. Image with Cmd only (no Entrypoint), CRI overrides args.
        let img_cmd_only = sample_image_config(
            None,
            Some(vec!["/bin/app", "run"]),
            None,
            None,
            None,
        );
        let spec5 = AuraeOCIBuilder::build_container_spec(
            &cfg2,
            Some(&img_cmd_only),
            &opts,
        )
        .expect("case 5");
        assert_eq!(
            spec5
                .process()
                .as_ref()
                .expect("process")
                .args()
                .as_ref()
                .expect("args"),
            &vec!["--override", "42"]
        );

        // 6. All empty -> InvalidConfig error.
        let empty_img = sample_image_config(None, None, None, None, None);
        let err = AuraeOCIBuilder::build_container_spec(
            &ContainerConfig::default(),
            Some(&empty_img),
            &opts,
        )
        .expect_err("must reject empty command");
        assert!(matches!(err, RuntimeServiceError::InvalidConfig { .. }));
    }

    #[test]
    fn env_merging_working_dir_and_user_resolution() {
        let dir = TempDir::new().expect("tempdir");
        let etc_dir = dir.path().join("etc");
        fs::create_dir_all(&etc_dir).expect("mkdir etc");
        fs::write(
            etc_dir.join("passwd"),
            "\n# comment line\nmalformed-line\nroot:x:0:0:root:/root:/bin/sh\napp:x:1001:1002:app:/app:/bin/sh\n",
        )
        .expect("write passwd");
        fs::write(
            etc_dir.join("group"),
            "\n# group comment\nmalformed\nappgrp:x:2002:\n",
        )
        .expect("write group");

        let img = sample_image_config(
            Some(vec!["/bin/app"]),
            None,
            Some(vec!["FOO=from_image", "BAR=keep", "PATH=/custom/bin"]),
            Some("/img/work"),
            Some("1000:2000"),
        );

        let mut opts = base_options();
        opts.rootfs_path = dir.path().to_path_buf();

        // Override FOO, add BAZ, keep BAR and custom PATH, fall back to image working_dir & numeric user.
        let cfg = ContainerConfig {
            envs: vec![
                KeyValue { key: "FOO".into(), value: "from_cri".into() },
                KeyValue { key: "BAZ".into(), value: "new".into() },
            ],
            tty: true,
            ..Default::default()
        };
        let spec =
            AuraeOCIBuilder::build_container_spec(&cfg, Some(&img), &opts)
                .expect("spec");
        let proc = spec.process().as_ref().expect("process");
        let env = proc.env().as_ref().expect("env");
        assert_eq!(
            env,
            &vec![
                "FOO=from_cri".to_string(),
                "BAR=keep".to_string(),
                "PATH=/custom/bin".to_string(),
                "BAZ=new".to_string(),
                "TERM=xterm".to_string(),
            ]
        );
        assert_eq!(proc.cwd(), &PathBuf::from("/img/work"));
        assert_eq!(proc.user().uid(), 1000);
        assert_eq!(proc.user().gid(), 2000);
        assert_eq!(proc.terminal(), Some(true));

        // Override working_dir + run_as_user / run_as_group / supplemental_groups.
        let cfg_override = ContainerConfig {
            working_dir: "/cri/work".into(),
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_user: Some(Int64Value { value: 500 }),
                    run_as_group: Some(Int64Value { value: 600 }),
                    supplemental_groups: vec![700, 800, 700],
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec2 = AuraeOCIBuilder::build_container_spec(
            &cfg_override,
            Some(&img),
            &opts,
        )
        .expect("spec2");
        let proc2 = spec2.process().as_ref().expect("process");
        assert_eq!(proc2.cwd(), &PathBuf::from("/cri/work"));
        assert_eq!(proc2.user().uid(), 500);
        assert_eq!(proc2.user().gid(), 600);
        assert_eq!(proc2.user().additional_gids(), &Some(vec![700, 800]));

        // Resolve run_as_username via container /etc/passwd.
        let cfg_username = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_username: "app".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec3 = AuraeOCIBuilder::build_container_spec(
            &cfg_username,
            Some(&img),
            &opts,
        )
        .expect("spec3");
        let proc3 = spec3.process().as_ref().expect("process");
        assert_eq!(proc3.user().uid(), 1001);
        assert_eq!(proc3.user().gid(), 1002);

        // Override run_as_user without run_as_group resolves primary GID from
        // /etc/passwd (or 0) instead of inheriting the image user's GID.
        let cfg_uid_only = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_user: Some(Int64Value { value: 1001 }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_uid_only = AuraeOCIBuilder::build_container_spec(
            &cfg_uid_only,
            Some(&img),
            &opts,
        )
        .expect("uid only spec");
        assert_eq!(
            spec_uid_only.process().as_ref().expect("proc").user().uid(),
            1001
        );
        assert_eq!(
            spec_uid_only.process().as_ref().expect("proc").user().gid(),
            1002
        );

        // Resolve run_as_username with named group via container /etc/group
        // containing leading blank/comment/malformed lines.
        let cfg_user_group = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_username: "app:appgrp".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_ug = AuraeOCIBuilder::build_container_spec(
            &cfg_user_group,
            Some(&img),
            &opts,
        )
        .expect("user:group spec");
        assert_eq!(
            spec_ug.process().as_ref().expect("proc").user().uid(),
            1001
        );
        assert_eq!(
            spec_ug.process().as_ref().expect("proc").user().gid(),
            2002
        );

        // run_as_group without run_as_user or run_as_username must fail.
        let cfg_bad_group = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_group: Some(Int64Value { value: 600 }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            AuraeOCIBuilder::build_container_spec(
                &cfg_bad_group,
                Some(&img),
                &opts,
            )
            .is_err()
        );
    }

    #[test]
    fn capabilities_drop_all_add_ambient_and_privileged() {
        let img =
            sample_image_config(Some(vec!["/bin/sh"]), None, None, None, None);
        let opts = base_options();

        // Drop ALL, add NET_BIND_SERVICE, add ambient CAP_NET_RAW.
        let cfg = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    capabilities: Some(CriCapability {
                        drop_capabilities: vec!["ALL".into()],
                        add_capabilities: vec!["NET_BIND_SERVICE".into()],
                        add_ambient_capabilities: vec!["CAP_NET_RAW".into()],
                    }),
                    no_new_privs: true,
                    readonly_rootfs: true,
                    masked_paths: vec!["/proc/kcore".into()],
                    readonly_paths: vec!["/proc/sys".into()],
                    selinux_options: Some(SeLinuxOption {
                        user: "system_u".into(),
                        role: "system_r".into(),
                        r#type: "container_t".into(),
                        level: "s0:c1,c2".into(),
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let spec =
            AuraeOCIBuilder::build_container_spec(&cfg, Some(&img), &opts)
                .expect("caps spec");
        let proc = spec.process().as_ref().expect("process");
        let caps = proc.capabilities().as_ref().expect("caps");
        let expected_four =
            HashSet::from([Capability::NetBindService, Capability::NetRaw]);
        assert_eq!(caps.bounding().as_ref(), Some(&expected_four));
        assert_eq!(caps.effective().as_ref(), Some(&expected_four));
        assert_eq!(caps.permitted().as_ref(), Some(&expected_four));
        assert_eq!(caps.inheritable().as_ref(), Some(&expected_four));
        assert_eq!(
            caps.ambient().as_ref(),
            Some(&HashSet::from([Capability::NetRaw]))
        );
        assert_eq!(proc.no_new_privileges(), Some(true));
        assert_eq!(
            proc.selinux_label().as_deref(),
            Some("system_u:system_r:container_t:s0:c1,c2")
        );
        assert_eq!(spec.root().as_ref().expect("root").readonly(), Some(true));
        let linux = spec.linux().as_ref().expect("linux");
        assert_eq!(
            linux.masked_paths().as_ref(),
            Some(&vec!["/proc/kcore".to_string()])
        );
        assert_eq!(
            linux.readonly_paths().as_ref(),
            Some(&vec!["/proc/sys".to_string()])
        );

        // Add ALL then drop SYS_ADMIN.
        let cfg_all_minus = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    capabilities: Some(CriCapability {
                        add_capabilities: vec!["ALL".into()],
                        drop_capabilities: vec!["CAP_SYS_ADMIN".into()],
                        add_ambient_capabilities: vec![],
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_all_minus = AuraeOCIBuilder::build_container_spec(
            &cfg_all_minus,
            Some(&img),
            &opts,
        )
        .expect("all minus spec");
        let bounding = spec_all_minus
            .process()
            .as_ref()
            .expect("process")
            .capabilities()
            .as_ref()
            .expect("caps")
            .bounding()
            .as_ref()
            .expect("bounding");
        assert_eq!(bounding.len(), ALL_CAPABILITIES.len() - 1);
        assert!(!bounding.contains(&Capability::SysAdmin));

        // Privileged mode grants all caps across all 5 sets, clears masked/ro paths, rw /sys, allow-all devices.
        let cfg_priv = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    privileged: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_priv =
            AuraeOCIBuilder::build_container_spec(&cfg_priv, Some(&img), &opts)
                .expect("privileged spec");
        let priv_caps = spec_priv
            .process()
            .as_ref()
            .expect("process")
            .capabilities()
            .as_ref()
            .expect("caps");
        assert_eq!(
            priv_caps.ambient().as_ref().expect("ambient").len(),
            ALL_CAPABILITIES.len()
        );
        let priv_linux = spec_priv.linux().as_ref().expect("linux");
        assert!(priv_linux.masked_paths().as_ref().expect("masked").is_empty());
        assert!(
            priv_linux.readonly_paths().as_ref().expect("readonly").is_empty()
        );
        let sys_mount = spec_priv
            .mounts()
            .as_ref()
            .expect("mounts")
            .iter()
            .find(|m| m.destination() == Path::new("/sys"))
            .expect("/sys mount");
        assert!(
            sys_mount
                .options()
                .as_ref()
                .expect("opts")
                .contains(&"rw".to_string())
        );
        let dev_rules = priv_linux
            .resources()
            .as_ref()
            .expect("resources")
            .devices()
            .as_ref()
            .expect("devices");
        assert_eq!(dev_rules.len(), 1);
        assert!(dev_rules[0].allow());

        // Specific drop + specific add of the same capability keeps the added capability.
        let cfg_drop_then_add_same = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    capabilities: Some(CriCapability {
                        drop_capabilities: vec!["NET_RAW".into()],
                        add_capabilities: vec!["NET_RAW".into()],
                        add_ambient_capabilities: vec![],
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_same = AuraeOCIBuilder::build_container_spec(
            &cfg_drop_then_add_same,
            Some(&img),
            &opts,
        )
        .expect("drop then add same cap spec");
        let same_caps = spec_same
            .process()
            .as_ref()
            .expect("process")
            .capabilities()
            .as_ref()
            .expect("caps");
        assert!(
            same_caps
                .bounding()
                .as_ref()
                .expect("bounding")
                .contains(&Capability::NetRaw)
        );
        assert!(
            same_caps
                .effective()
                .as_ref()
                .expect("effective")
                .contains(&Capability::NetRaw)
        );
        assert!(
            same_caps
                .permitted()
                .as_ref()
                .expect("permitted")
                .contains(&Capability::NetRaw)
        );
        assert!(
            same_caps
                .inheritable()
                .as_ref()
                .expect("inheritable")
                .contains(&Capability::NetRaw)
        );

        // Unknown capability name must return InvalidConfig.
        let cfg_unknown_cap = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    capabilities: Some(CriCapability {
                        add_capabilities: vec!["CAP_DOES_NOT_EXIST".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            AuraeOCIBuilder::build_container_spec(
                &cfg_unknown_cap,
                Some(&img),
                &opts,
            ),
            Err(RuntimeServiceError::InvalidConfig { .. })
        ));
    }

    #[test]
    fn cgroup_v2_resources_and_unified_mapping() {
        assert_eq!(convert_cpu_shares_to_cgroup_v2_weight(2), 1);
        assert_eq!(convert_cpu_shares_to_cgroup_v2_weight(1024), 100);
        assert_eq!(convert_cpu_shares_to_cgroup_v2_weight(262_144), 10_000);

        let img =
            sample_image_config(Some(vec!["/bin/sh"]), None, None, None, None);
        let opts = base_options();

        let mut unified_in = HashMap::new();
        let _ = unified_in.insert("memory.min".into(), "134217728".into());
        let _ = unified_in.insert("memory.high".into(), "268435456".into());

        let cfg = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                resources: Some(LinuxContainerResources {
                    cpu_period: 100_000,
                    cpu_quota: 50_000,
                    cpu_shares: 1024,
                    memory_limit_in_bytes: 536_870_912,
                    memory_swap_limit_in_bytes: 1_073_741_824,
                    oom_score_adj: -500,
                    cpuset_cpus: "0-1".into(),
                    cpuset_mems: "0".into(),
                    hugepage_limits: vec![HugepageLimit {
                        page_size: "2MB".into(),
                        limit: 67_108_864,
                    }],
                    unified: unified_in,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let spec =
            AuraeOCIBuilder::build_container_spec(&cfg, Some(&img), &opts)
                .expect("resource spec");
        let proc = spec.process().as_ref().expect("process");
        assert_eq!(proc.oom_score_adj(), Some(-500));

        let res = spec
            .linux()
            .as_ref()
            .expect("linux")
            .resources()
            .as_ref()
            .expect("resources");
        let cpu = res.cpu().as_ref().expect("cpu");
        assert_eq!(cpu.period(), Some(100_000));
        assert_eq!(cpu.quota(), Some(50_000));
        assert_eq!(cpu.shares(), Some(1024));
        assert_eq!(cpu.cpus().as_deref(), Some("0-1"));
        assert_eq!(cpu.mems().as_deref(), Some("0"));

        let mem = res.memory().as_ref().expect("memory");
        assert_eq!(mem.limit(), Some(536_870_912));
        assert_eq!(mem.swap(), Some(1_073_741_824));

        let hugepages = res.hugepage_limits().as_ref().expect("hugepages");
        assert_eq!(hugepages.len(), 1);
        assert_eq!(hugepages[0].page_size(), "2MB");
        assert_eq!(hugepages[0].limit(), 67_108_864);

        let unified = res.unified().as_ref().expect("unified");
        assert_eq!(unified.get("cpu.weight").map(String::as_str), Some("100"));
        assert_eq!(
            unified.get("memory.min").map(String::as_str),
            Some("134217728")
        );
        assert_eq!(
            unified.get("memory.high").map(String::as_str),
            Some("268435456")
        );

        // Explicit CRI unified cpu.weight overrides derived cpu_shares weight.
        let mut override_unified = HashMap::new();
        let _ = override_unified.insert("cpu.weight".into(), "250".into());
        let cfg_override = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                resources: Some(LinuxContainerResources {
                    cpu_shares: 1024,
                    unified: override_unified,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let spec_override = AuraeOCIBuilder::build_container_spec(
            &cfg_override,
            Some(&img),
            &opts,
        )
        .expect("override spec");
        assert_eq!(
            spec_override
                .linux()
                .as_ref()
                .expect("linux")
                .resources()
                .as_ref()
                .expect("resources")
                .unified()
                .as_ref()
                .expect("unified")
                .get("cpu.weight")
                .map(String::as_str),
            Some("250")
        );

        // Invalid unified key (contains slash) must fail.
        let mut bad_unified = HashMap::new();
        let _ = bad_unified.insert("../cpu.weight".into(), "10".into());
        let cfg_bad = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                resources: Some(LinuxContainerResources {
                    unified: bad_unified,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(
            AuraeOCIBuilder::build_container_spec(&cfg_bad, Some(&img), &opts)
                .is_err()
        );
    }

    #[test]
    fn mounts_devices_and_shared_pod_namespaces() {
        let img =
            sample_image_config(Some(vec!["/bin/sh"]), None, None, None, None);
        let mut opts = base_options();
        opts.pod_namespaces
            .push((LinuxNamespaceType::Pid, PathBuf::from("/proc/42/ns/pid")));

        let cfg = ContainerConfig {
            metadata: Some(ContainerMetadata {
                name: "web".into(),
                attempt: 0,
            }),
            mounts: vec![
                CriMount {
                    host_path: "/host/data".into(),
                    container_path: "/data".into(),
                    readonly: true,
                    selinux_relabel: false,
                    propagation: MountPropagation::PropagationHostToContainer
                        as i32,
                    ..Default::default()
                },
                CriMount {
                    host_path: "/host/shared".into(),
                    container_path: "/shared".into(),
                    readonly: false,
                    selinux_relabel: false,
                    propagation: MountPropagation::PropagationBidirectional
                        as i32,
                    ..Default::default()
                },
            ],
            devices: vec![CriDevice {
                host_path: "/dev/null".into(),
                container_path: "/dev/custom-null".into(),
                permissions: "rw".into(),
            }],
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    namespace_options: Some(NamespaceOption {
                        network: NamespaceMode::Pod as i32,
                        ipc: NamespaceMode::Pod as i32,
                        pid: NamespaceMode::Pod as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let spec =
            AuraeOCIBuilder::build_container_spec(&cfg, Some(&img), &opts)
                .expect("mounts/devices/ns spec");

        let mounts = spec.mounts().as_ref().expect("mounts");
        let data_mount = mounts
            .iter()
            .find(|m| m.destination() == Path::new("/data"))
            .expect("/data mount");
        assert_eq!(
            data_mount.source().as_deref(),
            Some(Path::new("/host/data"))
        );
        assert_eq!(
            data_mount.options().as_ref(),
            Some(&vec!["rbind".into(), "ro".into(), "rslave".into()])
        );

        let shared_mount = mounts
            .iter()
            .find(|m| m.destination() == Path::new("/shared"))
            .expect("/shared mount");
        assert_eq!(
            shared_mount.options().as_ref(),
            Some(&vec!["rbind".into(), "rw".into(), "rshared".into()])
        );

        let shm_mounts: Vec<_> = mounts
            .iter()
            .filter(|m| m.destination() == Path::new("/dev/shm"))
            .collect();
        assert_eq!(shm_mounts.len(), 1);
        assert_eq!(
            shm_mounts[0].source().as_deref(),
            Some(Path::new("/var/run/aurae/p1/shm"))
        );

        assert!(
            mounts.iter().any(|m| m.destination() == Path::new("/etc/hosts"))
        );
        assert!(
            mounts
                .iter()
                .any(|m| m.destination() == Path::new("/etc/resolv.conf"))
        );

        let linux = spec.linux().as_ref().expect("linux");
        assert_eq!(
            linux.cgroups_path().as_deref(),
            Some(Path::new("pod-cell/c1"))
        );

        let devices = linux.devices().as_ref().expect("devices");
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].path(), Path::new("/dev/custom-null"));
        assert_eq!(devices[0].typ(), LinuxDeviceType::C);
        assert_eq!(devices[0].major(), 1);
        assert_eq!(devices[0].minor(), 3);

        let ns = linux.namespaces().as_ref().expect("namespaces");
        let ns_by_type: HashMap<LinuxNamespaceType, Option<PathBuf>> =
            ns.iter().map(|n| (n.typ(), n.path().clone())).collect();
        assert_eq!(ns_by_type.get(&LinuxNamespaceType::Mount), Some(&None));
        assert_eq!(
            ns_by_type.get(&LinuxNamespaceType::Network),
            Some(&Some(PathBuf::from("/proc/42/ns/net")))
        );
        assert_eq!(
            ns_by_type.get(&LinuxNamespaceType::Ipc),
            Some(&Some(PathBuf::from("/proc/42/ns/ipc")))
        );
        assert_eq!(
            ns_by_type.get(&LinuxNamespaceType::Uts),
            Some(&Some(PathBuf::from("/proc/42/ns/uts")))
        );
        assert_eq!(
            ns_by_type.get(&LinuxNamespaceType::Pid),
            Some(&Some(PathBuf::from("/proc/42/ns/pid")))
        );

        // Switching pid mode to Container gives the container its own PID namespace.
        let mut cfg_isolated_pid = cfg;
        cfg_isolated_pid
            .linux
            .as_mut()
            .expect("linux")
            .security_context
            .as_mut()
            .expect("sec")
            .namespace_options
            .as_mut()
            .expect("ns")
            .pid = NamespaceMode::Container as i32;

        let spec_iso = AuraeOCIBuilder::build_container_spec(
            &cfg_isolated_pid,
            Some(&img),
            &opts,
        )
        .expect("isolated pid spec");
        let pid_ns = spec_iso
            .linux()
            .as_ref()
            .expect("linux")
            .namespaces()
            .as_ref()
            .expect("ns")
            .iter()
            .find(|n| n.typ() == LinuxNamespaceType::Pid)
            .expect("pid ns");
        assert_eq!(pid_ns.path(), &None);
    }

    #[test]
    fn pod_sandbox_spec_overloads_hostname_annotations_cgroups_dns_and_host_net()
     {
        let mut labels = HashMap::new();
        let _ = labels.insert("app".into(), "demo".into());
        let mut annotations = HashMap::new();
        let _ = annotations.insert("example.com/key".into(), "val".into());
        let mut sysctls = HashMap::new();
        let _ = sysctls
            .insert("net.ipv4.ip_unprivileged_port_start".into(), "0".into());

        let config = PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: "pod-a".into(),
                uid: "uid-1".into(),
                namespace: "default".into(),
                attempt: 0,
            }),
            hostname: "pod-a-host".into(),
            labels,
            annotations,
            linux: Some(LinuxPodSandboxConfig {
                cgroup_parent: "/kubepods/burstable/pod-a".into(),
                sysctls,
                resources: Some(LinuxContainerResources {
                    memory_limit_in_bytes: 134_217_728,
                    cpu_shares: 512,
                    ..Default::default()
                }),
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(NamespaceOption {
                        network: NamespaceMode::Node as i32,
                        ipc: NamespaceMode::Pod as i32,
                        pid: NamespaceMode::Pod as i32,
                        ..Default::default()
                    }),
                    readonly_rootfs: true,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let spec = AuraeOCIBuilder::new()
            .overload_pod_sandbox_config(config)
            .with_resolv_conf(PathBuf::from("/run/pod-a/resolv.conf"))
            .with_hosts_file(PathBuf::from("/run/pod-a/hosts"))
            .with_shared_shm(PathBuf::from("/run/pod-a/shm"))
            .with_rootfs(PathBuf::from("/run/pod-a/rootfs"), true)
            .with_cgroups_path(PathBuf::from(
                "/kubepods/burstable/pod-a/sandbox",
            ))
            .build()
            .expect("pod sandbox spec");

        assert_eq!(spec.hostname().as_deref(), Some("pod-a-host"));
        assert_eq!(
            spec.root().as_ref().expect("root").path(),
            Path::new("/run/pod-a/rootfs")
        );
        assert_eq!(spec.root().as_ref().expect("root").readonly(), Some(true));

        let ann = spec.annotations().as_ref().expect("annotations");
        assert_eq!(ann.get("example.com/key").map(String::as_str), Some("val"));
        assert_eq!(
            ann.get("io.kubernetes.cri.sandbox-label.app").map(String::as_str),
            Some("demo")
        );
        assert_eq!(
            ann.get("io.kubernetes.cri.sandbox-name").map(String::as_str),
            Some("pod-a")
        );

        let linux = spec.linux().as_ref().expect("linux");
        assert_eq!(
            linux.cgroups_path().as_deref(),
            Some(Path::new("/kubepods/burstable/pod-a/sandbox"))
        );
        assert_eq!(
            linux
                .sysctl()
                .as_ref()
                .expect("sysctl")
                .get("net.ipv4.ip_unprivileged_port_start")
                .map(String::as_str),
            Some("0")
        );
        // Host network mode omits both Network and UTS namespaces.
        let ns = linux.namespaces().as_ref().expect("namespaces");
        assert!(!ns.iter().any(|n| n.typ() == LinuxNamespaceType::Network));
        assert!(!ns.iter().any(|n| n.typ() == LinuxNamespaceType::Uts));
        assert!(ns.iter().any(|n| n.typ() == LinuxNamespaceType::Ipc));

        let resolv = render_resolv_conf(&DnsConfig {
            servers: vec!["10.96.0.10".into(), "1.1.1.1".into()],
            searches: vec!["default.svc.cluster.local".into()],
            options: vec!["ndots:5".into()],
        });
        assert_eq!(
            resolv,
            "nameserver 10.96.0.10\nnameserver 1.1.1.1\nsearch default.svc.cluster.local\noptions ndots:5\n"
        );
    }

    #[test]
    fn user_lookup_cannot_escape_rootfs_via_symlink() {
        let outer = TempDir::new().expect("outer tempdir");
        let host_secret = outer.path().join("host_passwd");
        fs::write(&host_secret, "escaped:x:4242:4343:escaped:/:/bin/sh\n")
            .expect("write host secret");

        let rootfs = outer.path().join("rootfs");
        let etc_dir = rootfs.join("etc");
        fs::create_dir_all(&etc_dir).expect("mkdir etc");
        std::os::unix::fs::symlink(
            Path::new("../../host_passwd"),
            etc_dir.join("passwd"),
        )
        .expect("create escaping symlink");

        let img =
            sample_image_config(Some(vec!["/bin/sh"]), None, None, None, None);
        let mut opts = base_options();
        opts.rootfs_path = rootfs.clone();

        // run_as_username must fail rather than reading the host file outside rootfs.
        let cfg = ContainerConfig {
            linux: Some(LinuxContainerConfig {
                security_context: Some(LinuxContainerSecurityContext {
                    run_as_username: "escaped".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(matches!(
            AuraeOCIBuilder::build_container_spec(&cfg, Some(&img), &opts),
            Err(RuntimeServiceError::InvalidConfig { .. })
        ));

        // UID lookup must also not resolve the host file's GID.
        assert_eq!(lookup_passwd_uid_gid(&rootfs, 4242), None);
    }
}
