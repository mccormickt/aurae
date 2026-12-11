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

//! In-memory CRI pod sandbox and workload container state models.

use crate::cri::oci::log::CriLogger;
use crate::logging::log_channel::LogChannel;
use chrono::Utc;
use libcontainer::container::Container;
use oci_spec::runtime::LinuxNamespaceType;
use proto::cri::{
    Container as CriContainer, ContainerFilter, ContainerMetadata,
    ContainerState, ContainerStatus, ImageSpec, LinuxPodSandboxStatus, Mount,
    Namespace, NamespaceMode, NamespaceOption, PodSandbox, PodSandboxConfig,
    PodSandboxFilter, PodSandboxMetadata, PodSandboxState, PodSandboxStatus,
};
use std::collections::HashMap;
use std::path::PathBuf;

/// Returns the current wall-clock timestamp in Unix nanoseconds.
pub fn now_unix_nanos() -> i64 {
    Utc::now()
        .timestamp_nanos_opt()
        .unwrap_or_else(|| Utc::now().timestamp().saturating_mul(1_000_000_000))
}

/// Runtime state and CRI metadata for a workload container inside a pod sandbox.
#[derive(Debug, Clone)]
pub struct ManagedContainer {
    /// Unique CRI container identifier.
    pub id: String,
    /// Identifier of the parent pod sandbox.
    pub pod_sandbox_id: String,
    /// CRI container metadata (name, attempt).
    pub metadata: Option<ContainerMetadata>,
    /// Requested CRI image specification.
    pub image: Option<ImageSpec>,
    /// Resolved digested image reference or image ID.
    pub image_ref: String,
    /// Current CRI container lifecycle state.
    pub state: ContainerState,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at: i64,
    /// Start timestamp in Unix nanoseconds (`0` before start).
    pub started_at: i64,
    /// Finish timestamp in Unix nanoseconds (`0` before exit).
    pub finished_at: i64,
    /// Container exit code once exited.
    pub exit_code: i32,
    /// Brief machine-readable state reason (for example, `"Completed"`).
    pub reason: String,
    /// Human-readable status or exit message.
    pub message: String,
    /// Full host path to the container's CRI log file.
    pub log_path: PathBuf,
    /// CRI container labels.
    pub labels: HashMap<String, String>,
    /// CRI container annotations (stored verbatim per CRI spec).
    pub annotations: HashMap<String, String>,
    /// CRI mounts configured for this container.
    pub mounts: Vec<Mount>,
    /// Backing `libcontainer` handle once initialized on disk.
    pub container: Option<Container>,
    /// Root state directory passed to `libcontainer` for this container.
    pub root_path: PathBuf,
    /// Relative cgroup v2 path for this container (for example, `/<cell>/<id>`).
    pub cgroup_path: Option<PathBuf>,
    /// Signal name to send on `StopContainer` (for example, `"SIGTERM"`).
    pub stop_signal: Option<String>,
    /// Active CRI log streamer handle attached while the container runs.
    pub logger: Option<CriLogger>,
    /// Aurae log channel registered with `ObserveService` while running.
    pub log_channel: Option<LogChannel>,
    /// PID registered with `ObserveService` for log channel cleanup.
    pub observe_pid: Option<i32>,
}

impl ManagedContainer {
    /// Creates a new [`ManagedContainer`] in [`ContainerState::ContainerCreated`].
    pub fn new(
        id: String,
        pod_sandbox_id: String,
        metadata: Option<ContainerMetadata>,
        image: Option<ImageSpec>,
        image_ref: String,
        log_path: PathBuf,
        root_path: PathBuf,
    ) -> Self {
        Self {
            id,
            pod_sandbox_id,
            metadata,
            image,
            image_ref,
            state: ContainerState::ContainerCreated,
            created_at: now_unix_nanos(),
            started_at: 0,
            finished_at: 0,
            exit_code: 0,
            reason: String::new(),
            message: String::new(),
            log_path,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            mounts: Vec::new(),
            container: None,
            root_path,
            cgroup_path: None,
            stop_signal: None,
            logger: None,
            log_channel: None,
            observe_pid: None,
        }
    }

    /// Transitions the container to [`ContainerState::ContainerRunning`].
    pub fn mark_started(
        &mut self,
        started_at: i64,
        container: Option<Container>,
        logger: Option<CriLogger>,
    ) {
        self.state = ContainerState::ContainerRunning;
        self.started_at = started_at;
        if container.is_some() {
            self.container = container;
        }
        if logger.is_some() {
            self.logger = logger;
        }
    }

    /// Transitions the container to [`ContainerState::ContainerExited`].
    pub fn mark_exited(
        &mut self,
        finished_at: i64,
        exit_code: i32,
        reason: impl Into<String>,
        message: impl Into<String>,
    ) {
        self.state = ContainerState::ContainerExited;
        self.finished_at = finished_at;
        self.exit_code = exit_code;
        self.reason = reason.into();
        self.message = message.into();
    }

    /// Converts this container state into a CRI [`CriContainer`] summary.
    pub fn to_cri_container(&self) -> CriContainer {
        CriContainer {
            id: self.id.clone(),
            pod_sandbox_id: self.pod_sandbox_id.clone(),
            metadata: self.metadata.clone(),
            image: self.image.clone(),
            image_ref: self.image_ref.clone(),
            state: self.state as i32,
            created_at: self.created_at,
            labels: self.labels.clone(),
            annotations: self.annotations.clone(),
            ..Default::default()
        }
    }

    /// Converts this container state into a CRI [`ContainerStatus`] message.
    pub fn to_cri_status(&self) -> ContainerStatus {
        ContainerStatus {
            id: self.id.clone(),
            metadata: self.metadata.clone(),
            state: self.state as i32,
            created_at: self.created_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
            exit_code: self.exit_code,
            image: self.image.clone(),
            image_ref: self.image_ref.clone(),
            reason: self.reason.clone(),
            message: self.message.clone(),
            labels: self.labels.clone(),
            annotations: self.annotations.clone(),
            mounts: self.mounts.clone(),
            log_path: self.log_path.to_string_lossy().into_owned(),
            ..Default::default()
        }
    }

    /// Evaluates whether this container matches a CRI [`ContainerFilter`].
    pub fn matches_filter(&self, filter: &ContainerFilter) -> bool {
        if !filter.id.is_empty() && self.id != filter.id {
            return false;
        }
        if !filter.pod_sandbox_id.is_empty()
            && self.pod_sandbox_id != filter.pod_sandbox_id
        {
            return false;
        }
        if let Some(ref state_val) = filter.state
            && self.state as i32 != state_val.state
        {
            return false;
        }
        for (k, v) in &filter.label_selector {
            if self.labels.get(k) != Some(v) {
                return false;
            }
        }
        true
    }
}

/// Shared host paths created for a pod sandbox and mounted into its containers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxSharedPaths {
    /// Host path to the pod's `/etc/resolv.conf`.
    pub resolv_conf: Option<PathBuf>,
    /// Host path to the pod's `/etc/hosts`.
    pub hosts: Option<PathBuf>,
    /// Host path to the pod's shared `/dev/shm` directory.
    pub shm: Option<PathBuf>,
    /// Host directory where container logs for this pod are stored.
    pub log_directory: Option<PathBuf>,
}

/// In-memory representation of a CRI pod sandbox and its workload containers.
#[derive(Debug, Clone)]
pub struct Sandbox {
    /// Unique identifier of the pod sandbox.
    pub id: String,
    /// Backing `libcontainer` init container handle for the pod sandbox.
    pub(crate) init: Container,
    /// CRI pod sandbox metadata (name, uid, namespace, attempt).
    pub metadata: Option<PodSandboxMetadata>,
    /// Current CRI pod sandbox state.
    pub state: PodSandboxState,
    /// Creation timestamp in Unix nanoseconds.
    pub created_at: i64,
    /// CRI pod sandbox labels.
    pub labels: HashMap<String, String>,
    /// CRI pod sandbox annotations (stored verbatim per CRI spec).
    pub annotations: HashMap<String, String>,
    /// Runtime handler configured for this pod sandbox.
    pub runtime_handler: String,
    /// Optional Aurae cell name backing this pod sandbox's cgroup hierarchy.
    pub cell_name: Option<String>,
    /// Relative cgroup v2 path of the pod sandbox cell.
    pub cgroup_path: Option<PathBuf>,
    /// Host runtime directory holding sandbox shared files (`resolv.conf`, `hosts`, `shm`).
    pub sandbox_dir: Option<PathBuf>,
    /// Host PID of the pod sandbox init process.
    pub pod_pid: Option<i32>,
    /// Shared pod file paths (`/etc/resolv.conf`, `/etc/hosts`, `/dev/shm`, logs).
    pub shared_paths: SandboxSharedPaths,
    /// Linux namespace options configured for this sandbox.
    pub namespace_options: Option<NamespaceOption>,
    /// Hostname assigned to the pod sandbox.
    pub hostname: String,
    /// Workload containers belonging to this sandbox, keyed by container ID.
    pub containers: HashMap<String, ManagedContainer>,
}

impl Default for Sandbox {
    fn default() -> Self {
        Self {
            id: String::new(),
            init: Container::default(),
            metadata: None,
            state: PodSandboxState::SandboxReady,
            created_at: 0,
            labels: HashMap::new(),
            annotations: HashMap::new(),
            runtime_handler: String::new(),
            cell_name: None,
            cgroup_path: None,
            sandbox_dir: None,
            pod_pid: None,
            shared_paths: SandboxSharedPaths::default(),
            namespace_options: None,
            hostname: String::new(),
            containers: HashMap::new(),
        }
    }
}

impl Sandbox {
    /// Returns the sandbox identifier.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Marks the pod sandbox as [`PodSandboxState::SandboxNotready`].
    pub fn mark_not_ready(&mut self) {
        self.state = PodSandboxState::SandboxNotready;
    }

    /// Computes the shared `/proc/<pid>/ns/*` namespace paths exposed by this
    /// pod sandbox for its workload containers.
    pub fn pod_namespace_paths(&self) -> Vec<(LinuxNamespaceType, PathBuf)> {
        let Some(pid) =
            self.pod_pid.or_else(|| self.init.pid().map(|p| p.as_raw()))
        else {
            return Vec::new();
        };

        let ns_opts = self.namespace_options.as_ref();
        let net_mode = ns_opts
            .and_then(|o| NamespaceMode::try_from(o.network).ok())
            .unwrap_or(NamespaceMode::Pod);
        let ipc_mode = ns_opts
            .and_then(|o| NamespaceMode::try_from(o.ipc).ok())
            .unwrap_or(NamespaceMode::Pod);
        let pid_mode = ns_opts
            .and_then(|o| NamespaceMode::try_from(o.pid).ok())
            .unwrap_or(NamespaceMode::Pod);

        let proc_ns = PathBuf::from(format!("/proc/{pid}/ns"));
        let mut paths = Vec::new();

        if net_mode != NamespaceMode::Node {
            paths.push((LinuxNamespaceType::Network, proc_ns.join("net")));
            paths.push((LinuxNamespaceType::Uts, proc_ns.join("uts")));
        }
        if ipc_mode != NamespaceMode::Node {
            paths.push((LinuxNamespaceType::Ipc, proc_ns.join("ipc")));
        }
        if pid_mode == NamespaceMode::Pod {
            paths.push((LinuxNamespaceType::Pid, proc_ns.join("pid")));
        }

        paths
    }

    /// Converts this sandbox into a CRI [`PodSandbox`] summary entry.
    pub fn to_cri_pod_sandbox(&self) -> PodSandbox {
        PodSandbox {
            id: self.id.clone(),
            metadata: self.metadata.clone(),
            state: self.state as i32,
            created_at: self.created_at,
            labels: self.labels.clone(),
            annotations: self.annotations.clone(),
            runtime_handler: self.runtime_handler.clone(),
        }
    }

    /// Converts this sandbox into a CRI [`PodSandboxStatus`] message.
    pub fn to_cri_status(&self) -> PodSandboxStatus {
        PodSandboxStatus {
            id: self.id.clone(),
            metadata: self.metadata.clone(),
            state: self.state as i32,
            created_at: self.created_at,
            network: None,
            linux: Some(LinuxPodSandboxStatus {
                namespaces: Some(Namespace {
                    options: self.namespace_options.clone(),
                }),
            }),
            labels: self.labels.clone(),
            annotations: self.annotations.clone(),
            runtime_handler: self.runtime_handler.clone(),
        }
    }

    /// Evaluates whether this sandbox matches a CRI [`PodSandboxFilter`].
    pub fn matches_filter(&self, filter: &PodSandboxFilter) -> bool {
        if !filter.id.is_empty() && self.id != filter.id {
            return false;
        }
        if let Some(ref state_val) = filter.state
            && self.state as i32 != state_val.state
        {
            return false;
        }
        for (k, v) in &filter.label_selector {
            if self.labels.get(k) != Some(v) {
                return false;
            }
        }
        true
    }
}

/// Builder for constructing a [`Sandbox`] with CRI metadata and runtime links.
#[derive(Debug)]
pub struct SandboxBuilder {
    sandbox: Sandbox,
}

impl SandboxBuilder {
    /// Creates a new [`SandboxBuilder`] for the given sandbox ID and init
    /// container handle.
    pub fn new(name: String, init: Container) -> SandboxBuilder {
        let pod_pid = init.pid().map(|p| p.as_raw());
        SandboxBuilder {
            sandbox: Sandbox {
                id: name,
                init,
                state: PodSandboxState::SandboxReady,
                created_at: now_unix_nanos(),
                pod_pid,
                ..Default::default()
            },
        }
    }

    /// Populates metadata, labels, annotations, hostname, log directory, and
    /// namespace options from a CRI [`PodSandboxConfig`].
    pub fn with_config(mut self, config: &PodSandboxConfig) -> Self {
        self.sandbox.metadata = config.metadata.clone();
        self.sandbox.labels = config.labels.clone();
        self.sandbox.annotations = config.annotations.clone();
        self.sandbox.hostname = config.hostname.clone();
        if !config.log_directory.is_empty() {
            self.sandbox.shared_paths.log_directory =
                Some(PathBuf::from(&config.log_directory));
        }
        if let Some(ref linux) = config.linux
            && let Some(ref sec) = linux.security_context
        {
            self.sandbox.namespace_options = sec.namespace_options.clone();
        }
        self
    }

    /// Sets the CRI pod sandbox metadata.
    #[cfg(test)]
    pub fn with_metadata(mut self, metadata: PodSandboxMetadata) -> Self {
        self.sandbox.metadata = Some(metadata);
        self
    }

    /// Sets the initial CRI pod sandbox state.
    #[cfg(test)]
    pub fn with_state(mut self, state: PodSandboxState) -> Self {
        self.sandbox.state = state;
        self
    }

    /// Sets the creation timestamp in Unix nanoseconds.
    #[cfg(test)]
    pub fn with_created_at(mut self, created_at: i64) -> Self {
        self.sandbox.created_at = created_at;
        self
    }

    /// Sets the CRI pod sandbox labels.
    #[cfg(test)]
    pub fn with_labels(mut self, labels: HashMap<String, String>) -> Self {
        self.sandbox.labels = labels;
        self
    }

    /// Sets the CRI pod sandbox annotations.
    #[cfg(test)]
    pub fn with_annotations(
        mut self,
        annotations: HashMap<String, String>,
    ) -> Self {
        self.sandbox.annotations = annotations;
        self
    }

    /// Sets the CRI runtime handler name.
    pub fn with_runtime_handler(mut self, runtime_handler: String) -> Self {
        self.sandbox.runtime_handler = runtime_handler;
        self
    }

    /// Attaches the backing Aurae cell name for this sandbox.
    pub fn with_cell_name(mut self, cell_name: String) -> Self {
        self.sandbox.cell_name = Some(cell_name);
        self
    }

    /// Sets the relative cgroup v2 path for this sandbox.
    pub fn with_cgroup_path(mut self, cgroup_path: PathBuf) -> Self {
        self.sandbox.cgroup_path = Some(cgroup_path);
        self
    }

    /// Sets the host runtime directory holding sandbox shared files.
    pub fn with_sandbox_dir(mut self, sandbox_dir: PathBuf) -> Self {
        self.sandbox.sandbox_dir = Some(sandbox_dir);
        self
    }

    /// Sets the host PID of the pod sandbox init process.
    pub fn with_pod_pid(mut self, pid: i32) -> Self {
        self.sandbox.pod_pid = Some(pid);
        self
    }

    /// Sets the shared pod filesystem paths.
    pub fn with_shared_paths(
        mut self,
        shared_paths: SandboxSharedPaths,
    ) -> Self {
        self.sandbox.shared_paths = shared_paths;
        self
    }

    /// Sets the Linux namespace options for this sandbox.
    #[cfg(test)]
    pub fn with_namespace_options(mut self, options: NamespaceOption) -> Self {
        self.sandbox.namespace_options = Some(options);
        self
    }

    /// Sets the pod hostname.
    #[cfg(test)]
    pub fn with_hostname(mut self, hostname: String) -> Self {
        self.sandbox.hostname = hostname;
        self
    }

    /// Finalizes and returns the constructed [`Sandbox`].
    pub fn build(self) -> Sandbox {
        self.sandbox
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::cri::{
        ContainerStateValue, LinuxPodSandboxConfig,
        LinuxSandboxSecurityContext, PodSandboxStateValue,
    };

    #[test]
    fn sandbox_builder_populates_metadata_and_pod_namespace_paths() {
        let mut labels = HashMap::new();
        let _ = labels.insert("tier".into(), "backend".into());
        let mut annotations = HashMap::new();
        let _ = annotations.insert("k".into(), "v".into());

        let cfg = PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: "api-pod".into(),
                uid: "u-1".into(),
                namespace: "prod".into(),
                attempt: 1,
            }),
            hostname: "api-host".into(),
            log_directory: "/var/log/pods/u-1".into(),
            labels: labels.clone(),
            annotations: annotations.clone(),
            linux: Some(LinuxPodSandboxConfig {
                security_context: Some(LinuxSandboxSecurityContext {
                    namespace_options: Some(NamespaceOption {
                        network: NamespaceMode::Pod as i32,
                        ipc: NamespaceMode::Pod as i32,
                        pid: NamespaceMode::Container as i32,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let mut sandbox =
            SandboxBuilder::new("sb-1".into(), Container::default())
                .with_config(&cfg)
                .with_runtime_handler("aurae".into())
                .with_cell_name("pods/sb-1".into())
                .with_pod_pid(1234)
                .with_shared_paths(SandboxSharedPaths {
                    resolv_conf: Some(PathBuf::from("/run/sb-1/resolv.conf")),
                    hosts: Some(PathBuf::from("/run/sb-1/hosts")),
                    shm: Some(PathBuf::from("/run/sb-1/shm")),
                    log_directory: Some(PathBuf::from("/var/log/pods/u-1")),
                })
                .with_created_at(42)
                .with_state(PodSandboxState::SandboxReady)
                .with_hostname("api-host".into())
                .with_labels(labels)
                .with_annotations(annotations)
                .with_metadata(PodSandboxMetadata {
                    name: "api-pod".into(),
                    uid: "u-1".into(),
                    namespace: "prod".into(),
                    attempt: 1,
                })
                .with_namespace_options(NamespaceOption {
                    network: NamespaceMode::Pod as i32,
                    ipc: NamespaceMode::Pod as i32,
                    pid: NamespaceMode::Container as i32,
                    ..Default::default()
                })
                .build();

        assert_eq!(sandbox.id(), "sb-1");
        assert_eq!(sandbox.cell_name.as_deref(), Some("pods/sb-1"));
        assert_eq!(sandbox.created_at, 42);

        let ns = sandbox.pod_namespace_paths();
        assert_eq!(
            ns,
            vec![
                (
                    LinuxNamespaceType::Network,
                    PathBuf::from("/proc/1234/ns/net")
                ),
                (LinuxNamespaceType::Uts, PathBuf::from("/proc/1234/ns/uts")),
                (LinuxNamespaceType::Ipc, PathBuf::from("/proc/1234/ns/ipc")),
            ]
        );

        let cri_sb = sandbox.to_cri_pod_sandbox();
        assert_eq!(cri_sb.id, "sb-1");
        assert_eq!(cri_sb.runtime_handler, "aurae");
        assert_eq!(cri_sb.state, PodSandboxState::SandboxReady as i32);

        let cri_status = sandbox.to_cri_status();
        assert_eq!(cri_status.id, "sb-1");
        assert_eq!(
            cri_status.annotations.get("k").map(String::as_str),
            Some("v")
        );

        assert!(sandbox.matches_filter(&PodSandboxFilter {
            id: "sb-1".into(),
            state: Some(PodSandboxStateValue {
                state: PodSandboxState::SandboxReady as i32,
            }),
            label_selector: HashMap::from([("tier".into(), "backend".into())]),
        }));

        sandbox.mark_not_ready();
        assert_eq!(sandbox.state, PodSandboxState::SandboxNotready);
        assert!(!sandbox.matches_filter(&PodSandboxFilter {
            id: String::new(),
            state: Some(PodSandboxStateValue {
                state: PodSandboxState::SandboxReady as i32,
            }),
            label_selector: HashMap::new(),
        }));
    }

    #[test]
    fn managed_container_lifecycle_and_filters() {
        let mut c = ManagedContainer::new(
            "c-1".into(),
            "sb-1".into(),
            Some(ContainerMetadata { name: "app".into(), attempt: 0 }),
            Some(ImageSpec {
                image: "busybox:latest".into(),
                ..Default::default()
            }),
            "sha256:abcd".into(),
            PathBuf::from("/var/log/pods/u-1/app/0.log"),
            PathBuf::from("/var/run/aurae/cri/c-1"),
        );
        let _ = c.labels.insert("role".into(), "worker".into());
        let _ = c.annotations.insert("ann".into(), "val".into());

        assert_eq!(c.state, ContainerState::ContainerCreated);
        assert!(c.created_at > 0);
        assert_eq!(c.root_path, PathBuf::from("/var/run/aurae/cri/c-1"));

        c.mark_started(100, Some(Container::default()), None);
        assert_eq!(c.state, ContainerState::ContainerRunning);
        assert_eq!(c.started_at, 100);

        c.mark_exited(200, 137, "OOMKilled", "killed by cgroup OOM");
        assert_eq!(c.state, ContainerState::ContainerExited);
        assert_eq!(c.finished_at, 200);
        assert_eq!(c.exit_code, 137);

        let cri_c = c.to_cri_container();
        assert_eq!(cri_c.id, "c-1");
        assert_eq!(cri_c.pod_sandbox_id, "sb-1");
        assert_eq!(cri_c.image_ref, "sha256:abcd");

        let status = c.to_cri_status();
        assert_eq!(status.exit_code, 137);
        assert_eq!(status.reason, "OOMKilled");
        assert_eq!(status.log_path, "/var/log/pods/u-1/app/0.log");

        assert!(c.matches_filter(&ContainerFilter {
            id: "c-1".into(),
            pod_sandbox_id: "sb-1".into(),
            state: Some(ContainerStateValue {
                state: ContainerState::ContainerExited as i32,
            }),
            label_selector: HashMap::from([("role".into(), "worker".into())]),
        }));
        assert!(!c.matches_filter(&ContainerFilter {
            id: String::new(),
            pod_sandbox_id: "sb-other".into(),
            state: None,
            label_selector: HashMap::new(),
        }));
    }
}
