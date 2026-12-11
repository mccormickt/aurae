/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██║██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

//! Kubernetes CRI `RuntimeService` gRPC server backed by Aurae Cells,
//! `ImageStore` / `OverlaySnapshotter`, `libcontainer`, and `CriLogger`.

use crate::cells::CellService;
use crate::cri::error::RuntimeServiceError;
use crate::cri::oci::log::CriLogger;
use crate::cri::oci::{
    AuraeOCIBuilder, ContainerSpecOptions,
    convert_cpu_shares_to_cgroup_v2_weight, render_resolv_conf,
    translate_resources_for_update,
};
use crate::cri::sandbox::{
    ManagedContainer, Sandbox, SandboxBuilder, SandboxSharedPaths,
    now_unix_nanos,
};
use crate::cri::sandbox_cache::SandboxCache;
use crate::cri::store::ImageStore;
use crate::logging::log_channel::LogChannel;
use crate::observe::ObserveService;
use bytes::Bytes;
use libcgroups::common::{CgroupManager, ControllerOpt, DEFAULT_CGROUP_ROOT};
use libcgroups::stats::Stats as CgroupStats;
use libcgroups::v2::manager::Manager as CgroupV2Manager;
use libcontainer::container::builder::ContainerBuilder;
use libcontainer::container::{Container as LibContainer, ContainerStatus};
use libcontainer::signal::Signal as LibcontainerSignal;
use libcontainer::syscall::syscall::SyscallType;
use nix::fcntl::OFlag;
use nix::sys::signal::{Signal as NixSignal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{Pid, pipe2};
use proto::cells::{
    Cell as ProtoCell, CpuController, CpusetController, MemoryController,
};
use proto::cri::{
    AttachRequest, AttachResponse, CgroupDriver, CheckpointContainerRequest,
    CheckpointContainerResponse, CheckpointPodRequest, CheckpointPodResponse,
    ContainerAttributes, ContainerEventResponse, ContainerState,
    ContainerStats, ContainerStatsFilter, ContainerStatsRequest,
    ContainerStatsResponse, ContainerStatusRequest, ContainerStatusResponse,
    CpuUsage, CreateContainerRequest, CreateContainerResponse, ExecRequest,
    ExecResponse, ExecSyncRequest, ExecSyncResponse, GetEventsRequest,
    LinuxContainerResources, LinuxPodSandboxStats, LinuxRuntimeConfiguration,
    ListContainerStatsRequest, ListContainerStatsResponse,
    ListContainersRequest, ListContainersResponse,
    ListMetricDescriptorsRequest, ListMetricDescriptorsResponse,
    ListPodSandboxMetricsRequest, ListPodSandboxMetricsResponse,
    ListPodSandboxRequest, ListPodSandboxResponse, ListPodSandboxStatsRequest,
    ListPodSandboxStatsResponse, MemoryUsage, NamespaceMode,
    PodSandboxAttributes, PodSandboxConfig, PodSandboxState, PodSandboxStats,
    PodSandboxStatsFilter, PodSandboxStatsRequest, PodSandboxStatsResponse,
    PodSandboxStatusRequest, PodSandboxStatusResponse, PortForwardRequest,
    PortForwardResponse, ProcessUsage, RemoveContainerRequest,
    RemoveContainerResponse, RemovePodSandboxRequest, RemovePodSandboxResponse,
    ReopenContainerLogRequest, ReopenContainerLogResponse, RestorePodRequest,
    RestorePodResponse, RunPodSandboxRequest, RunPodSandboxResponse,
    RuntimeCondition, RuntimeConfigRequest, RuntimeConfigResponse,
    RuntimeStatus, Signal as CriSignal, StartContainerRequest,
    StartContainerResponse, StatusRequest, StatusResponse,
    StopContainerRequest, StopContainerResponse, StopPodSandboxRequest,
    StopPodSandboxResponse, StreamContainerStatsRequest,
    StreamContainerStatsResponse, StreamContainersRequest,
    StreamContainersResponse, StreamPodSandboxMetricsRequest,
    StreamPodSandboxMetricsResponse, StreamPodSandboxStatsRequest,
    StreamPodSandboxStatsResponse, StreamPodSandboxesRequest,
    StreamPodSandboxesResponse, UInt64Value, UpdateContainerResourcesRequest,
    UpdateContainerResourcesResponse, UpdatePodSandboxResourcesRequest,
    UpdatePodSandboxResourcesResponse, UpdateRuntimeConfigRequest,
    UpdateRuntimeConfigResponse, VersionRequest, VersionResponse,
    runtime_service_server,
};
use proto::observe::LogChannelType;
use std::collections::HashMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::unix::pipe::Receiver as AsyncPipeReceiver;
use tokio::sync::{Mutex, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};
use tracing::warn;
use uuid::Uuid;

const CRI_API_VERSION: &str = "0.1.0";
const RUNTIME_NAME: &str = "aurae";
const RUNTIME_API_VERSION: &str = "v1";
const EXEC_SYNC_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const STREAM_BATCH_SIZE: usize = 64;
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);
const KILL_WAIT_GRACE: Duration = Duration::from_secs(2);

/// gRPC implementation of the Kubernetes CRI `RuntimeService`.
#[derive(Debug, Clone)]
pub struct RuntimeService {
    sandboxes: Arc<Mutex<SandboxCache>>,
    store: Arc<ImageStore>,
    cell_service: CellService,
    observe_service: ObserveService,
}

impl RuntimeService {
    /// Creates a new CRI `RuntimeService` backed by `store`, `cell_service`,
    /// and `observe_service`.
    pub fn new(
        store: Arc<ImageStore>,
        cell_service: CellService,
        observe_service: ObserveService,
    ) -> Self {
        Self {
            sandboxes: Arc::new(Mutex::new(SandboxCache::default())),
            store,
            cell_service,
            observe_service,
        }
    }

    async fn refresh_running_containers(
        &self,
        target_ids: Option<&[String]>,
    ) -> Result<(), Status> {
        let candidates: Vec<(String, LibContainer, Option<i32>)> = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list_containers()
                .into_iter()
                .filter(|c| {
                    c.state == ContainerState::ContainerRunning
                        && target_ids
                            .is_none_or(|ids| ids.iter().any(|id| id == &c.id))
                })
                .filter_map(|c| {
                    c.container
                        .clone()
                        .map(|lc| (c.id.clone(), lc, c.observe_pid))
                })
                .collect()
        };

        for (cid, mut container, observe_pid) in candidates {
            let (container, is_stopped, reaped) =
                tokio::task::spawn_blocking(move || {
                    let pid = container.pid();
                    let res = container.refresh_status();
                    let stopped = res.is_err()
                        || container.status() == ContainerStatus::Stopped;
                    let reaped =
                        if stopped { reap_exit_status(pid) } else { None };
                    (container, stopped, reaped)
                })
                .await
                .map_err(|e| Status::internal(format!("join error: {e}")))?;

            if is_stopped {
                if let Some(pid) = observe_pid {
                    let _ = self
                        .observe_service
                        .unregister_sub_process_channel(
                            pid,
                            LogChannelType::Stdout,
                        )
                        .await;
                }
                let (exit_code, reason, message) =
                    reaped.unwrap_or_else(|| {
                        (0, "Completed".to_string(), String::new())
                    });
                let mut sandboxes = self.sandboxes.lock().await;
                if let Ok(managed) = sandboxes.get_container_mut(&cid) {
                    managed.container = Some(container);
                    managed.observe_pid = None;
                    if managed.state == ContainerState::ContainerRunning {
                        managed.mark_exited(
                            now_unix_nanos(),
                            exit_code,
                            reason,
                            message,
                        );
                    }
                }
            }
        }

        Ok(())
    }

    async fn stop_container_internal(
        &self,
        container_id: &str,
        timeout_secs: i64,
    ) -> Result<(), Status> {
        let (lib_container, stop_sig, observe_pid, logger, was_created) = {
            let mut sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container_mut(container_id)?;
            match managed.state {
                ContainerState::ContainerExited => return Ok(()),
                ContainerState::ContainerCreated => {
                    if managed.container.is_none() {
                        managed.mark_exited(
                            now_unix_nanos(),
                            0,
                            "Completed",
                            "stopped before start",
                        );
                        let logger = managed.logger.clone();
                        drop(sandboxes);
                        if let Some(logger) = logger {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(1),
                                logger.wait(),
                            )
                            .await;
                        }
                        return Ok(());
                    }
                    (
                        managed.container.clone(),
                        NixSignal::SIGKILL,
                        managed.observe_pid.take(),
                        managed.logger.clone(),
                        true,
                    )
                }
                ContainerState::ContainerRunning
                | ContainerState::ContainerUnknown => (
                    managed.container.clone(),
                    parse_stop_signal(managed.stop_signal.as_deref()),
                    managed.observe_pid.take(),
                    managed.logger.clone(),
                    false,
                ),
            }
        };

        let mut exit_code = 0;
        let mut reason = "Completed".to_string();
        let mut message = if was_created {
            "stopped before start".to_string()
        } else {
            String::new()
        };
        let updated_container = if let Some(mut container) = lib_container {
            let cid = container_id.to_string();
            let timeout = if was_created {
                Duration::ZERO
            } else {
                Duration::from_secs(timeout_secs.max(0) as u64)
            };

            // Check whether the container already stopped before signaling.
            let (mut container, initial_status_res) =
                tokio::task::spawn_blocking(move || {
                    let r = container.refresh_status();
                    (container, r)
                })
                .await
                .map_err(|e| Status::internal(format!("join error: {e}")))?;

            let already_stopped = initial_status_res.is_ok()
                && container.status() == ContainerStatus::Stopped;
            let mut forced_kill = false;

            if !already_stopped {
                // Send initial stop signal.
                let (mut c, sent_sigkill) = if timeout.is_zero() {
                    let res = tokio::task::spawn_blocking(move || {
                        let kill_res = container.kill(
                            LibcontainerSignal::from(NixSignal::SIGKILL),
                            true,
                        );
                        (container, kill_res)
                    })
                    .await
                    .map_err(|e| {
                        Status::internal(format!("join error: {e}"))
                    })?;
                    if let Err(err) = res.1 {
                        warn!(container_id = %cid, error = %err, "SIGKILL returned error (may already be stopped)");
                    }
                    (res.0, true)
                } else {
                    let res = tokio::task::spawn_blocking(move || {
                        let kill_res = container
                            .kill(LibcontainerSignal::from(stop_sig), true);
                        (container, kill_res)
                    })
                    .await
                    .map_err(|e| {
                        Status::internal(format!("join error: {e}"))
                    })?;
                    if let Err(err) = res.1 {
                        warn!(container_id = %cid, error = %err, "stop signal returned error (may already be stopped)");
                    }
                    (res.0, false)
                };

                let deadline = Instant::now() + timeout;
                let mut stopped = false;
                while !sent_sigkill && Instant::now() < deadline {
                    let (next_c, status_res) =
                        tokio::task::spawn_blocking(move || {
                            let r = c.refresh_status();
                            (c, r)
                        })
                        .await
                        .map_err(|e| {
                            Status::internal(format!("join error: {e}"))
                        })?;
                    c = next_c;
                    if status_res.is_err()
                        || c.status() == ContainerStatus::Stopped
                    {
                        stopped = true;
                        break;
                    }
                    tokio::time::sleep(STOP_POLL_INTERVAL).await;
                }

                if !stopped && !sent_sigkill {
                    let (next_c, kill_res) =
                        tokio::task::spawn_blocking(move || {
                            let r = c.kill(
                                LibcontainerSignal::from(NixSignal::SIGKILL),
                                true,
                            );
                            (c, r)
                        })
                        .await
                        .map_err(|e| {
                            Status::internal(format!("join error: {e}"))
                        })?;
                    c = next_c;
                    if let Err(err) = kill_res {
                        warn!(container_id = %cid, error = %err, "escalated SIGKILL returned error");
                    }
                    forced_kill = true;
                    exit_code = 137;
                    reason = "Error".to_string();
                    message = "terminated with SIGKILL after stop timeout"
                        .to_string();
                } else if sent_sigkill && !was_created {
                    forced_kill = true;
                    exit_code = 137;
                    reason = "Error".to_string();
                    message = "terminated with SIGKILL".to_string();
                }

                // Wait briefly for stopped status to settle after SIGKILL.
                let kill_deadline = Instant::now() + KILL_WAIT_GRACE;
                while Instant::now() < kill_deadline {
                    let (next_c, status_res) =
                        tokio::task::spawn_blocking(move || {
                            let r = c.refresh_status();
                            (c, r)
                        })
                        .await
                        .map_err(|e| {
                            Status::internal(format!("join error: {e}"))
                        })?;
                    c = next_c;
                    if status_res.is_err()
                        || c.status() == ContainerStatus::Stopped
                    {
                        break;
                    }
                    tokio::time::sleep(STOP_POLL_INTERVAL).await;
                }
                container = c;
            }

            let pid = container.pid();
            let reaped =
                tokio::task::spawn_blocking(move || reap_exit_status(pid))
                    .await
                    .map_err(|e| {
                        Status::internal(format!("join error: {e}"))
                    })?;
            if let Some((reaped_code, reaped_reason, reaped_msg)) = reaped {
                exit_code = reaped_code;
                if !forced_kill {
                    reason = reaped_reason;
                    if !was_created {
                        message = reaped_msg;
                    }
                }
            }

            Some(container)
        } else {
            None
        };

        if let Some(logger) = logger {
            let _ = tokio::time::timeout(Duration::from_secs(1), logger.wait())
                .await;
        }

        if let Some(pid) = observe_pid {
            let _ = self
                .observe_service
                .unregister_sub_process_channel(pid, LogChannelType::Stdout)
                .await;
        }

        let mut sandboxes = self.sandboxes.lock().await;
        if let Ok(managed) = sandboxes.get_container_mut(container_id) {
            if let Some(c) = updated_container {
                managed.container = Some(c);
            }
            managed.mark_exited(now_unix_nanos(), exit_code, reason, message);
        }

        Ok(())
    }

    async fn remove_container_internal(
        &self,
        container_id: &str,
    ) -> Result<(), Status> {
        let needs_stop = {
            let sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container(container_id)?;
            managed.state == ContainerState::ContainerRunning
        };

        if needs_stop {
            self.stop_container_internal(container_id, 0).await?;
        }

        let managed = {
            let mut sandboxes = self.sandboxes.lock().await;
            sandboxes.remove_container(container_id)?
        };

        if let Some(pid) = managed.observe_pid {
            let _ = self
                .observe_service
                .unregister_sub_process_channel(pid, LogChannelType::Stdout)
                .await;
        }

        let snapshotter = self.store.snapshotter().clone();
        let cid = managed.id.clone();
        let root_path = managed.root_path.clone();
        let lib_container = managed.container;

        tokio::task::spawn_blocking(move || {
            if let Some(mut c) = lib_container
                && let Err(err) = c.delete(true)
            {
                warn!(container_id = %cid, error = %err, "libcontainer delete returned error");
            }
            if let Err(err) = snapshotter.cleanup_container_rootfs(&cid) {
                warn!(container_id = %cid, error = %err, "snapshotter cleanup returned error");
            }
            if root_path.exists() {
                let _ = std::fs::remove_dir_all(&root_path);
            }
        })
        .await
        .map_err(|e| Status::internal(format!("join error: {e}")))?;

        Ok(())
    }

    async fn stop_sandbox_internal(
        &self,
        sandbox_id: &str,
    ) -> Result<(), Status> {
        let (container_ids, container_cgroups, cell_name) = {
            let sandboxes = self.sandboxes.lock().await;
            let sandbox = sandboxes.get(sandbox_id)?;
            let containers =
                sandboxes.list_containers_for_sandbox(sandbox_id)?;
            let ids: Vec<String> =
                containers.iter().map(|c| c.id.clone()).collect();
            let cgroups: Vec<PathBuf> = containers
                .iter()
                .filter_map(|c| c.cgroup_path.clone())
                .collect();
            (ids, cgroups, sandbox.cell_name.clone())
        };

        for cid in container_ids {
            if let Err(err) = self.stop_container_internal(&cid, 0).await {
                warn!(
                    sandbox_id = %sandbox_id,
                    container_id = %cid,
                    error = %err,
                    "error stopping container during sandbox stop"
                );
            }
        }

        // Remove child container cgroup v2 directories before freeing the pod
        // cell so `Cgroup::delete()` can rmdir the parent cell cgroup cleanly.
        for cg_path in container_cgroups {
            let _ = tokio::task::spawn_blocking(move || {
                if let Ok(manager) =
                    CgroupV2Manager::new(DEFAULT_CGROUP_ROOT.into(), cg_path)
                {
                    let _ = manager.remove();
                }
            })
            .await;
        }

        if let Some(ref cell_name) = cell_name {
            self.cell_service.free_cri_cell(cell_name).await.map_err(|e| {
                RuntimeServiceError::KillError {
                    sandbox_id: sandbox_id.to_string(),
                    error: e.message().to_string(),
                }
            })?;
        }

        let mut sandboxes = self.sandboxes.lock().await;
        if let Ok(sandbox) = sandboxes.get_mut(sandbox_id) {
            sandbox.mark_not_ready();
        }

        Ok(())
    }

    async fn collect_container_stats(
        managed: &ManagedContainer,
    ) -> Result<ContainerStats, Status> {
        let timestamp = now_unix_nanos();
        let cg_stats = match managed.cgroup_path.clone() {
            Some(cg_path) => read_cgroup_v2_stats(cg_path).await.ok(),
            None => None,
        };

        let (cpu, memory) = match cg_stats {
            Some(stats) => map_cgroup_stats_to_cri(timestamp, &stats),
            None => (
                CpuUsage { timestamp, ..Default::default() },
                MemoryUsage { timestamp, ..Default::default() },
            ),
        };

        Ok(ContainerStats {
            attributes: Some(ContainerAttributes {
                id: managed.id.clone(),
                metadata: managed.metadata.clone(),
                labels: managed.labels.clone(),
                annotations: managed.annotations.clone(),
            }),
            cpu: Some(cpu),
            memory: Some(memory),
            ..Default::default()
        })
    }

    async fn collect_pod_sandbox_stats(
        sandbox: &Sandbox,
    ) -> Result<PodSandboxStats, Status> {
        let timestamp = now_unix_nanos();
        let cg_stats = match sandbox.cgroup_path.clone() {
            Some(cg_path) => read_cgroup_v2_stats(cg_path).await.ok(),
            None => None,
        };

        let (cpu, memory, process_count) = match cg_stats {
            Some(stats) => {
                let (cpu, memory) = map_cgroup_stats_to_cri(timestamp, &stats);
                (cpu, memory, stats.pids.current)
            }
            None => (
                CpuUsage { timestamp, ..Default::default() },
                MemoryUsage { timestamp, ..Default::default() },
                0,
            ),
        };

        let mut container_stats = Vec::with_capacity(sandbox.containers.len());
        for container in sandbox.containers.values() {
            container_stats
                .push(Self::collect_container_stats(container).await?);
        }

        Ok(PodSandboxStats {
            attributes: Some(PodSandboxAttributes {
                id: sandbox.id().to_string(),
                metadata: sandbox.metadata.clone(),
                labels: sandbox.labels.clone(),
                annotations: sandbox.annotations.clone(),
            }),
            linux: Some(LinuxPodSandboxStats {
                cpu: Some(cpu),
                memory: Some(memory),
                network: None,
                process: Some(ProcessUsage {
                    timestamp,
                    process_count: Some(UInt64Value { value: process_count }),
                }),
                containers: container_stats,
                ..Default::default()
            }),
            windows: None,
        })
    }
}

#[tonic::async_trait]
impl runtime_service_server::RuntimeService for RuntimeService {
    async fn version(
        &self,
        _request: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: CRI_API_VERSION.to_string(),
            runtime_name: RUNTIME_NAME.to_string(),
            runtime_version: env!("CARGO_PKG_VERSION").to_string(),
            runtime_api_version: RUNTIME_API_VERSION.to_string(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        let req = request.into_inner();
        let config = req.config.ok_or_else(|| {
            Status::invalid_argument("PodSandboxConfig is required")
        })?;
        if config.windows.is_some() {
            return Err(Status::unimplemented(
                "Windows pod sandboxes are not supported",
            ));
        }
        if config.metadata.is_none() {
            return Err(Status::invalid_argument(
                "PodSandboxConfig.metadata is required",
            ));
        }

        let sandbox_id = format!("cri-pod-{}", Uuid::new_v4().simple());
        let sandbox_dir = self
            .store
            .layout()
            .runtime_dir()
            .join("cri")
            .join("sandboxes")
            .join(&sandbox_id);

        let shared_paths =
            prepare_sandbox_shared_files(&sandbox_dir, &config).await?;
        let proto_cell = build_sandbox_cell(&sandbox_id, &config);

        let (cell_name, pod_pid, cgroup_path) =
            match self.cell_service.allocate_cri_cell(proto_cell).await {
                Ok(allocated) => allocated,
                Err(err) => {
                    let _ = tokio::fs::remove_dir_all(&sandbox_dir).await;
                    return Err(err);
                }
            };

        // Persist the translated pod sandbox OCI spec for inspection.
        let readonly_sandbox = config
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .is_some_and(|s| s.readonly_rootfs);
        let mut pod_oci_builder = AuraeOCIBuilder::new()
            .overload_pod_sandbox_config(config.clone())
            .with_cgroups_path(cgroup_path.clone())
            .with_rootfs(sandbox_dir.join("rootfs"), readonly_sandbox);
        if let Some(ref p) = shared_paths.resolv_conf {
            pod_oci_builder = pod_oci_builder.with_resolv_conf(p.clone());
        }
        if let Some(ref p) = shared_paths.hosts {
            pod_oci_builder = pod_oci_builder.with_hosts_file(p.clone());
        }
        if let Some(ref p) = shared_paths.shm {
            pod_oci_builder = pod_oci_builder.with_shared_shm(p.clone());
        }
        if let Ok(pod_spec) = pod_oci_builder.build()
            && let Ok(spec_bytes) = serde_json::to_vec_pretty(&pod_spec)
        {
            let _ =
                tokio::fs::write(sandbox_dir.join("config.json"), &spec_bytes)
                    .await;
        }

        let sandbox =
            SandboxBuilder::new(sandbox_id.clone(), LibContainer::default())
                .with_config(&config)
                .with_runtime_handler(req.runtime_handler)
                .with_cell_name(cell_name.clone())
                .with_cgroup_path(cgroup_path)
                .with_sandbox_dir(sandbox_dir.clone())
                .with_pod_pid(pod_pid)
                .with_shared_paths(shared_paths)
                .build();

        let insert_res = {
            let mut sandboxes = self.sandboxes.lock().await;
            sandboxes.add(sandbox_id.clone(), sandbox)
        };
        if let Err(err) = insert_res {
            let _ = self.cell_service.free_cri_cell(&cell_name).await;
            let _ = tokio::fs::remove_dir_all(&sandbox_dir).await;
            return Err(err.into());
        }

        Ok(Response::new(RunPodSandboxResponse { pod_sandbox_id: sandbox_id }))
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        let sandbox_id = request.into_inner().pod_sandbox_id;
        self.stop_sandbox_internal(&sandbox_id).await?;
        Ok(Response::new(StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        let sandbox_id = request.into_inner().pod_sandbox_id;
        let (is_ready, container_ids, sandbox_dir) = {
            let sandboxes = self.sandboxes.lock().await;
            let sandbox = sandboxes.get(&sandbox_id)?;
            (
                sandbox.state == PodSandboxState::SandboxReady,
                sandbox.containers.keys().cloned().collect::<Vec<_>>(),
                sandbox.sandbox_dir.clone(),
            )
        };

        if is_ready {
            self.stop_sandbox_internal(&sandbox_id).await?;
        }

        for cid in container_ids {
            if let Err(err) = self.remove_container_internal(&cid).await {
                warn!(
                    sandbox_id = %sandbox_id,
                    container_id = %cid,
                    error = %err,
                    "error removing container during sandbox removal"
                );
            }
        }

        {
            let mut sandboxes = self.sandboxes.lock().await;
            sandboxes.remove(&sandbox_id)?;
        }

        if let Some(dir) = sandbox_dir {
            let _ = tokio::fs::remove_dir_all(&dir).await;
        }

        Ok(Response::new(RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let req = request.into_inner();
        let container_ids: Vec<String> = {
            let sandboxes = self.sandboxes.lock().await;
            let sandbox = sandboxes.get(&req.pod_sandbox_id)?;
            sandbox.containers.keys().cloned().collect()
        };
        if !container_ids.is_empty() {
            self.refresh_running_containers(Some(&container_ids)).await?;
        }

        let sandboxes = self.sandboxes.lock().await;
        let sandbox = sandboxes.get(&req.pod_sandbox_id)?;

        let status = sandbox.to_cri_status();
        let containers_statuses =
            sandbox.containers.values().map(|c| c.to_cri_status()).collect();
        let mut info = HashMap::new();
        if req.verbose {
            let _ = info.insert(
                "info".to_string(),
                serde_json::json!({
                    "cellName": sandbox.cell_name,
                    "pid": sandbox.pod_pid,
                    "cgroupPath": sandbox.cgroup_path,
                    "sandboxDir": sandbox.sandbox_dir,
                })
                .to_string(),
            );
        }

        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(status),
            info,
            containers_statuses,
            timestamp: now_unix_nanos(),
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        let filter = request.into_inner().filter;
        let sandboxes = self.sandboxes.lock().await;
        let items = sandboxes
            .list_filtered(filter.as_ref())
            .into_iter()
            .map(Sandbox::to_cri_pod_sandbox)
            .collect();
        Ok(Response::new(ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let req = request.into_inner();
        let config = req.config.ok_or_else(|| {
            Status::invalid_argument("ContainerConfig is required")
        })?;
        if config.windows.is_some() {
            return Err(Status::unimplemented(
                "Windows containers are not supported",
            ));
        }
        let image_spec = config.image.clone().ok_or_else(|| {
            Status::invalid_argument("ContainerConfig.image is required")
        })?;
        if image_spec.image.is_empty() {
            return Err(Status::invalid_argument(
                "ContainerConfig.image.image must not be empty",
            ));
        }

        let (pod_namespaces, shared_paths, hostname, sandbox_cgroup) = {
            let sandboxes = self.sandboxes.lock().await;
            let sandbox = sandboxes.get(&req.pod_sandbox_id)?;
            if sandbox.state != PodSandboxState::SandboxReady {
                return Err(RuntimeServiceError::SandboxNotReady {
                    sandbox_id: req.pod_sandbox_id,
                }
                .into());
            }
            (
                sandbox.pod_namespace_paths(),
                sandbox.shared_paths.clone(),
                sandbox.hostname.clone(),
                sandbox.cgroup_path.clone(),
            )
        };

        let (image_config, layer_dirs) = self
            .store
            .resolve_image_layers(&image_spec.image)
            .await
            .map_err(RuntimeServiceError::from)?;
        let image_ref = self
            .store
            .image_status(&image_spec.image)
            .await
            .map_err(RuntimeServiceError::from)?
            .map(|(rec, _)| rec.id)
            .unwrap_or_else(|| image_spec.image.clone());

        let container_id = format!("cri-ctr-{}", Uuid::new_v4().simple());
        let readonly_rootfs = config
            .linux
            .as_ref()
            .and_then(|l| l.security_context.as_ref())
            .is_some_and(|s| s.readonly_rootfs);

        let log_path = resolve_container_log_path(
            self.store.layout().runtime_dir(),
            &req.pod_sandbox_id,
            &container_id,
            shared_paths.log_directory.as_deref(),
            &config.log_path,
        )?;

        let snapshotter = self.store.snapshotter().clone();
        let cid_for_mount = container_id.clone();
        let rootfs_path = tokio::task::spawn_blocking(move || {
            snapshotter.prepare_container_rootfs(
                &cid_for_mount,
                &layer_dirs,
                readonly_rootfs,
            )
        })
        .await
        .map_err(|e| Status::internal(format!("join error: {e}")))?
        .map_err(RuntimeServiceError::from)?;

        let bundle_dir = self
            .store
            .layout()
            .container_bundle_dir(&container_id)
            .map_err(RuntimeServiceError::from)?;
        let state_root = self
            .store
            .layout()
            .container_runtime_dir(&container_id)
            .map_err(RuntimeServiceError::from)?
            .join("state");

        let container_cgroup = match sandbox_cgroup {
            Some(sb_cg) => PathBuf::from(format!(
                "/{}/{}",
                sb_cg.to_string_lossy().trim_start_matches('/'),
                container_id
            )),
            None => PathBuf::from(format!("/{container_id}")),
        };

        let spec_options = ContainerSpecOptions {
            rootfs_path: rootfs_path.clone(),
            cgroups_path: Some(container_cgroup.clone()),
            pod_namespaces,
            resolv_conf_path: shared_paths.resolv_conf,
            hosts_path: shared_paths.hosts,
            shm_path: shared_paths.shm,
            hostname: (!hostname.is_empty()).then_some(hostname),
        };

        let spec = match AuraeOCIBuilder::build_container_spec(
            &config,
            Some(&image_config),
            &spec_options,
        ) {
            Ok(s) => s,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(err.into());
            }
        };

        let spec_json = match serde_json::to_vec_pretty(&spec) {
            Ok(bytes) => bytes,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to serialize OCI config.json: {err}"
                )));
            }
        };

        if let Err(err) =
            tokio::fs::write(bundle_dir.join("config.json"), &spec_json).await
        {
            cleanup_rootfs_best_effort(&self.store, &container_id).await;
            return Err(Status::internal(format!(
                "failed to write OCI config.json: {err}"
            )));
        }

        let (stdout_r, stdout_w) = match pipe2(OFlag::O_CLOEXEC) {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to create stdout pipe: {err}"
                )));
            }
        };
        let (stderr_r, stderr_w) = match pipe2(OFlag::O_CLOEXEC) {
            Ok(pair) => pair,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to create stderr pipe: {err}"
                )));
            }
        };

        let stdout_rx = match AsyncPipeReceiver::from_owned_fd(stdout_r) {
            Ok(rx) => rx,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to register async stdout pipe: {err}"
                )));
            }
        };
        let stderr_rx = match AsyncPipeReceiver::from_owned_fd(stderr_r) {
            Ok(rx) => rx,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to register async stderr pipe: {err}"
                )));
            }
        };

        let log_channel = LogChannel::new(format!("cri::{container_id}"));
        let logger = match CriLogger::start(
            log_path.clone(),
            Some(stdout_rx),
            Some(stderr_rx),
            Some(log_channel.clone()),
        )
        .await
        {
            Ok(l) => l,
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                return Err(Status::internal(format!(
                    "failed to start CRI logger: {err}"
                )));
            }
        };

        let cid_build = container_id.clone();
        let state_root_build = state_root.clone();
        let bundle_dir_build = bundle_dir.clone();
        let lib_container = match tokio::task::spawn_blocking(move || {
            let builder =
                ContainerBuilder::new(cid_build, SyscallType::default())
                    .with_root_path(state_root_build)?
                    .with_stdout(stdout_w)
                    .with_stderr(stderr_w);
            let (container, _pty) = builder
                .as_init(bundle_dir_build)
                .with_systemd(false)
                .build()?;
            Ok::<LibContainer, libcontainer::error::LibcontainerError>(
                container,
            )
        })
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(err)) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                let _ = tokio::fs::remove_dir_all(&state_root).await;
                return Err(Status::internal(format!(
                    "failed to create container via libcontainer: {err}"
                )));
            }
            Err(err) => {
                cleanup_rootfs_best_effort(&self.store, &container_id).await;
                let _ = tokio::fs::remove_dir_all(&state_root).await;
                return Err(Status::internal(format!("join error: {err}")));
            }
        };

        let stop_signal = resolve_stop_signal_name(
            config.stop_signal,
            image_config
                .config()
                .as_ref()
                .and_then(|c| c.stop_signal().as_deref()),
        );

        let mut managed = ManagedContainer::new(
            container_id.clone(),
            req.pod_sandbox_id.clone(),
            config.metadata,
            Some(image_spec),
            image_ref,
            log_path,
            state_root.clone(),
        );
        managed.labels = config.labels;
        managed.annotations = config.annotations;
        managed.mounts = config.mounts;
        managed.container = Some(lib_container.clone());
        managed.cgroup_path = Some(container_cgroup);
        managed.stop_signal = stop_signal;
        managed.logger = Some(logger);
        managed.log_channel = Some(log_channel);

        let add_res = {
            let mut sandboxes = self.sandboxes.lock().await;
            sandboxes.add_container(managed)
        };
        if let Err(err) = add_res {
            let mut c = lib_container;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = c.delete(true);
            })
            .await;
            cleanup_rootfs_best_effort(&self.store, &container_id).await;
            let _ = tokio::fs::remove_dir_all(&state_root).await;
            return Err(err.into());
        }

        Ok(Response::new(CreateContainerResponse { container_id }))
    }

    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let container_id = request.into_inner().container_id;
        let (lib_container, log_channel) = {
            let sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container(&container_id)?;
            if managed.state != ContainerState::ContainerCreated {
                return Err(Status::failed_precondition(format!(
                    "container '{container_id}' is not in created state"
                )));
            }
            let container = managed.container.clone().ok_or_else(|| {
                Status::internal(format!(
                    "container '{container_id}' has no libcontainer handle"
                ))
            })?;
            (container, managed.log_channel.clone())
        };

        let mut container = tokio::task::spawn_blocking(move || {
            let mut c = lib_container;
            c.start()?;
            let _ = c.refresh_state();
            Ok::<LibContainer, libcontainer::error::LibcontainerError>(c)
        })
        .await
        .map_err(|e| Status::internal(format!("join error: {e}")))?
        .map_err(|e| {
            Status::internal(format!(
                "failed to start container '{container_id}': {e}"
            ))
        })?;

        let _ = container.refresh_state();
        let pid = container.pid().map(|p| p.as_raw());
        if let (Some(pid), Some(channel)) = (pid, log_channel)
            && let Err(err) = self
                .observe_service
                .register_sub_process_channel(
                    pid,
                    LogChannelType::Stdout,
                    channel,
                )
                .await
        {
            warn!(
                container_id = %container_id,
                pid = pid,
                error = %err,
                "failed to register CRI container log channel with ObserveService"
            );
        }

        let mut sandboxes = self.sandboxes.lock().await;
        let managed = sandboxes.get_container_mut(&container_id)?;
        managed.observe_pid = pid;
        managed.mark_started(now_unix_nanos(), Some(container), None);

        Ok(Response::new(StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let req = request.into_inner();
        self.stop_container_internal(&req.container_id, req.timeout).await?;
        Ok(Response::new(StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let container_id = request.into_inner().container_id;
        self.remove_container_internal(&container_id).await?;
        Ok(Response::new(RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let filter = request.into_inner().filter;
        self.refresh_running_containers(None).await?;
        let sandboxes = self.sandboxes.lock().await;
        let containers = sandboxes
            .list_containers_filtered(filter.as_ref())
            .into_iter()
            .map(ManagedContainer::to_cri_container)
            .collect();
        Ok(Response::new(ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let req = request.into_inner();
        {
            let sandboxes = self.sandboxes.lock().await;
            let _ = sandboxes.get_container(&req.container_id)?;
        }
        self.refresh_running_containers(Some(std::slice::from_ref(
            &req.container_id,
        )))
        .await?;

        let sandboxes = self.sandboxes.lock().await;
        let managed = sandboxes.get_container(&req.container_id)?;
        let parent_sandbox_id = sandboxes
            .get_sandbox_for_container(&req.container_id)
            .ok()
            .map(|sb| sb.id().to_string());
        let status = managed.to_cri_status();
        let mut info = HashMap::new();
        if req.verbose {
            let _ = info.insert(
                "info".to_string(),
                serde_json::json!({
                    "pid": managed.container.as_ref().and_then(|c| c.pid()).map(|p| p.as_raw()),
                    "sandboxId": parent_sandbox_id,
                    "cgroupPath": managed.cgroup_path,
                    "rootPath": managed.root_path,
                    "loggerPath": managed.logger.as_ref().map(|l| l.log_path()),
                })
                .to_string(),
            );
        }

        Ok(Response::new(ContainerStatusResponse {
            status: Some(status),
            info,
        }))
    }

    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let req = request.into_inner();
        let linux_res = req.linux.ok_or_else(|| {
            Status::invalid_argument(
                "UpdateContainerResourcesRequest.linux is required",
            )
        })?;

        let cgroup_path = {
            let sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container(&req.container_id)?;
            managed.cgroup_path.clone().ok_or_else(|| {
                Status::failed_precondition(format!(
                    "container '{}' has no cgroup path",
                    req.container_id
                ))
            })?
        };

        let (oci_resources, oom_score_adj) =
            translate_resources_for_update(&linux_res)?;

        tokio::task::spawn_blocking(move || {
            let manager =
                CgroupV2Manager::new(DEFAULT_CGROUP_ROOT.into(), cgroup_path)
                    .map_err(|e| {
                    Status::internal(format!(
                        "failed to open container cgroup v2 manager: {e}"
                    ))
                })?;
            let opt = ControllerOpt {
                resources: &oci_resources,
                disable_oom_killer: false,
                oom_score_adj,
                freezer_state: None,
            };
            manager.apply(&opt).map_err(|e| {
                Status::internal(format!(
                    "failed to apply updated cgroup v2 resources: {e}"
                ))
            })
        })
        .await
        .map_err(|e| Status::internal(format!("join error: {e}")))??;

        Ok(Response::new(UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        let container_id = request.into_inner().container_id;
        let logger = {
            let sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container(&container_id)?;
            managed.logger.clone()
        };

        let logger = logger.ok_or_else(|| {
            Status::failed_precondition(format!(
                "container '{container_id}' has no active log streamer"
            ))
        })?;

        logger.reopen().await.map_err(|e| {
            Status::internal(format!(
                "failed to reopen log for container '{container_id}': {e}"
            ))
        })?;

        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        let req = request.into_inner();
        if req.cmd.is_empty() {
            return Err(Status::invalid_argument(
                "ExecSyncRequest.cmd must not be empty",
            ));
        }

        let root_path = {
            let sandboxes = self.sandboxes.lock().await;
            let managed = sandboxes.get_container(&req.container_id)?;
            if managed.state != ContainerState::ContainerRunning {
                return Err(RuntimeServiceError::ContainerNotRunning {
                    container_id: req.container_id,
                }
                .into());
            }
            managed.root_path.clone()
        };

        let (stdout_r, stdout_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| {
            Status::internal(format!("failed to create exec stdout pipe: {e}"))
        })?;
        let (stderr_r, stderr_w) = pipe2(OFlag::O_CLOEXEC).map_err(|e| {
            Status::internal(format!("failed to create exec stderr pipe: {e}"))
        })?;

        let stdout_rx = AsyncPipeReceiver::from_owned_fd(stdout_r)
            .map_err(|e| Status::internal(format!("async stdout pipe: {e}")))?;
        let stderr_rx = AsyncPipeReceiver::from_owned_fd(stderr_r)
            .map_err(|e| Status::internal(format!("async stderr pipe: {e}")))?;

        let cid = req.container_id.clone();
        let cmd = req.cmd;
        let (pid, _pty) = tokio::task::spawn_blocking(move || {
            ContainerBuilder::new(cid, SyscallType::default())
                .with_root_path(root_path)?
                .with_stdout(stdout_w)
                .with_stderr(stderr_w)
                .as_tenant()
                .with_detach(true)
                .with_container_args(cmd)
                .build()
        })
        .await
        .map_err(|e| Status::internal(format!("join error: {e}")))?
        .map_err(|e| {
            Status::internal(format!(
                "failed to exec inside container '{}': {e}",
                req.container_id
            ))
        })?;

        let wait_and_read = async move {
            let stdout_fut = read_capped(stdout_rx, EXEC_SYNC_MAX_OUTPUT_BYTES);
            let stderr_fut = read_capped(stderr_rx, EXEC_SYNC_MAX_OUTPUT_BYTES);
            let wait_fut = tokio::task::spawn_blocking(move || {
                loop {
                    match waitpid(pid, None) {
                        Ok(status) => return Ok(status),
                        Err(nix::errno::Errno::EINTR) => continue,
                        Err(err) => return Err(err),
                    }
                }
            });

            let (stdout_res, stderr_res, wait_res) =
                tokio::join!(stdout_fut, stderr_fut, wait_fut);
            let stdout = stdout_res.map_err(|e| {
                Status::internal(format!("exec stdout read error: {e}"))
            })?;
            let stderr = stderr_res.map_err(|e| {
                Status::internal(format!("exec stderr read error: {e}"))
            })?;
            let exit_code = match wait_res
                .map_err(|e| Status::internal(format!("join error: {e}")))?
                .map_err(|e| Status::internal(format!("waitpid error: {e}")))?
            {
                WaitStatus::Exited(_, code) => code,
                WaitStatus::Signaled(_, sig, _) => 128 + sig as i32,
                _ => -1,
            };
            Ok::<ExecSyncResponse, Status>(ExecSyncResponse {
                stdout: Bytes::from(stdout),
                stderr: Bytes::from(stderr),
                exit_code,
            })
        };

        let response = if req.timeout > 0 {
            match tokio::time::timeout(
                Duration::from_secs(req.timeout as u64),
                wait_and_read,
            )
            .await
            {
                Ok(res) => res?,
                Err(_) => {
                    let _ = kill(pid, NixSignal::SIGKILL);
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = waitpid(pid, None);
                    })
                    .await;
                    return Err(Status::deadline_exceeded(format!(
                        "exec_sync timed out after {}s",
                        req.timeout
                    )));
                }
            }
        } else {
            wait_and_read.await?
        };

        Ok(Response::new(response))
    }

    async fn exec(
        &self,
        _request: Request<ExecRequest>,
    ) -> Result<Response<ExecResponse>, Status> {
        Err(Status::unimplemented("CRI streaming exec is not implemented"))
    }

    async fn attach(
        &self,
        _request: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        Err(Status::unimplemented("CRI streaming attach is not implemented"))
    }

    async fn port_forward(
        &self,
        _request: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        Err(Status::unimplemented("CRI port_forward is not implemented"))
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let container_id = request.into_inner().container_id;
        let managed = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes.get_container(&container_id)?.clone()
        };
        let stats = Self::collect_container_stats(&managed).await?;
        Ok(Response::new(ContainerStatsResponse { stats: Some(stats) }))
    }

    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let containers: Vec<ManagedContainer> = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list_containers()
                .into_iter()
                .filter(|c| {
                    filter
                        .as_ref()
                        .is_none_or(|f| matches_container_stats(c, f))
                })
                .cloned()
                .collect()
        };

        let mut stats = Vec::with_capacity(containers.len());
        for container in &containers {
            stats.push(Self::collect_container_stats(container).await?);
        }
        Ok(Response::new(ListContainerStatsResponse { stats }))
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let sandbox_id = request.into_inner().pod_sandbox_id;
        let sandbox = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes.get(&sandbox_id)?.clone()
        };
        let stats = Self::collect_pod_sandbox_stats(&sandbox).await?;
        Ok(Response::new(PodSandboxStatsResponse { stats: Some(stats) }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let filter = request.into_inner().filter;
        let matched: Vec<Sandbox> = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list()?
                .into_iter()
                .filter(|sb| {
                    filter.as_ref().is_none_or(|f| matches_sandbox_stats(sb, f))
                })
                .cloned()
                .collect()
        };

        let mut stats = Vec::with_capacity(matched.len());
        for sandbox in &matched {
            stats.push(Self::collect_pod_sandbox_stats(sandbox).await?);
        }
        Ok(Response::new(ListPodSandboxStatsResponse { stats }))
    }

    async fn update_runtime_config(
        &self,
        _request: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        Err(Status::unimplemented(
            "CRI update_runtime_config is not implemented",
        ))
    }

    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let req = request.into_inner();
        let conditions = vec![
            RuntimeCondition {
                r#type: "RuntimeReady".to_string(),
                status: true,
                reason: String::new(),
                message: String::new(),
            },
            RuntimeCondition {
                r#type: "NetworkReady".to_string(),
                status: true,
                reason: String::new(),
                message: String::new(),
            },
        ];

        let mut info = HashMap::new();
        if req.verbose {
            let _ = info.insert(
                "config".to_string(),
                serde_json::json!({
                    "runtimeName": RUNTIME_NAME,
                    "runtimeVersion": env!("CARGO_PKG_VERSION"),
                    "cgroupDriver": "cgroupfs",
                    "libraryDir": self.store.layout().library_dir(),
                    "runtimeDir": self.store.layout().runtime_dir(),
                })
                .to_string(),
            );
        }

        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus { conditions }),
            info,
            runtime_handlers: Vec::new(),
            features: None,
        }))
    }

    async fn checkpoint_container(
        &self,
        _request: Request<CheckpointContainerRequest>,
    ) -> Result<Response<CheckpointContainerResponse>, Status> {
        Err(Status::unimplemented(
            "CRI checkpoint_container is not implemented",
        ))
    }

    type GetContainerEventsStream =
        ReceiverStream<Result<ContainerEventResponse, Status>>;

    async fn get_container_events(
        &self,
        _request: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetContainerEventsStream>, Status> {
        Err(Status::unimplemented(
            "CRI get_container_events is not implemented",
        ))
    }

    async fn list_metric_descriptors(
        &self,
        _request: Request<ListMetricDescriptorsRequest>,
    ) -> Result<Response<ListMetricDescriptorsResponse>, Status> {
        Err(Status::unimplemented(
            "CRI list_metric_descriptors is not implemented",
        ))
    }

    async fn list_pod_sandbox_metrics(
        &self,
        _request: Request<ListPodSandboxMetricsRequest>,
    ) -> Result<Response<ListPodSandboxMetricsResponse>, Status> {
        Err(Status::unimplemented(
            "CRI list_pod_sandbox_metrics is not implemented",
        ))
    }

    type StreamPodSandboxesStream =
        ReceiverStream<Result<StreamPodSandboxesResponse, Status>>;

    async fn stream_pod_sandboxes(
        &self,
        request: Request<StreamPodSandboxesRequest>,
    ) -> Result<Response<Self::StreamPodSandboxesStream>, Status> {
        let filter = request.into_inner().filter;
        let pod_sandboxes = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list_filtered(filter.as_ref())
                .into_iter()
                .map(Sandbox::to_cri_pod_sandbox)
                .collect()
        };
        Ok(Response::new(stream_in_batches(pod_sandboxes, |batch| {
            StreamPodSandboxesResponse { pod_sandboxes: batch }
        })))
    }

    type StreamContainersStream =
        ReceiverStream<Result<StreamContainersResponse, Status>>;

    async fn stream_containers(
        &self,
        request: Request<StreamContainersRequest>,
    ) -> Result<Response<Self::StreamContainersStream>, Status> {
        let filter = request.into_inner().filter;
        self.refresh_running_containers(None).await?;
        let containers = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list_containers_filtered(filter.as_ref())
                .into_iter()
                .map(ManagedContainer::to_cri_container)
                .collect()
        };
        Ok(Response::new(stream_in_batches(containers, |batch| {
            StreamContainersResponse { containers: batch }
        })))
    }

    type StreamContainerStatsStream =
        ReceiverStream<Result<StreamContainerStatsResponse, Status>>;

    async fn stream_container_stats(
        &self,
        request: Request<StreamContainerStatsRequest>,
    ) -> Result<Response<Self::StreamContainerStatsStream>, Status> {
        let filter = request.into_inner().filter;
        let containers: Vec<ManagedContainer> = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list_containers()
                .into_iter()
                .filter(|c| {
                    filter
                        .as_ref()
                        .is_none_or(|f| matches_container_stats(c, f))
                })
                .cloned()
                .collect()
        };
        let mut container_stats = Vec::with_capacity(containers.len());
        for container in &containers {
            container_stats
                .push(Self::collect_container_stats(container).await?);
        }
        Ok(Response::new(stream_in_batches(container_stats, |batch| {
            StreamContainerStatsResponse { container_stats: batch }
        })))
    }

    type StreamPodSandboxStatsStream =
        ReceiverStream<Result<StreamPodSandboxStatsResponse, Status>>;

    async fn stream_pod_sandbox_stats(
        &self,
        request: Request<StreamPodSandboxStatsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxStatsStream>, Status> {
        let filter = request.into_inner().filter;
        let matched: Vec<Sandbox> = {
            let sandboxes = self.sandboxes.lock().await;
            sandboxes
                .list()?
                .into_iter()
                .filter(|sb| {
                    filter.as_ref().is_none_or(|f| matches_sandbox_stats(sb, f))
                })
                .cloned()
                .collect()
        };
        let mut pod_sandbox_stats = Vec::with_capacity(matched.len());
        for sandbox in &matched {
            pod_sandbox_stats
                .push(Self::collect_pod_sandbox_stats(sandbox).await?);
        }
        Ok(Response::new(stream_in_batches(pod_sandbox_stats, |batch| {
            StreamPodSandboxStatsResponse { pod_sandbox_stats: batch }
        })))
    }

    async fn checkpoint_pod(
        &self,
        _request: Request<CheckpointPodRequest>,
    ) -> Result<Response<CheckpointPodResponse>, Status> {
        Err(Status::unimplemented("CRI checkpoint_pod is not implemented"))
    }

    async fn restore_pod(
        &self,
        _request: Request<RestorePodRequest>,
    ) -> Result<Response<RestorePodResponse>, Status> {
        Err(Status::unimplemented("CRI restore_pod is not implemented"))
    }

    type StreamPodSandboxMetricsStream =
        ReceiverStream<Result<StreamPodSandboxMetricsResponse, Status>>;

    async fn stream_pod_sandbox_metrics(
        &self,
        _request: Request<StreamPodSandboxMetricsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxMetricsStream>, Status> {
        Err(Status::unimplemented(
            "CRI stream_pod_sandbox_metrics is not implemented",
        ))
    }

    async fn runtime_config(
        &self,
        _request: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration {
                cgroup_driver: CgroupDriver::Cgroupfs as i32,
            }),
        }))
    }

    async fn update_pod_sandbox_resources(
        &self,
        _request: Request<UpdatePodSandboxResourcesRequest>,
    ) -> Result<Response<UpdatePodSandboxResourcesResponse>, Status> {
        Err(Status::unimplemented(
            "CRI update_pod_sandbox_resources is not implemented",
        ))
    }
}

async fn prepare_sandbox_shared_files(
    sandbox_dir: &Path,
    config: &PodSandboxConfig,
) -> Result<SandboxSharedPaths, Status> {
    tokio::fs::create_dir_all(sandbox_dir).await.map_err(|e| {
        Status::internal(format!(
            "failed to create sandbox dir {}: {e}",
            sandbox_dir.display()
        ))
    })?;

    let shm_dir = sandbox_dir.join("shm");
    tokio::fs::create_dir_all(&shm_dir).await.map_err(|e| {
        Status::internal(format!(
            "failed to create sandbox shm dir {}: {e}",
            shm_dir.display()
        ))
    })?;
    let _ = tokio::fs::set_permissions(
        &shm_dir,
        std::fs::Permissions::from_mode(0o1777),
    )
    .await;

    let resolv_conf_path = sandbox_dir.join("resolv.conf");
    let resolv_body = match config.dns_config.as_ref() {
        Some(dns) => render_resolv_conf(dns),
        None => tokio::fs::read_to_string("/etc/resolv.conf")
            .await
            .unwrap_or_default(),
    };
    tokio::fs::write(&resolv_conf_path, resolv_body).await.map_err(|e| {
        Status::internal(format!(
            "failed to write {}: {e}",
            resolv_conf_path.display()
        ))
    })?;

    let hosts_path = sandbox_dir.join("hosts");
    let mut hosts_body = String::from(
        "127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n",
    );
    if !config.hostname.is_empty() {
        hosts_body.push_str(&format!("127.0.0.1\t{}\n", config.hostname));
    }
    tokio::fs::write(&hosts_path, hosts_body).await.map_err(|e| {
        Status::internal(format!(
            "failed to write {}: {e}",
            hosts_path.display()
        ))
    })?;

    let log_directory = (!config.log_directory.is_empty())
        .then(|| PathBuf::from(&config.log_directory));

    Ok(SandboxSharedPaths {
        resolv_conf: Some(resolv_conf_path),
        hosts: Some(hosts_path),
        shm: Some(shm_dir),
        log_directory,
    })
}

fn build_sandbox_cell(
    sandbox_id: &str,
    config: &PodSandboxConfig,
) -> ProtoCell {
    let linux = config.linux.as_ref();
    let ns_opts = linux
        .and_then(|l| l.security_context.as_ref())
        .and_then(|s| s.namespace_options.as_ref());

    let net_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.network).ok())
        .unwrap_or(NamespaceMode::Pod);
    let pid_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.pid).ok())
        .unwrap_or(NamespaceMode::Pod);
    let ipc_mode = ns_opts
        .and_then(|o| NamespaceMode::try_from(o.ipc).ok())
        .unwrap_or(NamespaceMode::Pod);

    let (cpu, cpuset, memory) = match linux.and_then(|l| l.resources.as_ref()) {
        Some(res) => map_pod_resources_to_cell_controllers(res),
        None => (None, None, None),
    };

    ProtoCell {
        name: sandbox_id.to_string(),
        cpu,
        cpuset,
        memory,
        isolate_process: pid_mode != NamespaceMode::Node
            || ipc_mode != NamespaceMode::Node,
        isolate_network: net_mode != NamespaceMode::Node,
    }
}

fn map_pod_resources_to_cell_controllers(
    res: &LinuxContainerResources,
) -> (Option<CpuController>, Option<CpusetController>, Option<MemoryController>)
{
    let weight = (res.cpu_shares > 0)
        .then(|| convert_cpu_shares_to_cgroup_v2_weight(res.cpu_shares as u64));
    let max = (res.cpu_quota > 0).then_some(res.cpu_quota);
    let period = (res.cpu_period > 0).then_some(res.cpu_period as u64);
    let cpu = (weight.is_some() || max.is_some() || period.is_some())
        .then_some(CpuController { weight, max, period });

    let cpus = (!res.cpuset_cpus.is_empty()).then(|| res.cpuset_cpus.clone());
    let mems = (!res.cpuset_mems.is_empty()).then(|| res.cpuset_mems.clone());
    let cpuset = (cpus.is_some() || mems.is_some())
        .then_some(CpusetController { cpus, mems });

    let mem_max =
        (res.memory_limit_in_bytes > 0).then_some(res.memory_limit_in_bytes);
    let mem_min =
        res.unified.get("memory.min").and_then(|v| v.parse::<i64>().ok());
    let mem_low =
        res.unified.get("memory.low").and_then(|v| v.parse::<i64>().ok());
    let mem_high =
        res.unified.get("memory.high").and_then(|v| v.parse::<i64>().ok());
    let memory = (mem_max.is_some()
        || mem_min.is_some()
        || mem_low.is_some()
        || mem_high.is_some())
    .then_some(MemoryController {
        min: mem_min,
        low: mem_low,
        high: mem_high,
        max: mem_max,
    });

    (cpu, cpuset, memory)
}

fn resolve_container_log_path(
    runtime_dir: &Path,
    sandbox_id: &str,
    container_id: &str,
    pod_log_dir: Option<&Path>,
    relative_log_path: &str,
) -> Result<PathBuf, Status> {
    let base_dir = match pod_log_dir {
        Some(dir) if !dir.as_os_str().is_empty() => dir.to_path_buf(),
        _ => runtime_dir.join("cri").join("logs").join(sandbox_id),
    };

    if relative_log_path.is_empty() {
        return Ok(base_dir.join(format!("{container_id}.log")));
    }

    let rel = Path::new(relative_log_path);
    for component in rel.components() {
        if !matches!(component, Component::Normal(_)) {
            return Err(Status::invalid_argument(format!(
                "invalid ContainerConfig.log_path '{relative_log_path}': must be a safe relative path"
            )));
        }
    }
    Ok(base_dir.join(rel))
}

async fn cleanup_rootfs_best_effort(store: &ImageStore, container_id: &str) {
    let snapshotter = store.snapshotter().clone();
    let cid = container_id.to_string();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = snapshotter.cleanup_container_rootfs(&cid);
    })
    .await;
}

fn resolve_stop_signal_name(
    cri_signal: i32,
    image_stop_signal: Option<&str>,
) -> Option<String> {
    if let Ok(sig) = CriSignal::try_from(cri_signal)
        && sig != CriSignal::RuntimeDefault
    {
        return Some(sig.as_str_name().to_string());
    }
    image_stop_signal.filter(|s| !s.trim().is_empty()).map(str::to_string)
}

fn parse_stop_signal(signal_name: Option<&str>) -> NixSignal {
    let Some(raw) = signal_name.map(str::trim).filter(|s| !s.is_empty()) else {
        return NixSignal::SIGTERM;
    };
    if let Ok(num) = raw.parse::<i32>()
        && let Ok(sig) = NixSignal::try_from(num)
    {
        return sig;
    }
    let upper = raw.to_ascii_uppercase();
    let with_prefix =
        if upper.starts_with("SIG") { upper } else { format!("SIG{upper}") };
    with_prefix.parse::<NixSignal>().unwrap_or(NixSignal::SIGTERM)
}

fn reap_exit_status(pid: Option<Pid>) -> Option<(i32, String, String)> {
    let pid = pid?;
    loop {
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::Exited(_, code)) => {
                if code == 0 {
                    return Some((0, "Completed".to_string(), String::new()));
                }
                return Some((
                    code,
                    "Error".to_string(),
                    format!("exited with status {code}"),
                ));
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                return Some((
                    128 + sig as i32,
                    "Error".to_string(),
                    format!("terminated by signal {sig}"),
                ));
            }
            Ok(_) => return None,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(_) => return None,
        }
    }
}

fn stream_in_batches<T, R, F>(
    items: Vec<T>,
    wrap: F,
) -> ReceiverStream<Result<R, Status>>
where
    T: Send + 'static,
    R: Send + 'static,
    F: Fn(Vec<T>) -> R + Send + 'static,
{
    let (tx, rx) = mpsc::channel(4);
    if !items.is_empty() {
        drop(tokio::spawn(async move {
            let mut iter = items.into_iter();
            loop {
                let batch: Vec<T> =
                    iter.by_ref().take(STREAM_BATCH_SIZE).collect();
                if batch.is_empty() {
                    break;
                }
                if tx.send(Ok(wrap(batch))).await.is_err() {
                    break;
                }
            }
        }));
    }
    ReceiverStream::new(rx)
}

async fn read_capped<R: AsyncReadExt + Unpin>(
    mut reader: R,
    cap: usize,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < cap {
            let take = (cap - out.len()).min(n);
            out.extend_from_slice(&buf[..take]);
        }
    }
    Ok(out)
}

async fn read_cgroup_v2_stats(
    cgroup_path: PathBuf,
) -> Result<CgroupStats, Status> {
    tokio::task::spawn_blocking(move || {
        let manager =
            CgroupV2Manager::new(DEFAULT_CGROUP_ROOT.into(), cgroup_path)
                .map_err(|e| {
                    Status::internal(format!(
                        "failed to open cgroup v2 manager: {e}"
                    ))
                })?;
        manager
            .stats()
            .map_err(|e| Status::internal(format!("cgroup stats error: {e}")))
    })
    .await
    .map_err(|e| Status::internal(format!("join error: {e}")))?
}

fn map_cgroup_stats_to_cri(
    timestamp: i64,
    stats: &CgroupStats,
) -> (CpuUsage, MemoryUsage) {
    let cpu = CpuUsage {
        timestamp,
        usage_core_nano_seconds: Some(UInt64Value {
            value: stats.cpu.usage.usage_total,
        }),
        ..Default::default()
    };

    let usage = stats.memory.memory.usage;
    let inactive_file =
        stats.memory.stats.get("inactive_file").copied().unwrap_or(0);
    let working_set = usage.saturating_sub(inactive_file);
    let rss = stats.memory.stats.get("anon").copied().unwrap_or(0);
    let pgfault = stats.memory.stats.get("pgfault").copied().unwrap_or(0);
    let pgmajfault = stats.memory.stats.get("pgmajfault").copied().unwrap_or(0);

    let memory = MemoryUsage {
        timestamp,
        working_set_bytes: Some(UInt64Value { value: working_set }),
        usage_bytes: Some(UInt64Value { value: usage }),
        rss_bytes: Some(UInt64Value { value: rss }),
        page_faults: Some(UInt64Value { value: pgfault }),
        major_page_faults: Some(UInt64Value { value: pgmajfault }),
        ..Default::default()
    };

    (cpu, memory)
}

fn matches_container_stats(
    container: &ManagedContainer,
    filter: &ContainerStatsFilter,
) -> bool {
    if !filter.id.is_empty() && container.id != filter.id {
        return false;
    }
    if !filter.pod_sandbox_id.is_empty()
        && container.pod_sandbox_id != filter.pod_sandbox_id
    {
        return false;
    }
    for (k, v) in &filter.label_selector {
        if container.labels.get(k) != Some(v) {
            return false;
        }
    }
    true
}

fn matches_sandbox_stats(
    sandbox: &Sandbox,
    filter: &PodSandboxStatsFilter,
) -> bool {
    if !filter.id.is_empty() && sandbox.id != filter.id {
        return false;
    }
    for (k, v) in &filter.label_selector {
        if sandbox.labels.get(k) != Some(v) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;
    use proto::cri::runtime_service_server::RuntimeService as RuntimeServiceTrait;
    use proto::cri::{
        ContainerConfig, ContainerFilter, ContainerMetadata,
        ContainerStateValue, DnsConfig, ImageSpec, LinuxPodSandboxConfig,
        PodSandboxFilter, PodSandboxMetadata,
    };
    use tempfile::TempDir;
    use tonic::Code;

    fn test_service() -> (TempDir, RuntimeService) {
        let dir = TempDir::new().expect("tempdir");
        let store = Arc::new(
            ImageStore::open(dir.path().join("lib"), dir.path().join("run"))
                .expect("open store"),
        );
        let observe =
            ObserveService::new(LogChannel::new("test"), (None, None, None));
        let cells = CellService::new(observe.clone());
        let svc = RuntimeService::new(store, cells, observe);
        (dir, svc)
    }

    #[tokio::test]
    async fn version_status_and_runtime_config_return_cri_metadata() {
        let (_dir, svc) = test_service();

        let ver = svc
            .version(Request::new(VersionRequest { version: "0.1.0".into() }))
            .await
            .expect("version")
            .into_inner();
        assert_eq!(ver.version, "0.1.0");
        assert_eq!(ver.runtime_name, "aurae");
        assert_eq!(ver.runtime_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(ver.runtime_api_version, "v1");

        let status = svc
            .status(Request::new(StatusRequest { verbose: true }))
            .await
            .expect("status")
            .into_inner();
        let conditions = status.status.expect("runtime status").conditions;
        assert!(
            conditions.iter().any(|c| c.r#type == "RuntimeReady" && c.status)
        );
        assert!(
            conditions.iter().any(|c| c.r#type == "NetworkReady" && c.status)
        );
        assert!(status.info.contains_key("config"));

        let cfg = svc
            .runtime_config(Request::new(RuntimeConfigRequest {}))
            .await
            .expect("runtime_config")
            .into_inner();
        assert_eq!(
            cfg.linux.expect("linux runtime config").cgroup_driver,
            CgroupDriver::Cgroupfs as i32
        );
    }

    #[tokio::test]
    async fn missing_sandbox_and_container_rpcs_return_not_found() {
        let (_dir, svc) = test_service();

        let err = svc
            .pod_sandbox_status(Request::new(PodSandboxStatusRequest {
                pod_sandbox_id: "missing".into(),
                verbose: false,
            }))
            .await
            .expect_err("missing pod status");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .stop_pod_sandbox(Request::new(StopPodSandboxRequest {
                pod_sandbox_id: "missing".into(),
            }))
            .await
            .expect_err("missing stop pod");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .remove_pod_sandbox(Request::new(RemovePodSandboxRequest {
                pod_sandbox_id: "missing".into(),
            }))
            .await
            .expect_err("missing remove pod");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .create_container(Request::new(CreateContainerRequest {
                pod_sandbox_id: "missing".into(),
                config: Some(ContainerConfig {
                    image: Some(ImageSpec {
                        image: "alpine:latest".into(),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                sandbox_config: None,
            }))
            .await
            .expect_err("missing sandbox on create_container");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .start_container(Request::new(StartContainerRequest {
                container_id: "missing".into(),
            }))
            .await
            .expect_err("missing start container");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .stop_container(Request::new(StopContainerRequest {
                container_id: "missing".into(),
                timeout: 0,
            }))
            .await
            .expect_err("missing stop container");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .remove_container(Request::new(RemoveContainerRequest {
                container_id: "missing".into(),
            }))
            .await
            .expect_err("missing remove container");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .container_status(Request::new(ContainerStatusRequest {
                container_id: "missing".into(),
                verbose: false,
            }))
            .await
            .expect_err("missing container status");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .reopen_container_log(Request::new(ReopenContainerLogRequest {
                container_id: "missing".into(),
            }))
            .await
            .expect_err("missing reopen log");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .update_container_resources(Request::new(
                UpdateContainerResourcesRequest {
                    container_id: "missing".into(),
                    linux: Some(LinuxContainerResources::default()),
                    ..Default::default()
                },
            ))
            .await
            .expect_err("missing update resources");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .exec_sync(Request::new(ExecSyncRequest {
                container_id: "missing".into(),
                cmd: vec!["true".into()],
                timeout: 5,
            }))
            .await
            .expect_err("missing exec_sync");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .container_stats(Request::new(ContainerStatsRequest {
                container_id: "missing".into(),
            }))
            .await
            .expect_err("missing container stats");
        assert_eq!(err.code(), Code::NotFound);

        let err = svc
            .pod_sandbox_stats(Request::new(PodSandboxStatsRequest {
                pod_sandbox_id: "missing".into(),
            }))
            .await
            .expect_err("missing sandbox stats");
        assert_eq!(err.code(), Code::NotFound);
    }

    #[tokio::test]
    async fn list_and_stream_rpcs_filter_sandboxes_containers_and_stats() {
        let (_dir, svc) = test_service();

        // Populate cache directly to test list, stream, status, and stats paths
        // without requiring CAP_SYS_ADMIN.
        {
            let mut sandboxes = svc.sandboxes.lock().await;
            let sb1 =
                SandboxBuilder::new("sb-1".into(), LibContainer::default())
                    .with_labels(HashMap::from([("env".into(), "prod".into())]))
                    .with_metadata(PodSandboxMetadata {
                        name: "pod-1".into(),
                        uid: "u1".into(),
                        namespace: "default".into(),
                        attempt: 0,
                    })
                    .build();
            let sb2 =
                SandboxBuilder::new("sb-2".into(), LibContainer::default())
                    .with_labels(HashMap::from([("env".into(), "dev".into())]))
                    .build();
            sandboxes.add("sb-1".into(), sb1).expect("add sb1");
            sandboxes.add("sb-2".into(), sb2).expect("add sb2");

            let mut c1 = ManagedContainer::new(
                "c-1".into(),
                "sb-1".into(),
                Some(ContainerMetadata { name: "web".into(), attempt: 0 }),
                Some(ImageSpec {
                    image: "nginx:latest".into(),
                    ..Default::default()
                }),
                "sha256:1111".into(),
                PathBuf::from("/tmp/c1.log"),
                PathBuf::from("/tmp/c1-state"),
            );
            let _ = c1.labels.insert("role".into(), "web".into());
            c1.mark_started(100, None, None);

            let c2 = ManagedContainer::new(
                "c-2".into(),
                "sb-2".into(),
                Some(ContainerMetadata { name: "job".into(), attempt: 0 }),
                Some(ImageSpec {
                    image: "alpine:latest".into(),
                    ..Default::default()
                }),
                "sha256:2222".into(),
                PathBuf::from("/tmp/c2.log"),
                PathBuf::from("/tmp/c2-state"),
            );
            sandboxes.add_container(c1).expect("add c1");
            sandboxes.add_container(c2).expect("add c2");
        }

        let pods = svc
            .list_pod_sandbox(Request::new(ListPodSandboxRequest {
                filter: Some(PodSandboxFilter {
                    id: String::new(),
                    state: None,
                    label_selector: HashMap::from([(
                        "env".into(),
                        "prod".into(),
                    )]),
                }),
            }))
            .await
            .expect("list pods")
            .into_inner();
        assert_eq!(pods.items.len(), 1);
        assert_eq!(pods.items[0].id, "sb-1");

        let mut sb_stream = svc
            .stream_pod_sandboxes(Request::new(StreamPodSandboxesRequest {
                filter: None,
            }))
            .await
            .expect("stream pods")
            .into_inner();
        let sb_batch =
            sb_stream.next().await.expect("batch").expect("ok batch");
        assert_eq!(sb_batch.pod_sandboxes.len(), 2);

        let ctrs = svc
            .list_containers(Request::new(ListContainersRequest {
                filter: Some(ContainerFilter {
                    id: String::new(),
                    pod_sandbox_id: "sb-1".into(),
                    state: Some(ContainerStateValue {
                        state: ContainerState::ContainerRunning as i32,
                    }),
                    label_selector: HashMap::new(),
                }),
            }))
            .await
            .expect("list containers")
            .into_inner();
        assert_eq!(ctrs.containers.len(), 1);
        assert_eq!(ctrs.containers[0].id, "c-1");

        let mut ctr_stream = svc
            .stream_containers(Request::new(StreamContainersRequest {
                filter: None,
            }))
            .await
            .expect("stream containers")
            .into_inner();
        let ctr_batch =
            ctr_stream.next().await.expect("ctr batch").expect("ok ctr batch");
        assert_eq!(ctr_batch.containers.len(), 2);

        let c_stats = svc
            .list_container_stats(Request::new(ListContainerStatsRequest {
                filter: Some(ContainerStatsFilter {
                    id: "c-1".into(),
                    ..Default::default()
                }),
            }))
            .await
            .expect("list container stats")
            .into_inner();
        assert_eq!(c_stats.stats.len(), 1);
        assert_eq!(
            c_stats.stats[0].attributes.as_ref().expect("attrs").id,
            "c-1"
        );

        let mut c_stats_stream = svc
            .stream_container_stats(Request::new(StreamContainerStatsRequest {
                filter: None,
            }))
            .await
            .expect("stream container stats")
            .into_inner();
        let c_stats_batch = c_stats_stream
            .next()
            .await
            .expect("stats batch")
            .expect("ok stats batch");
        assert_eq!(c_stats_batch.container_stats.len(), 2);

        let p_stats = svc
            .list_pod_sandbox_stats(Request::new(ListPodSandboxStatsRequest {
                filter: Some(PodSandboxStatsFilter {
                    id: "sb-1".into(),
                    ..Default::default()
                }),
            }))
            .await
            .expect("list pod stats")
            .into_inner();
        assert_eq!(p_stats.stats.len(), 1);
        assert_eq!(
            p_stats.stats[0].attributes.as_ref().expect("attrs").id,
            "sb-1"
        );

        let mut p_stats_stream = svc
            .stream_pod_sandbox_stats(Request::new(
                StreamPodSandboxStatsRequest { filter: None },
            ))
            .await
            .expect("stream pod stats")
            .into_inner();
        let p_stats_batch = p_stats_stream
            .next()
            .await
            .expect("pod stats batch")
            .expect("ok pod stats batch");
        assert_eq!(p_stats_batch.pod_sandbox_stats.len(), 2);
    }

    #[tokio::test]
    async fn unimplemented_optional_rpcs_return_unimplemented_without_panicking()
     {
        let (_dir, svc) = test_service();

        assert_eq!(
            svc.exec(Request::new(ExecRequest::default()))
                .await
                .expect_err("exec")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.attach(Request::new(AttachRequest::default()))
                .await
                .expect_err("attach")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.port_forward(Request::new(PortForwardRequest::default()))
                .await
                .expect_err("port_forward")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.checkpoint_container(Request::new(
                CheckpointContainerRequest::default()
            ))
            .await
            .expect_err("checkpoint_container")
            .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.checkpoint_pod(Request::new(CheckpointPodRequest::default()))
                .await
                .expect_err("checkpoint_pod")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.restore_pod(Request::new(RestorePodRequest::default()))
                .await
                .expect_err("restore_pod")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.get_container_events(Request::new(GetEventsRequest::default()))
                .await
                .expect_err("get_container_events")
                .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.list_metric_descriptors(Request::new(
                ListMetricDescriptorsRequest::default()
            ))
            .await
            .expect_err("list_metric_descriptors")
            .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.list_pod_sandbox_metrics(Request::new(
                ListPodSandboxMetricsRequest::default()
            ))
            .await
            .expect_err("list_pod_sandbox_metrics")
            .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.stream_pod_sandbox_metrics(Request::new(
                StreamPodSandboxMetricsRequest::default()
            ))
            .await
            .expect_err("stream_pod_sandbox_metrics")
            .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.update_runtime_config(Request::new(
                UpdateRuntimeConfigRequest::default()
            ))
            .await
            .expect_err("update_runtime_config")
            .code(),
            Code::Unimplemented
        );
        assert_eq!(
            svc.update_pod_sandbox_resources(Request::new(
                UpdatePodSandboxResourcesRequest::default()
            ))
            .await
            .expect_err("update_pod_sandbox_resources")
            .code(),
            Code::Unimplemented
        );
    }

    #[tokio::test]
    async fn helper_validations_cover_log_path_signals_cell_mapping_and_shared_files()
     {
        let dir = TempDir::new().expect("tempdir");
        let cfg = PodSandboxConfig {
            hostname: "demo-pod".into(),
            dns_config: Some(DnsConfig {
                servers: vec!["1.1.1.1".into()],
                searches: vec!["cluster.local".into()],
                options: vec!["ndots:5".into()],
            }),
            linux: Some(LinuxPodSandboxConfig {
                resources: Some(LinuxContainerResources {
                    cpu_shares: 1024,
                    cpu_quota: 50_000,
                    cpu_period: 100_000,
                    memory_limit_in_bytes: 268_435_456,
                    cpuset_cpus: "0".into(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };

        let shared = prepare_sandbox_shared_files(dir.path(), &cfg)
            .await
            .expect("shared files");
        let resolv =
            tokio::fs::read_to_string(shared.resolv_conf.expect("resolv path"))
                .await
                .expect("read resolv");
        assert!(resolv.contains("nameserver 1.1.1.1"));
        let hosts =
            tokio::fs::read_to_string(shared.hosts.expect("hosts path"))
                .await
                .expect("read hosts");
        assert!(hosts.contains("demo-pod"));

        let cell = build_sandbox_cell("cri-pod-1", &cfg);
        assert_eq!(cell.name, "cri-pod-1");
        assert_eq!(cell.cpu.as_ref().expect("cpu").weight, Some(100));
        assert_eq!(cell.memory.as_ref().expect("mem").max, Some(268_435_456));
        assert!(cell.isolate_network);
        assert!(cell.isolate_process);

        // Log path traversal rejected.
        assert!(
            resolve_container_log_path(
                dir.path(),
                "sb-1",
                "c-1",
                None,
                "../escape.log",
            )
            .is_err()
        );
        assert!(
            resolve_container_log_path(
                dir.path(),
                "sb-1",
                "c-1",
                None,
                "/etc/passwd",
            )
            .is_err()
        );
        let safe_log = resolve_container_log_path(
            dir.path(),
            "sb-1",
            "c-1",
            Some(Path::new("/var/log/pods/u1")),
            "app/0.log",
        )
        .expect("safe log path");
        assert_eq!(safe_log, PathBuf::from("/var/log/pods/u1/app/0.log"));

        // Signal parsing.
        assert_eq!(parse_stop_signal(Some("SIGINT")), NixSignal::SIGINT);
        assert_eq!(parse_stop_signal(Some("KILL")), NixSignal::SIGKILL);
        assert_eq!(parse_stop_signal(Some("15")), NixSignal::SIGTERM);
        assert_eq!(parse_stop_signal(None), NixSignal::SIGTERM);

        // Capped reader enforces cap without failing.
        let (mut tx, rx) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            let _ = tx.write_all(b"0123456789abcdef").await;
        });
        let captured = read_capped(rx, 8).await.expect("read_capped");
        writer.await.expect("writer join");
        assert_eq!(captured, b"01234567");
    }

    #[tokio::test]
    async fn sandbox_and_container_status_reopen_stop_and_remove_paths() {
        let (dir, svc) = test_service();
        let log_path = dir.path().join("c1.log");
        let rotated_path = dir.path().join("c1.log.1");
        let (mut stdout_w, stdout_r) = tokio::io::duplex(256);
        let log_ch = LogChannel::new("cri-rt-test");
        let mut log_rx = log_ch.subscribe();
        let logger = CriLogger::start(
            log_path.clone(),
            Some(stdout_r),
            Option::<tokio::io::DuplexStream>::None,
            Some(log_ch),
        )
        .await
        .expect("start logger");

        {
            let mut sandboxes = svc.sandboxes.lock().await;
            let sb =
                SandboxBuilder::new("sb-life".into(), LibContainer::default())
                    .with_sandbox_dir(dir.path().join("sb-life"))
                    .build();
            sandboxes.add("sb-life".into(), sb).expect("add sb");

            let mut c = ManagedContainer::new(
                "c-life".into(),
                "sb-life".into(),
                Some(ContainerMetadata { name: "app".into(), attempt: 0 }),
                Some(ImageSpec {
                    image: "busybox:latest".into(),
                    ..Default::default()
                }),
                "sha256:abcd".into(),
                log_path.clone(),
                dir.path().join("c-life-state"),
            );
            c.logger = Some(logger);
            c.mark_started(50, None, None);
            sandboxes.add_container(c).expect("add container");
        }

        // Verbose statuses succeed and populate info maps.
        let sb_status = svc
            .pod_sandbox_status(Request::new(PodSandboxStatusRequest {
                pod_sandbox_id: "sb-life".into(),
                verbose: true,
            }))
            .await
            .expect("pod status")
            .into_inner();
        assert!(sb_status.info.contains_key("info"));
        assert_eq!(sb_status.containers_statuses.len(), 1);

        let ctr_status = svc
            .container_status(Request::new(ContainerStatusRequest {
                container_id: "c-life".into(),
                verbose: true,
            }))
            .await
            .expect("container status")
            .into_inner();
        assert!(ctr_status.info.contains_key("info"));

        // Reopen container log rotates cleanly through RuntimeService RPC.
        use tokio::io::AsyncWriteExt;
        stdout_w.write_all(b"before\n").await.expect("write before");
        let _ = log_rx.recv().await.expect("before item");
        tokio::fs::rename(&log_path, &rotated_path).await.expect("rename");
        let _ = svc
            .reopen_container_log(Request::new(ReopenContainerLogRequest {
                container_id: "c-life".into(),
            }))
            .await
            .expect("reopen_container_log");
        stdout_w.write_all(b"after\n").await.expect("write after");
        let _ = log_rx.recv().await.expect("after item");
        drop(stdout_w);

        // exec_sync rejects empty cmd.
        let err = svc
            .exec_sync(Request::new(ExecSyncRequest {
                container_id: "c-life".into(),
                cmd: vec![],
                timeout: 1,
            }))
            .await
            .expect_err("empty cmd");
        assert_eq!(err.code(), Code::InvalidArgument);

        // Stop container transitions to Exited; exec_sync then rejects non-running container.
        let _ = svc
            .stop_container(Request::new(StopContainerRequest {
                container_id: "c-life".into(),
                timeout: 1,
            }))
            .await
            .expect("stop_container");
        let err = svc
            .exec_sync(Request::new(ExecSyncRequest {
                container_id: "c-life".into(),
                cmd: vec!["true".into()],
                timeout: 1,
            }))
            .await
            .expect_err("exec on stopped container");
        assert_eq!(err.code(), Code::FailedPrecondition);

        // Remove sandbox removes remaining containers and clears cache.
        let _ = svc
            .remove_pod_sandbox(Request::new(RemovePodSandboxRequest {
                pod_sandbox_id: "sb-life".into(),
            }))
            .await
            .expect("remove_pod_sandbox");
        assert_eq!(
            svc.list_pod_sandbox(Request::new(ListPodSandboxRequest {
                filter: None,
            }))
            .await
            .expect("list pods")
            .into_inner()
            .items
            .len(),
            0
        );
        assert_eq!(
            svc.list_containers(Request::new(ListContainersRequest {
                filter: None,
            }))
            .await
            .expect("list containers")
            .into_inner()
            .containers
            .len(),
            0
        );
    }

    #[tokio::test]
    async fn stream_rpcs_yield_empty_eof_and_chunk_large_batches() {
        let (_dir, svc) = test_service();

        // Empty cache must yield immediate EOF (0 messages) per KEP-5825.
        let mut empty_pods = svc
            .stream_pod_sandboxes(Request::new(StreamPodSandboxesRequest {
                filter: None,
            }))
            .await
            .expect("empty stream pods")
            .into_inner();
        assert!(empty_pods.next().await.is_none());

        let mut empty_ctrs = svc
            .stream_containers(Request::new(StreamContainersRequest {
                filter: None,
            }))
            .await
            .expect("empty stream containers")
            .into_inner();
        assert!(empty_ctrs.next().await.is_none());

        let mut empty_cstats = svc
            .stream_container_stats(Request::new(StreamContainerStatsRequest {
                filter: None,
            }))
            .await
            .expect("empty stream container stats")
            .into_inner();
        assert!(empty_cstats.next().await.is_none());

        let mut empty_pstats = svc
            .stream_pod_sandbox_stats(Request::new(
                StreamPodSandboxStatsRequest { filter: None },
            ))
            .await
            .expect("empty stream pod stats")
            .into_inner();
        assert!(empty_pstats.next().await.is_none());

        // Populate 65 sandboxes and 65 containers (> STREAM_BATCH_SIZE = 64)
        // to verify multi-batch chunking followed by EOF.
        {
            let mut sandboxes = svc.sandboxes.lock().await;
            for i in 0..65 {
                let sb_id = format!("sb-{i}");
                let sb =
                    SandboxBuilder::new(sb_id.clone(), LibContainer::default())
                        .build();
                sandboxes.add(sb_id.clone(), sb).expect("add sb");

                let c = ManagedContainer::new(
                    format!("c-{i}"),
                    sb_id,
                    None,
                    None,
                    "sha256:0000".into(),
                    PathBuf::from(format!("/tmp/c-{i}.log")),
                    PathBuf::from(format!("/tmp/c-{i}-state")),
                );
                sandboxes.add_container(c).expect("add container");
            }
        }

        let mut pod_stream = svc
            .stream_pod_sandboxes(Request::new(StreamPodSandboxesRequest {
                filter: None,
            }))
            .await
            .expect("chunked stream pods")
            .into_inner();
        let mut pod_batch_sizes = Vec::new();
        while let Some(item) = pod_stream.next().await {
            let batch = item.expect("ok pod batch").pod_sandboxes;
            assert!(!batch.is_empty());
            pod_batch_sizes.push(batch.len());
        }
        assert_eq!(pod_batch_sizes, vec![STREAM_BATCH_SIZE, 1]);

        let mut ctr_stream = svc
            .stream_containers(Request::new(StreamContainersRequest {
                filter: None,
            }))
            .await
            .expect("chunked stream containers")
            .into_inner();
        let mut ctr_batch_sizes = Vec::new();
        while let Some(item) = ctr_stream.next().await {
            let batch = item.expect("ok ctr batch").containers;
            assert!(!batch.is_empty());
            ctr_batch_sizes.push(batch.len());
        }
        assert_eq!(ctr_batch_sizes, vec![STREAM_BATCH_SIZE, 1]);
    }
}
