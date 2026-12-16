// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

//! Kubernetes CRI adapter for one native ContainerService per pod VM.

use super::launcher::{Launcher, PodVm};
use super::sandbox::{Guest, ManagedContainer, Phase, Sandbox, client, now};
use super::sandbox_cache::SandboxCache;
use crate::images::ImageStore;
use nix::sys::signal::Signal as PosixSignal;
use proto::{containers as guest, cri::*};
use std::{collections::HashMap, path::Path, sync::Arc, time::Duration};
use tokio::time::timeout;
use tokio_stream::iter;
use tonic::{Code, Request, Response, Status, transport::Channel};
use tracing::warn;

// The host boundary is the only part requiring a hypervisor and an image
// source. Tests exercise the same CRI and guest wire protocols without KVM.
#[tonic::async_trait]
trait Host: Send + Sync + std::fmt::Debug {
    fn readiness(&self) -> (Result<(), Status>, bool);
    async fn launch(
        &self,
        vm: &mut PodVm,
        config: &PodSandboxConfig,
    ) -> Result<Channel, Status>;
    async fn stop(&self, vm: &mut PodVm) -> Result<(), Status>;
    async fn free(&self, vm: &mut PodVm) -> Result<(), Status>;
    async fn resolve(
        &self,
        store: &ImageStore,
        image: &str,
    ) -> Result<String, Status>;
    async fn deliver(
        &self,
        store: &ImageStore,
        image_id: &str,
        channel: Channel,
    ) -> Result<(), Status>;
}

#[tonic::async_trait]
impl Host for Launcher {
    fn readiness(&self) -> (Result<(), Status>, bool) {
        (self.runtime_ready(), self.network_ready())
    }

    async fn launch(
        &self,
        vm: &mut PodVm,
        config: &PodSandboxConfig,
    ) -> Result<Channel, Status> {
        self.start(vm, config).await?;
        vm.channel()
    }
    async fn stop(&self, vm: &mut PodVm) -> Result<(), Status> {
        Launcher::stop(self, vm).await
    }
    async fn free(&self, vm: &mut PodVm) -> Result<(), Status> {
        Launcher::free(self, vm).await
    }
    async fn resolve(
        &self,
        store: &ImageStore,
        image: &str,
    ) -> Result<String, Status> {
        store
            .image_status(image)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .map(|(record, _)| record.id)
            .ok_or_else(|| Status::not_found("image not pulled"))
    }
    async fn deliver(
        &self,
        store: &ImageStore,
        image_id: &str,
        channel: Channel,
    ) -> Result<(), Status> {
        crate::cri::deliver(store, image_id, channel).await
    }
}

/// Host-side Kubernetes RuntimeService. Workload operations never run locally.
#[derive(Clone, Debug)]
pub struct RuntimeService {
    cache: Arc<SandboxCache>,
    store: Arc<ImageStore>,
    host: Arc<dyn Host>,
}

impl RuntimeService {
    /// Creates a runtime using the shared host image store and VM launcher.
    pub fn new(store: Arc<ImageStore>, launcher: Launcher) -> Self {
        Self { store, host: Arc::new(launcher), cache: Arc::default() }
    }

    async fn remove_pod(&self, pod: &mut Sandbox) -> Result<(), Status> {
        pod.stop_workloads().await;
        pod.phase = Phase::Removing;
        self.host.free(&mut pod.vm).await?;
        self.cache.forget(pod).await;
        Ok(())
    }

    async fn create(
        &self,
        pod: &mut Sandbox,
        config: ContainerConfig,
    ) -> Result<String, Status> {
        let channel = pod.channel()?;
        let mut spec = container_spec(&config, pod.namespaces())?;
        let image =
            config.image.as_ref().filter(|i| !i.image.is_empty()).ok_or_else(
                || Status::invalid_argument("container image required"),
            )?;
        if !image.runtime_handler.is_empty() {
            return Err(Status::unimplemented("unknown image runtime handler"));
        }
        let mut api = client(channel.clone());
        // Look up the attempt *before* resolving a tag. Persist both IDs even
        // if the delivery or allocation reply never reaches us.
        let c = if let Some(c) = pod
            .containers
            .values_mut()
            .find(|c| c.config.metadata == config.metadata)
        {
            if c.config != config {
                return Err(Status::already_exists(
                    "different configuration for same container attempt",
                ));
            }
            if c.allocated {
                return Ok(c.id.clone());
            }
            if c.delivered {
                match c.get(&mut api).await {
                    Ok(()) => return Ok(c.id.clone()),
                    Err(e) if e.code() == Code::NotFound => (),
                    Err(e) => return Err(e),
                }
            }
            c
        } else {
            let image_id = self.host.resolve(&self.store, &image.image).await?;
            if !image.image_ref.is_empty() && image.image_ref != image_id {
                return Err(Status::invalid_argument(
                    "container image_ref conflicts with resolved digest",
                ));
            }
            let base = if pod.config.log_directory.is_empty() {
                self.store.layout().runtime_dir().join("cri/logs").join(&pod.id)
            } else {
                pod.config.log_directory.clone().into()
            };
            let c = ManagedContainer::new(config, image_id, base).await?;
            self.cache.index_container(&pod.id, c.id.clone()).await;
            pod.containers.entry(c.id.clone()).or_insert(c)
        };
        if !c.delivered {
            self.host.deliver(&self.store, &c.image_id, channel).await?;
            c.delivered = true;
        }
        spec.image_id = c.image_id.clone();
        let response = api
            .allocate(guest::ContainerServiceAllocateRequest {
                id: c.id.clone(),
                spec: Some(spec),
            })
            .await?;
        c.observe(response.into_inner().container, &api)?;
        Ok(c.id.clone())
    }
}

fn resources(r: &LinuxContainerResources) -> Result<guest::Resources, Status> {
    if !r.hugepage_limits.is_empty() || !r.unified.is_empty() {
        return Err(Status::unimplemented(
            "hugepages and unified controls are unsupported",
        ));
    }
    Ok(guest::Resources {
        cpu_period: r.cpu_period,
        cpu_quota: r.cpu_quota,
        cpu_shares: r.cpu_shares,
        memory_limit_in_bytes: r.memory_limit_in_bytes,
        oom_score_adj: r.oom_score_adj,
        cpuset_cpus: r.cpuset_cpus.clone(),
        cpuset_mems: r.cpuset_mems.clone(),
        memory_swap_limit_in_bytes: r.memory_swap_limit_in_bytes,
    })
}

fn stop_signal(value: i32) -> Result<i32, Status> {
    let sig = Signal::try_from(value)
        .map_err(|_| Status::invalid_argument("invalid CRI stop signal"))?;
    Ok(match sig {
        Signal::RuntimeDefault => 0,
        Signal::Sigcld => PosixSignal::SIGCHLD as i32,
        Signal::Sigiot => PosixSignal::SIGABRT as i32,
        Signal::Sigpoll => PosixSignal::SIGIO as i32,
        _ => sig
            .as_str_name()
            .trim_start_matches("SIGNAL_")
            .parse::<PosixSignal>()
            .map_err(|_| Status::unimplemented("unsupported stop signal"))?
            as i32,
    })
}

#[allow(deprecated)] // Reject legacy security profile fields rather than silently ignoring them.
fn container_spec(
    config: &ContainerConfig,
    pod_ns: Option<&NamespaceOption>,
) -> Result<guest::ContainerSpec, Status> {
    if config.metadata.as_ref().is_none_or(|m| m.name.is_empty()) {
        return Err(Status::invalid_argument(
            "container metadata with name required",
        ));
    }
    if config.windows.is_some() || config.stdin || config.stdin_once {
        return Err(Status::unimplemented(
            "Windows and interactive stdin are unsupported",
        ));
    }
    if !config.mounts.is_empty()
        || !config.devices.is_empty()
        || !config.cdi_devices.is_empty()
    {
        return Err(Status::unimplemented(
            "mounts and devices cannot cross the VM boundary",
        ));
    }
    let linux = config.linux.as_ref();
    let security =
        linux.and_then(|l| l.security_context.clone()).unwrap_or_default();
    let caps = security.capabilities.unwrap_or_default();
    if security.privileged
        || security.selinux_options.is_some()
        || security.seccomp.is_some()
        || security.apparmor.is_some()
        || !security.apparmor_profile.is_empty()
        || !security.seccomp_profile_path.is_empty()
        || !security.masked_paths.is_empty()
        || !security.readonly_paths.is_empty()
        || security.supplemental_groups_policy != 0
        || !caps.add_ambient_capabilities.is_empty()
    {
        return Err(Status::unimplemented(
            "unsupported container security context",
        ));
    }
    let mut share_pid = false;
    if let Some(ns) = security.namespace_options {
        if ns.network != NamespaceMode::Pod as i32
            || ns.ipc != NamespaceMode::Pod as i32
            || ns.userns_options.is_some()
            || !ns.target_id.is_empty()
        {
            return Err(Status::unimplemented(
                "only pod network and IPC namespaces are supported",
            ));
        }
        share_pid = match NamespaceMode::try_from(ns.pid) {
            Ok(NamespaceMode::Container) => false,
            Ok(NamespaceMode::Pod)
                if pod_ns
                    .is_some_and(|p| p.pid == NamespaceMode::Pod as i32) =>
            {
                true
            }
            _ => {
                return Err(Status::unimplemented(
                    "unsupported or unauthorized PID namespace",
                ));
            }
        };
    }
    let id = |n: i64| {
        u32::try_from(n)
            .map_err(|_| Status::invalid_argument("invalid user or group ID"))
    };
    if security.run_as_user.is_some() && !security.run_as_username.is_empty() {
        return Err(Status::invalid_argument(
            "both run_as_user and run_as_username set",
        ));
    }
    if security.run_as_group.is_some()
        && security.run_as_user.is_none()
        && security.run_as_username.is_empty()
    {
        return Err(Status::invalid_argument("run_as_group requires a user"));
    }
    let mut env = HashMap::new();
    for entry in &config.envs {
        let value = std::str::from_utf8(&entry.value).map_err(|_| {
            Status::invalid_argument("environment is not UTF-8")
        })?;
        if entry.key.is_empty()
            || entry.key.contains(['=', '\0'])
            || value.contains('\0')
            || env.insert(entry.key.clone(), value.to_owned()).is_some()
        {
            return Err(Status::invalid_argument(
                "invalid or duplicate environment entry",
            ));
        }
    }
    let strings = |v: &[String]| {
        (!v.is_empty()).then(|| guest::Strings { values: v.to_vec() })
    };
    Ok(guest::ContainerSpec {
        command: strings(&config.command),
        args: strings(&config.args),
        env,
        working_dir: config.working_dir.clone(),
        tty: config.tty,
        uid: security.run_as_user.map(|v| id(v.value)).transpose()?,
        gid: security.run_as_group.map(|v| id(v.value)).transpose()?,
        username: security.run_as_username,
        supplemental_groups: security
            .supplemental_groups
            .into_iter()
            .map(id)
            .collect::<Result<_, _>>()?,
        readonly_rootfs: security.readonly_rootfs,
        no_new_privs: security.no_new_privs,
        add_capabilities: caps.add_capabilities,
        drop_capabilities: caps.drop_capabilities,
        resources: linux
            .and_then(|l| l.resources.as_ref())
            .map(resources)
            .transpose()?,
        stop_signal: stop_signal(config.stop_signal)?,
        share_pid,
        ..Default::default()
    })
}

fn labels(
    actual: &HashMap<String, String>,
    selector: &HashMap<String, String>,
) -> bool {
    selector.iter().all(|(key, value)| actual.get(key) == Some(value))
}

fn cpu(sample: &guest::ContainerServiceStatsResponse) -> CpuUsage {
    CpuUsage {
        timestamp: sample.timestamp,
        usage_core_nano_seconds: Some(UInt64Value { value: sample.cpu_nanos }),
        ..Default::default()
    }
}

fn memory(sample: &guest::ContainerServiceStatsResponse) -> MemoryUsage {
    MemoryUsage {
        timestamp: sample.timestamp,
        usage_bytes: Some(UInt64Value { value: sample.memory_bytes }),
        working_set_bytes: Some(UInt64Value { value: sample.memory_bytes }),
        ..Default::default()
    }
}

async fn sample(
    api: &mut Guest,
    c: &ManagedContainer,
    total: &mut guest::ContainerServiceStatsResponse,
) -> Result<ContainerStats, Status> {
    let s = timeout(
        Duration::from_secs(3),
        api.stats(guest::ContainerServiceStatsRequest { id: c.id.clone() }),
    )
    .await
    .map_err(|_| Status::unavailable("guest stats timeout"))??
    .into_inner();
    total.timestamp = total.timestamp.max(s.timestamp);
    total.cpu_nanos = total.cpu_nanos.saturating_add(s.cpu_nanos);
    total.memory_bytes = total.memory_bytes.saturating_add(s.memory_bytes);
    total.processes = total.processes.saturating_add(s.processes);
    Ok(ContainerStats {
        attributes: Some(ContainerAttributes {
            id: c.id.clone(),
            metadata: c.config.metadata.clone(),
            labels: c.config.labels.clone(),
            annotations: c.config.annotations.clone(),
        }),
        cpu: Some(cpu(&s)),
        memory: Some(memory(&s)),
        ..Default::default()
    })
}

async fn pod_stats(
    pod: &Sandbox,
    filter: Option<&ContainerStatsFilter>,
) -> Result<LinuxPodSandboxStats, Status> {
    let mut api = client(pod.channel()?);
    let mut total = guest::ContainerServiceStatsResponse::default();
    let mut containers = Vec::new();
    for c in pod.containers.values() {
        if c.state() == ContainerState::ContainerRunning
            && filter.is_none_or(|f| {
                (f.id.is_empty() || f.id == c.id)
                    && labels(&c.config.labels, &f.label_selector)
            })
        {
            containers.push(sample(&mut api, c, &mut total).await?);
        }
    }
    if containers.is_empty() {
        total.timestamp = now();
    }
    Ok(LinuxPodSandboxStats {
        cpu: Some(cpu(&total)),
        memory: Some(memory(&total)),
        containers,
        process: Some(ProcessUsage {
            timestamp: total.timestamp,
            process_count: Some(UInt64Value { value: total.processes }),
        }),
        ..Default::default()
    })
}

async fn stats_for_pod(pod: &Sandbox) -> Result<PodSandboxStats, Status> {
    Ok(PodSandboxStats {
        attributes: Some(PodSandboxAttributes {
            id: pod.id.clone(),
            metadata: pod.config.metadata.clone(),
            labels: pod.config.labels.clone(),
            annotations: pod.config.annotations.clone(),
        }),
        linux: Some(pod_stats(pod, None).await?),
        windows: None,
    })
}

type Batches<T> = tokio_stream::Iter<std::vec::IntoIter<Result<T, Status>>>;

fn batches<T, R>(items: Vec<T>, wrap: impl Fn(Vec<T>) -> R) -> Batches<R> {
    let mut items = items.into_iter();
    let mut result = Vec::new();
    while items.len() != 0 {
        result.push(Ok(wrap(items.by_ref().take(64).collect())));
    }
    iter(result)
}

#[tonic::async_trait]
impl runtime_service_server::RuntimeService for RuntimeService {
    async fn version(
        &self,
        _: Request<VersionRequest>,
    ) -> Result<Response<VersionResponse>, Status> {
        Ok(Response::new(VersionResponse {
            version: "0.1.0".into(),
            runtime_name: "aurae".into(),
            runtime_version: env!("CARGO_PKG_VERSION").into(),
            runtime_api_version: "v1".into(),
        }))
    }

    async fn run_pod_sandbox(
        &self,
        request: Request<RunPodSandboxRequest>,
    ) -> Result<Response<RunPodSandboxResponse>, Status> {
        let req = request.into_inner();
        let config = req
            .config
            .ok_or_else(|| Status::invalid_argument("pod config required"))?;
        if !req.runtime_handler.is_empty() || config.windows.is_some() {
            return Err(Status::unimplemented(
                "only the default Linux runtime handler is supported",
            ));
        }
        if !config.port_mappings.is_empty() {
            return Err(Status::unimplemented(
                "pod port mappings are unsupported",
            ));
        }
        if !config.log_directory.is_empty()
            && (!Path::new(&config.log_directory).is_absolute()
                || config.log_directory.contains('\0'))
        {
            return Err(Status::invalid_argument(
                "pod log_directory must be absolute",
            ));
        }
        let mut pod = self.cache.reserve(&config).await?;
        let response = Response::new(RunPodSandboxResponse {
            pod_sandbox_id: pod.id.clone(),
        });
        match pod.phase {
            Phase::New => (),
            Phase::Starting => {
                self.host.free(&mut pod.vm).await?;
                pod.vm = PodVm::new(pod.id.clone());
            }
            Phase::Running(_) => {
                return if pod.refresh().await == PodSandboxState::SandboxReady {
                    Ok(response)
                } else {
                    Err(Status::unavailable("guest is not ready"))
                };
            }
            _ => {
                return Err(Status::failed_precondition(
                    "pod attempt is no longer active",
                ));
            }
        }
        pod.phase = Phase::Starting;
        match self.host.launch(&mut pod.vm, &config).await {
            Ok(channel) => pod.phase = Phase::Running(channel),
            Err(error) => {
                match self.host.free(&mut pod.vm).await {
                    Ok(()) => self.cache.forget(&mut pod).await,
                    Err(cleanup) => {
                        warn!(%cleanup, id = %pod.id, "pod launch cleanup pending")
                    }
                }
                return Err(error);
            }
        }
        Ok(response)
    }

    async fn stop_pod_sandbox(
        &self,
        request: Request<StopPodSandboxRequest>,
    ) -> Result<Response<StopPodSandboxResponse>, Status> {
        if let Ok(mut pod) =
            self.cache.pod(&request.into_inner().pod_sandbox_id).await
        {
            match pod.phase {
                Phase::Starting | Phase::Removing => {
                    self.remove_pod(&mut pod).await?
                }
                Phase::Stopped | Phase::Removed => (),
                _ => {
                    pod.stop_workloads().await;
                    pod.phase = Phase::Stopping;
                    self.host.stop(&mut pod.vm).await?;
                    pod.phase = Phase::Stopped;
                }
            }
        }
        Ok(Response::new(StopPodSandboxResponse {}))
    }

    async fn remove_pod_sandbox(
        &self,
        request: Request<RemovePodSandboxRequest>,
    ) -> Result<Response<RemovePodSandboxResponse>, Status> {
        if let Ok(mut pod) =
            self.cache.pod(&request.into_inner().pod_sandbox_id).await
        {
            self.remove_pod(&mut pod).await?;
        }
        Ok(Response::new(RemovePodSandboxResponse {}))
    }

    async fn pod_sandbox_status(
        &self,
        request: Request<PodSandboxStatusRequest>,
    ) -> Result<Response<PodSandboxStatusResponse>, Status> {
        let req = request.into_inner();
        let mut pod = self.cache.pod(&req.pod_sandbox_id).await?;
        let state = pod.refresh().await;
        let mut info = HashMap::new();
        if req.verbose {
            let _ = info.insert(
                "info".into(),
                serde_json::json!({ "vm": pod.id }).to_string(),
            );
        }
        Ok(Response::new(PodSandboxStatusResponse {
            status: Some(pod.status(state)),
            info,
            timestamp: now(),
            containers_statuses: pod
                .containers
                .values()
                .filter(|c| c.allocated)
                .map(ManagedContainer::status)
                .collect(),
        }))
    }

    async fn list_pod_sandbox(
        &self,
        request: Request<ListPodSandboxRequest>,
    ) -> Result<Response<ListPodSandboxResponse>, Status> {
        let f = request.into_inner().filter.unwrap_or_default();
        let mut items = Vec::new();
        for pod in self.cache.list(&f.id).await {
            let mut pod = pod.lock().await;
            if pod.removed() || !labels(&pod.config.labels, &f.label_selector) {
                continue;
            }
            let state = pod.refresh().await;
            if f.state.as_ref().is_none_or(|s| s.state == state as i32) {
                items.push(pod.summary(state));
            }
        }
        Ok(Response::new(ListPodSandboxResponse { items }))
    }

    async fn create_container(
        &self,
        request: Request<CreateContainerRequest>,
    ) -> Result<Response<CreateContainerResponse>, Status> {
        let req = request.into_inner();
        let config = req.config.ok_or_else(|| {
            Status::invalid_argument("container config required")
        })?;
        let mut pod = self.cache.pod(&req.pod_sandbox_id).await?;
        if req.sandbox_config.as_ref().is_some_and(|c| c != &pod.config) {
            return Err(Status::invalid_argument("sandbox config mismatch"));
        }
        let container_id = self.create(&mut pod, config).await?;
        Ok(Response::new(CreateContainerResponse { container_id }))
    }

    async fn start_container(
        &self,
        request: Request<StartContainerRequest>,
    ) -> Result<Response<StartContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        let mut pod = self.cache.container(&id).await?;
        let mut api = client(pod.channel()?);
        let c = pod.container(&id)?;
        c.get(&mut api).await?;
        if c.state() == ContainerState::ContainerCreated {
            let response =
                api.start(guest::ContainerServiceStartRequest { id }).await?;
            c.observe(response.into_inner().container, &api)?;
        }
        // A retried Start can observe a short-lived process already exited.
        if !c.started() {
            return Err(Status::failed_precondition("container did not start"));
        }
        Ok(Response::new(StartContainerResponse {}))
    }

    async fn stop_container(
        &self,
        request: Request<StopContainerRequest>,
    ) -> Result<Response<StopContainerResponse>, Status> {
        let req = request.into_inner();
        if req.timeout < 0 {
            return Err(Status::invalid_argument("negative stop timeout"));
        }
        if let Ok(mut pod) = self.cache.container(&req.container_id).await
            && !matches!(pod.phase, Phase::Stopped)
        {
            let api = client(pod.channel()?);
            pod.container(&req.container_id)?.stop(api, req.timeout).await?;
        }
        Ok(Response::new(StopContainerResponse {}))
    }

    async fn remove_container(
        &self,
        request: Request<RemoveContainerRequest>,
    ) -> Result<Response<RemoveContainerResponse>, Status> {
        let id = request.into_inner().container_id;
        if let Ok(mut pod) = self.cache.container(&id).await {
            if !matches!(pod.phase, Phase::Stopped) {
                let mut api = client(pod.channel()?);
                let c = pod.container(&id)?;
                if let Err(e) = c.stop(api.clone(), 0).await
                    && e.code() != Code::NotFound
                {
                    return Err(e);
                }
                if let Err(e) = api
                    .free(guest::ContainerServiceFreeRequest { id: id.clone() })
                    .await
                    && e.code() != Code::NotFound
                {
                    return Err(e);
                }
            }
            self.cache.forget_container(&id).await;
            let _ = pod.containers.remove(&id);
        }
        Ok(Response::new(RemoveContainerResponse {}))
    }

    async fn list_containers(
        &self,
        request: Request<ListContainersRequest>,
    ) -> Result<Response<ListContainersResponse>, Status> {
        let f = request.into_inner().filter.unwrap_or_default();
        let mut containers = Vec::new();
        for pod in self.cache.list(&f.pod_sandbox_id).await {
            let mut pod = pod.lock().await;
            if pod.removed()
                || (!f.id.is_empty() && !pod.containers.contains_key(&f.id))
            {
                continue;
            }
            let _ = pod.refresh().await;
            containers.extend(
                pod.containers
                    .values()
                    .filter(|c| {
                        c.allocated
                            && (f.id.is_empty() || f.id == c.id)
                            && f.state
                                .as_ref()
                                .is_none_or(|s| s.state == c.state() as i32)
                            && labels(&c.config.labels, &f.label_selector)
                    })
                    .map(|c| c.summary(&pod.id)),
            );
        }
        Ok(Response::new(ListContainersResponse { containers }))
    }

    async fn container_status(
        &self,
        request: Request<ContainerStatusRequest>,
    ) -> Result<Response<ContainerStatusResponse>, Status> {
        let req = request.into_inner();
        let mut pod = self.cache.container(&req.container_id).await?;
        let mut info = HashMap::new();
        if req.verbose {
            let _ = info.insert(
                "info".into(),
                serde_json::json!({ "sandboxID": pod.id }).to_string(),
            );
        }
        let channel = pod.channel();
        let c = pod.container(&req.container_id)?;
        if let Ok(channel) = channel {
            c.get(&mut client(channel)).await?;
        }
        Ok(Response::new(ContainerStatusResponse {
            status: Some(c.status()),
            info,
        }))
    }

    async fn update_container_resources(
        &self,
        request: Request<UpdateContainerResourcesRequest>,
    ) -> Result<Response<UpdateContainerResourcesResponse>, Status> {
        let req = request.into_inner();
        if req.windows.is_some() || !req.annotations.is_empty() {
            return Err(Status::unimplemented(
                "Windows and annotated resource updates unsupported",
            ));
        }
        let linux = req.linux.ok_or_else(|| {
            Status::invalid_argument("Linux resources required")
        })?;
        let mut pod = self.cache.container(&req.container_id).await?;
        let _ = client(pod.channel()?)
            .update_resources(guest::ContainerServiceUpdateResourcesRequest {
                id: req.container_id.clone(),
                resources: Some(resources(&linux)?),
            })
            .await?;
        pod.container(&req.container_id)?.resources = Some(linux);
        Ok(Response::new(UpdateContainerResourcesResponse {}))
    }

    async fn reopen_container_log(
        &self,
        request: Request<ReopenContainerLogRequest>,
    ) -> Result<Response<ReopenContainerLogResponse>, Status> {
        let id = request.into_inner().container_id;
        self.cache.container(&id).await?.container(&id)?.reopen().await?;
        Ok(Response::new(ReopenContainerLogResponse {}))
    }

    async fn exec_sync(
        &self,
        request: Request<ExecSyncRequest>,
    ) -> Result<Response<ExecSyncResponse>, Status> {
        let req = request.into_inner();
        if req.cmd.is_empty() || req.timeout < 0 {
            return Err(Status::invalid_argument(
                "invalid exec command or timeout",
            ));
        }
        // Never block StopPodSandbox on an unbounded exec.
        let mut api =
            client(self.cache.container(&req.container_id).await?.channel()?);
        let result = api
            .exec_sync(guest::ContainerServiceExecSyncRequest {
                id: req.container_id,
                argv: req.cmd,
                timeout_seconds: req.timeout,
            })
            .await?
            .into_inner();
        Ok(Response::new(ExecSyncResponse {
            stdout: result.stdout,
            stderr: result.stderr,
            exit_code: result.exit_code,
        }))
    }

    async fn container_stats(
        &self,
        request: Request<ContainerStatsRequest>,
    ) -> Result<Response<ContainerStatsResponse>, Status> {
        let id = request.into_inner().container_id;
        let mut pod = self.cache.container(&id).await?;
        let mut api = client(pod.channel()?);
        let stats =
            sample(&mut api, pod.container(&id)?, &mut Default::default())
                .await?;
        Ok(Response::new(ContainerStatsResponse { stats: Some(stats) }))
    }

    async fn list_container_stats(
        &self,
        request: Request<ListContainerStatsRequest>,
    ) -> Result<Response<ListContainerStatsResponse>, Status> {
        let f = request.into_inner().filter.unwrap_or_default();
        let mut stats = Vec::new();
        for pod in self.cache.list(&f.pod_sandbox_id).await {
            let mut pod = pod.lock().await;
            if !f.id.is_empty() && !pod.containers.contains_key(&f.id) {
                continue;
            }
            if pod.refresh().await == PodSandboxState::SandboxReady {
                stats.extend(pod_stats(&pod, Some(&f)).await?.containers);
            }
        }
        Ok(Response::new(ListContainerStatsResponse { stats }))
    }

    async fn pod_sandbox_stats(
        &self,
        request: Request<PodSandboxStatsRequest>,
    ) -> Result<Response<PodSandboxStatsResponse>, Status> {
        let mut pod =
            self.cache.pod(&request.into_inner().pod_sandbox_id).await?;
        if pod.refresh().await != PodSandboxState::SandboxReady {
            return Err(Status::unavailable("pod is not ready"));
        }
        Ok(Response::new(PodSandboxStatsResponse {
            stats: Some(stats_for_pod(&pod).await?),
        }))
    }

    async fn list_pod_sandbox_stats(
        &self,
        request: Request<ListPodSandboxStatsRequest>,
    ) -> Result<Response<ListPodSandboxStatsResponse>, Status> {
        let f = request.into_inner().filter.unwrap_or_default();
        let mut stats = Vec::new();
        for pod in self.cache.list(&f.id).await {
            let mut pod = pod.lock().await;
            if labels(&pod.config.labels, &f.label_selector)
                && pod.refresh().await == PodSandboxState::SandboxReady
            {
                stats.push(stats_for_pod(&pod).await?);
            }
        }
        Ok(Response::new(ListPodSandboxStatsResponse { stats }))
    }

    type StreamContainersStream = Batches<StreamContainersResponse>;
    async fn stream_containers(
        &self,
        request: Request<StreamContainersRequest>,
    ) -> Result<Response<Self::StreamContainersStream>, Status> {
        let items = self
            .list_containers(Request::new(ListContainersRequest {
                filter: request.into_inner().filter,
            }))
            .await?
            .into_inner()
            .containers;
        Ok(Response::new(batches(items, |containers| {
            StreamContainersResponse { containers }
        })))
    }

    type StreamPodSandboxesStream = Batches<StreamPodSandboxesResponse>;
    async fn stream_pod_sandboxes(
        &self,
        request: Request<StreamPodSandboxesRequest>,
    ) -> Result<Response<Self::StreamPodSandboxesStream>, Status> {
        let items = self
            .list_pod_sandbox(Request::new(ListPodSandboxRequest {
                filter: request.into_inner().filter,
            }))
            .await?
            .into_inner()
            .items;
        Ok(Response::new(batches(items, |pod_sandboxes| {
            StreamPodSandboxesResponse { pod_sandboxes }
        })))
    }

    type StreamContainerStatsStream = Batches<StreamContainerStatsResponse>;
    async fn stream_container_stats(
        &self,
        request: Request<StreamContainerStatsRequest>,
    ) -> Result<Response<Self::StreamContainerStatsStream>, Status> {
        let items = self
            .list_container_stats(Request::new(ListContainerStatsRequest {
                filter: request.into_inner().filter,
            }))
            .await?
            .into_inner()
            .stats;
        Ok(Response::new(batches(items, |container_stats| {
            StreamContainerStatsResponse { container_stats }
        })))
    }

    type StreamPodSandboxStatsStream = Batches<StreamPodSandboxStatsResponse>;
    async fn stream_pod_sandbox_stats(
        &self,
        request: Request<StreamPodSandboxStatsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxStatsStream>, Status> {
        let items = self
            .list_pod_sandbox_stats(Request::new(ListPodSandboxStatsRequest {
                filter: request.into_inner().filter,
            }))
            .await?
            .into_inner()
            .stats;
        Ok(Response::new(batches(items, |pod_sandbox_stats| {
            StreamPodSandboxStatsResponse { pod_sandbox_stats }
        })))
    }

    async fn status(
        &self,
        request: Request<StatusRequest>,
    ) -> Result<Response<StatusResponse>, Status> {
        let mut info = HashMap::new();
        if request.into_inner().verbose {
            let _ = info.insert("config".into(), serde_json::json!({"runtimeName": "aurae", "runtimeVersion": env!("CARGO_PKG_VERSION"), "cgroupDriver": "cgroupfs", "libraryDir": self.store.layout().library_dir(), "runtimeDir": self.store.layout().runtime_dir()}).to_string());
        }
        let (runtime, network) = self.host.readiness();
        let conditions = vec![
            RuntimeCondition {
                r#type: "RuntimeReady".into(),
                status: runtime.is_ok(),
                reason: if runtime.is_err() {
                    "VmUnavailable".into()
                } else {
                    String::new()
                },
                message: runtime
                    .err()
                    .map(|e| e.message().to_owned())
                    .unwrap_or_default(),
            },
            RuntimeCondition {
                r#type: "NetworkReady".into(),
                status: network,
                reason: if network {
                    String::new()
                } else {
                    "CellNetworkingUnavailable".into()
                },
                ..Default::default()
            },
        ];
        Ok(Response::new(StatusResponse {
            status: Some(RuntimeStatus { conditions }),
            info,
            ..Default::default()
        }))
    }

    async fn runtime_config(
        &self,
        _: Request<RuntimeConfigRequest>,
    ) -> Result<Response<RuntimeConfigResponse>, Status> {
        Ok(Response::new(RuntimeConfigResponse {
            linux: Some(LinuxRuntimeConfiguration {
                cgroup_driver: CgroupDriver::Cgroupfs as i32,
            }),
        }))
    }

    async fn exec(
        &self,
        _: Request<ExecRequest>,
    ) -> Result<Response<ExecResponse>, Status> {
        Err(Status::unimplemented("streaming exec"))
    }
    async fn attach(
        &self,
        _: Request<AttachRequest>,
    ) -> Result<Response<AttachResponse>, Status> {
        Err(Status::unimplemented("attach"))
    }
    async fn port_forward(
        &self,
        _: Request<PortForwardRequest>,
    ) -> Result<Response<PortForwardResponse>, Status> {
        Err(Status::unimplemented("port forwarding"))
    }
    async fn checkpoint_container(
        &self,
        _: Request<CheckpointContainerRequest>,
    ) -> Result<Response<CheckpointContainerResponse>, Status> {
        Err(Status::unimplemented("checkpoint container"))
    }
    async fn checkpoint_pod(
        &self,
        _: Request<CheckpointPodRequest>,
    ) -> Result<Response<CheckpointPodResponse>, Status> {
        Err(Status::unimplemented("checkpoint pod"))
    }
    async fn restore_pod(
        &self,
        _: Request<RestorePodRequest>,
    ) -> Result<Response<RestorePodResponse>, Status> {
        Err(Status::unimplemented("restore pod"))
    }
    async fn update_runtime_config(
        &self,
        _: Request<UpdateRuntimeConfigRequest>,
    ) -> Result<Response<UpdateRuntimeConfigResponse>, Status> {
        Err(Status::unimplemented("runtime config updates"))
    }
    async fn update_pod_sandbox_resources(
        &self,
        _: Request<UpdatePodSandboxResourcesRequest>,
    ) -> Result<Response<UpdatePodSandboxResourcesResponse>, Status> {
        Err(Status::unimplemented("pod resource updates"))
    }
    async fn list_metric_descriptors(
        &self,
        _: Request<ListMetricDescriptorsRequest>,
    ) -> Result<Response<ListMetricDescriptorsResponse>, Status> {
        Err(Status::unimplemented("metric descriptors"))
    }
    async fn list_pod_sandbox_metrics(
        &self,
        _: Request<ListPodSandboxMetricsRequest>,
    ) -> Result<Response<ListPodSandboxMetricsResponse>, Status> {
        Err(Status::unimplemented("pod metrics"))
    }
    type StreamPodSandboxMetricsStream =
        Batches<StreamPodSandboxMetricsResponse>;
    async fn stream_pod_sandbox_metrics(
        &self,
        _: Request<StreamPodSandboxMetricsRequest>,
    ) -> Result<Response<Self::StreamPodSandboxMetricsStream>, Status> {
        Err(Status::unimplemented("pod metric streams"))
    }
    type GetContainerEventsStream = Batches<ContainerEventResponse>;
    async fn get_container_events(
        &self,
        _: Request<GetEventsRequest>,
    ) -> Result<Response<Self::GetContainerEventsStream>, Status> {
        Err(Status::unimplemented("container events"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest::container_service_server::{
        ContainerService, ContainerServiceServer,
    };
    use proto::cri::runtime_service_server::RuntimeService as _;
    use std::{collections::HashSet, sync::Mutex};
    use tokio::sync::mpsc;
    use tokio_stream::wrappers::{TcpListenerStream, UnboundedReceiverStream};

    const DIGEST: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    type LogReply = Result<guest::ContainerServiceReadLogsResponse, Status>;
    type LogSubscription = (u64, mpsc::UnboundedSender<LogReply>);

    #[derive(Debug, Default)]
    struct Script {
        calls: Vec<&'static str>,
        lose_reply: HashSet<&'static str>,
        record: Option<guest::ContainerRecord>,
        subscriptions: Option<mpsc::UnboundedSender<LogSubscription>>,
    }

    impl Script {
        fn reply(&mut self, call: &'static str) -> Result<(), Status> {
            self.calls.push(call);
            if self.lose_reply.remove(call) {
                return Err(Status::unavailable(call));
            }
            Ok(())
        }

        fn find(
            &mut self,
            id: &str,
        ) -> Result<&mut guest::ContainerRecord, Status> {
            self.record
                .as_mut()
                .filter(|r| r.id == id)
                .ok_or_else(|| Status::not_found("missing guest container"))
        }
    }

    #[derive(Debug)]
    struct MockHost {
        channel: Channel,
        script: Arc<Mutex<Script>>,
    }

    #[tonic::async_trait]
    impl Host for MockHost {
        fn readiness(&self) -> (Result<(), Status>, bool) {
            (Ok(()), true)
        }

        async fn launch(
            &self,
            _: &mut PodVm,
            _: &PodSandboxConfig,
        ) -> Result<Channel, Status> {
            self.script.lock().expect("script").reply("launch")?;
            Ok(self.channel.clone())
        }
        async fn stop(&self, _: &mut PodVm) -> Result<(), Status> {
            self.script.lock().expect("script").reply("stop VM")
        }
        async fn free(&self, _: &mut PodVm) -> Result<(), Status> {
            self.script.lock().expect("script").reply("free VM")
        }
        async fn resolve(
            &self,
            _: &ImageStore,
            image: &str,
        ) -> Result<String, Status> {
            assert_eq!(image, "app:tag");
            self.script.lock().expect("script").reply("resolve")?;
            Ok(DIGEST.into())
        }
        async fn deliver(
            &self,
            _: &ImageStore,
            id: &str,
            _: Channel,
        ) -> Result<(), Status> {
            assert_eq!(id, DIGEST);
            self.script.lock().expect("script").reply("deliver")
        }
    }

    struct MockGuest(Arc<Mutex<Script>>);

    #[tonic::async_trait]
    impl ContainerService for MockGuest {
        async fn allocate(
            &self,
            request: Request<guest::ContainerServiceAllocateRequest>,
        ) -> Result<Response<guest::ContainerServiceAllocateResponse>, Status>
        {
            let req = request.into_inner();
            let spec = req.spec.expect("spec");
            assert_eq!(spec.image_id, DIGEST);
            let mut s = self.0.lock().expect("script");
            assert!(s.record.is_none());
            s.record = Some(guest::ContainerRecord {
                id: req.id,
                image_id: spec.image_id,
                state: guest::ContainerState::Created.into(),
                created_at: 10,
                ..Default::default()
            });
            s.reply("allocate")?;
            Ok(Response::new(guest::ContainerServiceAllocateResponse {
                container: s.record.clone(),
            }))
        }

        async fn start(
            &self,
            request: Request<guest::ContainerServiceStartRequest>,
        ) -> Result<Response<guest::ContainerServiceStartResponse>, Status>
        {
            let mut s = self.0.lock().expect("script");
            let record = s.find(&request.into_inner().id)?;
            assert_eq!(record.state(), guest::ContainerState::Created);
            record.state = guest::ContainerState::Running.into();
            record.started_at = 20;
            s.reply("start")?;
            Ok(Response::new(guest::ContainerServiceStartResponse {
                container: s.record.clone(),
            }))
        }

        async fn stop(
            &self,
            request: Request<guest::ContainerServiceStopRequest>,
        ) -> Result<Response<guest::ContainerServiceStopResponse>, Status>
        {
            let mut s = self.0.lock().expect("script");
            let record = s.find(&request.into_inner().id)?;
            record.state = guest::ContainerState::Exited.into();
            record.finished_at = 30;
            record.exit_code = 137;
            record.signal = 9;
            record.reason = "Killed".into();
            s.reply("stop")?;
            Ok(Response::new(guest::ContainerServiceStopResponse {
                container: s.record.clone(),
            }))
        }

        async fn free(
            &self,
            request: Request<guest::ContainerServiceFreeRequest>,
        ) -> Result<Response<guest::ContainerServiceFreeResponse>, Status>
        {
            let mut s = self.0.lock().expect("script");
            let _ = s.find(&request.into_inner().id)?;
            s.record = None;
            s.reply("free")?;
            Ok(Response::new(guest::ContainerServiceFreeResponse {}))
        }

        async fn get(
            &self,
            request: Request<guest::ContainerServiceGetRequest>,
        ) -> Result<Response<guest::ContainerServiceGetResponse>, Status>
        {
            let mut s = self.0.lock().expect("script");
            s.reply("get")?;
            Ok(Response::new(guest::ContainerServiceGetResponse {
                container: Some(s.find(&request.into_inner().id)?.clone()),
            }))
        }

        async fn list(
            &self,
            _: Request<guest::ContainerServiceListRequest>,
        ) -> Result<Response<guest::ContainerServiceListResponse>, Status>
        {
            let mut s = self.0.lock().expect("script");
            s.reply("list")?;
            Ok(Response::new(guest::ContainerServiceListResponse {
                containers: s.record.clone().into_iter().collect(),
            }))
        }

        async fn update_resources(
            &self,
            request: Request<guest::ContainerServiceUpdateResourcesRequest>,
        ) -> Result<
            Response<guest::ContainerServiceUpdateResourcesResponse>,
            Status,
        > {
            assert_eq!(
                request.into_inner().resources.expect("limits").cpu_shares,
                100
            );
            self.0.lock().expect("script").reply("update")?;
            Ok(Response::new(guest::ContainerServiceUpdateResourcesResponse {}))
        }

        async fn stats(
            &self,
            request: Request<guest::ContainerServiceStatsRequest>,
        ) -> Result<Response<guest::ContainerServiceStatsResponse>, Status>
        {
            let _ = self
                .0
                .lock()
                .expect("script")
                .find(&request.into_inner().id)?;
            Ok(Response::new(guest::ContainerServiceStatsResponse {
                timestamp: 25,
                cpu_nanos: 56,
                memory_bytes: 78,
                processes: 2,
            }))
        }

        async fn exec_sync(
            &self,
            request: Request<guest::ContainerServiceExecSyncRequest>,
        ) -> Result<Response<guest::ContainerServiceExecSyncResponse>, Status>
        {
            let req = request.into_inner();
            let _ = self.0.lock().expect("script").find(&req.id)?;
            assert_eq!(req.argv, ["check"]);
            assert_eq!(req.timeout_seconds, 7);
            Ok(Response::new(guest::ContainerServiceExecSyncResponse {
                stdout: "out".into(),
                stderr: "err".into(),
                exit_code: 3,
            }))
        }

        type ReadLogsStream = UnboundedReceiverStream<LogReply>;
        async fn read_logs(
            &self,
            request: Request<guest::ContainerServiceReadLogsRequest>,
        ) -> Result<Response<Self::ReadLogsStream>, Status> {
            let req = request.into_inner();
            assert!(req.follow);
            let (tx, rx) = mpsc::unbounded_channel();
            let s = self.0.lock().expect("script");
            if let Some(logs) = &s.subscriptions {
                logs.send((req.cursor, tx)).expect("subscriber");
            }
            Ok(Response::new(UnboundedReceiverStream::new(rx)))
        }
    }

    struct Fixture {
        svc: RuntimeService,
        script: Arc<Mutex<Script>>,
        dir: tempfile::TempDir,
        server: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            self.server.abort();
        }
    }

    impl Fixture {
        async fn new(fail: &[&'static str]) -> anyhow::Result<Self> {
            let dir = tempfile::tempdir()?;
            let store = ImageStore::open(
                dir.path().join("lib"),
                dir.path().join("run"),
            )?;
            let script = Arc::new(Mutex::new(Script {
                lose_reply: fail.iter().copied().collect(),
                ..Default::default()
            }));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let server = tokio::spawn(
                tonic::transport::Server::builder()
                    .add_service(ContainerServiceServer::new(MockGuest(
                        script.clone(),
                    )))
                    .serve_with_incoming(TcpListenerStream::new(listener)),
            );
            let channel = Channel::from_shared(format!("http://{address}"))?
                .connect()
                .await?;
            let host = Arc::new(MockHost { channel, script: script.clone() });
            let svc = RuntimeService {
                cache: Arc::default(),
                store: Arc::new(store),
                host,
            };
            Ok(Self { svc, script, dir, server })
        }

        async fn run(&self) -> Result<String, Status> {
            let config = PodSandboxConfig {
                metadata: Some(PodSandboxMetadata {
                    name: "pod".into(),
                    ..Default::default()
                }),
                log_directory: self.dir.path().to_string_lossy().into_owned(),
                ..Default::default()
            };
            Ok(self
                .svc
                .run_pod_sandbox(Request::new(RunPodSandboxRequest {
                    config: Some(config),
                    ..Default::default()
                }))
                .await?
                .into_inner()
                .pod_sandbox_id)
        }

        async fn create(&self, pod: &str) -> Result<String, Status> {
            Ok(self
                .svc
                .create_container(Request::new(CreateContainerRequest {
                    pod_sandbox_id: pod.into(),
                    config: Some(config()),
                    sandbox_config: None,
                }))
                .await?
                .into_inner()
                .container_id)
        }

        async fn start(&self, id: &str) -> Result<(), Status> {
            let _ = self
                .svc
                .start_container(Request::new(StartContainerRequest {
                    container_id: id.into(),
                }))
                .await?;
            Ok(())
        }

        async fn status(&self, id: &str) -> Result<ContainerStatus, Status> {
            Ok(self
                .svc
                .container_status(Request::new(ContainerStatusRequest {
                    container_id: id.into(),
                    verbose: false,
                }))
                .await?
                .into_inner()
                .status
                .expect("container status"))
        }

        async fn stop_pod(&self, id: &str) -> Result<(), Status> {
            let _ = self
                .svc
                .stop_pod_sandbox(Request::new(StopPodSandboxRequest {
                    pod_sandbox_id: id.into(),
                }))
                .await?;
            Ok(())
        }
    }

    fn config() -> ContainerConfig {
        ContainerConfig {
            metadata: Some(ContainerMetadata {
                name: "app".into(),
                attempt: 1,
            }),
            image: Some(ImageSpec {
                image: "app:tag".into(),
                ..Default::default()
            }),
            labels: HashMap::from([("component".into(), "app".into())]),
            annotations: HashMap::from([("note".into(), "original".into())]),
            log_path: "app/1.log".into(),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn launch_and_cleanup_retries_retain_the_attempt()
    -> anyhow::Result<()> {
        let f = Fixture::new(&["launch", "free VM", "stop VM"]).await?;
        assert_eq!(
            f.run().await.expect_err("launch").code(),
            Code::Unavailable
        );
        let pending = f
            .svc
            .list_pod_sandbox(Request::new(Default::default()))
            .await?
            .into_inner()
            .items;
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].state(), PodSandboxState::SandboxNotready);
        let (a, b) = tokio::try_join!(f.run(), f.run())?;
        assert_eq!(a, pending[0].id);
        assert_eq!(b, a);
        assert_eq!(
            f.stop_pod(&a).await.expect_err("stop").code(),
            Code::Unavailable
        );
        f.stop_pod(&a).await?;
        f.stop_pod(&a).await?;
        assert_eq!(
            f.script.lock().expect("script").calls,
            [
                "launch", "free VM", "free VM", "launch", "list", "stop VM",
                "stop VM"
            ]
        );
        for _ in 0..2 {
            let _ = f
                .svc
                .remove_pod_sandbox(Request::new(RemovePodSandboxRequest {
                    pod_sandbox_id: a.clone(),
                }))
                .await?;
        }
        assert!(f.svc.cache.list("").await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn retries_pin_digest_and_do_not_duplicate_guest_work()
    -> anyhow::Result<()> {
        let f = Fixture::new(&["deliver", "allocate", "start", "free"]).await?;
        let pod = f.run().await?;
        for call in ["deliver", "allocate"] {
            assert_eq!(
                f.create(&pod).await.expect_err("reply lost").message(),
                call
            );
        }
        let id = f.create(&pod).await?;
        assert_eq!(id, f.create(&pod).await?);
        let mut changed = config();
        changed.command.push("other".into());
        let err = f
            .svc
            .create_container(Request::new(CreateContainerRequest {
                pod_sandbox_id: pod,
                config: Some(changed),
                sandbox_config: None,
            }))
            .await
            .expect_err("conflicting attempt");
        assert_eq!(err.code(), Code::AlreadyExists);
        assert_eq!(
            f.start(&id).await.expect_err("start").code(),
            Code::Unavailable
        );
        f.start(&id).await?;
        assert_eq!(
            f.script.lock().expect("script").calls,
            [
                "launch", "resolve", "deliver", "deliver", "allocate", "get",
                "get", "start", "get"
            ]
        );
        let remove = || {
            f.svc.remove_container(Request::new(RemoveContainerRequest {
                container_id: id.clone(),
            }))
        };
        assert_eq!(remove().await.expect_err("free").code(), Code::Unavailable);
        assert_eq!(
            f.status(&id).await?.state(),
            ContainerState::ContainerExited
        );
        let _ = remove().await?;
        let _ = remove().await?;
        assert_eq!(
            f.status(&id).await.expect_err("gone").code(),
            Code::NotFound
        );
        Ok(())
    }

    #[tokio::test]
    async fn guest_status_stats_and_terminal_record_survive_vm_stop()
    -> anyhow::Result<()> {
        let f = Fixture::new(&["stop", "update"]).await?;
        let pod = f.run().await?;
        let id = f.create(&pod).await?;
        f.start(&id).await?;
        let update = || {
            f.svc.update_container_resources(Request::new(
                UpdateContainerResourcesRequest {
                    container_id: id.clone(),
                    linux: Some(LinuxContainerResources {
                        cpu_shares: 100,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            ))
        };
        assert_eq!(
            update().await.expect_err("update").code(),
            Code::Unavailable
        );
        assert!(f.status(&id).await?.resources.is_none());
        let _ = update().await?;
        let result = f
            .svc
            .exec_sync(Request::new(ExecSyncRequest {
                container_id: id.clone(),
                cmd: vec!["check".into()],
                timeout: 7,
            }))
            .await?
            .into_inner();
        assert_eq!(result.exit_code, 3);
        assert_eq!(&result.stdout[..], b"out");
        assert_eq!(&result.stderr[..], b"err");
        let stats = f
            .svc
            .pod_sandbox_stats(Request::new(PodSandboxStatsRequest {
                pod_sandbox_id: pod.clone(),
            }))
            .await?
            .into_inner()
            .stats
            .expect("pod stats")
            .linux
            .expect("linux");
        assert_eq!(stats.containers.len(), 1);
        assert_eq!(
            stats
                .cpu
                .expect("cpu")
                .usage_core_nano_seconds
                .expect("nanos")
                .value,
            56
        );
        assert_eq!(
            stats.memory.expect("memory").usage_bytes.expect("bytes").value,
            78
        );
        assert_eq!(
            stats.process.expect("process").process_count.expect("count").value,
            2
        );
        f.stop_pod(&pod).await?;
        f.script.lock().expect("script").record = None;
        let status = f.status(&id).await?;
        assert_eq!(status.state(), ContainerState::ContainerExited);
        assert_eq!(
            (status.created_at, status.started_at, status.finished_at),
            (10, 20, 30)
        );
        assert_eq!(status.exit_code, 137);
        assert_eq!(status.reason, "Killed");
        assert_eq!(status.image_id, DIGEST);
        assert_eq!(status.annotations, config().annotations);
        assert_eq!(
            status.resources.expect("limits").linux.expect("linux").cpu_shares,
            100
        );
        let list = f
            .svc
            .list_containers(Request::new(ListContainersRequest {
                filter: Some(ContainerFilter {
                    pod_sandbox_id: pod,
                    label_selector: config().labels,
                    state: Some(ContainerStateValue {
                        state: ContainerState::ContainerExited.into(),
                    }),
                    ..Default::default()
                }),
            }))
            .await?
            .into_inner();
        assert_eq!(list.containers.len(), 1);
        assert_eq!(list.containers[0].id, id);
        assert!(
            f.script
                .lock()
                .expect("script")
                .calls
                .ends_with(&["stop", "get", "stop VM"])
        );
        Ok(())
    }

    #[tokio::test]
    async fn missing_record_is_not_a_successful_exit() -> anyhow::Result<()> {
        let f = Fixture::new(&[]).await?;
        let pod = f.run().await?;
        let id = f.create(&pod).await?;
        f.start(&id).await?;
        f.script.lock().expect("script").record = None;
        let status = f
            .svc
            .pod_sandbox_status(Request::new(PodSandboxStatusRequest {
                pod_sandbox_id: pod.clone(),
                verbose: false,
            }))
            .await?
            .into_inner();
        assert_eq!(
            status.status.expect("status").state(),
            PodSandboxState::SandboxNotready
        );
        assert_eq!(
            status.containers_statuses[0].state(),
            ContainerState::ContainerUnknown
        );
        f.stop_pod(&pod).await?;
        assert_eq!(
            f.status(&id).await?.state(),
            ContainerState::ContainerUnknown
        );
        Ok(())
    }

    #[tokio::test]
    async fn guest_logs_resume_after_rotation_at_last_written_cursor()
    -> anyhow::Result<()> {
        let f = Fixture::new(&[]).await?;
        let (subscriptions, mut requests) = mpsc::unbounded_channel();
        f.script.lock().expect("script").subscriptions = Some(subscriptions);
        let pod = f.run().await?;
        let id = f.create(&pod).await?;
        f.start(&id).await?;
        let (cursor, first) = timeout(Duration::from_secs(5), requests.recv())
            .await?
            .expect("first reader");
        assert_eq!(cursor, 0);
        first.send(Ok(guest::ContainerServiceReadLogsResponse {
            cursor: 3,
            data: vec![0xff].into(),
            partial: true,
            ..Default::default()
        }))?;
        let path = f.dir.path().join("app/1.log");
        let rotated = f.dir.path().join("app/1.log.old");
        timeout(Duration::from_secs(5), async {
            while tokio::fs::metadata(&path).await.expect("log").len() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await?;
        tokio::fs::rename(&path, &rotated).await?;
        let _ = f
            .svc
            .reopen_container_log(Request::new(ReopenContainerLogRequest {
                container_id: id,
            }))
            .await?;
        first.send(Err(Status::unavailable("disconnect")))?;
        let (cursor, second) = timeout(Duration::from_secs(5), requests.recv())
            .await?
            .expect("resumed reader");
        assert_eq!(cursor, 3);
        second.send(Ok(guest::ContainerServiceReadLogsResponse {
            cursor: 8,
            data: "final".into(),
            stderr: true,
            timestamp: 1,
            ..Default::default()
        }))?;
        drop(second);
        f.stop_pod(&pod).await?;
        assert_eq!(
            tokio::fs::read(rotated).await?,
            b"1970-01-01T00:00:00.000000000Z stdout P \xff\n"
        );
        assert_eq!(
            tokio::fs::read(path).await?,
            b"1970-01-01T00:00:00.000000001Z stderr F final\n"
        );
        Ok(())
    }

    #[tokio::test]
    async fn unsupported_settings_fail_before_delivery() -> anyhow::Result<()> {
        let f = Fixture::new(&[]).await?;
        let err = f
            .svc
            .run_pod_sandbox(Request::new(RunPodSandboxRequest {
                config: Some(Default::default()),
                runtime_handler: "local".into(),
            }))
            .await
            .expect_err("handler");
        assert_eq!(err.code(), Code::Unimplemented);
        let pod = f.run().await?;
        for config in [
            ContainerConfig { mounts: vec![Default::default()], ..config() },
            ContainerConfig { devices: vec![Default::default()], ..config() },
            ContainerConfig {
                cdi_devices: vec![Default::default()],
                ..config()
            },
            ContainerConfig { stdin: true, ..config() },
            ContainerConfig { windows: Some(Default::default()), ..config() },
            ContainerConfig {
                image: Some(ImageSpec {
                    image: "app:tag".into(),
                    runtime_handler: "local".into(),
                    ..Default::default()
                }),
                ..config()
            },
        ] {
            let err = f
                .svc
                .create_container(Request::new(CreateContainerRequest {
                    pod_sandbox_id: pod.clone(),
                    config: Some(config),
                    sandbox_config: None,
                }))
                .await
                .expect_err("unsupported");
            assert_eq!(err.code(), Code::Unimplemented);
        }
        assert_eq!(f.script.lock().expect("script").calls, ["launch"]);
        Ok(())
    }

    #[test]
    fn security_context_and_signal_translation() -> anyhow::Result<()> {
        let make = |security_context| ContainerConfig {
            stop_signal: Signal::Sigterm.into(),
            linux: Some(LinuxContainerConfig {
                security_context: Some(security_context),
                resources: None,
            }),
            ..config()
        };
        let pod_ns = NamespaceOption::default();
        let spec = container_spec(&make(Default::default()), Some(&pod_ns))?;
        assert!(!spec.share_pid);
        assert_eq!(spec.stop_signal, PosixSignal::SIGTERM as i32);
        assert_eq!(stop_signal(0)?, 0);
        assert!(stop_signal(-1).is_err());
        let shared = make(LinuxContainerSecurityContext {
            namespace_options: Some(pod_ns.clone()),
            ..Default::default()
        });
        assert!(container_spec(&shared, Some(&pod_ns))?.share_pid);
        assert!(container_spec(&shared, None).is_err());
        for security in [
            LinuxContainerSecurityContext {
                privileged: true,
                ..Default::default()
            },
            LinuxContainerSecurityContext {
                seccomp: Some(Default::default()),
                ..Default::default()
            },
            LinuxContainerSecurityContext {
                namespace_options: Some(NamespaceOption {
                    network: NamespaceMode::Node.into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            LinuxContainerSecurityContext {
                run_as_user: Some(Int64Value { value: -1 }),
                ..Default::default()
            },
            LinuxContainerSecurityContext {
                run_as_group: Some(Int64Value { value: 1 }),
                ..Default::default()
            },
        ] {
            assert!(container_spec(&make(security), Some(&pod_ns)).is_err());
        }
        assert!(
            resources(&LinuxContainerResources {
                unified: HashMap::from([("io.weight".into(), "100".into())]),
                ..Default::default()
            })
            .is_err()
        );
        Ok(())
    }
}
