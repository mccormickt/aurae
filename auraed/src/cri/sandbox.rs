// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

//! Host-owned CRI metadata. Only the boot-bound guest can report process state.

use super::launcher::PodVm;
use chrono::{DateTime, SecondsFormat, Utc};
use pathrs::{Root, flags::OpenFlags};
use proto::containers::{
    self as guest, container_service_client::ContainerServiceClient,
};
use proto::cri::*;
use std::{
    collections::HashMap,
    fs::Permissions,
    os::unix::fs::PermissionsExt,
    path::{Component, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    fs::File, io::AsyncWriteExt, sync::Mutex, task::JoinHandle, time::timeout,
};
use tonic::{Code, Status, transport::Channel};
use tracing::warn;
use uuid::Uuid;

pub(super) type Guest = ContainerServiceClient<Channel>;

pub(super) fn client(channel: Channel) -> Guest {
    ContainerServiceClient::new(channel)
        .max_decoding_message_size(34 * 1024 * 1024)
}

pub(super) fn now() -> i64 {
    Utc::now().timestamp_nanos_opt().unwrap_or(i64::MAX)
}

#[derive(Debug)]
pub(super) enum Phase {
    New,
    // A cancelled or failed launch must be freed before its ID is reused.
    Starting,
    Running(Channel),
    Stopping,
    Stopped,
    Removing,
    Removed,
}

#[derive(Debug)]
pub(super) struct Sandbox {
    pub id: String,
    pub config: PodSandboxConfig,
    pub vm: PodVm,
    pub phase: Phase,
    pub containers: HashMap<String, ManagedContainer>,
    created_at: i64,
}

impl Sandbox {
    pub fn new(config: PodSandboxConfig) -> Self {
        let id = format!("cri-pod-{}", Uuid::new_v4().simple());
        Self {
            vm: PodVm::new(id.clone()),
            id,
            config,
            phase: Phase::New,
            created_at: now(),
            containers: HashMap::new(),
        }
    }

    pub fn removed(&self) -> bool {
        matches!(self.phase, Phase::Removed)
    }

    pub fn channel(&self) -> Result<Channel, Status> {
        match &self.phase {
            Phase::Running(channel) => Ok(channel.clone()),
            _ => Err(Status::failed_precondition("sandbox is not running")),
        }
    }

    pub fn namespaces(&self) -> Option<&NamespaceOption> {
        self.config
            .linux
            .as_ref()?
            .security_context
            .as_ref()?
            .namespace_options
            .as_ref()
    }

    pub fn container(
        &mut self,
        id: &str,
    ) -> Result<&mut ManagedContainer, Status> {
        self.containers
            .get_mut(id)
            .ok_or_else(|| Status::not_found("unknown container"))
    }

    // A successful List also probes an empty VM. Never synthesize an exit
    // from a broken transport, a missing record, or a mismatched image.
    pub async fn refresh(&mut self) -> PodSandboxState {
        let Ok(channel) = self.channel() else {
            return PodSandboxState::SandboxNotready;
        };
        let mut api = client(channel);
        let response = timeout(
            Duration::from_secs(3),
            api.list(guest::ContainerServiceListRequest {}),
        )
        .await;
        let mut records = HashMap::new();
        let mut ready = false;
        if let Ok(Ok(response)) = response {
            ready = true;
            for record in response.into_inner().containers {
                let _ = records.insert(record.id.clone(), record);
            }
        }
        for c in self.containers.values_mut() {
            if c.exited() {
                continue;
            }
            let record = records.remove(&c.id);
            if record.is_none() && !c.allocated {
                continue;
            }
            if c.observe(record, &api).is_err() {
                c.unknown();
                ready = false;
            }
        }
        if ready {
            PodSandboxState::SandboxReady
        } else {
            PodSandboxState::SandboxNotready
        }
    }

    pub fn summary(&self, state: PodSandboxState) -> PodSandbox {
        PodSandbox {
            id: self.id.clone(),
            metadata: self.config.metadata.clone(),
            state: state as i32,
            created_at: self.created_at,
            labels: self.config.labels.clone(),
            annotations: self.config.annotations.clone(),
            runtime_handler: String::new(),
        }
    }

    pub fn status(&self, state: PodSandboxState) -> PodSandboxStatus {
        PodSandboxStatus {
            id: self.id.clone(),
            metadata: self.config.metadata.clone(),
            state: state as i32,
            created_at: self.created_at,
            labels: self.config.labels.clone(),
            annotations: self.config.annotations.clone(),
            runtime_handler: String::new(),
            network: Some(PodSandboxNetworkStatus {
                ip: self.vm.ip(),
                ..Default::default()
            }),
            linux: Some(LinuxPodSandboxStatus {
                namespaces: Some(Namespace {
                    options: self.namespaces().cloned(),
                }),
            }),
        }
    }

    /// Even when the guest is unreachable the launcher must still stop the VM.
    pub async fn stop_workloads(&mut self) {
        let Ok(channel) = self.channel() else { return };
        let api = client(channel);
        let workloads = self.containers.values_mut().filter(|c| c.delivered);
        let _ = futures::future::join_all(workloads.map(|c| {
            let mut api = api.clone();
            async move {
                if let Err(error) = c.stop(api.clone(), 0).await {
                    // Stop may have succeeded even if its reply was lost.
                    if c.get(&mut api).await.is_err() || !c.exited() {
                        c.unknown();
                        warn!(%error, id = %c.id, "no final guest status before VM shutdown");
                    }
                    // Never leave a log reader retrying against a dead VM.
                    c.log.finish().await;
                }
            }
        })).await;
    }
}

#[derive(Debug)]
pub(super) struct ManagedContainer {
    pub id: String,
    pub config: ContainerConfig,
    pub image_id: String,
    pub allocated: bool,
    pub delivered: bool,
    pub resources: Option<LinuxContainerResources>,
    record: guest::ContainerRecord,
    log: ContainerLog,
}

impl ManagedContainer {
    pub async fn new(
        config: ContainerConfig,
        image_id: String,
        base: PathBuf,
    ) -> Result<Self, Status> {
        let id = format!("cri-ctr-{}", Uuid::new_v4().simple());
        let log = ContainerLog::new(base, &id, &config.log_path).await?;
        Ok(Self {
            id,
            image_id,
            log,
            allocated: false,
            delivered: false,
            record: Default::default(),
            resources: config.linux.as_ref().and_then(|l| l.resources.clone()),
            config,
        })
    }

    pub fn observe(
        &mut self,
        record: Option<guest::ContainerRecord>,
        api: &Guest,
    ) -> Result<(), Status> {
        let record = record
            .filter(|r| {
                r.id == self.id
                    && r.image_id == self.image_id
                    && r.state() != guest::ContainerState::Unspecified
            })
            .ok_or_else(|| {
                Status::data_loss("missing or invalid guest container record")
            })?;
        self.allocated = true;
        self.record = record;
        if self.started() {
            self.log.follow(api.clone(), &self.id);
        }
        Ok(())
    }

    fn unknown(&mut self) {
        if !self.exited() {
            self.record.state = guest::ContainerState::Unspecified as i32;
        }
    }

    pub fn state(&self) -> ContainerState {
        match self.record.state() {
            guest::ContainerState::Unspecified => {
                ContainerState::ContainerUnknown
            }
            guest::ContainerState::Created => ContainerState::ContainerCreated,
            guest::ContainerState::Running => ContainerState::ContainerRunning,
            guest::ContainerState::Exited => ContainerState::ContainerExited,
        }
    }

    pub fn exited(&self) -> bool {
        self.state() == ContainerState::ContainerExited
    }

    pub fn started(&self) -> bool {
        self.state() == ContainerState::ContainerRunning
            || (self.exited() && self.record.started_at != 0)
    }

    pub async fn get(&mut self, api: &mut Guest) -> Result<(), Status> {
        if self.exited() {
            return Ok(());
        }
        self.unknown();
        let response = timeout(
            Duration::from_secs(3),
            api.get(guest::ContainerServiceGetRequest { id: self.id.clone() }),
        )
        .await
        .map_err(|_| Status::unavailable("guest did not respond"))??;
        self.observe(response.into_inner().container, api)
    }

    pub async fn stop(
        &mut self,
        mut api: Guest,
        grace_seconds: i64,
    ) -> Result<(), Status> {
        if !self.exited() {
            let limit = Duration::from_secs(grace_seconds as u64 + 5);
            let response = timeout(
                limit,
                api.stop(guest::ContainerServiceStopRequest {
                    id: self.id.clone(),
                    grace_seconds,
                }),
            )
            .await
            .map_err(|_| Status::unavailable("guest stop did not respond"))??;
            self.observe(response.into_inner().container, &api)?;
            if !self.exited() {
                return Err(Status::failed_precondition(
                    "guest has not stopped the container",
                ));
            }
        }
        self.log.finish().await;
        Ok(())
    }

    pub async fn reopen(&self) -> Result<(), Status> {
        let file =
            open_log(self.log.base.clone(), self.log.relative.clone()).await?;
        self.log.output.lock().await.file = file;
        Ok(())
    }

    pub fn summary(&self, pod_id: &str) -> Container {
        Container {
            id: self.id.clone(),
            pod_sandbox_id: pod_id.into(),
            metadata: self.config.metadata.clone(),
            image: self.config.image.clone(),
            image_ref: self.image_id.clone(),
            image_id: self.image_id.clone(),
            state: self.state() as i32,
            created_at: self.record.created_at,
            labels: self.config.labels.clone(),
            annotations: self.config.annotations.clone(),
        }
    }

    pub fn status(&self) -> ContainerStatus {
        let r = &self.record;
        ContainerStatus {
            id: self.id.clone(),
            metadata: self.config.metadata.clone(),
            image: self.config.image.clone(),
            image_ref: self.image_id.clone(),
            image_id: self.image_id.clone(),
            state: self.state() as i32,
            created_at: r.created_at,
            started_at: r.started_at,
            finished_at: r.finished_at,
            exit_code: r.exit_code,
            reason: r.reason.clone(),
            message: if r.signal != 0 {
                format!("terminated by signal {}", r.signal)
            } else {
                String::new()
            },
            labels: self.config.labels.clone(),
            annotations: self.config.annotations.clone(),
            log_path: self
                .log
                .base
                .join(&self.log.relative)
                .to_string_lossy()
                .into_owned(),
            resources: self.resources.clone().map(|linux| ContainerResources {
                linux: Some(linux),
                windows: None,
            }),
            stop_signal: self.config.stop_signal,
            ..Default::default()
        }
    }
}

// The kubelet chooses the base directory. Resolve every relative path beneath
// that root on both create and reopen, including after log rotation.
async fn open_log(base: PathBuf, relative: PathBuf) -> Result<File, Status> {
    tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&base)
            .map_err(|e| Status::internal(e.to_string()))?;
        let err = |e: pathrs::error::Error| {
            Status::internal(format!("opening container log: {e}"))
        };
        let root = Root::open(&base).map_err(err)?;
        if let Some(parent) =
            relative.parent().filter(|p| !p.as_os_str().is_empty())
        {
            let _ = root
                .mkdir_all(parent, &Permissions::from_mode(0o750))
                .map_err(err)?;
        }
        let file = root
            .create_file(
                &relative,
                OpenFlags::O_WRONLY
                    | OpenFlags::O_APPEND
                    | OpenFlags::O_NOFOLLOW
                    | OpenFlags::O_NONBLOCK,
                &Permissions::from_mode(0o640),
            )
            .map_err(err)?;
        if !file
            .metadata()
            .map_err(|e| Status::internal(e.to_string()))?
            .is_file()
        {
            return Err(Status::invalid_argument(
                "log path must be a regular file",
            ));
        }
        Ok(File::from_std(file))
    })
    .await
    .map_err(|e| Status::internal(e.to_string()))?
}

#[derive(Debug)]
struct ContainerLog {
    base: PathBuf,
    relative: PathBuf,
    output: Arc<Mutex<LogOutput>>,
    task: Option<JoinHandle<()>>,
}

#[derive(Debug)]
struct LogOutput {
    file: File,
    cursor: u64,
}

impl ContainerLog {
    async fn new(base: PathBuf, id: &str, path: &str) -> Result<Self, Status> {
        let relative = if path.is_empty() {
            PathBuf::from(format!("{id}.log"))
        } else {
            PathBuf::from(path)
        };
        if !relative.components().all(|c| matches!(c, Component::Normal(_)))
            || path.contains('\0')
        {
            return Err(Status::invalid_argument(
                "unsafe relative container log path",
            ));
        }
        let file = open_log(base.clone(), relative.clone()).await?;
        Ok(Self {
            base,
            relative,
            output: Arc::new(Mutex::new(LogOutput { file, cursor: 0 })),
            task: None,
        })
    }

    fn follow(&mut self, mut api: Guest, id: &str) {
        if self.task.is_some() {
            return;
        }
        let output = self.output.clone();
        let id = id.to_owned();
        self.task = Some(tokio::spawn(async move {
            loop {
                match drain(&mut api, &id, &output).await {
                    Ok(()) => break,
                    Err(error) => {
                        warn!(%error, %id, "guest log stream interrupted");
                        // A reset HTTP/2 stream can surface as INTERNAL. Do not
                        // replay from zero on an expired (OUT_OF_RANGE) cursor.
                        if !matches!(
                            error.code(),
                            Code::Unavailable
                                | Code::Unknown
                                | Code::Cancelled
                                | Code::DeadlineExceeded
                                | Code::Internal
                        ) {
                            break;
                        }
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }));
    }

    async fn finish(&mut self) {
        if let Some(task) = &mut self.task
            && !task.is_finished()
            && timeout(Duration::from_secs(2), &mut *task).await.is_err()
        {
            task.abort();
            warn!(path = %self.relative.display(), "timed out draining final guest logs");
        }
    }
}

impl Drop for ContainerLog {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

async fn drain(
    api: &mut Guest,
    id: &str,
    output: &Mutex<LogOutput>,
) -> Result<(), Status> {
    let cursor = output.lock().await.cursor;
    let mut stream = api
        .read_logs(guest::ContainerServiceReadLogsRequest {
            id: id.into(),
            cursor,
            follow: true,
        })
        .await?
        .into_inner();
    while let Some(record) = stream.message().await? {
        let mut out = output.lock().await;
        if record.cursor <= out.cursor || record.data.contains(&b'\n') {
            return Err(Status::data_loss("invalid guest log frame"));
        }
        let timestamp = DateTime::from_timestamp_nanos(record.timestamp)
            .to_rfc3339_opts(SecondsFormat::Nanos, true);
        let stream = if record.stderr { "stderr" } else { "stdout" };
        let tag = if record.partial { 'P' } else { 'F' };
        let mut line = format!("{timestamp} {stream} {tag} ").into_bytes();
        line.extend_from_slice(&record.data);
        line.push(b'\n');
        // A partial local write is not safe to replay on this file.
        out.file
            .write_all(&line)
            .await
            .map_err(|e| Status::data_loss(e.to_string()))?;
        out.file.flush().await.map_err(|e| Status::data_loss(e.to_string()))?;
        out.cursor = record.cursor;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn log_create_and_reopen_stay_beneath_pod_root() -> anyhow::Result<()>
    {
        let dir = tempfile::tempdir()?;
        let base = dir.path().join("pod");
        for path in ["/absolute", "../other", "sub/../file", "bad\0name"] {
            let err = ContainerLog::new(base.clone(), "id", path)
                .await
                .expect_err("bad path");
            assert_eq!(err.code(), Code::InvalidArgument);
        }
        let c = ManagedContainer::new(
            ContainerConfig {
                log_path: "name/0.log".into(),
                ..Default::default()
            },
            "image".into(),
            base.clone(),
        )
        .await?;
        let path = base.join("name/0.log");
        let other = dir.path().join("other");
        std::fs::rename(&path, &other)?;
        std::os::unix::fs::symlink(&other, &path)?;
        assert!(c.reopen().await.is_err());
        assert!(path.is_symlink());
        Ok(())
    }
}
