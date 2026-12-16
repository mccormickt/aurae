// SPDX-License-Identifier: Apache-2.0
//! One guest owns the containers and process records of one pod.

mod logs;
mod oci;
mod overlay;
mod process;
#[cfg(test)]
mod tests;

use crate::images::{ImageStore, error::StoreError};
use futures::stream::BoxStream;
use libcgroups::common::{CgroupManager, ControllerOpt, DEFAULT_CGROUP_ROOT};
use libcgroups::v2::manager::Manager;
use nix::sys::signal::Signal;
use overlay::OverlaySnapshotter;
use proto::containers::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::task::spawn_blocking;
use tonic::{Request, Response, Status};

fn now() -> i64 {
    chrono::Utc::now().timestamp_nanos_opt().unwrap_or_default()
}

fn internal(error: impl std::fmt::Display) -> Status {
    Status::internal(error.to_string())
}

#[derive(Debug)]
struct Workload {
    spec: ContainerSpec,
    record: ContainerRecord,
    init: libcontainer::container::Container,
    process: process::Process,
    signal: Signal,
    logs: logs::Logs,
}

impl Workload {
    fn record(&self) -> Result<ContainerRecord, Status> {
        let mut record = self.record.clone();
        if let Some(exit) = self.process.result()? {
            record.set_state(ContainerState::Exited);
            record.finished_at = exit.time;
            record.exit_code = exit.code;
            record.signal = exit.signal;
            record.reason =
                if exit.code == 0 { "Completed" } else { "Error" }.into();
        }
        Ok(record)
    }

    async fn stop(&mut self, grace: u64) -> Result<(), Status> {
        if self.process.result()?.is_none() {
            if grace > 0 && self.record.started_at != 0 {
                self.process.signal(self.signal)?;
                if let Ok(result) = tokio::time::timeout(
                    Duration::from_secs(grace),
                    self.process.wait(),
                )
                .await
                {
                    let _ = result?;
                }
            }
            if self.process.result()?.is_none() {
                self.process.signal(Signal::SIGKILL)?;
                let _ = self.process.wait().await?;
            }
        }
        self.logs.finished().await;
        Ok(())
    }
}

#[derive(Debug, Default)]
enum Slot {
    #[default]
    Empty,
    Live(Box<Workload>),
    Cleanup,
    Freed,
}

impl Slot {
    fn workload(&self) -> Result<&Workload, Status> {
        match self {
            Self::Live(w) => Ok(w),
            _ => Err(Status::not_found("unknown container")),
        }
    }
}

/// Native guest RPCs. An ID is never reassigned during this boot.
#[derive(Debug)]
pub struct ContainerService {
    store: Arc<ImageStore>,
    snapshotter: OverlaySnapshotter,
    share_pid: bool,
    slots: Mutex<HashMap<String, Arc<Mutex<Slot>>>>,
}

impl ContainerService {
    /// Use the guest's local image store and boot-time PID policy.
    pub fn new(store: Arc<ImageStore>, share_pid: bool) -> Self {
        Self {
            snapshotter: OverlaySnapshotter::new(store.layout().clone()),
            store,
            share_pid,
            slots: Mutex::default(),
        }
    }

    async fn slot(&self, id: &str) -> Result<Arc<Mutex<Slot>>, Status> {
        self.slots
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown container"))
    }
}

#[tonic::async_trait]
impl container_service_server::ContainerService for ContainerService {
    async fn allocate(
        &self,
        req: Request<ContainerServiceAllocateRequest>,
    ) -> Result<Response<ContainerServiceAllocateResponse>, Status> {
        let ContainerServiceAllocateRequest { id, spec } = req.into_inner();
        overlay::validate_container_id(&id)
            .map_err(|e| Status::invalid_argument(e.to_string()))?;
        let spec =
            spec.ok_or_else(|| Status::invalid_argument("missing spec"))?;
        oci::validate(&spec, self.share_pid)?;
        let slot =
            self.slots.lock().await.entry(id.clone()).or_default().clone();
        let mut slot = slot.lock_owned().await;
        match &*slot {
            Slot::Live(w) if w.spec == spec => {
                return Ok(Response::new(ContainerServiceAllocateResponse {
                    container: Some(w.record()?),
                }));
            }
            Slot::Empty => (),
            _ => {
                return Err(Status::already_exists(
                    "container ID already used",
                ));
            }
        }
        let (image, layers) = self
            .store
            .resolve_image_layers(&spec.image_id)
            .await
            .map_err(|e| match e {
                StoreError::ImageNotFound(_) => {
                    Status::failed_precondition("image not present in guest")
                }
                other => internal(other),
            })?;
        let signal = oci::stop_signal(spec.stop_signal, &image)?;
        let snap = self.snapshotter.clone();
        // Commit side effects under the owned lock even if the caller disconnects.
        spawn_blocking(move || {
            let (init, process, logs) =
                match process::prepare(&snap, &id, &spec, image, layers) {
                    Ok(prepared) => prepared,
                    Err(e) => {
                        *slot = Slot::Cleanup;
                        snap.cleanup_container_rootfs(&id).map_err(internal)?;
                        *slot = Slot::Empty;
                        return Err(e);
                    }
                };
            let record = ContainerRecord {
                id,
                image_id: spec.image_id.clone(),
                state: ContainerState::Created.into(),
                created_at: now(),
                ..Default::default()
            };
            *slot = Slot::Live(Box::new(Workload {
                spec,
                record: record.clone(),
                init,
                process,
                signal,
                logs,
            }));
            Ok(Response::new(ContainerServiceAllocateResponse {
                container: Some(record),
            }))
        })
        .await
        .map_err(internal)?
    }

    async fn start(
        &self,
        req: Request<ContainerServiceStartRequest>,
    ) -> Result<Response<ContainerServiceStartResponse>, Status> {
        let mut slot =
            self.slot(&req.into_inner().id).await?.lock_owned().await;
        spawn_blocking(move || {
            let Slot::Live(w) = &mut *slot else {
                return Err(Status::not_found("unknown container"));
            };
            if w.record.started_at == 0 {
                if w.process.result()?.is_some() {
                    return Err(Status::failed_precondition(
                        "init exited before start",
                    ));
                }
                let started_at = now();
                w.init.start().map_err(internal)?;
                w.record.started_at = started_at;
                w.record.set_state(ContainerState::Running);
            }
            Ok(Response::new(ContainerServiceStartResponse {
                container: Some(w.record()?),
            }))
        })
        .await
        .map_err(internal)?
    }

    async fn stop(
        &self,
        req: Request<ContainerServiceStopRequest>,
    ) -> Result<Response<ContainerServiceStopResponse>, Status> {
        let req = req.into_inner();
        let seconds = u64::try_from(req.grace_seconds)
            .map_err(|_| Status::invalid_argument("negative grace period"))?;
        let Ok(slot) = self.slot(&req.id).await else {
            return Ok(Response::new(Default::default()));
        };
        tokio::spawn(async move {
            let mut slot = slot.lock().await;
            let Slot::Live(w) = &mut *slot else {
                return Ok(Response::new(Default::default()));
            };
            w.stop(seconds).await?;
            Ok(Response::new(ContainerServiceStopResponse {
                container: Some(w.record()?),
            }))
        })
        .await
        .map_err(internal)?
    }

    async fn free(
        &self,
        req: Request<ContainerServiceFreeRequest>,
    ) -> Result<Response<ContainerServiceFreeResponse>, Status> {
        let id = req.into_inner().id;
        let Ok(slot) = self.slot(&id).await else {
            return Ok(Response::new(Default::default()));
        };
        let mut slot = slot.lock_owned().await;
        if let Slot::Live(w) = &mut *slot {
            if w.record()?.state() == ContainerState::Running {
                return Err(Status::failed_precondition(
                    "stop the container first",
                ));
            }
            w.stop(0).await?;
        }
        let snap = self.snapshotter.clone();
        spawn_blocking(move || {
            if let Slot::Live(w) = &mut *slot {
                w.init.delete(false).map_err(internal)?;
                *slot = Slot::Cleanup;
            }
            if matches!(*slot, Slot::Cleanup) {
                snap.cleanup_container_rootfs(&id).map_err(internal)?;
                *slot = Slot::Freed;
            }
            Ok(Response::new(ContainerServiceFreeResponse {}))
        })
        .await
        .map_err(internal)?
    }

    async fn get(
        &self,
        req: Request<ContainerServiceGetRequest>,
    ) -> Result<Response<ContainerServiceGetResponse>, Status> {
        let slot = self.slot(&req.into_inner().id).await?;
        let record = slot.lock().await.workload()?.record()?;
        Ok(Response::new(ContainerServiceGetResponse {
            container: Some(record),
        }))
    }

    async fn list(
        &self,
        _: Request<ContainerServiceListRequest>,
    ) -> Result<Response<ContainerServiceListResponse>, Status> {
        let slots: Vec<_> = self.slots.lock().await.values().cloned().collect();
        let mut containers = Vec::new();
        for slot in slots {
            if let Slot::Live(w) = &*slot.lock().await {
                containers.push(w.record()?);
            }
        }
        Ok(Response::new(ContainerServiceListResponse { containers }))
    }

    async fn update_resources(
        &self,
        req: Request<ContainerServiceUpdateResourcesRequest>,
    ) -> Result<Response<ContainerServiceUpdateResourcesResponse>, Status> {
        let req = req.into_inner();
        let limits = req
            .resources
            .ok_or_else(|| Status::invalid_argument("missing resources"))?;
        let resources = oci::resources(&limits)?;
        let slot = self.slot(&req.id).await?.lock_owned().await;
        spawn_blocking(move || {
            if slot.workload()?.record()?.state() == ContainerState::Exited {
                return Err(Status::failed_precondition("container exited"));
            }
            let cg = Manager::new(
                DEFAULT_CGROUP_ROOT.into(),
                process::cgroup(&req.id),
            )
            .map_err(internal)?;
            cg.apply(&ControllerOpt {
                resources: &resources,
                disable_oom_killer: false,
                oom_score_adj: Some(limits.oom_score_adj as i32),
                freezer_state: None,
            })
            .map_err(internal)?;
            Ok(Response::new(ContainerServiceUpdateResourcesResponse {}))
        })
        .await
        .map_err(internal)?
    }

    async fn stats(
        &self,
        req: Request<ContainerServiceStatsRequest>,
    ) -> Result<Response<ContainerServiceStatsResponse>, Status> {
        let id = req.into_inner().id;
        let slot = self.slot(&id).await?.lock_owned().await;
        spawn_blocking(move || {
            let _ = slot.workload()?;
            let stats =
                Manager::new(DEFAULT_CGROUP_ROOT.into(), process::cgroup(&id))
                    .map_err(internal)?
                    .stats()
                    .map_err(internal)?;
            Ok(Response::new(ContainerServiceStatsResponse {
                timestamp: now(),
                cpu_nanos: stats.cpu.usage.usage_total,
                memory_bytes: stats.memory.memory.usage,
                processes: stats.pids.current,
            }))
        })
        .await
        .map_err(internal)?
    }

    async fn exec_sync(
        &self,
        req: Request<ContainerServiceExecSyncRequest>,
    ) -> Result<Response<ContainerServiceExecSyncResponse>, Status> {
        let req = req.into_inner();
        oci::check_argv(&req.argv)?;
        let seconds = u64::try_from(req.timeout_seconds)
            .map_err(|_| Status::invalid_argument("negative timeout"))?;
        let slot = self.slot(&req.id).await?.lock_owned().await;
        let root = self
            .snapshotter
            .container_runtime_dir(&req.id)
            .map_err(internal)?;
        tokio::spawn(async move {
            let exec = spawn_blocking(move || {
                if slot.workload()?.record()?.state() != ContainerState::Running
                {
                    return Err(Status::failed_precondition(
                        "container not running",
                    ));
                }
                process::exec(root, req.id, req.argv)
            })
            .await
            .map_err(internal)??;
            process::output(exec, seconds).await.map(Response::new)
        })
        .await
        .map_err(internal)?
    }

    type ReadLogsStream =
        BoxStream<'static, Result<ContainerServiceReadLogsResponse, Status>>;

    async fn read_logs(
        &self,
        req: Request<ContainerServiceReadLogsRequest>,
    ) -> Result<Response<Self::ReadLogsStream>, Status> {
        let req = req.into_inner();
        let slot = self.slot(&req.id).await?;
        let stream =
            slot.lock().await.workload()?.logs.read(req.cursor, req.follow)?;
        Ok(Response::new(stream))
    }
}
