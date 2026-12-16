// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

//! One networked launcher Cell per pod. Only its nested auraed hosts the VM.

use std::{net::SocketAddr, path::PathBuf};

use proto::cells::{
    CellServiceAllocateRequest, CellServiceFreeRequest,
    cell_service_server::CellService as CellRpc,
};
use proto::cri::PodSandboxConfig;
use proto::vms::{
    VirtualMachine, VmServiceAllocateRequest, VmServiceFreeRequest,
    VmServiceListRequest, VmServiceStartRequest, VmServiceStopRequest,
    vm_service_server::VmService as VmRpc,
};
use tonic::{Code, Request, Status, transport::Channel};

use crate::{cells::CellService, vms::VmService};

mod artifacts;
mod config;
#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
pub(crate) struct Launcher {
    cells: CellService,
    vms: VmService,
    vm_dir: PathBuf,
}

/// Resources the next teardown must release. A proxied mutation can commit
/// even if the caller never sees its response. Never replay it blindly.
#[derive(Debug, PartialEq)]
enum Phase {
    Empty,
    Cell,
    VmUnknown,
    Allocated,
    Running,
}

#[derive(Debug)]
pub(crate) struct PodVm {
    id: String,
    phase: Phase,
    files: Option<artifacts::Files>,
    ip: String,
    channel: Option<Channel>,
}

impl Launcher {
    pub(crate) fn new(
        cells: CellService,
        vms: VmService,
        library_dir: PathBuf,
    ) -> Self {
        Self { cells, vms, vm_dir: library_dir.join("vm") }
    }

    pub(super) fn runtime_ready(&self) -> Result<(), Status> {
        let _ = hypervisor::new().map_err(|e| {
            Status::failed_precondition(format!("KVM unavailable: {e}"))
        })?;
        let _ = artifacts::Files::sources(&self.vm_dir)?;
        Ok(())
    }

    pub(super) fn network_ready(&self) -> bool {
        self.vms.networking_available()
    }

    /// The caller retains `pod` and calls `free` even when setup fails.
    pub(crate) async fn start(
        &self,
        pod: &mut PodVm,
        config: &PodSandboxConfig,
    ) -> Result<(), Status> {
        if pod.phase != Phase::Empty || pod.files.is_some() {
            return Err(Status::failed_precondition("pod already in use"));
        }
        let (cell, mut machine) = config::plan(&pod.id, config)?;
        if !self.network_ready() {
            return Err(Status::failed_precondition(
                "cell networking unavailable",
            ));
        }
        self.runtime_ready()?;
        let files =
            pod.files.insert(artifacts::Files::create(&self.vm_dir, &pod.id)?);
        files.copy_root().await?;
        let credentials = crate::cri::provision(config, &files.boot()).await?;
        files.attach(&mut machine)?;

        // A failed allocation can leave pending cleanup in Cells. A name
        // conflict, on the other hand, must never authorize freeing a peer.
        pod.phase = Phase::Cell;
        if let Err(error) = CellRpc::allocate(
            &self.cells,
            Request::new(CellServiceAllocateRequest { cell: Some(cell) }),
        )
        .await
        {
            if matches!(
                error.code(),
                Code::AlreadyExists
                    | Code::InvalidArgument
                    | Code::FailedPrecondition
            ) {
                pod.phase = Phase::Empty;
            }
            return Err(error);
        }
        let address = pod.boot(&self.vms, machine).await?;
        let endpoint = address.parse::<SocketAddr>().map_err(|_| {
            Status::internal("VM Start did not return a guest socket address")
        })?;
        pod.channel = Some(credentials.connect(&address).await?);
        pod.ip = endpoint.ip().to_string();
        Ok(())
    }

    pub(crate) async fn stop(&self, pod: &mut PodVm) -> Result<(), Status> {
        pod.stop(&self.vms).await
    }

    pub(crate) async fn free(&self, pod: &mut PodVm) -> Result<(), Status> {
        pod.free_vm(&self.vms).await?;
        if pod.phase == Phase::Cell {
            if let Err(e) = CellRpc::free(
                &self.cells,
                Request::new(CellServiceFreeRequest {
                    cell_name: pod.id.clone(),
                }),
            )
            .await
                && e.code() != Code::NotFound
            {
                return Err(e);
            }
            pod.phase = Phase::Empty;
        }
        if let Some(files) = &pod.files {
            files.remove().await?;
            pod.files = None;
        }
        Ok(())
    }
}

impl PodVm {
    pub(crate) fn new(id: String) -> Self {
        Self {
            id,
            phase: Phase::Empty,
            files: None,
            ip: String::new(),
            channel: None,
        }
    }

    pub(crate) fn ip(&self) -> String {
        self.ip.clone()
    }

    pub(crate) fn channel(&self) -> Result<Channel, Status> {
        self.channel
            .clone()
            .ok_or_else(|| Status::failed_precondition("pod VM is not ready"))
    }

    async fn boot(
        &mut self,
        vms: &impl VmRpc,
        machine: VirtualMachine,
    ) -> Result<String, Status> {
        // Establish that the nested daemon is reachable *before* dispatch.
        // If it never comes up, we can still free the Cell directly.
        if self.vm_state(vms).await? != Phase::Cell {
            return Err(Status::already_exists("pod VM already allocated"));
        }
        self.phase = Phase::VmUnknown;
        let _ = vms
            .allocate(Request::new(VmServiceAllocateRequest {
                machine: Some(machine),
                cell_name: Some(self.id.clone()),
            }))
            .await?;
        let started = vms
            .start(Request::new(VmServiceStartRequest {
                vm_id: self.id.clone(),
                cell_name: Some(self.id.clone()),
            }))
            .await?;
        self.phase = Phase::Running;
        Ok(started.into_inner().auraed_address)
    }

    async fn vm_state(&self, vms: &impl VmRpc) -> Result<Phase, Status> {
        let list = vms
            .list(Request::new(VmServiceListRequest {
                cell_name: Some(self.id.clone()),
            }))
            .await?
            .into_inner();
        // VmService returns Internal even for an absent VM on Stop/Free.
        // List serializes with mutations on the nested VM cache lock.
        let vm = match list.machines.as_slice() {
            [] => return Ok(Phase::Cell),
            [vm] if vm.id == self.id => vm,
            _ => {
                return Err(Status::failed_precondition(
                    "unexpected VM in pod Cell",
                ));
            }
        };
        match vm.status.as_str() {
            "Created" | "Shutdown" => Ok(Phase::Allocated),
            "Running" => Ok(Phase::Running),
            status => Err(Status::failed_precondition(format!(
                "unknown pod VM state: {status}"
            ))),
        }
    }

    async fn stop(&mut self, vms: &impl VmRpc) -> Result<(), Status> {
        self.channel = None;
        self.ip.clear();
        if self.phase == Phase::VmUnknown {
            self.phase = match self.vm_state(vms).await {
                // The proxy returns NotFound when the whole Cell is gone.
                Err(e) if e.code() == Code::NotFound => Phase::Cell,
                state => state?,
            };
        }
        // In particular, never send VmShutdown to a never-booted VMM.
        if self.phase == Phase::Running {
            self.phase = Phase::VmUnknown;
            let _ = vms
                .stop(Request::new(VmServiceStopRequest {
                    vm_id: self.id.clone(),
                    cell_name: Some(self.id.clone()),
                }))
                .await?;
            self.phase = Phase::Allocated;
        }
        Ok(())
    }

    async fn free_vm(&mut self, vms: &impl VmRpc) -> Result<(), Status> {
        self.stop(vms).await?;
        if self.phase == Phase::Allocated {
            self.phase = Phase::VmUnknown;
            let _ = vms
                .free(Request::new(VmServiceFreeRequest {
                    vm_id: self.id.clone(),
                    cell_name: Some(self.id.clone()),
                }))
                .await?;
            self.phase = Phase::Cell;
        }
        Ok(())
    }
}
