// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::VecDeque,
    fs,
    os::unix::fs::{FileExt, MetadataExt, symlink},
    path::Path,
    sync::Mutex,
};

use proto::cri::{
    LinuxContainerResources, LinuxPodSandboxConfig,
    LinuxSandboxSecurityContext, NamespaceMode, NamespaceOption,
};
use proto::vms::{
    VirtualMachineSummary, VmServiceAllocateResponse,
    VmServiceAllocateWithNetworkRequest, VmServiceAllocateWithNetworkResponse,
    VmServiceFreeResponse, VmServiceListResponse, VmServiceStartResponse,
    VmServiceStopResponse,
};
use tonic::Response;

use super::{artifacts::Files, *};
use crate::{
    init::Context, logging::log_channel::LogChannel, observe::ObserveService,
};

const ID: &str = "cri-pod-test";
const MIB: i64 = 1 << 20;

#[test]
fn pod_is_always_one_isolated_cell_and_one_vm() {
    let config = PodSandboxConfig::default();
    let (cell, vm) = config::plan(ID, &config).unwrap();
    assert!(cell.isolate_process && cell.isolate_network);
    assert_eq!(cell.name, ID);
    assert_eq!(vm.id, ID);
    assert_eq!((vm.vcpu_count, vm.mem_size_mb), (2, 1024));
    assert_eq!(cell.memory.unwrap().max, Some(1152 * MIB));
    assert_eq!(
        vm.kernel_args,
        ["console=hvc0", "root=/dev/vda1", "rw", "aurae.pod=1"]
    );
    // The host generates this label; it is not a field of PodSandboxConfig.
    for id in ["", "..", "/host", "a/b"] {
        assert_eq!(
            config::plan(id, &config).unwrap_err().code(),
            Code::FailedPrecondition
        );
    }
}

#[test]
fn reject_host_target_unknown_and_privileged_requests() {
    let plan = |ns, privileged| {
        config::plan(
            ID,
            &PodSandboxConfig {
                linux: Some(LinuxPodSandboxConfig {
                    security_context: Some(LinuxSandboxSecurityContext {
                        namespace_options: Some(ns),
                        privileged,
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
    };
    let pod = NamespaceOption::default();
    assert!(plan(pod.clone(), false).is_ok());
    assert!(
        plan(
            NamespaceOption {
                pid: NamespaceMode::Container.into(),
                ..pod.clone()
            },
            false
        )
        .is_ok()
    );
    assert!(plan(pod.clone(), true).is_err());
    let node = NamespaceMode::Node as i32;
    for ns in [
        NamespaceOption { network: node, ..pod.clone() },
        NamespaceOption { ipc: node, ..pod.clone() },
        NamespaceOption { pid: node, ..pod.clone() },
        NamespaceOption { pid: 999, ..pod.clone() },
        NamespaceOption { pid: NamespaceMode::Target.into(), ..pod.clone() },
        NamespaceOption { target_id: "other".into(), ..pod.clone() },
        NamespaceOption { userns_options: Some(Default::default()), ..pod },
    ] {
        assert_eq!(plan(ns, false).unwrap_err().code(), Code::Unimplemented);
    }
}

#[test]
fn sizes_vm_for_workload_and_cell_for_vm_and_overhead() {
    let linux = LinuxPodSandboxConfig {
        resources: Some(LinuxContainerResources {
            cpu_shares: 1024,
            cpu_period: 50_000,
            cpu_quota: 125_000,
            cpuset_cpus: "1-3".into(),
            memory_limit_in_bytes: 512 * MIB + 1,
            unified: [("memory.low".into(), "1024".into())].into(),
            ..Default::default()
        }),
        overhead: Some(LinuxContainerResources {
            cpu_quota: 10_000,
            memory_limit_in_bytes: 192 * MIB,
            ..Default::default()
        }),
        ..Default::default()
    };
    let config = PodSandboxConfig { linux: Some(linux), ..Default::default() };
    let (cell, vm) = config::plan(ID, &config).unwrap();
    assert_eq!((vm.vcpu_count, vm.mem_size_mb), (3, 769));
    let cpu = cell.cpu.unwrap();
    assert_eq!(cpu.weight, Some(100));
    assert_eq!((cpu.max, cpu.period), (Some(135_000), Some(50_000)));
    assert_eq!(cell.cpuset.unwrap().cpus.as_deref(), Some("1-3"));
    let memory = cell.memory.unwrap();
    assert_eq!(memory.low, Some(1024));
    assert_eq!(memory.max, Some((769 + 192) * MIB));
}

#[test]
fn invalid_resource_limits_cannot_wrap_or_be_silently_ignored() {
    for resources in [
        LinuxContainerResources { cpu_quota: i64::MAX, ..Default::default() },
        LinuxContainerResources { cpu_period: -1, ..Default::default() },
        LinuxContainerResources {
            memory_limit_in_bytes: i64::MAX,
            ..Default::default()
        },
        LinuxContainerResources {
            unified: [("io.max".into(), "1".into())].into(),
            ..Default::default()
        },
    ] {
        let config = PodSandboxConfig {
            linux: Some(LinuxPodSandboxConfig {
                resources: Some(resources),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert!(config::plan(ID, &config).is_err());
    }
}

fn vm_images(dir: &Path) -> PathBuf {
    let vm = dir.join("vm");
    fs::create_dir_all(vm.join("kernel")).unwrap();
    fs::write(vm.join("kernel/vmlinux.bin"), b"kernel").unwrap();
    fs::create_dir(vm.join("image")).unwrap();
    let disk = fs::File::create(vm.join("image/disk.raw")).unwrap();
    disk.set_len(1 << 21).unwrap();
    disk.write_all_at(b"boot", 0).unwrap();
    disk.write_all_at(b"data", 1 << 20).unwrap();
    vm
}

#[tokio::test]
async fn private_sparse_root_and_read_only_boot_disk() {
    let temp = tempfile::tempdir().unwrap();
    let vm = vm_images(temp.path());
    let template = vm.join("image/disk.raw");
    let files = Files::create(&vm, ID).unwrap();
    assert_eq!(vm.join(ID).metadata().unwrap().mode() & 0o777, 0o700);
    assert_eq!(Files::create(&vm, ID).unwrap_err().code(), Code::AlreadyExists);
    files.copy_root().await.unwrap();
    let mut machine = VirtualMachine::default();
    fs::write(files.boot(), [0; 511]).unwrap();
    assert!(files.attach(&mut machine).is_err());
    fs::write(files.boot(), [0; 512]).unwrap();
    files.attach(&mut machine).unwrap();
    assert_eq!(machine.drive_mounts.len(), 1);
    assert!(machine.drive_mounts[0].read_only);
    assert_eq!(Path::new(&machine.drive_mounts[0].image_path), files.boot());
    let root = machine.root_drive.unwrap();
    assert!(!root.read_only);
    let path = Path::new(&root.image_path);
    assert!(path.starts_with(vm.join(ID)));
    assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o600);
    assert_eq!(fs::read(path).unwrap(), fs::read(&template).unwrap());
    assert!(path.metadata().unwrap().blocks() * 512 < 1 << 21);
    fs::write(path, b"changed").unwrap();
    assert!(fs::read(&template).unwrap().starts_with(b"boot"));
    files.remove().await.unwrap();
    files.remove().await.unwrap();
    assert!(!vm.join(ID).exists());
    assert!(template.exists() && Path::new(&machine.kernel_img_path).exists());
}

#[test]
fn escaped_template_is_never_copied_into_the_guest() {
    let temp = tempfile::tempdir().unwrap();
    let vm = vm_images(temp.path());
    let template = vm.join("image/disk.raw");
    let outside = temp.path().join("outside");
    fs::rename(&template, &outside).unwrap();
    symlink(outside, template).unwrap();
    assert_eq!(
        Files::create(&vm, ID).unwrap_err().code(),
        Code::FailedPrecondition
    );
    assert!(!vm.join(ID).exists());
}

#[tokio::test]
async fn no_host_fallback_and_already_gone_cell_allows_file_cleanup() {
    let temp = tempfile::tempdir().unwrap();
    let observe =
        ObserveService::new(LogChannel::new("test"), (None, None, None));
    let cells = CellService::new(observe, None);
    let vms = VmService::new(
        None,
        cells.cells_handle(),
        Context::Daemon,
        None,
        temp.path().join("vm"),
    );
    let launcher = Launcher::new(cells, vms, temp.path().into());
    let mut pod = PodVm::new(ID.into());
    let err = launcher
        .start(&mut pod, &PodSandboxConfig::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert!(pod.channel().is_err());
    assert_eq!(pod.phase, Phase::Empty);
    launcher.free(&mut pod).await.unwrap();

    // A lost RPC response followed by external removal of the whole Cell.
    let vm = vm_images(temp.path());
    pod.files = Some(Files::create(&vm, ID).unwrap());
    pod.phase = Phase::VmUnknown;
    launcher.free(&mut pod).await.unwrap();
    assert_eq!(pod.phase, Phase::Empty);
    assert!(!vm.join(ID).exists());
    launcher.free(&mut pod).await.unwrap();
}

/// Every RPC must target the pod's nested daemon, even during recovery.
#[derive(Default)]
struct Proxy {
    calls: Mutex<Vec<&'static str>>,
    states: Mutex<VecDeque<Option<&'static str>>>,
    lose_reply: Option<&'static str>,
}

impl Proxy {
    fn record(
        &self,
        op: &'static str,
        cell: Option<String>,
        id: &str,
    ) -> Result<(), Status> {
        assert_eq!(cell.as_deref(), Some(ID));
        assert_eq!(id, ID);
        self.calls.lock().unwrap().push(op);
        if self.lose_reply == Some(op) {
            return Err(Status::unavailable("lost response"));
        }
        Ok(())
    }
}

#[tonic::async_trait]
impl VmRpc for Proxy {
    async fn list(
        &self,
        req: Request<VmServiceListRequest>,
    ) -> Result<Response<VmServiceListResponse>, Status> {
        self.record("list", req.into_inner().cell_name, ID)?;
        let state =
            self.states.lock().unwrap().pop_front().expect("unexpected list");
        let machines = state
            .into_iter()
            .map(|status| VirtualMachineSummary {
                id: ID.into(),
                status: status.into(),
                ..Default::default()
            })
            .collect();
        Ok(Response::new(VmServiceListResponse { machines }))
    }

    async fn allocate(
        &self,
        req: Request<VmServiceAllocateRequest>,
    ) -> Result<Response<VmServiceAllocateResponse>, Status> {
        let req = req.into_inner();
        self.record("allocate", req.cell_name, &req.machine.unwrap().id)?;
        Ok(Response::new(VmServiceAllocateResponse { vm_id: ID.into() }))
    }

    async fn allocate_with_network(
        &self,
        _: Request<VmServiceAllocateWithNetworkRequest>,
    ) -> Result<Response<VmServiceAllocateWithNetworkResponse>, Status> {
        panic!("unexpected second allocation route")
    }

    async fn start(
        &self,
        req: Request<VmServiceStartRequest>,
    ) -> Result<Response<VmServiceStartResponse>, Status> {
        let req = req.into_inner();
        self.record("start", req.cell_name, &req.vm_id)?;
        Ok(Response::new(VmServiceStartResponse {
            auraed_address: "[fd00:ae::1]:8080".into(),
        }))
    }

    async fn stop(
        &self,
        req: Request<VmServiceStopRequest>,
    ) -> Result<Response<VmServiceStopResponse>, Status> {
        let req = req.into_inner();
        self.record("stop", req.cell_name, &req.vm_id)?;
        Ok(Response::new(VmServiceStopResponse {}))
    }

    async fn free(
        &self,
        req: Request<VmServiceFreeRequest>,
    ) -> Result<Response<VmServiceFreeResponse>, Status> {
        let req = req.into_inner();
        self.record("free", req.cell_name, &req.vm_id)?;
        Ok(Response::new(VmServiceFreeResponse {}))
    }
}

#[tokio::test]
async fn free_running_vm_drops_channel_and_releases_once() {
    let proxy =
        Proxy { states: Mutex::new([None].into()), ..Default::default() };
    let mut pod = PodVm::new(ID.into());
    pod.phase = Phase::Cell;
    let (_, vm) = config::plan(ID, &PodSandboxConfig::default()).unwrap();
    assert_eq!(pod.boot(&proxy, vm).await.unwrap(), "[fd00:ae::1]:8080");
    pod.channel =
        Some(Channel::from_static("http://[fd00:ae::1]:8080").connect_lazy());
    pod.ip = "fd00:ae::1".into();
    pod.free_vm(&proxy).await.unwrap();
    pod.free_vm(&proxy).await.unwrap();
    assert!(pod.channel().is_err() && pod.ip().is_empty());
    assert_eq!(pod.phase, Phase::Cell);
    assert_eq!(
        proxy.calls.into_inner().unwrap(),
        ["list", "allocate", "start", "stop", "free"]
    );
}

#[tokio::test]
async fn unreachable_proxy_only_blocks_cleanup_after_dispatch() {
    let proxy = Proxy { lose_reply: Some("list"), ..Default::default() };
    let mut pod = PodVm::new(ID.into());
    pod.phase = Phase::Cell;
    let (_, vm) = config::plan(ID, &PodSandboxConfig::default()).unwrap();
    assert_eq!(
        pod.boot(&proxy, vm).await.unwrap_err().code(),
        Code::Unavailable
    );
    pod.free_vm(&proxy).await.unwrap();
    assert_eq!(pod.phase, Phase::Cell);

    pod.phase = Phase::VmUnknown;
    assert_eq!(
        pod.free_vm(&proxy).await.unwrap_err().code(),
        Code::Unavailable
    );
    assert_eq!(pod.phase, Phase::VmUnknown);
    assert_eq!(proxy.calls.into_inner().unwrap(), ["list", "list"]);
}

#[tokio::test]
async fn lost_mutation_replies_reconcile_before_cleanup() {
    for (lost, state, expected) in [
        ("allocate", Some("Created"), "list allocate list free"),
        ("start", None, "list allocate start list"),
        ("start", Some("Running"), "list allocate start list stop free"),
        ("stop", Some("Shutdown"), "list allocate start stop list free"),
        ("free", None, "list allocate start stop free list"),
    ] {
        let proxy = Proxy {
            states: Mutex::new([None, state].into()),
            lose_reply: Some(lost),
            ..Default::default()
        };
        let mut pod = PodVm::new(ID.into());
        pod.phase = Phase::Cell;
        let (_, vm) = config::plan(ID, &PodSandboxConfig::default()).unwrap();
        if pod.boot(&proxy, vm).await.is_ok() {
            assert!(pod.free_vm(&proxy).await.is_err());
        }
        assert_eq!(pod.phase, Phase::VmUnknown);
        pod.free_vm(&proxy).await.unwrap();
        assert_eq!(pod.phase, Phase::Cell);
        assert_eq!(proxy.calls.into_inner().unwrap().join(" "), expected);
    }
}
