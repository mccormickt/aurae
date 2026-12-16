// SPDX-License-Identifier: Apache-2.0

use super::*;
use libcontainer::container::{Container, ContainerStatus};
use proto::containers::container_service_server::ContainerService as _;
use tonic::Code;

#[tokio::test]
async fn retry_after_lost_start_and_cleanup_failure() -> anyhow::Result<()> {
    let root = tempfile::tempdir()?;
    let store =
        ImageStore::open(root.path().join("lib"), root.path().join("run"))?;
    let service = ContainerService::new(Arc::new(store), false);
    let id = "workload".to_owned();
    let mut spec = ContainerSpec {
        image_id: format!("sha256:{}", "a".repeat(64)),
        ..Default::default()
    };
    let allocate = |spec: &ContainerSpec| {
        Request::new(ContainerServiceAllocateRequest {
            id: id.clone(),
            spec: Some(spec.clone()),
        })
    };
    assert_eq!(
        service
            .allocate(allocate(&spec))
            .await
            .expect_err("missing image")
            .code(),
        Code::FailedPrecondition
    );
    spec.share_pid = true;
    assert_eq!(
        service.allocate(allocate(&spec)).await.expect_err("PID policy").code(),
        Code::PermissionDenied
    );
    spec.share_pid = false;

    // Use a real child and a libcontainer state directory without mounting a rootfs.
    let state = root.path().join("state");
    std::fs::create_dir(&state)?;
    let child =
        std::process::Command::new("sh").args(["-c", "exit 31"]).spawn()?;
    let pid = child.id() as i32;
    let mut process = process::Process::new(pid, None)?;
    let _ = process.wait().await?;
    let slot = service.slot(&id).await?;
    *slot.lock().await = Slot::Live(Box::new(Workload {
        spec: spec.clone(),
        record: ContainerRecord {
            id: id.clone(),
            image_id: spec.image_id.clone(),
            state: ContainerState::Running.into(),
            started_at: 123,
            ..Default::default()
        },
        init: Container::new(
            &id,
            ContainerStatus::Running,
            Some(pid),
            root.path(),
            &state,
        )?,
        process,
        signal: Signal::SIGTERM,
        logs: logs::Logs::capture(tokio::io::empty(), tokio::io::empty()),
    }));
    let record = service
        .allocate(allocate(&spec))
        .await?
        .into_inner()
        .container
        .expect("existing record");
    assert_eq!(
        (record.started_at, record.exit_code, record.state()),
        (123, 31, ContainerState::Exited)
    );
    let started = service
        .start(Request::new(ContainerServiceStartRequest { id: id.clone() }))
        .await?;
    assert_eq!(started.into_inner().container, Some(record));
    spec.readonly_rootfs = true;
    assert_eq!(
        service
            .allocate(allocate(&spec))
            .await
            .expect_err("different spec")
            .code(),
        Code::AlreadyExists
    );
    let free = || Request::new(ContainerServiceFreeRequest { id: id.clone() });
    let path = service.snapshotter.container_state_dir(&id)?;
    std::fs::create_dir_all(path.parent().expect("state parent"))?;
    std::fs::write(&path, b"not a directory")?;
    assert!(service.free(free()).await.is_err());
    assert!(matches!(*slot.lock().await, Slot::Cleanup));
    std::fs::remove_file(path)?;
    let (stop, free_result) = tokio::join!(
        service.stop(Request::new(ContainerServiceStopRequest {
            id: id.clone(),
            grace_seconds: 0
        })),
        service.free(free())
    );
    let _ = stop?;
    let _ = free_result?;
    let _ = service.free(free()).await?;
    assert_eq!(
        service.allocate(allocate(&spec)).await.expect_err("tombstone").code(),
        Code::AlreadyExists
    );
    assert_eq!(
        service
            .get(Request::new(ContainerServiceGetRequest { id }))
            .await
            .expect_err("removed")
            .code(),
        Code::NotFound
    );
    Ok(())
}
