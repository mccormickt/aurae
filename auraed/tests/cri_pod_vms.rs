// SPDX-License-Identifier: Apache-2.0
//! Requires KVM, cell networking, a current guest disk and registry access.

use anyhow::{Context, ensure};
use client::Client;
use client::cri::{
    image_service::ImageServiceClient, runtime_service::RuntimeServiceClient,
};
use client::vms::vm_service::VmServiceClient;
use proto::cri::*;
use proto::vms::VmServiceListRequest;
use test_helpers::*;

mod common;

async fn workload(
    client: &Client,
    pod: &str,
    name: &str,
    image: &str,
) -> anyhow::Result<String> {
    let id = client
        .create_container(CreateContainerRequest {
            pod_sandbox_id: pod.into(),
            config: Some(ContainerConfig {
                metadata: Some(ContainerMetadata {
                    name: name.into(),
                    attempt: 0,
                }),
                image: Some(ImageSpec {
                    image: image.into(),
                    ..Default::default()
                }),
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "echo ready; exec sleep 300".into(),
                ],
                log_path: format!("{name}.log"),
                ..Default::default()
            }),
            ..Default::default()
        })
        .await?
        .into_inner()
        .container_id;
    let _ = client
        .start_container(StartContainerRequest { container_id: id.clone() })
        .await?;
    Ok(id)
}

async fn exec(
    client: &Client,
    id: &str,
    command: &str,
) -> anyhow::Result<String> {
    let result = client
        .exec_sync(ExecSyncRequest {
            container_id: id.into(),
            cmd: vec!["/bin/sh".into(), "-ec".into(), command.into()],
            timeout: 10,
        })
        .await?
        .into_inner();
    ensure!(result.exit_code == 0, "{command}: {:?}", result.stderr);
    Ok(String::from_utf8(result.stdout.to_vec())?)
}

#[test_helpers_macros::shared_runtime_test]
#[ignore]
async fn containers_share_only_their_pod_vm() {
    skip_if_not_root!("containers_share_only_their_pod_vm");
    skip_if_seccomp!("containers_share_only_their_pod_vm");
    let client = common::auraed_client().await;
    let logs = tempfile::tempdir().expect("log directory");
    let mut pods = Vec::new();
    let result: anyhow::Result<()> = async {
        let image = client
            .pull_image(PullImageRequest {
                image: Some(ImageSpec {
                    image: "docker.io/library/busybox:1.37.0".into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .await?
            .into_inner()
            .image_ref;
        let mut addresses = Vec::new();
        for name in ["first", "second"] {
            let id = client
                .run_pod_sandbox(RunPodSandboxRequest {
                    config: Some(PodSandboxConfig {
                        metadata: Some(PodSandboxMetadata {
                            name: name.into(),
                            uid: uuid::Uuid::new_v4().to_string(),
                            ..Default::default()
                        }),
                        hostname: name.into(),
                        log_directory: logs
                            .path()
                            .to_string_lossy()
                            .into_owned(),
                        ..Default::default()
                    }),
                    ..Default::default()
                })
                .await?
                .into_inner()
                .pod_sandbox_id;
            pods.push(id.clone());
            let status = client
                .pod_sandbox_status(PodSandboxStatusRequest {
                    pod_sandbox_id: id.clone(),
                    verbose: false,
                })
                .await?
                .into_inner()
                .status
                .context("pod status")?;
            ensure!(status.state() == PodSandboxState::SandboxReady);
            let ip = status.network.context("pod network")?.ip;
            let vms = client
                .list(VmServiceListRequest { cell_name: Some(id.clone()) })
                .await?
                .into_inner()
                .machines;
            ensure!(
                vms.len() == 1
                    && vms[0].id == id
                    && vms[0].auraed_address == format!("[{ip}]:8080")
            );
            addresses.push(ip);
        }
        ensure!(addresses[0] != addresses[1]);
        let a = workload(&client, &pods[0], "a", &image).await?;
        let b = workload(&client, &pods[0], "b", &image).await?;
        let c = workload(&client, &pods[1], "c", &image).await?;
        let boot = "cat /proc/sys/kernel/random/boot_id";
        let identity = exec(&client, &a, boot).await?;
        ensure!(
            identity == exec(&client, &b, boot).await?
                && identity != exec(&client, &c, boot).await?
        );
        let shared = "readlink /proc/1/ns/net; readlink /proc/1/ns/ipc";
        ensure!(
            exec(&client, &a, shared).await?
                == exec(&client, &b, shared).await?
        );
        let pid = "readlink /proc/1/ns/pid";
        ensure!(exec(&client, &a, pid).await? != exec(&client, &b, pid).await?);
        let _ = exec(&client, &a, "touch /private /dev/shm/shared").await?;
        let _ =
            exec(&client, &b, "test ! -e /private; test -e /dev/shm/shared")
                .await?;
        let _ = exec(&client, &c, "test ! -e /dev/shm/shared").await?;
        Ok(())
    }
    .await;
    for id in pods {
        for _ in 0..2 {
            client
                .stop_pod_sandbox(StopPodSandboxRequest {
                    pod_sandbox_id: id.clone(),
                })
                .await
                .expect("stop pod");
        }
        for _ in 0..2 {
            client
                .remove_pod_sandbox(RemovePodSandboxRequest {
                    pod_sandbox_id: id.clone(),
                })
                .await
                .expect("remove pod");
        }
    }
    result.expect("VM pod isolation");
    for name in ["a", "b", "c"] {
        let log =
            std::fs::read_to_string(logs.path().join(format!("{name}.log")))
                .expect("container log");
        assert!(log.contains(" stdout F ready\n"));
    }
}
