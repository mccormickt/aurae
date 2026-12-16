// SPDX-License-Identifier: Apache-2.0

use super::{internal, logs::Logs, now, oci, overlay::OverlaySnapshotter};
use libcontainer::container::{Container, builder::ContainerBuilder};
use libcontainer::syscall::syscall::SyscallType;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::libc;
use nix::sys::signal::Signal;
use nix::sys::wait::{Id, WaitPidFlag, WaitStatus, waitid};
use nix::unistd::pipe2;
use oci_spec::image::ImageConfiguration;
use proto::containers::{ContainerServiceExecSyncResponse, ContainerSpec};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, unix::AsyncFd};
use tokio::net::unix::pipe::Receiver;
use tokio::sync::watch;
use tonic::Status;

#[derive(Clone, Copy, Debug)]
pub(super) struct Exit {
    pub code: i32,
    pub signal: i32,
    pub time: i64,
}

/// Keep the PID pinned across exit, signal delivery and timeout races.
#[derive(Debug)]
pub(super) struct Process {
    fd: Arc<AsyncFd<OwnedFd>>,
    exit: watch::Receiver<Option<Result<Exit, Status>>>,
}

impl Process {
    pub(super) fn new(
        pid: i32,
        cgroup: Option<PathBuf>,
    ) -> Result<Self, Status> {
        // SAFETY: pidfd_open takes two integers and returns a fresh descriptor.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if raw < 0 {
            return Err(internal(Errno::last()));
        }
        // SAFETY: ownership of the descriptor transfers to AsyncFd here.
        let fd = Arc::new(
            AsyncFd::new(unsafe { OwnedFd::from_raw_fd(raw as i32) })
                .map_err(internal)?,
        );
        let (tx, exit) = watch::channel(None);
        let waiter = fd.clone();
        drop(tokio::spawn(async move {
            let result = reap(&waiter).await;
            if let Some(path) = cgroup {
                // A shared PID namespace can leave children holding log pipes.
                if let Err(e) =
                    tokio::fs::write(path.join("cgroup.kill"), b"1").await
                {
                    tracing::warn!(%e, "cannot stop remaining container processes");
                }
            }
            let _ = tx.send(Some(result));
        }));
        Ok(Self { fd, exit })
    }

    pub fn signal(&self, signal: Signal) -> Result<(), Status> {
        // SAFETY: the descriptor is live and a null siginfo selects the kernel default.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.fd.as_raw_fd(),
                signal as i32,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        };
        if rc < 0 && Errno::last() != Errno::ESRCH {
            return Err(internal(Errno::last()));
        }
        Ok(())
    }

    pub fn result(&self) -> Result<Option<Exit>, Status> {
        self.exit.borrow().clone().transpose()
    }

    pub async fn wait(&mut self) -> Result<Exit, Status> {
        loop {
            if let Some(exit) = self.result()? {
                return Ok(exit);
            }
            self.exit.changed().await.map_err(internal)?;
        }
    }
}

async fn reap(fd: &AsyncFd<OwnedFd>) -> Result<Exit, Status> {
    let _ready = fd.readable().await.map_err(internal)?;
    let (code, signal) = loop {
        match waitid(Id::PIDFd(fd.get_ref().as_fd()), WaitPidFlag::WEXITED) {
            Ok(WaitStatus::Exited(_, code)) => break (code, 0),
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                break (128 + sig as i32, sig as i32);
            }
            Err(Errno::EINTR) => continue,
            other => {
                return Err(internal(format!("unexpected exit: {other:?}")));
            }
        }
    };
    Ok(Exit { code, signal, time: now() })
}

pub(super) fn cgroup(id: &str) -> PathBuf {
    PathBuf::from("aurae").join(id)
}

fn builder(
    root: PathBuf,
    id: String,
) -> Result<(ContainerBuilder, Receiver, Receiver), Status> {
    let (out, stdout) = pipe2(OFlag::O_CLOEXEC).map_err(internal)?;
    let (err, stderr) = pipe2(OFlag::O_CLOEXEC).map_err(internal)?;
    let builder = ContainerBuilder::new(id, SyscallType::default())
        .with_root_path(root)
        .map_err(internal)?
        .with_stdin(std::fs::File::open("/dev/null").map_err(internal)?)
        .with_stdout(stdout)
        .with_stderr(stderr);
    Ok((
        builder,
        Receiver::from_owned_fd(out).map_err(internal)?,
        Receiver::from_owned_fd(err).map_err(internal)?,
    ))
}

pub(super) fn prepare(
    snap: &OverlaySnapshotter,
    id: &str,
    spec: &ContainerSpec,
    image: ImageConfiguration,
    layers: Vec<PathBuf>,
) -> Result<(Container, Process, Logs), Status> {
    let rootfs = snap
        .prepare_container_rootfs(id, &layers, spec.readonly_rootfs)
        .map_err(internal)?;
    let bundle = snap.container_bundle_dir(id).map_err(internal)?;
    let config = oci::build(spec, &image, rootfs, cgroup(id))?;
    config.save(bundle.join("config.json")).map_err(internal)?;
    let root = snap.container_runtime_dir(id).map_err(internal)?.join("state");
    std::fs::create_dir_all(&root).map_err(internal)?;
    let (builder, out, err) = builder(root, id.to_owned())?;
    let (mut container, _) = builder
        .as_init(bundle)
        .with_systemd(false)
        .build()
        .map_err(internal)?;
    let process = container
        .pid()
        .ok_or_else(|| internal("missing init pid"))
        .and_then(|pid| {
            Process::new(
                pid.as_raw(),
                Some(
                    PathBuf::from(libcgroups::common::DEFAULT_CGROUP_ROOT)
                        .join(cgroup(id)),
                ),
            )
        });
    match process {
        Ok(process) => Ok((container, process, Logs::capture(out, err))),
        Err(e) => {
            container.delete(true).map_err(internal)?;
            Err(e)
        }
    }
}

async fn read_capped(
    mut reader: impl AsyncReadExt + Unpin,
) -> Result<bytes::Bytes, Status> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut bytes = Vec::new();
    let _ = (&mut reader)
        .take(LIMIT)
        .read_to_end(&mut bytes)
        .await
        .map_err(internal)?;
    let _ = tokio::io::copy(&mut reader, &mut tokio::io::sink())
        .await
        .map_err(internal)?;
    Ok(bytes.into())
}

pub(super) fn exec(
    root: PathBuf,
    id: String,
    argv: Vec<String>,
) -> Result<(Process, Receiver, Receiver), Status> {
    let (builder, out, err) = builder(root.join("state"), id)?;
    let (pid, _) = builder
        .as_tenant()
        .with_detach(true)
        .with_container_args(argv)
        .build()
        .map_err(internal)?;
    Ok((Process::new(pid.as_raw(), None)?, out, err))
}

pub(super) async fn output(
    (mut process, out, err): (Process, Receiver, Receiver),
    seconds: u64,
) -> Result<ContainerServiceExecSyncResponse, Status> {
    let run = async {
        let (exit, stdout, stderr) = tokio::try_join!(
            process.wait(),
            read_capped(out),
            read_capped(err)
        )?;
        Ok(ContainerServiceExecSyncResponse {
            stdout,
            stderr,
            exit_code: exit.code,
        })
    };
    if seconds == 0 {
        return run.await;
    }
    match tokio::time::timeout(Duration::from_secs(seconds), run).await {
        Ok(result) => result,
        Err(_) => {
            process.signal(Signal::SIGKILL)?;
            let _ = process.wait().await?;
            Err(Status::deadline_exceeded("execution timed out"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exec_drains_after_limit_and_preserves_nonzero_exit()
    -> anyhow::Result<()> {
        use std::process::Command;
        let (out, stdout) = pipe2(OFlag::O_CLOEXEC)?;
        let (err, stderr) = pipe2(OFlag::O_CLOEXEC)?;
        let child = Command::new("sh")
            .args(["-c", "head -c 17000000 /dev/zero; printf err >&2; exit 42"])
            .stdout(stdout)
            .stderr(stderr)
            .spawn()?;
        let process = Process::new(child.id() as i32, None)?;
        let result = output(
            (
                process,
                Receiver::from_owned_fd(out)?,
                Receiver::from_owned_fd(err)?,
            ),
            10,
        )
        .await?;
        assert_eq!(result.stdout.len(), 16 * 1024 * 1024);
        assert_eq!(&result.stderr[..], b"err");
        assert_eq!(result.exit_code, 42);
        Ok(())
    }
}
