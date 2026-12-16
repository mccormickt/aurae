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

use super::super::ShutdownMode;
use super::isolation_controls::{Isolation, IsolationControls};
use crate::AURAED_RUNTIME;
use crate::init::network::endpoint::NetworkConfig;
use crate::vms::VmControlToken;
use client::AuraeSocket;
use clone3::Flags;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::{
    errno::Errno,
    libc::{self, SIGCHLD},
    sys::{
        signal::{Signal, Signal::SIGKILL, Signal::SIGTERM},
        wait::{Id, WaitPidFlag, WaitStatus, waitid},
    },
    unistd::{Pid, pipe2, write},
};
use oci_spec::runtime::LinuxNamespaceType;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tracing::{info, trace, warn};

/// Per signal during async shutdown, shared by the whole subtree during Drop.
pub(crate) const REAP_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct NestedAuraed {
    pid: Pid,
    pidfd: OwnedFd,
    /// A cgroup deletion retry must not signal the process again.
    reaped: bool,
    pub client_socket: AuraeSocket,
    /// Capability required by VmService on the nested daemon.
    pub(crate) vm_control_token: VmControlToken,
}

impl NestedAuraed {
    pub fn new(
        name: String,
        iso_ctl: IsolationControls,
        cgroup_fd: &OwnedFd,
        net_config: Option<NetworkConfig>,
    ) -> io::Result<Self> {
        let auraed_runtime = AURAED_RUNTIME.get().expect("runtime");

        let socket_path = format!(
            "{}/aurae-{}.sock",
            auraed_runtime.runtime_dir.to_string_lossy(),
            uuid::Uuid::new_v4(),
        );

        let client_socket = AuraeSocket::Path(socket_path.clone().into());
        // Only this child may inherit the capability. `O_CLOEXEC` keeps the
        // pipe out of other processes spawned at the same time; the child
        // clears the flag before `execv`.
        let vm_control_token = VmControlToken::generate();
        let (control_reader, control_writer) =
            pipe2(OFlag::O_CLOEXEC).map_err(io::Error::from)?;
        let mut control_writer = File::from(control_writer);
        control_writer
            .write_all(vm_control_token.expose_secret().as_bytes())?;
        drop(control_writer);
        let control_fd = control_reader.as_raw_fd();

        let auraed_path = PathBuf::try_from(auraed_runtime.auraed.clone())?;

        // Pre-allocate program path and argv CStrings before clone3 so the
        // CLONE_VFORK child performs no heap allocations.
        let program = CString::new(auraed_path.as_os_str().as_bytes())
            .map_err(io::Error::other)?;
        let mut args = vec![
            program.clone(),
            CString::new("--socket").expect("valid cstr"),
            CString::new(socket_path).map_err(io::Error::other)?,
            CString::new("--nested").expect("valid cstr"),
            CString::new("--server-crt").expect("valid cstr"),
            CString::new(auraed_runtime.server_crt.as_os_str().as_bytes())
                .map_err(io::Error::other)?,
            CString::new("--server-key").expect("valid cstr"),
            CString::new(auraed_runtime.server_key.as_os_str().as_bytes())
                .map_err(io::Error::other)?,
            CString::new("--ca-crt").expect("valid cstr"),
            CString::new(auraed_runtime.ca_crt.as_os_str().as_bytes())
                .map_err(io::Error::other)?,
            CString::new("--runtime-dir").expect("valid cstr"),
            CString::new(auraed_runtime.runtime_dir.as_os_str().as_bytes())
                .map_err(io::Error::other)?,
            CString::new("--library-dir").expect("valid cstr"),
            CString::new(auraed_runtime.library_dir.as_os_str().as_bytes())
                .map_err(io::Error::other)?,
            CString::new("--vm-control-fd").expect("valid cstr"),
            CString::new(control_fd.to_string()).map_err(io::Error::other)?,
        ];
        // Send the network configuration of the cell to the child auraed
        // in CLI flags. `CellSystemRuntime` in the child parses them at
        // its start and configures `eth0` in the network namespace of the cell.
        if let Some(net_config) = net_config.as_ref() {
            for (flag, value) in net_config.as_cli_args() {
                args.push(CString::new(flag).map_err(io::Error::other)?);
                args.push(CString::new(value).map_err(io::Error::other)?);
            }
        }
        let mut argv_ptrs: Vec<*const libc::c_char> =
            args.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        // CLOEXEC error pipe reports child setup/execv errno back to parent.
        let (read_fd, write_fd) = pipe2(OFlag::O_CLOEXEC)?;

        // Prepare clone3 to execute the nested auraed directly inside the
        // cell's leaf cgroup and requested namespaces.
        let mut clone = clone3::Clone3::default();

        let mut pidfd = -1;
        let _ = clone.flag_pidfd(&mut pidfd);
        assert_eq!(clone.as_clone_args().flags, Flags::PIDFD.bits());

        // Spawn atomically inside the cell's leaf cgroup (`<cell>/_`).
        // With CLONE_NEWCGROUP, the leaf becomes the child's cgroup root;
        // child cells are allocated by the parent daemon under `<cell>/`.
        let _ = clone.flag_into_cgroup(cgroup_fd);

        // Freeze the parent until the child calls execv or _exit.
        let _ = clone.flag_vfork();

        // Manage SIGCHLD for the nested process.
        let _ = clone.exit_signal(SIGCHLD as u64);

        let mut isolation = Isolation::new(name);

        for ns in iso_ctl.namespace_types() {
            match ns {
                LinuxNamespaceType::Cgroup => {
                    let _ = clone.flag_newcgroup();
                }
                LinuxNamespaceType::Network => {
                    let _ = clone.flag_newnet();
                }
                LinuxNamespaceType::Pid => {
                    let _ = clone.flag_newpid();
                }
                LinuxNamespaceType::Mount => {
                    let _ = clone.flag_newns();
                }
                LinuxNamespaceType::Ipc => {
                    let _ = clone.flag_newipc();
                }
                LinuxNamespaceType::Uts => {
                    let _ = clone.flag_newuts();
                }
                _ => {}
            }
        }

        match unsafe { clone.call() } {
            Err(e) => Err(e.into()),
            Ok(0) => {
                // Child: async-signal-safe path only; never unwind or return.
                drop(read_fd);

                let fail_errno = if let Err(e) = isolation
                    .isolate_process(&iso_ctl)
                    .and_then(|()| isolation.isolate_network(&iso_ctl))
                    .and_then(|()| {
                        fcntl(
                            &control_reader,
                            FcntlArg::F_SETFD(FdFlag::empty()),
                        )
                        .map(|_| ())
                        .map_err(io::Error::from)
                    }) {
                    e.raw_os_error().unwrap_or(libc::EIO)
                } else {
                    // SAFETY: `program` and `argv_ptrs` were pre-allocated
                    // before clone3; nix::unistd::execv allocates internally.
                    unsafe {
                        let _ =
                            libc::execv(program.as_ptr(), argv_ptrs.as_ptr());
                    }
                    io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::ENOEXEC)
                };

                let _ = write(&write_fd, &fail_errno.to_ne_bytes());
                drop(write_fd);
                // SAFETY: `_exit` terminates the vfork child without running
                // parent atexit handlers or flushing shared stdio buffers.
                unsafe {
                    libc::_exit(127);
                }
            }
            Ok(raw_pid) => {
                // Parent: wrap pidfd immediately so it cannot leak.
                let pid = Pid::from_raw(raw_pid);
                // SAFETY: clone3 populated `pidfd` on success.
                let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
                drop(write_fd);
                let mut err_pipe = std::fs::File::from(read_fd);

                let mut buf = [0u8; 4];
                let mut read_total = 0;
                while read_total < buf.len() {
                    match err_pipe.read(&mut buf[read_total..]) {
                        Ok(0) => break,
                        Ok(n) => read_total += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            continue;
                        }
                        Err(_) => break,
                    }
                }

                let mut child = Self {
                    pid,
                    pidfd,
                    reaped: false,
                    client_socket,
                    vm_control_token,
                };
                if read_total == buf.len() {
                    let child_errno = i32::from_ne_bytes(buf);
                    // CLONE_VFORK resumes the parent after the child calls _exit.
                    let _ = child
                        .reap_blocking_until(Instant::now() + REAP_TIMEOUT);
                    return Err(io::Error::from_raw_os_error(child_errno));
                }

                info!("Nested auraed running with host pid {}", pid);
                Ok(child)
            }
        }
    }

    pub async fn shutdown(&mut self, mode: ShutdownMode) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        if matches!(mode, ShutdownMode::Graceful) {
            self.send_signal(SIGTERM)?;
            if self.wait_bounded(REAP_TIMEOUT).await? {
                return Ok(());
            }
            warn!(
                "Nested auraed pid {} did not exit after SIGTERM; escalating to SIGKILL",
                self.pid
            );
        }
        self.signal_kill()?;
        if !self.wait_bounded(REAP_TIMEOUT).await? {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(())
    }

    pub fn signal_kill(&self) -> io::Result<()> {
        if self.reaped {
            return Ok(());
        }
        self.send_signal(SIGKILL)
    }

    fn send_signal(&self, signal: Signal) -> io::Result<()> {
        let ret = unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                signal as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0u32,
            )
        };
        if ret == -1 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Only a terminal status or an external reap completes teardown.
    fn try_reap(&mut self) -> io::Result<bool> {
        while !self.reaped {
            match waitid(
                Id::PIDFd(self.pidfd.as_fd()),
                WaitPidFlag::WEXITED | WaitPidFlag::WNOHANG,
            ) {
                Ok(WaitStatus::StillAlive) => return Ok(false),
                Ok(
                    status
                    @ (WaitStatus::Exited(..) | WaitStatus::Signaled(..)),
                ) => {
                    trace!(?status, "Reaped nested auraed");
                    self.reaped = true;
                }
                Ok(status) => {
                    return Err(io::Error::other(format!(
                        "Unexpected wait status: {status:?}"
                    )));
                }
                Err(Errno::EINTR) => continue,
                Err(Errno::ECHILD) => self.reaped = true,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }

    async fn wait_bounded(&mut self, timeout: Duration) -> io::Result<bool> {
        if self.try_reap()? {
            return Ok(true);
        }
        let fd =
            AsyncFd::with_interest(self.pidfd.as_raw_fd(), Interest::READABLE)?;
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let Ok(ready) =
                tokio::time::timeout_at(deadline, fd.readable()).await
            else {
                return self.try_reap();
            };
            let mut guard = ready?;
            if self.try_reap()? {
                return Ok(true);
            }
            guard.clear_ready();
        }
    }

    pub fn reap_blocking_until(&mut self, deadline: Instant) -> io::Result<()> {
        while !self.try_reap()? {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            std::thread::sleep(remaining.min(Duration::from_millis(20)));
        }
        Ok(())
    }

    pub fn pid(&self) -> Pid {
        self.pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};

    fn nested_for(child: &Child) -> NestedAuraed {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child.id(), 0) };
        assert!(fd >= 0, "pidfd_open: {}", io::Error::last_os_error());
        NestedAuraed {
            pid: Pid::from_raw(child.id() as i32),
            // SAFETY: pidfd_open returned a new descriptor owned by this test.
            pidfd: unsafe { OwnedFd::from_raw_fd(fd as i32) },
            reaped: false,
            client_socket: AuraeSocket::Path("/dev/null".into()),
            vm_control_token: VmControlToken::from_secret("test-token".into()),
        }
    }

    #[tokio::test]
    async fn shutdown_escalates_when_sigterm_is_ignored() -> io::Result<()> {
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
            .stdout(Stdio::piped())
            .spawn()?;
        let mut ready = String::new();
        let _ = BufReader::new(child.stdout.take().expect("piped stdout"))
            .read_line(&mut ready)?;
        assert_eq!(ready, "ready\n");
        let mut nested = nested_for(&child);
        let start = Instant::now();
        nested.shutdown(ShutdownMode::Graceful).await?;
        assert!(start.elapsed() >= REAP_TIMEOUT);
        assert!(start.elapsed() < REAP_TIMEOUT * 2);
        assert_eq!(
            child.try_wait().expect_err("child reaped").raw_os_error(),
            Some(libc::ECHILD)
        );
        Ok(())
    }

    #[tokio::test]
    async fn expired_waits_allow_a_forced_retry() -> io::Result<()> {
        let mut child = Command::new("sleep").arg("30").spawn()?;
        let mut nested = nested_for(&child);
        assert!(!nested.wait_bounded(Duration::ZERO).await?);
        assert_eq!(
            nested
                .reap_blocking_until(Instant::now())
                .expect_err("expired deadline")
                .kind(),
            io::ErrorKind::TimedOut
        );
        nested.shutdown(ShutdownMode::Forced).await?;
        assert_eq!(
            child.try_wait().expect_err("child reaped").raw_os_error(),
            Some(libc::ECHILD)
        );

        // No further syscall may depend on the descriptor after a successful reap.
        nested.pidfd = std::fs::File::open("/dev/null")?.into();
        nested.shutdown(ShutdownMode::Graceful).await?;
        nested.signal_kill()?;
        nested.reap_blocking_until(Instant::now())
    }

    #[tokio::test]
    async fn external_reap_does_not_target_a_reused_pid() -> io::Result<()> {
        let mut child = Command::new("false").spawn()?;
        let mut nested = nested_for(&child);
        assert!(!child.wait()?.success());

        let mut other = Command::new("sleep").arg("30").spawn()?;
        nested.pid = Pid::from_raw(other.id() as i32);
        let result = nested.shutdown(ShutdownMode::Forced).await;
        let status = other.try_wait();
        let _ = other.kill();
        let _ = other.wait();
        result?;
        assert!(status?.is_none());
        Ok(())
    }
}
