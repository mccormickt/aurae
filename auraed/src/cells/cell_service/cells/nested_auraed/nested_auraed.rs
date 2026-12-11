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

use super::isolation_controls::{Isolation, IsolationControls};
use crate::AURAED_RUNTIME;
use client::AuraeSocket;
use clone3::Flags;
use nix::{
    errno::Errno,
    fcntl::OFlag,
    libc::{self, SIGCHLD},
    sys::{
        signal::{Signal, Signal::SIGKILL, Signal::SIGTERM},
        wait::{WaitStatus, waitpid},
    },
    unistd::{Pid, pipe2, write},
};
use oci_spec::runtime::LinuxNamespaceType;
use std::ffi::CString;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;
use std::{io, os::unix::process::ExitStatusExt, process::ExitStatus};
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tracing::{error, info, trace, warn};

const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct NestedAuraed {
    pid: Pid,
    pidfd: OwnedFd,
    pub client_socket: AuraeSocket,
}

impl NestedAuraed {
    pub fn new(
        name: String,
        iso_ctl: IsolationControls,
        cgroup_fd: &OwnedFd,
    ) -> io::Result<Self> {
        let auraed_runtime = AURAED_RUNTIME.get().expect("runtime");

        let socket_path = format!(
            "{}/aurae-{}.sock",
            auraed_runtime.runtime_dir.to_string_lossy(),
            uuid::Uuid::new_v4(),
        );

        let client_socket = AuraeSocket::Path(socket_path.clone().into());

        let auraed_path: PathBuf =
            auraed_runtime.auraed.clone().try_into().expect("path to auraed");

        // Pre-allocate program path and argv CStrings before clone3 so the
        // CLONE_VFORK child performs no heap allocations.
        let program = CString::new(auraed_path.as_os_str().as_bytes())
            .map_err(io::Error::other)?;
        let args = [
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
        ];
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
                {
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

                if read_total == buf.len() {
                    let child_errno = i32::from_ne_bytes(buf);
                    let _ = waitpid(pid, None);
                    return Err(io::Error::from_raw_os_error(child_errno));
                }

                info!("Nested auraed running with host pid {}", pid);
                Ok(Self { pid, pidfd, client_socket })
            }
        }
    }

    /// Sends a graceful shutdown signal to the nested process without blocking
    /// the Tokio worker, escalating to `SIGKILL` after the grace period.
    pub async fn shutdown(&mut self) -> io::Result<ExitStatus> {
        self.do_kill(SIGTERM)?;

        // Wait asynchronously for pidfd readability (process exit) up to the
        // grace period. PID 1 in a new PID namespace ignores SIGTERM until it
        // installs a signal handler, so escalate to SIGKILL on timeout.
        let async_fd =
            AsyncFd::with_interest(self.pidfd.as_raw_fd(), Interest::READABLE)?;
        if tokio::time::timeout(SHUTDOWN_GRACE, async_fd.readable())
            .await
            .is_err()
        {
            warn!(
                "Nested auraed pid {} did not exit after SIGTERM; escalating to SIGKILL",
                self.pid
            );
            self.do_kill(SIGKILL)?;
        }

        self.wait()
    }

    /// Sends a [SIGKILL] signal to the nested process.
    pub fn kill(&mut self) -> io::Result<ExitStatus> {
        self.do_kill(SIGKILL)?;
        self.wait()
    }

    fn do_kill(&mut self, signal: Signal) -> io::Result<()> {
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

    fn wait(&mut self) -> io::Result<ExitStatus> {
        let pid = self.pid;

        let status = loop {
            match waitpid(pid, None) {
                Ok(status) => break status,
                Err(Errno::EINTR) => continue,
                Err(Errno::ECHILD) => return Ok(ExitStatus::from_raw(0)),
                Err(e) => return Err(e.into()),
            }
        };

        let exit_status = match status {
            WaitStatus::Exited(_, code) => {
                trace!("Pid {pid} exited with code {code}");
                ExitStatus::from_raw(code << 8)
            }
            WaitStatus::Signaled(_, sig, core_dumped) => {
                if core_dumped {
                    error!("Pid {pid} killed by signal {sig} (core dumped)");
                } else {
                    trace!("Pid {pid} killed by signal {sig}");
                }
                ExitStatus::from_raw(sig as i32)
            }
            WaitStatus::Stopped(_, sig) => {
                error!("Pid {pid} unexpectedly stopped by signal {sig}");
                return Err(io::Error::other(format!(
                    "process {pid} stopped by signal {sig}"
                )));
            }
            WaitStatus::Continued(_) => {
                error!("Pid {pid} unexpectedly continued");
                return Err(io::Error::other(format!(
                    "process {pid} continued unexpectedly"
                )));
            }
            WaitStatus::PtraceEvent(_, sig, event) => {
                error!(
                    "Pid {pid} unexpected ptrace event {event} (signal {sig})"
                );
                return Err(io::Error::other(format!(
                    "unexpected ptrace event for process {pid}"
                )));
            }
            WaitStatus::PtraceSyscall(_) => {
                error!("Pid {pid} unexpected ptrace syscall-stop");
                return Err(io::Error::other(format!(
                    "unexpected ptrace syscall-stop for process {pid}"
                )));
            }
            WaitStatus::StillAlive => {
                error!("Pid {pid} still alive after waitpid");
                return Err(io::Error::other(format!(
                    "process {pid} still alive after waitpid"
                )));
            }
        };

        Ok(exit_status)
    }

    pub fn pid(&self) -> Pid {
        self.pid
    }
}
