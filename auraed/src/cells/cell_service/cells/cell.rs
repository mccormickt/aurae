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

use super::{
    CellName, CellSpec, Cells, CellsCache, CellsError, Result, ShutdownMode,
    cgroups::Cgroup, nested_auraed::NestedAuraed,
};
use crate::init::network::Network;
use crate::init::network::endpoint::NetworkConfig;
use crate::init::network::ipam::Allocation;
use crate::vms::VmControlToken;
use client::AuraeSocket;
use std::fs::File;
use std::io;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// The maximum time that `Cell::allocate` waits for the Unix socket of
/// the nested auraed. The child first runs `init_endpoint`, which has its
/// own poll timeout of 5 s, and then creates the socket. A limit of 10 s
/// gives a sufficient margin and does not block the caller.
const CHILD_READY_TIMEOUT: Duration = Duration::from_secs(10);

// TODO https://github.com/aurae-runtime/aurae/issues/199 &&
//      aurae.io/signals, which is more accurate
// TODO nested auraed should proxy (bus) POSIX signals to child executables

// We should not be able to change a cell after it has been created.
// You must free the cell and create a new one if you want to change anything about the cell.
// In order to facilitate that immutability:
// NEVER MAKE THE FIELDS PUB (OF ANY KIND)
#[derive(Debug)]
pub struct Cell {
    cell_name: CellName,
    spec: CellSpec,
    state: CellState,
}

#[derive(Debug)]
struct CellNetwork {
    network: Network,
    allocation: Allocation,
    primary: String,
    peer: String,
}

#[derive(Debug)]
struct PendingCleanup {
    nested_auraed: Option<NestedAuraed>,
    cgroup: Option<Cgroup>,
    cell_network: Option<CellNetwork>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum CellState {
    Unallocated,
    CleanupPending(PendingCleanup),
    Allocated {
        cgroup: Cgroup,
        nested_auraed: NestedAuraed,
        children: Cells,
        /// `Some` only if `iso_ctl.isolate_network` is set on this cell.
        /// `free()` then releases the IPAM slot and deletes the host-side
        /// primary.
        cell_network: Option<CellNetwork>,
    },
    Freed,
}

impl Cell {
    pub fn new(cell_name: CellName, cell_spec: CellSpec) -> Self {
        Self { cell_name, spec: cell_spec, state: CellState::Unallocated }
    }

    pub(super) fn can_allocate(&self) -> bool {
        matches!(self.state, CellState::Unallocated | CellState::Freed)
    }
}

impl CellNetwork {
    fn ipam_key(cell_name: &CellName) -> String {
        format!("cell:{cell_name}")
    }

    fn reserve(cell_name: &CellName, network: &Network) -> Result<Self> {
        let allocation = network
            .ipam()
            .allocate(&Self::ipam_key(cell_name))
            .map_err(|source| CellsError::IpamFailed {
                cell_name: cell_name.clone(),
                source,
            })?;
        let (primary, peer) = network.reserve_interface_names();
        Ok(Self { network: network.clone(), allocation, primary, peer })
    }

    fn config(&self) -> NetworkConfig {
        NetworkConfig::from_allocation(&self.allocation, self.peer.clone())
    }

    async fn attach(
        &self,
        cell_name: &CellName,
        pid: nix::unistd::Pid,
    ) -> Result<()> {
        let netns =
            File::open(format!("/proc/{pid}/ns/net")).map_err(|source| {
                CellsError::FailedToAllocateCell {
                    cell_name: cell_name.clone(),
                    source,
                }
            })?;
        self.network
            .create_cell_interface(
                cell_name,
                &self.allocation,
                netns.as_fd(),
                &self.primary,
                &self.peer,
            )
            .await
            .map_err(|source| CellsError::NetworkSetupFailed {
                cell_name: cell_name.clone(),
                source: Box::new(source),
            })
    }

    /// Remove the cell network and release its address.
    ///
    /// The allocation stays in the state until both operations succeed.
    async fn release(
        cell_name: &CellName,
        cell_network: &mut Option<CellNetwork>,
    ) -> Result<()> {
        let Some(resource) = cell_network.as_ref() else {
            return Ok(());
        };

        resource.network.destroy_cell_interface(cell_name).await.map_err(
            |source| CellsError::NetworkSetupFailed {
                cell_name: cell_name.clone(),
                source: Box::new(source),
            },
        )?;

        let key = Self::ipam_key(cell_name);
        let _released =
            resource.network.ipam().release(&key).map_err(|source| {
                CellsError::IpamFailed { cell_name: cell_name.clone(), source }
            })?;
        *cell_network = None;
        Ok(())
    }
}

impl Cell {
    async fn retry_pending_cleanup(&mut self) -> Result<()> {
        let CellState::CleanupPending(cleanup) = &mut self.state else {
            return Ok(());
        };

        let process_result =
            if let Some(auraed) = cleanup.nested_auraed.as_mut() {
                auraed.shutdown(ShutdownMode::Forced).await.map_err(|source| {
                    CellsError::FailedToKillCellChildren {
                        cell_name: self.cell_name.clone(),
                        source,
                    }
                })
            } else {
                Ok(())
            };
        if process_result.is_ok() {
            cleanup.nested_auraed = None;
        }

        let cgroup_result = if let Some(cell_cgroup) = cleanup.cgroup.as_ref() {
            cell_cgroup.delete().map_err(|source| {
                CellsError::FailedToFreeCell {
                    cell_name: self.cell_name.clone(),
                    source,
                }
            })
        } else {
            Ok(())
        };
        if cgroup_result.is_ok() {
            cleanup.cgroup = None;
        }

        let network_result =
            CellNetwork::release(&self.cell_name, &mut cleanup.cell_network)
                .await;

        process_result?;
        cgroup_result?;
        network_result?;
        self.state = CellState::Freed;
        Ok(())
    }

    async fn rollback_allocation(&mut self) {
        if let Err(error) = self.retry_pending_cleanup().await {
            warn!("Cell {}: rollback failed: {error}", self.cell_name);
        }
    }

    /// Create the cgroup, spawn the nested auraed directly inside it, and
    /// create the host-side interface. Each resource goes into `cleanup` as
    /// soon as it exists. On an error the caller rolls back what `cleanup`
    /// holds.
    async fn acquire_resources(
        cell_name: &CellName,
        spec: &CellSpec,
        cleanup: &mut PendingCleanup,
    ) -> Result<()> {
        let cgroup =
            Cgroup::create(cell_name.clone(), spec.cgroup_spec.clone())
                .map_err(|source| CellsError::AbortedAllocateCell {
                    cell_name: cell_name.clone(),
                    source,
                })?;
        let cgroup_fd =
            cleanup.cgroup.insert(cgroup).open_leaf_fd().map_err(|source| {
                CellsError::AbortedAllocateCell {
                    cell_name: cell_name.clone(),
                    source,
                }
            })?;

        let auraed = NestedAuraed::new(
            cell_name.leaf().to_string(),
            spec.iso_ctl.clone(),
            &cgroup_fd,
            cleanup.cell_network.as_ref().map(CellNetwork::config),
        )
        .map_err(|source| CellsError::FailedToAllocateCell {
            cell_name: cell_name.clone(),
            source,
        })?;
        let pid = auraed.pid();
        let client_socket = auraed.client_socket.clone();
        cleanup.nested_auraed = Some(auraed);
        info!("Spawned nested Auraed pid {pid} into cgroup {cell_name}");

        if let Some(network) = &cleanup.cell_network {
            network.attach(cell_name, pid).await?;
        }

        // The Unix socket of the nested auraed appears only after
        // `CellSystemRuntime::init` completes, which includes
        // `init_endpoint` if the CLI flags are set. If the socket does not
        // appear before the timeout, the child probably failed in
        // `init_endpoint`. The caller then sees the failure here and not at
        // the next gRPC call.
        wait_for_client_socket(&client_socket, CHILD_READY_TIMEOUT)
            .await
            .map_err(|source| CellsError::FailedToAllocateCell {
                cell_name: cell_name.clone(),
                source,
            })
    }

    /// Allocate the cell. The function reserves an IPAM slot if
    /// `isolate_network` is true. It starts the nested auraed, which owns
    /// the network namespace of the cell. It creates the cgroup and puts the nested
    /// auraed into it. Then it creates the host-side primary and moves the
    /// peer into the network namespace.
    ///
    /// On an error the function releases the resources again. It stops the
    /// nested auraed, deletes the cgroup, and releases the IPAM slot.
    // Here is where we define the "default" cgroup parameters for Aurae cells
    pub(crate) async fn allocate(
        &mut self,
        host_network: Option<Network>,
    ) -> Result<()> {
        let CellState::Unallocated = &self.state else {
            return Ok(());
        };

        // Reserve an IPAM slot if the cell needs an isolated network.
        let cell_network = if self.spec.iso_ctl.isolate_network {
            let Some(network) = host_network.as_ref() else {
                return Err(CellsError::NetworkUnavailable {
                    cell_name: self.cell_name.clone(),
                });
            };
            Some(CellNetwork::reserve(&self.cell_name, network)?)
        } else {
            None
        };

        // Every acquired resource lives in the cell state. If a step fails
        // and the rollback also fails, the state keeps the resources. Then
        // `free`, `kill`, and `Drop` can reclaim them later, and
        // `can_allocate` refuses a new cell with the same name.
        self.state = CellState::CleanupPending(PendingCleanup {
            nested_auraed: None,
            cgroup: None,
            cell_network,
        });
        let CellState::CleanupPending(cleanup) = &mut self.state else {
            unreachable!("allocation resources are in cleanup-pending state")
        };
        if let Err(error) =
            Self::acquire_resources(&self.cell_name, &self.spec, cleanup).await
        {
            self.rollback_allocation().await;
            return Err(error);
        }

        let CellState::CleanupPending(PendingCleanup {
            nested_auraed: Some(nested_auraed),
            cgroup: Some(cgroup),
            cell_network,
        }) = std::mem::replace(&mut self.state, CellState::Unallocated)
        else {
            unreachable!("successful allocation owns all required resources")
        };
        self.state = CellState::Allocated {
            cgroup,
            nested_auraed,
            children: Cells::new(self.cell_name.clone(), host_network),
            cell_network,
        };

        Ok(())
    }

    /// Stop a cell and release all resources.
    ///
    /// The state stays allocated if a cleanup step fails.
    pub(crate) async fn free(&mut self) -> Result<()> {
        self.teardown(ShutdownMode::Graceful).await
    }

    pub(super) async fn teardown(&mut self, mode: ShutdownMode) -> Result<()> {
        if matches!(self.state, CellState::CleanupPending(_)) {
            return self.retry_pending_cleanup().await;
        }

        if let CellState::Allocated {
            cgroup,
            nested_auraed,
            children,
            cell_network,
        } = &mut self.state
        {
            let descendants = children.broadcast(mode).await;
            let process = nested_auraed.shutdown(mode).await;
            let network_teardown =
                CellNetwork::release(&self.cell_name, cell_network).await;
            process.map_err(|source| CellsError::FailedToKillCellChildren {
                cell_name: self.cell_name.clone(),
                source,
            })?;
            descendants?;
            cgroup.delete().map_err(|source| CellsError::FailedToFreeCell {
                cell_name: self.cell_name.clone(),
                source,
            })?;
            network_teardown?;
        }

        self.state = CellState::Freed;
        Ok(())
    }

    pub(super) fn is_freed(&self) -> bool {
        matches!(self.state, CellState::Freed)
    }

    /// Sends SIGKILL to the subtree without waiting; see [`Self::reap_kill_for_drop`].
    pub(super) fn signal_kill_for_drop(&mut self) {
        match &mut self.state {
            CellState::CleanupPending(cleanup) => {
                if let Some(auraed) = cleanup.nested_auraed.as_mut() {
                    let _best_effort = auraed.signal_kill();
                }
            }
            CellState::Allocated { nested_auraed, children, .. } => {
                children.signal_kill_for_drop();
                let _best_effort = nested_auraed.signal_kill();
            }
            CellState::Unallocated | CellState::Freed => {}
        }
    }

    /// Reaps the subtree until `deadline`, then deletes the cgroup and marks
    /// the cell freed. Errors are ignored because Drop cannot report them.
    pub(super) fn reap_kill_for_drop(&mut self, deadline: Instant) {
        if let CellState::CleanupPending(cleanup) = &mut self.state {
            if let Some(auraed) = cleanup.nested_auraed.as_mut() {
                let _best_effort = auraed.reap_blocking_until(deadline);
            }
            if let Some(cell_cgroup) = cleanup.cgroup.as_ref() {
                let _best_effort = cell_cgroup.delete();
            }
            if cleanup.cell_network.is_some() {
                warn!(
                    "Cell {}: retained the network allocation during Drop",
                    self.cell_name
                );
            }
            self.state = CellState::Freed;
            return;
        }

        let CellState::Allocated {
            cgroup,
            nested_auraed,
            children,
            cell_network,
            ..
        } = &mut self.state
        else {
            return;
        };

        children.reap_kill_for_drop(deadline);
        if nested_auraed.reap_blocking_until(deadline).is_ok() {
            let _best_effort = cgroup.delete();
        }
        if cell_network.is_some() {
            warn!(
                "Cell {}: retained the network allocation during Drop",
                self.cell_name
            );
        }
        self.state = CellState::Freed;
    }

    pub fn client_socket(&self) -> Result<AuraeSocket> {
        let CellState::Allocated { nested_auraed, .. } = &self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        Ok(nested_auraed.client_socket.clone())
    }

    /// Return the private endpoint and capability used only for proxied VM
    /// requests. Ordinary cell service clients receive the socket alone and
    /// cannot invoke VmService in the nested daemon.
    pub(crate) fn vm_control(&self) -> Result<(AuraeSocket, VmControlToken)> {
        let CellState::Allocated { nested_auraed, .. } = &self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        Ok((
            nested_auraed.client_socket.clone(),
            nested_auraed.vm_control_token.clone(),
        ))
    }

    /// Returns the [CellName] of the [Cell]
    pub fn name(&self) -> &CellName {
        &self.cell_name
    }

    pub fn spec(&self) -> &CellSpec {
        &self.spec
    }

    /// Returns [None] if the [Cell] is not allocated.
    pub fn v2(&self) -> Option<bool> {
        let CellState::Allocated { cgroup, .. } = &self.state else {
            return None;
        };

        Some(cgroup.v2())
    }

    /// Returns the host PID of the cell's nested `auraed` process, or `None`
    /// if the cell is not currently allocated.
    #[cfg(test)]
    pub(crate) fn pid(&self) -> Option<i32> {
        let CellState::Allocated { nested_auraed, .. } = &self.state else {
            return None;
        };

        Some(nested_auraed.pid().as_raw())
    }
}

/// Wait for the Unix socket file of the nested auraed. The child creates
/// this socket as the last step of `CellSystemRuntime::init`. Thus the
/// socket shows the end of the startup of the child. The function polls
/// the file system, because a local `stat` call takes microseconds. It
/// does not connect, because a connection makes the daemon do a TLS
/// handshake that this function does not need.
///
/// An `AuraeSocket::Addr` is always ready. That variant is for TCP, where
/// the address is immediately available and the connect call blocks.
async fn wait_for_client_socket(
    socket: &AuraeSocket,
    timeout: Duration,
) -> io::Result<()> {
    let path = match socket {
        AuraeSocket::Path(p) => p.clone(),
        AuraeSocket::Addr(_) => return Ok(()),
    };
    let start = Instant::now();
    loop {
        if path.exists() {
            return Ok(());
        }
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "nested auraed socket {} did not appear within {}s",
                    path.display(),
                    timeout.as_secs()
                ),
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

impl CellsCache for Cell {
    async fn allocate(
        &mut self,
        cell_name: CellName,
        cell_spec: CellSpec,
    ) -> Result<&Cell> {
        let CellState::Allocated { children, .. } = &mut self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        children.allocate(cell_name, cell_spec).await
    }

    async fn free(&mut self, cell_name: &CellName) -> Result<()> {
        let CellState::Allocated { children, .. } = &mut self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        children.free(cell_name).await
    }

    fn get<F, R>(&mut self, cell_name: &CellName, f: F) -> Result<R>
    where
        F: Fn(&Cell) -> Result<R>,
    {
        let CellState::Allocated { children, .. } = &mut self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        children.get(cell_name, f)
    }

    fn get_all<F, R>(&self, f: F) -> Result<Vec<Result<R>>>
    where
        F: Fn(&Cell) -> Result<R>,
    {
        let CellState::Allocated { children, .. } = &self.state else {
            return Err(CellsError::CellNotAllocated {
                cell_name: self.cell_name.clone(),
            });
        };

        children.get_all(f)
    }
}

impl Drop for Cell {
    fn drop(&mut self) {
        let deadline = Instant::now() + super::nested_auraed::REAP_TIMEOUT;
        self.signal_kill_for_drop();
        self.reap_kill_for_drop(deadline);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::init::network::ipam::IpamConfig;
    use crate::{AURAED_RUNTIME, AuraedRuntime};
    use test_helpers::*;

    #[tokio::test]
    async fn failed_exec_reaps_child_without_procfs() {
        use nix::mount::{MntFlags, MsFlags, mount, umount2};
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::wait::{Id, WaitPidFlag, waitid};

        // Keep the mount namespace and the runtime singleton private to this test.
        const CHILD: &str = "AURAE_TEST_NO_PROCFS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(
                std::env::current_exe().expect("test binary"),
            )
            .args(["failed_exec_reaps_child_without_procfs", "--nocapture"])
            .env(CHILD, "1")
            .status()
            .expect("run isolated test");
            assert!(status.success(), "isolated test failed: {status}");
            return;
        }

        skip_if_not_root!("failed_exec_reaps_child_without_procfs");
        skip_if_seccomp!("failed_exec_reaps_child_without_procfs");
        let dir = tempfile::tempdir().expect("empty directory");
        AURAED_RUNTIME
            .set(AuraedRuntime {
                auraed: crate::AuraedPath::from_path(
                    dir.path().join("missing-auraed"),
                ),
                ..Default::default()
            })
            .expect("isolated runtime");

        unshare(CloneFlags::CLONE_NEWNS).expect("private mount namespace");
        mount(
            None::<&str>,
            "/",
            None::<&str>,
            MsFlags::MS_PRIVATE | MsFlags::MS_REC,
            None::<&str>,
        )
        .expect("private mounts");
        umount2("/proc", MntFlags::MNT_DETACH).expect("hide procfs");

        let name = CellName::random_for_tests();
        let mut cell = Cell::new(name.clone(), CellSpec::new_for_tests());
        assert!(matches!(cell.allocate(None).await,
            Err(CellsError::FailedToAllocateCell { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound));
        let flags = WaitPidFlag::WEXITED
            | WaitPidFlag::WNOHANG
            | WaitPidFlag::__WNOTHREAD;
        assert_eq!(waitid(Id::All, flags), Err(nix::errno::Errno::ECHILD));
        assert!(!Cgroup::exists(&name));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn test_cant_unfree() {
        skip_if_not_root!("test_cant_unfree");
        // Docker's seccomp security profile (https://docs.docker.com/engine/security/seccomp/) blocks clone
        skip_if_seccomp!("test_cant_unfree");

        let _ = AURAED_RUNTIME.set(AuraedRuntime::default());

        let cell_name = CellName::random_for_tests();
        let mut cell = Cell::new(cell_name, CellSpec::new_for_tests());
        assert!(matches!(cell.state, CellState::Unallocated));

        cell.allocate(None).await.expect("failed to allocate");
        assert!(matches!(cell.state, CellState::Allocated { .. }));

        cell.free().await.expect("failed to free");
        assert!(matches!(cell.state, CellState::Freed));

        // Calling allocate again should do nothing
        cell.allocate(None).await.expect("failed to allocate 2");
        assert!(matches!(cell.state, CellState::Freed));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn free_retries_pending_network_cleanup() {
        let cell_name = CellName::random_for_tests();
        let network = Network::connect(IpamConfig::default()).expect("network");
        let key = CellNetwork::ipam_key(&cell_name);
        let reserved = CellNetwork::reserve(&cell_name, &network).unwrap();
        let guest = reserved.allocation.guest_ip;
        assert_eq!(reserved.config().interface_name, reserved.peer);
        let mut cell = Cell::new(cell_name, CellSpec::new_for_tests());
        cell.state = CellState::CleanupPending(PendingCleanup {
            nested_auraed: None,
            cgroup: None,
            cell_network: Some(reserved),
        });

        cell.free().await.expect("cleanup");

        assert!(matches!(cell.state, CellState::Freed));
        assert_eq!(network.ipam().allocate(&key).unwrap().guest_ip, guest);
    }
}
