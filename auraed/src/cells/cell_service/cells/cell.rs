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
    CellName, CellSpec, Cells, CellsCache, CellsError, Result, cgroups::Cgroup,
    nested_auraed::NestedAuraed,
};
use client::AuraeSocket;
use std::io;
use std::time::Instant;
use tracing::info;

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

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
enum CellState {
    Unallocated,
    Allocated { cgroup: Cgroup, nested_auraed: NestedAuraed, children: Cells },
    Freed,
}

impl Cell {
    pub fn new(cell_name: CellName, cell_spec: CellSpec) -> Self {
        Self { cell_name, spec: cell_spec, state: CellState::Unallocated }
    }

    /// Signal the nested auraed and delete the cgroup. Shared by
    /// `free` (graceful `shutdown`) and `kill` (forceful `kill`).
    fn teardown_process_and_cgroup(
        cell_name: &CellName,
        cgroup: &Cgroup,
        signal: impl FnOnce() -> io::Result<()>,
    ) -> Result<()> {
        signal().map_err(|e| CellsError::FailedToKillCellChildren {
            cell_name: cell_name.clone(),
            source: e,
        })?;

        cgroup.delete().map_err(|e| CellsError::FailedToFreeCell {
            cell_name: cell_name.clone(),
            source: e,
        })?;
        Ok(())
    }

    /// Creates the underlying cgroup.
    /// Does nothing if [Cell] has been previously allocated.
    // Here is where we define the "default" cgroup parameters for Aurae cells
    pub(crate) async fn allocate(&mut self) -> Result<()> {
        let CellState::Unallocated = &self.state else {
            return Ok(());
        };

        let name = self.cell_name.leaf().to_string();

        let cgroup = Cgroup::create(
            self.cell_name.clone(),
            self.spec.cgroup_spec.clone(),
        )
        .map_err(|e| CellsError::AbortedAllocateCell {
            cell_name: self.cell_name.clone(),
            source: e,
        })?;

        let cgroup_fd = match cgroup.open_leaf_fd() {
            Ok(fd) => fd,
            Err(e) => {
                let _best_effort = cgroup.delete();
                return Err(CellsError::AbortedAllocateCell {
                    cell_name: self.cell_name.clone(),
                    source: e,
                });
            }
        };

        let auraed = match NestedAuraed::new(
            name,
            self.spec.iso_ctl.clone(),
            &cgroup_fd,
        ) {
            Ok(auraed) => auraed,
            Err(e) => {
                let _best_effort = cgroup.delete();
                return Err(CellsError::FailedToAllocateCell {
                    cell_name: self.cell_name.clone(),
                    source: e,
                });
            }
        };

        let pid = auraed.pid();

        info!(
            "Spawned nested Auraed pid {} into cgroup {}",
            pid, self.cell_name
        );

        self.state = CellState::Allocated {
            cgroup,
            nested_auraed: auraed,
            children: Cells::new(self.cell_name.clone()),
        };

        Ok(())
    }

    /// Broadcasts a graceful shutdown signal to all [NestedAuraed] and
    /// deletes the underlying cgroup and all descendants.
    ///
    /// The [Cell::state] will be set to [CellState::Freed] regardless of it's state prior to this call.
    ///
    /// A [Cell] should never be reused once in the [CellState::Freed] state.
    pub(crate) async fn free(&mut self) -> Result<()> {
        if let CellState::Allocated { cgroup, nested_auraed, children } =
            &mut self.state
        {
            children.broadcast_free().await;
            nested_auraed.shutdown().await.map_err(|e| {
                CellsError::FailedToKillCellChildren {
                    cell_name: self.cell_name.clone(),
                    source: e,
                }
            })?;
            cgroup.delete().map_err(|e| CellsError::FailedToFreeCell {
                cell_name: self.cell_name.clone(),
                source: e,
            })?;
        }

        // set cell state to freed, independent of the current state
        self.state = CellState::Freed;
        Ok(())
    }

    /// Sends a [SIGKILL] to the [NestedAuraed], and deletes the underlying cgroup.
    /// The [Cell::state] will be set to [CellState::Freed] regardless of it's state prior to this call.
    /// A [Cell] should never be reused once in the [CellState::Freed] state.
    pub fn kill(&mut self) -> Result<()> {
        if let CellState::Allocated { cgroup, nested_auraed, children } =
            &mut self.state
        {
            children.broadcast_kill();
            Self::teardown_process_and_cgroup(&self.cell_name, cgroup, || {
                nested_auraed.signal_kill()?;
                nested_auraed.reap_blocking_until(
                    Instant::now() + super::nested_auraed::REAP_TIMEOUT,
                )
            })?;
        }

        // set cell state to freed, independent of the current state
        self.state = CellState::Freed;
        Ok(())
    }

    /// Sends SIGKILL to the subtree without waiting; see [`Self::reap_kill_for_drop`].
    pub(super) fn signal_kill_for_drop(&mut self) {
        if let CellState::Allocated { nested_auraed, children, .. } =
            &mut self.state
        {
            children.signal_kill_for_drop();
            let _best_effort = nested_auraed.signal_kill();
        }
    }

    /// Reaps the subtree until `deadline`, then deletes the cgroup and marks
    /// the cell freed. Errors are ignored because Drop cannot report them.
    pub(super) fn reap_kill_for_drop(&mut self, deadline: Instant) {
        if let CellState::Allocated { cgroup, nested_auraed, children } =
            &mut self.state
        {
            children.reap_kill_for_drop(deadline);
            if nested_auraed.reap_blocking_until(deadline).is_ok() {
                let _best_effort = cgroup.delete();
            }
        }

        // Disarm Cell::drop even when the shared deadline expired.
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
    /// During normal behavior, cells are freed before being dropped,
    /// but cache reconciliation may result in a drop in other circumstances.
    /// Here we have a chance to clean up, no matter the circumstance.
    fn drop(&mut self) {
        let deadline = Instant::now() + super::nested_auraed::REAP_TIMEOUT;
        self.signal_kill_for_drop();
        self.reap_kill_for_drop(deadline);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AURAED_RUNTIME, AuraedRuntime};
    use test_helpers::*;

    #[tokio::test]
    async fn failed_exec_reaps_child_without_procfs() {
        use nix::mount::{MntFlags, MsFlags, mount, umount2};
        use nix::sched::{CloneFlags, unshare};
        use nix::sys::wait::{Id, WaitPidFlag, waitid};

        skip_if_not_root!("failed_exec_reaps_child_without_procfs");
        skip_if_seccomp!("failed_exec_reaps_child_without_procfs");
        let _ = AURAED_RUNTIME.set(AuraedRuntime::default());

        // Isolate this thread's mounts and working directory. The test runtime
        // resolves the relative executable name `auraed` in an empty directory.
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
        let dir = tempfile::tempdir().expect("empty directory");
        std::env::set_current_dir(dir.path()).expect("change directory");

        let name = CellName::random_for_tests();
        let mut cell = Cell::new(name.clone(), CellSpec::new_for_tests());
        assert!(matches!(cell.allocate().await,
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

        cell.allocate().await.expect("failed to allocate");
        assert!(matches!(cell.state, CellState::Allocated { .. }));

        cell.free().await.expect("failed to free");
        assert!(matches!(cell.state, CellState::Freed));

        // Calling allocate again should do nothing
        cell.allocate().await.expect("failed to allocate 2");
        assert!(matches!(cell.state, CellState::Freed));
    }
}
