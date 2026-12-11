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

use crate::cells::cell_service::cells::{
    CellName, CgroupSpec,
    cgroups::{CpuController, CpusetController, MemoryController},
};
use libcgroups::common::{CgroupManager, ControllerOpt, DEFAULT_CGROUP_ROOT};
use libcgroups::v2;
use nix::unistd::Pid;
use oci_spec::runtime::{
    LinuxCpuBuilder, LinuxMemoryBuilder, LinuxResources, LinuxResourcesBuilder,
};
use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use super::error::{CgroupsError, Result};

pub struct Cgroup {
    cell_name: CellName,
    non_leaf: v2::manager::Manager,
    leaf: v2::manager::Manager,
}

impl fmt::Debug for Cgroup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cgroup").field("cell_name", &self.cell_name).finish()
    }
}

impl Cgroup {
    pub fn new(
        cell_name: CellName,
        spec: CgroupSpec,
        nested_auraed_pid: Pid,
    ) -> Result<Self> {
        let cgroup = Self::create(cell_name, spec)?;
        if let Err(e) = cgroup.add_task(nested_auraed_pid) {
            let _ = cgroup.delete();
            return Err(e);
        }
        Ok(cgroup)
    }

    /// Creates the non-leaf and leaf cgroup v2 directories, enables subtree
    /// controllers along the path, and applies resource limits before any
    /// process is spawned into the leaf.
    pub fn create(cell_name: CellName, spec: CgroupSpec) -> Result<Self> {
        let resources = build_linux_resources(&cell_name, spec)?;

        // Cgroups v2 "no internal processes" rule:
        // Processes reside only in leaf nodes; controllers apply to the non-leaf parent.
        let non_leaf = v2::manager::Manager::new(
            DEFAULT_CGROUP_ROOT.into(),
            cell_name.clone().into_inner(),
        )
        .map_err(|e| CgroupsError::CreateCgroup {
            cell_name: cell_name.clone(),
            source: e.into(),
        })?;

        let leaf = v2::manager::Manager::new(
            DEFAULT_CGROUP_ROOT.into(),
            get_leaf_path(&cell_name),
        )
        .map_err(|e| CgroupsError::CreateCgroup {
            cell_name: cell_name.clone(),
            source: e.into(),
        })?;

        let root = Path::new(DEFAULT_CGROUP_ROOT);
        let non_leaf_abs_path = root.join(cell_name.as_inner());
        let leaf_abs_path = root.join(get_leaf_path(&cell_name));

        // Enable available controllers on root and any existing parent cells.
        enable_ancestors_subtree_control(root, cell_name.as_inner())
            .map_err(|e| CgroupsError::CreateCgroup {
                cell_name: cell_name.clone(),
                source: e.into(),
            })?;

        // Use create_dir (not create_dir_all) so an existing cgroup fails cleanly
        // and is never removed on rollback.
        if let Err(e) = fs::create_dir(&non_leaf_abs_path) {
            return Err(CgroupsError::CreateCgroup {
                cell_name,
                source: e.into(),
            });
        }

        if let Err(e) = enable_subtree_control(&non_leaf_abs_path)
            .and_then(|()| fs::create_dir(&leaf_abs_path))
        {
            let _ = fs::remove_dir(&non_leaf_abs_path);
            return Err(CgroupsError::CreateCgroup {
                cell_name,
                source: e.into(),
            });
        }

        let options = ControllerOpt {
            resources: &resources,
            disable_oom_killer: false,
            oom_score_adj: None,
            freezer_state: None,
        };

        if let Err(e) = non_leaf.apply(&options) {
            let _ = leaf.remove();
            let _ = non_leaf.remove();
            return Err(CgroupsError::CreateCgroup {
                cell_name,
                source: e.into(),
            });
        }

        Ok(Self { cell_name, non_leaf, leaf })
    }

    /// Opens the leaf cgroup directory as an [`OwnedFd`] for `CLONE_INTO_CGROUP`.
    pub fn open_leaf_fd(&self) -> Result<OwnedFd> {
        let leaf_abs_path = PathBuf::from(DEFAULT_CGROUP_ROOT)
            .join(get_leaf_path(&self.cell_name));
        let file = File::open(&leaf_abs_path).map_err(|e| {
            CgroupsError::CreateCgroup {
                cell_name: self.cell_name.clone(),
                source: e.into(),
            }
        })?;
        Ok(file.into())
    }

    pub fn add_task(&self, pid: Pid) -> Result<()> {
        self.leaf.add_task(pid).map_err(|e| CgroupsError::AddTaskToCgroup {
            cell_name: self.cell_name.clone(),
            source: e.into(),
        })
    }

    pub fn delete(&self) -> Result<()> {
        let leaf_path = get_leaf_path(&self.cell_name);
        let mut absolute_leaf_path = PathBuf::from(DEFAULT_CGROUP_ROOT);
        absolute_leaf_path.push(&leaf_path);
        if absolute_leaf_path.exists() {
            self.leaf.remove().map_err(|e| CgroupsError::DeleteCgroup {
                cell_name: self.cell_name.clone(),
                source: e.into(),
            })?;
        }

        let non_leaf_path = self.cell_name.clone().into_inner();
        let mut absolute_non_leaf_path = PathBuf::from(DEFAULT_CGROUP_ROOT);
        absolute_non_leaf_path.push(&non_leaf_path);
        if absolute_non_leaf_path.exists() {
            self.non_leaf.remove().map_err(|e| CgroupsError::DeleteCgroup {
                cell_name: self.cell_name.clone(),
                source: e.into(),
            })?;
        }
        Ok(())
    }

    pub fn v2(&self) -> bool {
        true
    }

    pub fn exists(cell_name: &CellName) -> bool {
        let mut path =
            PathBuf::from_str(DEFAULT_CGROUP_ROOT).expect("valid path");
        path.push(cell_name.as_inner());
        path.exists()
    }
}

fn enable_ancestors_subtree_control(
    root: &Path,
    cell_rel_path: &Path,
) -> std::io::Result<()> {
    enable_subtree_control(root)?;
    if let Some(parent) = cell_rel_path.parent() {
        let mut current = root.to_path_buf();
        for component in parent.components() {
            current.push(component);
            enable_subtree_control(&current)?;
        }
    }
    Ok(())
}

fn enable_subtree_control(dir: &Path) -> std::io::Result<()> {
    let controllers = fs::read_to_string(dir.join("cgroup.controllers"))?;
    let subtree_control = dir.join("cgroup.subtree_control");
    for controller in controllers.split_whitespace() {
        // Best-effort per controller because some kernel controllers may not
        // be delegatable in all environments.
        let _ = fs::write(&subtree_control, format!("+{controller}"));
    }
    Ok(())
}

fn build_linux_resources(
    cell_name: &CellName,
    spec: CgroupSpec,
) -> Result<LinuxResources> {
    let CgroupSpec { cpu, cpuset, memory } = spec;
    let mut builder = LinuxResourcesBuilder::default();
    let mut unified = HashMap::new();

    // oci_spec combines cpu and cpuset under LinuxCpu.
    // cpu.weight (1..=10_000) is written via `unified` rather than OCI `shares`
    // (2..=262_144) to avoid libcgroups's v1-to-v2 quadratic conversion.
    let has_cpu_quota_or_period = cpu
        .as_ref()
        .is_some_and(|c| c.max.is_some() || c.period.is_some());
    if let Some(weight) = cpu.as_ref().and_then(|c| c.weight) {
        let _ = unified
            .insert("cpu.weight".to_string(), weight.into_inner().to_string());
    }

    if has_cpu_quota_or_period || cpuset.is_some() {
        let mut cpu_builder = LinuxCpuBuilder::default();

        if let Some(CpuController { weight: _, max, period }) = cpu {
            if let Some(max) = max {
                cpu_builder = cpu_builder.quota(max.into_inner());
            }
            if let Some(period) = period {
                cpu_builder = cpu_builder.period(period);
            }
        }

        if let Some(CpusetController { cpus, mems }) = cpuset {
            if let Some(cpus) = cpus {
                cpu_builder = cpu_builder.cpus(cpus.into_inner());
            }
            if let Some(mems) = mems {
                cpu_builder = cpu_builder.mems(mems.into_inner());
            }
        }

        let cpu_res = cpu_builder.build().map_err(|e| {
            CgroupsError::CreateCgroup {
                cell_name: cell_name.clone(),
                source: e.into(),
            }
        })?;
        builder = builder.cpu(cpu_res);
    }

    if let Some(MemoryController { min, low, high, max }) = memory {
        if low.is_some() || max.is_some() {
            let mut memory_builder = LinuxMemoryBuilder::default();
            if let Some(low) = low {
                memory_builder = memory_builder.reservation(low.into_inner());
            }
            if let Some(max) = max {
                memory_builder = memory_builder.limit(max.into_inner());
            }
            let memory_res = memory_builder.build().map_err(|e| {
                CgroupsError::CreateCgroup {
                    cell_name: cell_name.clone(),
                    source: e.into(),
                }
            })?;
            builder = builder.memory(memory_res);
        }

        // Map cgroup v2 memory.min and memory.high through the unified key map.
        if let Some(min) = min {
            let _ = unified
                .insert("memory.min".to_string(), min.into_inner().to_string());
        }
        if let Some(high) = high {
            let _ = unified.insert(
                "memory.high".to_string(),
                high.into_inner().to_string(),
            );
        }
    }

    if !unified.is_empty() {
        builder = builder.unified(unified);
    }

    builder.build().map_err(|e| CgroupsError::CreateCgroup {
        cell_name: cell_name.clone(),
        source: e.into(),
    })
}

fn get_leaf_path(cell_name: &CellName) -> PathBuf {
    // '_' is an invalid character in CellName, making it safe to use
    cell_name.as_inner().join("_")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cells::cell_service::cells::cgroups::{
        Limit, Protection, Weight,
        cpuset::{Cpus, Mems},
    };

    #[test]
    fn build_linux_resources_maps_v2_controllers_and_unified_memory() {
        let cell_name = CellName::from("test-cell");
        let spec = CgroupSpec {
            cpu: Some(CpuController {
                weight: Some(Weight::new(500)),
                max: Some(Limit::new(50_000)),
                period: Some(100_000),
            }),
            cpuset: Some(CpusetController {
                cpus: Some(Cpus::new("0-1".into())),
                mems: Some(Mems::new("0".into())),
            }),
            memory: Some(MemoryController {
                min: Some(Protection::new(1024)),
                low: Some(Protection::new(2048)),
                high: Some(Limit::new(4096)),
                max: Some(Limit::new(8192)),
            }),
        };

        let resources = build_linux_resources(&cell_name, spec)
            .expect("valid linux resources");

        let cpu = resources.cpu().as_ref().expect("cpu section");
        assert_eq!(cpu.shares(), None);
        assert_eq!(cpu.quota(), Some(50_000));
        assert_eq!(cpu.period(), Some(100_000));
        assert_eq!(cpu.cpus().as_deref(), Some("0-1"));
        assert_eq!(cpu.mems().as_deref(), Some("0"));

        let mem = resources.memory().as_ref().expect("memory section");
        assert_eq!(mem.reservation(), Some(2048));
        assert_eq!(mem.limit(), Some(8192));

        let unified = resources.unified().as_ref().expect("unified section");
        assert_eq!(
            unified.get("cpu.weight").map(String::as_str),
            Some("500")
        );
        assert_eq!(
            unified.get("memory.min").map(String::as_str),
            Some("1024")
        );
        assert_eq!(
            unified.get("memory.high").map(String::as_str),
            Some("4096")
        );
    }

    #[test]
    fn build_linux_resources_omits_empty_sections() {
        let cell_name = CellName::from("empty-cell");
        let spec = CgroupSpec { cpu: None, cpuset: None, memory: None };

        let resources = build_linux_resources(&cell_name, spec)
            .expect("valid empty resources");

        assert!(resources.cpu().is_none());
        assert!(resources.memory().is_none());
        assert!(resources.unified().is_none());
    }
}
