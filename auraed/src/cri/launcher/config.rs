// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

use proto::cells::{Cell, CpuController, CpusetController, MemoryController};
use proto::cri::{LinuxContainerResources, NamespaceMode, PodSandboxConfig};
use proto::vms::VirtualMachine;
use tonic::Status;

const MIB: i64 = 1 << 20;
const DEFAULT_PERIOD: i64 = 100_000;
// CRI resources describe workloads. Reserve space inside the VM for Linux
// and guest auraed, and outside it for the launcher, VMM and page tables.
const GUEST_RESERVE_MIB: i64 = 256;
const VMM_RESERVE: i64 = 128 * MIB;

pub(super) fn plan(
    id: &str,
    config: &PodSandboxConfig,
) -> Result<(Cell, VirtualMachine), Status> {
    // One top-level Cell label. In particular, Some("") would run on the host.
    validation::allow_regex(
        id,
        &validation::DOMAIN_NAME_LABEL_REGEX,
        "pod ID",
        None,
    )?;
    validate_isolation(config)?;
    let linux = config.linux.as_ref();
    let empty = LinuxContainerResources::default();
    let res = linux.and_then(|l| l.resources.as_ref()).unwrap_or(&empty);
    let overhead = linux.and_then(|l| l.overhead.as_ref()).unwrap_or(&empty);
    for r in [res, overhead] {
        if !matches!(r.cpu_period, 0 | 1_000..=1_000_000)
            || !matches!(r.cpu_quota, -1 | 0 | 1_000..)
            || !matches!(r.cpu_shares, 0 | 2..=262_144)
            || r.memory_limit_in_bytes < 0
        {
            return Err(Status::invalid_argument(
                "invalid pod CPU or memory limits",
            ));
        }
        if !r.hugepage_limits.is_empty()
            || r.memory_swap_limit_in_bytes != 0
            || r.oom_score_adj != 0
        {
            return Err(Status::unimplemented(
                "pod hugepages, swap and OOM adjustment are unsupported",
            ));
        }
    }
    if !overhead.cpuset_cpus.is_empty()
        || !overhead.cpuset_mems.is_empty()
        || !overhead.unified.is_empty()
    {
        return Err(Status::unimplemented(
            "only CPU and memory overhead are supported",
        ));
    }

    let (cpu, vcpu_count) = cpu(res, overhead)?;
    let (memory, mem_size_mb) = memory(res, overhead)?;
    let cpus = (!res.cpuset_cpus.is_empty()).then(|| res.cpuset_cpus.clone());
    let mems = (!res.cpuset_mems.is_empty()).then(|| res.cpuset_mems.clone());
    let cpuset = (cpus.is_some() || mems.is_some())
        .then_some(CpusetController { cpus, mems });
    Ok((
        Cell {
            name: id.into(),
            isolate_process: true,
            isolate_network: true,
            cpu,
            cpuset,
            memory: Some(memory),
        },
        VirtualMachine {
            id: id.into(),
            vcpu_count,
            mem_size_mb,
            kernel_args: vec![
                "console=hvc0".into(),
                "root=/dev/vda1".into(),
                "rw".into(),
                "aurae.pod=1".into(),
            ],
            ..Default::default()
        },
    ))
}

#[allow(deprecated)] // Reject unsupported legacy seccomp requests too.
fn validate_isolation(config: &PodSandboxConfig) -> Result<(), Status> {
    if config.windows.is_some() || !config.port_mappings.is_empty() {
        return Err(Status::unimplemented(
            "Windows pods and host port mappings are unsupported",
        ));
    }
    let Some(linux) = &config.linux else { return Ok(()) };
    if !linux.sysctls.is_empty() || !linux.cgroup_parent.is_empty() {
        return Err(Status::unimplemented(
            "pod sysctls and custom cgroup parents are unsupported",
        ));
    }
    let Some(sec) = &linux.security_context else { return Ok(()) };
    if sec.privileged {
        return Err(Status::unimplemented(
            "privileged pod VMs are unsupported",
        ));
    }
    if let Some(ns) = &sec.namespace_options
        && (ns.network != NamespaceMode::Pod as i32
            || ns.ipc != NamespaceMode::Pod as i32
            || !matches!(
                NamespaceMode::try_from(ns.pid),
                Ok(NamespaceMode::Container | NamespaceMode::Pod)
            )
            || !ns.target_id.is_empty()
            || ns.userns_options.is_some())
    {
        return Err(Status::unimplemented(
            "pod VMs require pod network/IPC, pod or container PID, and no host, target or user namespace requests",
        ));
    }
    if sec.run_as_group.is_some() && sec.run_as_user.is_none() {
        return Err(Status::invalid_argument(
            "run_as_group requires run_as_user",
        ));
    }
    if sec.run_as_user.is_some()
        || sec.readonly_rootfs
        || sec.selinux_options.is_some()
        || !sec.supplemental_groups.is_empty()
        || sec.supplemental_groups_policy != 0
        || sec.seccomp.is_some()
        || sec.apparmor.is_some()
        || !sec.seccomp_profile_path.is_empty()
    {
        return Err(Status::unimplemented(
            "custom sandbox security settings are unsupported for pod VMs",
        ));
    }
    Ok(())
}

fn cpu(
    res: &LinuxContainerResources,
    overhead: &LinuxContainerResources,
) -> Result<(Option<CpuController>, u32), Status> {
    let shares = res.cpu_shares + overhead.cpu_shares;
    if shares > 262_144 {
        return Err(Status::invalid_argument(
            "pod CPU shares including overhead exceed 262144",
        ));
    }
    // Same runc/libcgroups quadratic fit as CRI's OCI shares -> v2 weight.
    let weight = (shares > 0).then(|| {
        let log = (shares as f64).log2();
        let exponent = (log * log + 125.0 * log) / 612.0 - 7.0 / 34.0;
        (10f64.powf(exponent).ceil() as u64).clamp(1, 10_000)
    });
    let period =
        if res.cpu_period == 0 { DEFAULT_PERIOD } else { res.cpu_period };
    let (max, vcpus) = if res.cpu_quota > 0 {
        if overhead.cpu_quota > 0
            && overhead.cpu_period != 0
            && overhead.cpu_period != period
        {
            return Err(Status::invalid_argument(
                "pod and overhead CPU periods must match",
            ));
        }
        let quota =
            res.cpu_quota.checked_add(overhead.cpu_quota.max(0)).ok_or_else(
                || Status::invalid_argument("pod CPU quota overflow"),
            )?;
        // Fractional limits still need a whole vCPU. Bound the VMM thread
        // count separately from the cgroup's microsecond budget.
        if quota > 512 * period {
            return Err(Status::invalid_argument("pod VM exceeds 512 CPUs"));
        }
        (Some(quota), ((res.cpu_quota + period - 1) / period) as u32)
    } else {
        (None, 2)
    };
    let period = (max.is_some() || res.cpu_period > 0).then_some(period as u64);
    let cpu = (weight.is_some() || period.is_some()).then_some(CpuController {
        weight,
        max,
        period,
    });
    Ok((cpu, vcpus))
}

fn memory(
    res: &LinuxContainerResources,
    overhead: &LinuxContainerResources,
) -> Result<(MemoryController, u32), Status> {
    let mb = if res.memory_limit_in_bytes == 0 {
        1024
    } else {
        (res.memory_limit_in_bytes - 1) / MIB + 1 + GUEST_RESERVE_MIB
    };
    let mb = u32::try_from(mb).map_err(|_| {
        Status::invalid_argument("pod VM memory exceeds the VM API limit")
    })?;
    let max = (i64::from(mb) * MIB)
        .checked_add(overhead.memory_limit_in_bytes.max(VMM_RESERVE))
        .ok_or_else(|| {
            Status::invalid_argument("pod memory including overhead overflows")
        })?;
    let mut memory = MemoryController { max: Some(max), ..Default::default() };
    for (key, value) in &res.unified {
        let field = match key.as_str() {
            "memory.min" => &mut memory.min,
            "memory.low" => &mut memory.low,
            "memory.high" => &mut memory.high,
            _ => {
                return Err(Status::unimplemented(format!(
                    "unsupported pod cgroup setting: {key}"
                )));
            }
        };
        *field = Some(
            value
                .parse::<i64>()
                .ok()
                .filter(|v| (0..=max).contains(v))
                .ok_or_else(|| {
                    Status::invalid_argument(format!("invalid pod {key}"))
                })?,
        );
    }
    Ok((memory, mb))
}
