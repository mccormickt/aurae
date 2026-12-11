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

use nix::libc::{c_char, setdomainname};
use oci_spec::runtime::LinuxNamespaceType;
use std::io;

#[derive(Debug, Clone, Default)]
pub struct IsolationControls {
    pub isolate_process: bool,
    pub isolate_network: bool,
}

impl IsolationControls {
    /// Returns the OCI namespace types unshared by a cell with these controls.
    pub fn namespace_types(&self) -> Vec<LinuxNamespaceType> {
        let mut namespaces = vec![LinuxNamespaceType::Cgroup];
        if self.isolate_network {
            namespaces.push(LinuxNamespaceType::Network);
        }
        if self.isolate_process {
            namespaces.extend([
                LinuxNamespaceType::Pid,
                LinuxNamespaceType::Mount,
                LinuxNamespaceType::Ipc,
                LinuxNamespaceType::Uts,
            ]);
        }
        namespaces
    }
}

#[derive(Default)]
pub(crate) struct Isolation {
    name: String,
}

impl Isolation {
    pub fn new(name: String) -> Isolation {
        Isolation { name }
    }

    /// Runs inside the child's `pre_exec` hook after `clone3` has unshared the
    /// requested namespaces. Must use only async-signal-safe operations.
    pub fn isolate_process(
        &mut self,
        iso_ctl: &IsolationControls,
    ) -> io::Result<()> {
        if !iso_ctl.isolate_process {
            return Ok(());
        }

        // Make mounts private inside the child's mount namespace so subsequent
        // mounts (such as /proc) do not propagate back to the host.
        nix::mount::mount(
            None::<&str>,
            "/",
            None::<&str>,
            nix::mount::MsFlags::MS_PRIVATE | nix::mount::MsFlags::MS_REC,
            None::<&str>,
        )?;

        // Mount proc in the new pid and mount namespace without heap allocation.
        nix::mount::mount(
            Some("/proc"),
            "/proc",
            Some("proc"),
            nix::mount::MsFlags::empty(),
            None::<&str>,
        )?;

        // We are in a new UTS namespace so we manage hostname and domainname.
        nix::unistd::sethostname(&self.name)?;

        // Set domainname
        if unsafe {
            #[allow(trivial_casts)]
            setdomainname(self.name.as_ptr() as *const c_char, self.name.len())
        } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn isolate_network(
        &mut self,
        iso_ctl: &IsolationControls,
    ) -> io::Result<()> {
        if !iso_ctl.isolate_network {
            return Ok(());
        }
        // Insert pre_exec network logic here
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_types_reflects_isolation_controls() {
        let default_ctl = IsolationControls::default();
        assert_eq!(
            default_ctl.namespace_types(),
            vec![LinuxNamespaceType::Cgroup]
        );

        let full_ctl =
            IsolationControls { isolate_process: true, isolate_network: true };
        assert_eq!(
            full_ctl.namespace_types(),
            vec![
                LinuxNamespaceType::Cgroup,
                LinuxNamespaceType::Network,
                LinuxNamespaceType::Pid,
                LinuxNamespaceType::Mount,
                LinuxNamespaceType::Ipc,
                LinuxNamespaceType::Uts,
            ]
        );
    }
}
