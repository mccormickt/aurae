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

//! Per-cell interface lifecycle. This module creates the netkit pair, binds
//! the cell source address, moves the peer into the cell network namespace, and removes
//! all of it again.
//!
//! The sequence of the steps is important. The source binding is installed
//! while the peer is still in the host network namespace and admin-down. Thus a cell
//! cannot send an unfiltered packet.

use super::bpf::SchedClassifierLink;
use super::netlink::{
    configure_routed_endpoint, get_link_index, netlink_errno, set_link_alias,
};
use super::{CELL_INTERFACE_ALIAS, Network, NetworkError};
use crate::cells::cell_service::cells::CellName;
use crate::init::network::ipam::Allocation;
use ipnet::Ipv6Net;
use netlink_packet_route::link::{NetkitMode, NetkitPolicy};
use nix::libc;
use rtnetlink::{LinkNetkit, LinkUnspec};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::{Arc, Mutex};
use tracing::{info, trace, warn};

/// Host-side state for the interface of one cell. The destroy, hard-kill,
/// and rollback paths use it to undo `create_cell_interface`.
#[derive(Clone)]
pub(super) struct CellInterfaceState {
    /// Name of the netkit primary in the host network namespace, such as `nk-a1b2c3d4`.
    primary: String,
    /// The delegated prefix of the cell. It is half of the `cell_src`
    /// binding.
    delegated: Ipv6Net,
    /// Cleanup flags are shared by snapshots of this state so each successful
    /// step remains complete across asynchronous teardown and retries.
    enforcement: Arc<Mutex<CellEnforcementState>>,
}

#[derive(Default)]
struct CellEnforcementState {
    /// Owns the tcx attachment until source cleanup begins.
    bpf_link: Option<SchedClassifierLink>,
    /// Keep the map key until disarm succeeds, even if the link is gone.
    bpf_ifindex: Option<u32>,
    nft_bound: bool,
}

impl Network {
    /// Reserve a unique `(primary, peer)` name pair. This function creates
    /// no interfaces. The caller reserves the names before it starts the
    /// nested auraed, because the child receives the peer name in an
    /// environment variable. The caller then gives the same names to
    /// [`Self::create_cell_interface`].
    ///
    /// Each name has a random 8-character hexadecimal suffix.
    /// Examples are `nk-a1b2c3d4` and peer `nk-a1b2c3d4-p`.
    /// Both names are shorter than IFNAMSIZ (16).
    /// A 32-bit range is sufficient for usual cell counts.
    pub(crate) fn reserve_interface_names(&self) -> (String, String) {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let primary = format!("nk-{}", &suffix[..8]);
        let peer = format!("{primary}-p");
        (primary, peer)
    }

    /// Create an interface pair for a cell. This function moves the peer
    /// into `peer_netns_fd`, the network namespace of the cell. The nested auraed in
    /// that network namespace then configures the peer with [`Self::init_endpoint`].
    ///
    /// Steps:
    /// 1. Create the pair as a netkit device in L3 mode. An L3 pair carries
    ///    IP only. It has no MAC address, no ARP or ND, and no DAD
    ///    (`ARPHRD_NONE` and `IFF_NOARP`). Both ends need the `Pass`
    ///    policy, because a `Drop` policy stops the packets before the RX
    ///    path of the primary, where the host tc programs run.
    /// 2. Bind `(primary, delegated prefix)` in the nft `cell_src` set.
    ///    This step occurs before the peer enters the network namespace of the cell.
    ///    Thus the cell cannot send unfiltered traffic. A failure here is
    ///    fatal for the cell. Do not supply an unbound interface.
    /// 3. Move the peer into `peer_netns_fd`.
    /// 4. Give the host-side primary the address `host_ip/128` and set the
    ///    link up.
    /// 5. Add a `dev` route for the delegated guest prefix through the
    ///    primary, so that return traffic reaches the host stack.
    ///
    /// The cell owns rollback. Track the pair as soon as it exists so the
    /// caller can retry cleanup after a partial setup.
    pub(crate) async fn create_cell_interface(
        &self,
        cell_name: &CellName,
        allocation: &Allocation,
        peer_netns_fd: BorrowedFd<'_>,
        primary: &str,
        peer: &str,
    ) -> Result<(), NetworkError> {
        // Create the interface pair on the host. Both halves start in this
        // network namespace. The peer moves next. After this point each failure must
        // delete the primary to prevent a leak.
        self.inner
            .handle
            .link()
            .add(
                LinkNetkit::new(primary, peer, NetkitMode::L3)
                    .policy(NetkitPolicy::Pass)
                    .peer_policy(NetkitPolicy::Pass)
                    .build(),
            )
            .execute()
            .await
            .map_err(|e| NetworkError::ErrorCreatingInterface {
                primary: primary.to_string(),
                peer: peer.to_string(),
                source: e,
            })?;

        let enforcement = Arc::new(Mutex::new(CellEnforcementState::default()));
        let state = CellInterfaceState {
            primary: primary.to_string(),
            delegated: allocation.delegated,
            enforcement: Arc::clone(&enforcement),
        };
        let _ = self.cell_interfaces().insert(cell_name.clone(), state);
        set_link_alias(&self.inner.handle, primary, CELL_INTERFACE_ALIAS)
            .await?;

        // The nft binding below is the mandatory source policy. Arm the BPF
        // guard when it is available, but keep the nft path if the attach
        // is unsupported on this host.
        let mut guard_mode = "nft";
        if let Some(cell_guard) = self.inner.cell_guard.get() {
            let ifindex =
                get_link_index(&self.inner.handle, primary.to_string()).await?;
            match cell_guard.arm_for_cell(
                primary,
                ifindex,
                allocation.delegated,
            ) {
                Ok(link) => {
                    let mut state =
                        enforcement.lock().unwrap_or_else(|p| p.into_inner());
                    state.bpf_link = Some(link);
                    state.bpf_ifindex = Some(ifindex);
                    guard_mode = "bpf";
                }
                Err(error) => {
                    warn!(
                        "Cell interface `{primary}`: cell-net BPF attach \
                             failed: {error}. Using nft/host-stack mode."
                    );
                }
            }
        }

        // Bind the cell source in nftables while the peer is still in the
        // host network namespace and admin-down. Thus the cell cannot send an
        // unfiltered packet. A failure here is fatal for the cell, because
        // an unbound interface can forge the address of a sibling.
        self.bind_source(primary, allocation.delegated).await?;
        enforcement.lock().unwrap_or_else(|p| p.into_inner()).nft_bound = true;

        // Move the peer into the network namespace of the cell. Each cell has a unique
        // peer name. Thus the peer name cannot conflict with an interface
        // name in the host network namespace before the move.
        let peer_msg = LinkUnspec::new_with_name(peer)
            .setns_by_fd(peer_netns_fd.as_raw_fd())
            .build();
        self.inner.handle.link().set(peer_msg).execute().await.map_err(
            |e| NetworkError::ErrorMovingLinkToNetns {
                iface: peer.to_string(),
                source: e,
            },
        )?;

        // Configure the routed host endpoint.
        configure_routed_endpoint(
            &self.inner.handle,
            primary,
            allocation.host_ip,
            allocation.delegated,
        )
        .await?;

        info!(
            "Created cell interface for {cell_name}: primary={primary} \
             peer={peer}, host={}, guest={} (guard={guard_mode})",
            allocation.host_ip, allocation.guest_ip,
        );
        Ok(())
    }

    /// Remove both source-enforcement layers. Each successful step updates
    /// shared state, all pending steps are attempted, and the first failure
    /// is returned so a later teardown can retry only what remains.
    async fn cleanup_cell_enforcement(
        &self,
        state: &CellInterfaceState,
    ) -> Result<(), NetworkError> {
        let nft_bound = state
            .enforcement
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .nft_bound;
        let mut first_error = None;

        if nft_bound {
            match self.unbind_source(&state.primary, state.delegated).await {
                Ok(()) => {
                    state
                        .enforcement
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .nft_bound = false;
                }
                Err(error) => first_error = Some(error),
            }
        }

        let mut enforcement =
            state.enforcement.lock().unwrap_or_else(|poisoned| {
                warn!(
                    "Cell interface `{}` enforcement mutex poisoned; \
                     recovering for cleanup",
                    state.primary
                );
                poisoned.into_inner()
            });

        if let Some(ifindex) = enforcement.bpf_ifindex {
            let link = enforcement.bpf_link.take();
            let result = match self.inner.cell_guard.get() {
                Some(cell_guard) => cell_guard
                    .disarm_source(ifindex, link)
                    .map_err(|source| NetworkError::BpfGuardFailed {
                        iface: state.primary.clone(),
                        source: Box::new(source),
                    }),
                None => Err(NetworkError::GuardNotLoaded {
                    iface: state.primary.clone(),
                }),
            };
            match result {
                Ok(()) => enforcement.bpf_ifindex = None,
                Err(error) if first_error.is_none() => {
                    first_error = Some(error);
                }
                Err(error) => warn!(
                    "Additional cleanup failure for cell interface `{}`: \
                     {error}",
                    state.primary
                ),
            }
        }

        first_error.map_or(Ok(()), Err)
    }

    /// Remove the host link and the source binding for a cell.
    ///
    /// The function keeps the state until each cleanup step succeeds.
    pub(crate) async fn destroy_cell_interface(
        &self,
        cell_name: &CellName,
    ) -> Result<(), NetworkError> {
        let state = self.cell_interfaces().get(cell_name).cloned();
        let Some(state) = state else { return Ok(()) };
        let primary = &state.primary;

        let index = match get_link_index(&self.inner.handle, primary.clone())
            .await
        {
            Ok(idx) => idx,
            Err(NetworkError::DeviceNotFound { .. }) => {
                trace!(
                    "destroy_cell_interface: primary `{primary}` already gone \
                     for cell {cell_name}"
                );
                0
            }
            Err(e) => return Err(e),
        };

        if index != 0 {
            match self.inner.handle.link().del(index).execute().await {
                Ok(()) => {}
                Err(e) if netlink_errno(&e) == Some(-libc::ENODEV) => {}
                Err(e) => {
                    return Err(NetworkError::ErrorDeletingLink {
                        iface: primary.clone(),
                        index,
                        source: e,
                    });
                }
            }
        }

        self.cleanup_cell_enforcement(&state).await?;
        let _ = self.cell_interfaces().remove(cell_name);
        info!(
            "Destroyed cell interface for {cell_name}: primary={primary} \
             index={index}"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::netlink::get_link_index;
    use super::super::testutil::*;
    use super::super::{Network, ipam::IpamConfig};
    use super::*;
    use serial_test::serial;
    use test_helpers::*;

    #[tokio::test]
    #[serial]
    async fn missing_filter_keeps_the_pair_for_cell_rollback() {
        use std::os::fd::AsFd;
        skip_if_not_root!("missing_filter_keeps_the_pair_for_cell_rollback");
        skip_if_seccomp!("missing_filter_keeps_the_pair_for_cell_rollback");
        let network = Network::connect(IpamConfig::default()).unwrap();
        let name = CellName::random_for_tests();
        let allocation = network.ipam().allocate("cell:test").unwrap();
        let (primary, peer) = network.reserve_interface_names();
        let namespace = std::fs::File::open("/proc/self/ns/net").unwrap();
        let result = network
            .create_cell_interface(
                &name,
                &allocation,
                namespace.as_fd(),
                &primary,
                &peer,
            )
            .await;
        let tracked = network.cell_interfaces().contains_key(&name);
        network.destroy_cell_interface(&name).await.unwrap();
        assert!(matches!(
            result,
            Err(NetworkError::Nft(error)) if error.kind() == std::io::ErrorKind::NotConnected
        ));
        assert!(tracked);
        assert!(network.cell_interfaces().is_empty());
        assert!(matches!(
            get_link_index(&network.inner.handle, primary).await,
            Err(NetworkError::DeviceNotFound { .. })
        ));
    }

    /// The kernel returns ENODEV if a link is gone between the lookup and
    /// the delete. The tolerant delete paths use this classification.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    // Serialized: mutates global host netlink state.
    #[serial]
    async fn delete_tolerates_already_gone_device() {
        skip_if_not_root!("delete_tolerates_already_gone_device");
        skip_if_seccomp!("delete_tolerates_already_gone_device");

        let network =
            Network::connect(IpamConfig::default()).expect("netlink connect");
        let handle = &network.inner.handle;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let primary = format!("tst-{}", &suffix[..8]);
        let peer = format!("{primary}-p");

        create_test_pair(handle, &primary, &peer).await;
        let idx = get_link_index(handle, primary.clone())
            .await
            .expect("test pair exists");
        handle.link().del(idx).execute().await.expect("first delete");

        let err = handle
            .link()
            .del(idx)
            .execute()
            .await
            .expect_err("device is already gone");
        assert_eq!(netlink_errno(&err), Some(-libc::ENODEV));
    }
}
