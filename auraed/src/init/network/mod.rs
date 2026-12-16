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

//! Cell and endpoint networking.
//!
//! The parts, outermost first:
//!   * [`Network`] gives the daemon or a nested auraed access to netlink,
//!     the nft table, and the IPAM allocator. [`Network::connect`] builds
//!     it.
//!   * [`host`] does the host-side init: forwarding, the nft ruleset, and
//!     the reconciliation of leftover interfaces. It runs in the daemon
//!     only.
//!   * [`cell`] does the per-cell interface lifecycle.
//!   * [`netlink`] has the stateless link, address, and route helpers.
//!   * [`nat`] is the enforcement layer.
//!   * [`ipam`] and [`endpoint`] do the address allocation and hold the
//!     configuration that a nested auraed applies to itself.
//!
//! `init_endpoint` is in this module and not in [`cell`], because it runs
//! in the network namespace of the endpoint. A cell or a VM configures itself with it.

use ipnet::Ipv6Net;
use rtnetlink::Handle;
use std::collections::HashMap;
use std::fmt;
use std::net::Ipv6Addr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tracing::{info, warn};

use crate::cells::cell_service::cells::CellName;
use crate::init::network::endpoint::NetworkConfig;
use crate::init::network::ipam::{Ipam, IpamConfig};

pub(crate) mod bpf;
mod cell;
pub(crate) mod endpoint;
mod host;
pub(crate) mod ipam;
pub(crate) mod nat;
mod netlink;
mod sriov;
#[cfg(feature = "af-xdp")]
pub(crate) mod xdp;

use bpf::CellNetGuard;
use cell::CellInterfaceState;
use host::{HostSysctlState, enable_forwarding_v6};
use nat::NatManager;
use netlink::{
    add_address, add_onlink_default, configure_loopback,
    configure_routed_endpoint, rename_link, set_link_up, wait_for_link,
};

/// Durable kernel ownership marker for Aurae cell primaries.
pub(super) const CELL_INTERFACE_ALIAS: &str = "aurae-cell-network-v1";

#[derive(thiserror::Error, Debug)]
pub enum NetworkError {
    #[error("Failed to initialize network: {0}")]
    FailedToConnect(#[from] std::io::Error),
    #[error("nftables operation failed: {0}")]
    Nft(#[source] std::io::Error),
    #[error("Could not find link `{iface}`")]
    DeviceNotFound { iface: String },
    #[error("Error adding address `{ip}` to link `{iface}`: {source}")]
    ErrorAddingAddress { iface: String, ip: Ipv6Net, source: rtnetlink::Error },
    #[error("Failed to set link up for device `{iface}`: {source}")]
    ErrorSettingLinkUp { iface: String, source: rtnetlink::Error },
    #[error("Failed to set alias on link `{iface}`: {source}")]
    ErrorSettingLinkAlias { iface: String, source: rtnetlink::Error },
    #[error("Error adding route to `{route}` for device `{iface}`: {source}")]
    ErrorAddingRoute { iface: String, route: Ipv6Net, source: rtnetlink::Error },
    #[error("Failed to enable IP forwarding ({family}): {msg}")]
    ErrorEnablingIpForwarding { family: &'static str, msg: String },
    #[error(
        "Failed to configure the host network during {operation}: {source}"
    )]
    ErrorConfiguringHost {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error(
        "Failed to create interface pair `{primary}` <-> `{peer}`: {source}"
    )]
    ErrorCreatingInterface {
        primary: String,
        peer: String,
        source: rtnetlink::Error,
    },
    #[error("Failed to move link `{iface}` into target netns: {source}")]
    ErrorMovingLinkToNetns { iface: String, source: rtnetlink::Error },
    #[error("Failed to delete link `{iface}` (index {index}): {source}")]
    ErrorDeletingLink { iface: String, index: u32, source: rtnetlink::Error },
    #[error(
        "Timed out waiting for link `{iface}` to appear after {timeout_ms} ms"
    )]
    TimedOutWaitingForLink { iface: String, timeout_ms: u64 },
    #[error("cell network pool `{pool}` overlaps existing route `{route}`")]
    PoolRouteConflict { pool: Ipv6Net, route: Ipv6Net },
    #[error(
        "tap_interfaces mutex poisoned — daemon network state is unrecoverable"
    )]
    TapInterfacesPoisoned,
    #[error("VM TAP `{tap}` is already tracked")]
    TapAlreadyTracked { tap: String },
    #[error("Failed to rename link `{old}` to `{new}`: {source}")]
    ErrorRenamingLink { old: String, new: String, source: rtnetlink::Error },
    #[error("Failed to enable cell-net BPF guard for `{iface}`: {source}")]
    BpfGuardFailed { iface: String, source: Box<bpf::CellGuardError> },
    #[error("cell-net BPF state for `{iface}` exists without a loaded guard")]
    GuardNotLoaded { iface: String },
    #[error(transparent)]
    Other(#[from] rtnetlink::Error),
}

/// A cloneable handle to the network state of the host.
///
/// The shared state contains netlink, nftables, interface, and IPAM state.
/// The last handle removes the nftables table.
#[derive(Clone)]
pub(crate) struct Network {
    inner: Arc<NetworkInner>,
}

struct NetworkInner {
    handle: Handle,
    /// The nftables state and its lifecycle.
    nat: NatManager,
    /// The host interface state for each cell.
    cell_interfaces: Mutex<HashMap<CellName, CellInterfaceState>>,
    /// Original host-global sysctl values, captured only after host network
    /// initialization succeeds.
    host_sysctls: Mutex<Option<HostSysctlState>>,
    /// Source-enforcement state for each routed VM TAP in this netns.
    tap_interfaces: Mutex<HashMap<String, TapInterfaceState>>,
    /// Optional eBPF source guard. nftables is the mandatory enforcement
    /// and fallback path.
    cell_guard: OnceLock<CellNetGuard>,
    /// The IPAM allocator.
    ipam: Ipam,
}

#[derive(Debug, Clone)]
struct TapInterfaceState {
    delegated: Ipv6Net,
    source_bound: bool,
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `Handle` does not implement `Debug`. Report the nat state.
        let cell_count = self.cell_interfaces().len();
        let tap_count = self
            .inner
            .tap_interfaces
            .lock()
            .expect("tap interfaces mutex poisoned")
            .len();
        f.debug_struct("Network")
            .field("nat_installed", &self.inner.nat.is_installed())
            .field(
                "cell_net_guard_loaded",
                &self.inner.cell_guard.get().is_some(),
            )
            .field("cell_interface_count", &cell_count)
            .field("tap_interface_count", &tap_count)
            .finish()
    }
}

impl Network {
    /// Open a netlink connection in the netns of the caller and build a
    /// `Network` that allocates from `ipam_config`. The host daemon then
    /// calls [`Self::init_host_network`].
    pub(crate) fn connect(
        ipam_config: IpamConfig,
    ) -> Result<Network, NetworkError> {
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let _ignored = tokio::spawn(connection);
        Ok(Network {
            inner: Arc::new(NetworkInner {
                handle,
                nat: NatManager::new(),
                cell_interfaces: Mutex::new(HashMap::new()),
                host_sysctls: Mutex::new(None),
                tap_interfaces: Mutex::new(HashMap::new()),
                cell_guard: OnceLock::new(),
                ipam: Ipam::new(ipam_config),
            }),
        })
    }

    /// Build the `Network` of a nested auraed in the netns of its cell.
    /// `ipam_config` is the block that the host delegated to the cell.
    /// Refer to
    /// [`NetworkConfig::nested_ipam_config`](endpoint::NetworkConfig::nested_ipam_config).
    /// The function enables IPv6 forwarding between the TAP of each VM and
    /// `eth0`, and installs the source filter that binds each TAP to its
    /// `/128`. Forwarding between the cell and the host stays under the
    /// policy of the host.
    pub(crate) async fn connect_in_cell(
        ipam_config: IpamConfig,
    ) -> Result<Network, NetworkError> {
        let network = Self::connect(ipam_config)?;
        enable_forwarding_v6()?;
        let pool = network.inner.ipam.pool();
        network.nft(move |nat| nat.install_source_filter(pool)).await?;
        Ok(network)
    }

    pub(crate) fn ipam(&self) -> &Ipam {
        &self.inner.ipam
    }

    /// Supply the Ethernet gateway for a guest on a routed L3 netkit endpoint.
    /// A permanent entry avoids ND on the MAC-less transport.
    pub(crate) async fn set_guest_gateway_mac(
        &self,
        gateway: Ipv6Addr,
        mac: net_util::MacAddr,
    ) -> Result<(), NetworkError> {
        let index =
            netlink::get_link_index(&self.inner.handle, "eth0".into()).await?;
        self.inner
            .handle
            .neighbours()
            .add(index, gateway.into())
            .link_local_address(mac.get_bytes())
            .replace()
            .execute()
            .await?;
        Ok(())
    }

    fn cell_interfaces(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<CellName, CellInterfaceState>> {
        self.inner
            .cell_interfaces
            .lock()
            .expect("cell interfaces mutex poisoned")
    }

    /// Run one nftables operation on the blocking pool. The `nftables`
    /// crate runs the `nft` binary as a subprocess and waits for it. A
    /// runtime worker must not wait on that subprocess.
    async fn nft<F>(&self, op: F) -> Result<(), NetworkError>
    where
        F: FnOnce(&NatManager) -> std::io::Result<()> + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || op(&inner.nat))
            .await
            .map_err(|e| std::io::Error::other(format!("nft task: {e}")))
            .and_then(|result| result)
            .map_err(NetworkError::Nft)
    }

    async fn bind_source(
        &self,
        iface: &str,
        delegated: Ipv6Net,
    ) -> Result<(), NetworkError> {
        let iface = iface.to_owned();
        self.nft(move |nat| nat.bind_cell_source(&iface, delegated)).await
    }

    async fn unbind_source(
        &self,
        iface: &str,
        delegated: Ipv6Net,
    ) -> Result<(), NetworkError> {
        let iface = iface.to_owned();
        self.nft(move |nat| nat.unbind_cell_source(&iface, delegated)).await
    }

    /// Reserve a unique TAP name for a VM. Cloud Hypervisor creates the
    /// device with this name at the boot of the VM.
    /// [`Self::configure_tap_endpoint`] then configures the host side. The
    /// prefix `vm-` separates a VM tap from a cell netkit interface, which
    /// uses the prefix `nk-`. The name is shorter than IFNAMSIZ (16).
    pub(crate) fn reserve_tap_name(&self) -> String {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        format!("vm-{}", &suffix[..8])
    }

    /// Configure the host side of the routed TAP of a VM after Cloud
    /// Hypervisor creates it. Before the TAP is brought up, the function
    /// binds it to its delegated source prefix in nftables. It then adds
    /// `host/128`, sets the link up, and installs a `dev` route for the
    /// delegated prefix. Cloud Hypervisor owns the TAP itself.
    /// It waits a maximum of 5 s for the TAP, because Cloud Hypervisor
    /// creates the device during the boot of the VM.
    pub(crate) async fn configure_tap_endpoint(
        &self,
        tap: &str,
        host: Ipv6Addr,
        delegated: Ipv6Net,
    ) -> Result<(), NetworkError> {
        const TIMEOUT: Duration = Duration::from_secs(5);
        const POLL: Duration = Duration::from_millis(50);
        let _ = wait_for_link(&self.inner.handle, tap, TIMEOUT, POLL).await?;

        {
            let mut guard = self
                .inner
                .tap_interfaces
                .lock()
                .map_err(|_| NetworkError::TapInterfacesPoisoned)?;
            if guard.contains_key(tap) {
                return Err(NetworkError::TapAlreadyTracked {
                    tap: tap.to_string(),
                });
            }
            let _ = guard.insert(
                tap.to_string(),
                TapInterfaceState { delegated, source_bound: false },
            );
        }

        if let Err(source) = self.bind_source(tap, delegated).await {
            if let Ok(mut guard) = self.inner.tap_interfaces.lock() {
                let _ = guard.remove(tap);
            }
            return Err(source);
        }
        {
            let mut guard = self
                .inner
                .tap_interfaces
                .lock()
                .map_err(|_| NetworkError::TapInterfacesPoisoned)?;
            let state = guard
                .get_mut(tap)
                .ok_or(NetworkError::TapInterfacesPoisoned)?;
            state.source_bound = true;
        }

        // Keep the source binding if link configuration fails. The VM
        // rollback deletes the TAP first, then removes the binding. This
        // avoids an unguarded interval when Cloud Hypervisor teardown fails.
        configure_routed_endpoint(&self.inner.handle, tap, host, delegated)
            .await?;
        info!(
            "Configured VM TAP endpoint {tap}: host={host}, guest={delegated}"
        );
        Ok(())
    }

    /// Remove the binding after Cloud Hypervisor stops the VM or exits.
    /// Keep the entry if cleanup fails so Stop, Start or Free can retry.
    pub(crate) async fn destroy_tap_endpoint(
        &self,
        tap: &str,
    ) -> Result<(), NetworkError> {
        let state = {
            let guard = self
                .inner
                .tap_interfaces
                .lock()
                .map_err(|_| NetworkError::TapInterfacesPoisoned)?;
            guard.get(tap).cloned()
        };
        let Some(state) = state else { return Ok(()) };

        if state.source_bound {
            self.unbind_source(tap, state.delegated).await?;
        }
        let mut guard = self
            .inner
            .tap_interfaces
            .lock()
            .map_err(|_| NetworkError::TapInterfacesPoisoned)?;
        let _ = guard.remove(tap);
        Ok(())
    }

    /// Set up the local NIC of an auraed that runs in its own network namespace. The
    /// cell runtime and the pid1 VM runtime both use this function.
    /// The shared netlink handle is bound to the network namespace of the caller.
    ///
    /// Steps:
    /// 1. Set the loopback up. A new network namespace has `lo` down, and an
    ///    application that binds to localhost then fails.
    /// 2. Wait a maximum of 5 s for a link with the name
    ///    `config.interface_name`. The parent gives a cell a unique name
    ///    `nk-<hex>-p` and moves that link into this network namespace. A VM usually
    ///    has `eth0` immediately. A poll loop is sufficient, because
    ///    rtnetlink calls complete in milliseconds. If the poll becomes
    ///    unreliable, use RTNLGRP_LINK notifications.
    /// 3. Rename `interface_name` to `eth0`. The unique outer name
    ///    prevented a conflict with the `eth0` of the host. In this network namespace
    ///    the name `eth0` is free, and it is the usual name of the primary
    ///    NIC. The step does nothing if the name is already `eth0`, which
    ///    is the usual condition for a VM.
    /// 4. Set `eth0` up.
    /// 5. Add `guest_v6/<prefix>` to `eth0`.
    /// 6. Add an `onlink` default route through the host gateway. The
    ///    `onlink` flag is necessary, because the gateway address is
    ///    outside the prefix of the endpoint.
    ///
    /// A cell endpoint is a netkit peer in L3 mode. It has `ARPHRD_NONE`
    /// and `IFF_NOARP`, no MAC address, and no link-local address. The
    /// `via` gateway still operates, because a neighbour on a NOARP device
    /// is `NUD_NOARP`. The kernel does not resolve a link-layer address and
    /// sends the packets directly to the device.
    pub(crate) async fn init_endpoint(
        &self,
        config: &NetworkConfig,
    ) -> Result<(), NetworkError> {
        const ETH0: &str = "eth0";
        const TIMEOUT: Duration = Duration::from_secs(5);
        const POLL: Duration = Duration::from_millis(50);

        configure_loopback(&self.inner.handle).await?;

        // Resolve the NIC one time and use its index below. A rename does
        // not change the ifindex. The index stays valid.
        let link_index = wait_for_link(
            &self.inner.handle,
            &config.interface_name,
            TIMEOUT,
            POLL,
        )
        .await?;
        if config.interface_name != ETH0 {
            rename_link(
                &self.inner.handle,
                link_index,
                &config.interface_name,
                ETH0,
            )
            .await?;
        }

        set_link_up(&self.inner.handle, link_index, ETH0).await?;

        // Bind only the address of this endpoint at /128, never the full
        // delegated block. `delegated_prefix_len_v6` is the width of the
        // block that the host gave to this endpoint. A route realizes that
        // block: the host routes it to the primary, and a VM-hosting cell
        // sub-delegates a /128 from it to each TAP with its own dev route.
        // The block is not on-link on `eth0`. An on-link block would
        // conflict with those more specific TAP routes, and it would
        // discard the traffic to an address in the block that no VM uses.
        // A /128 keeps `eth0` at the one identity address of the endpoint.
        // The `onlink` default route still reaches the gateway, which is
        // outside that /128.
        let addr =
            Ipv6Net::new(config.guest_v6, 128).expect("/128 is a valid prefix");
        add_address(&self.inner.handle, link_index, ETH0, addr).await?;

        add_onlink_default(
            &self.inner.handle,
            link_index,
            ETH0,
            config.host_v6,
            config.guest_v6,
        )
        .await?;

        info!(
            "Configured endpoint (source={}→{ETH0}): guest={}/128, \
             delegated=/{}, default via {}",
            config.interface_name,
            config.guest_v6,
            config.delegated_prefix_len_v6,
            config.host_v6,
        );
        Ok(())
    }
}

impl Drop for NetworkInner {
    /// Remove enforcement and restore host state only after every tracked
    /// cell interface has been reclaimed. A surviving cell must retain the
    /// nft fallback after a bounded shutdown fails.
    fn drop(&mut self) {
        let interfaces_empty = match self.cell_interfaces.lock() {
            Ok(interfaces) => interfaces.is_empty(),
            Err(_) => {
                warn!(
                    "Retaining nft cell enforcement because interface state \
                     is poisoned"
                );
                return;
            }
        };
        if !interfaces_empty {
            warn!(
                "Retaining nft cell enforcement and forwarding state because \
                 cell interfaces survived shutdown"
            );
            return;
        }

        if let Err(e) = self.nat.uninstall() {
            warn!("Failed to uninstall NAT ruleset: {e}");
        }
        if let Ok(sysctls) = self.host_sysctls.get_mut()
            && let Some(sysctls) = sysctls.take()
            && let Err(error) = sysctls.restore()
        {
            warn!("Failed to restore host network sysctls: {error}");
        }
    }
}

/// Helpers for the root-only tests in the child modules. They change real
/// netlink state. They use device names with the prefix `tst-` and
/// addresses from fd00:dead:beef::/48. Thus they cannot interfere with the
/// interfaces of a live cell.
#[cfg(test)]
pub(crate) mod testutil {
    use super::netlink::get_link_index;
    use super::{Handle, Ipv6Net};
    use futures::stream::TryStreamExt;
    use netlink_packet_route::link::{NetkitMode, NetkitPolicy};
    use netlink_packet_route::route::{RouteAddress, RouteAttribute};
    use rtnetlink::{LinkNetkit, RouteMessageBuilder};
    use std::net::Ipv6Addr;

    pub(crate) async fn create_test_pair(
        handle: &Handle,
        primary: &str,
        peer: &str,
    ) {
        let pair = LinkNetkit::new(primary, peer, NetkitMode::L3)
            .policy(NetkitPolicy::Pass)
            .peer_policy(NetkitPolicy::Pass);
        handle
            .link()
            .add(pair.build())
            .execute()
            .await
            .expect("create test netkit pair");
    }

    pub(crate) async fn delete_if_exists(handle: &Handle, name: &str) {
        if let Ok(idx) = get_link_index(handle, name.to_string()).await {
            let _ = handle.link().del(idx).execute().await;
        }
    }

    /// Find the oif of the v6 route to `dest`, if such a route exists.
    pub(crate) async fn route_oif(
        handle: &Handle,
        dest: Ipv6Net,
    ) -> Option<u32> {
        let msg = RouteMessageBuilder::<Ipv6Addr>::new().build();
        let mut routes = handle.route().get(msg).execute();
        while let Ok(Some(route)) = routes.try_next().await {
            if route.header.destination_prefix_length != dest.prefix_len() {
                continue;
            }
            let mut matches_dest = false;
            let mut oif = None;
            for attr in &route.attributes {
                match attr {
                    RouteAttribute::Destination(RouteAddress::Inet6(a)) => {
                        matches_dest = *a == dest.addr();
                    }
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    _ => {}
                }
            }
            if matches_dest {
                return oif;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failed_source_binding_does_not_reserve_the_tap_name() {
        let network = Network::connect(IpamConfig::default()).unwrap();
        let allocation = network.ipam().allocate("vm:test").unwrap();
        // Loopback exists without KVM. No filter is installed, so setup
        // must fail before any address or route changes.
        for _ in 0..2 {
            let result = network
                .configure_tap_endpoint(
                    "lo",
                    allocation.host_ip,
                    allocation.delegated,
                )
                .await;
            assert!(
                matches!(result, Err(NetworkError::Nft(error)) if error.kind() == std::io::ErrorKind::NotConnected)
            );
        }
    }

    /// The nft ruleset must use the same prefix as the allocator. If the
    /// two prefixes differ, each cell loses its egress, and the anti-spoof
    /// rule drops all of its traffic.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn ipam_pool_is_the_single_source_of_truth_for_the_pool() {
        let pool: Ipv6Net = "fd00:beef::/48".parse().expect("valid pool");
        let network =
            Network::connect(IpamConfig::new(pool, 128).expect("valid config"))
                .expect("netlink connect");

        assert_eq!(
            network.ipam().pool(),
            pool,
            "connect() must seed the allocator from the config that \
             init_host_network reads back when building the nft rules"
        );
        let alloc = network.ipam().allocate("cell:test").expect("allocate");
        assert!(
            network.ipam().pool().contains(&alloc.guest_ip),
            "allocator handed out an address outside the pool the nft \
             rules are built from"
        );
    }
}
