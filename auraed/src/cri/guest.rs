// SPDX-License-Identifier: Apache-2.0
//! One trust root per boot. Only the guest key is written to the boot disk.

use super::delivery::Delivery;
use crate::{AuraedRuntime, containers::ContainerService, images::ImageStore};
use nix::mount::{MsFlags, mount};
use proto::containers::{
    container_image_delivery_service_server::ContainerImageDeliveryServiceServer,
    container_service_server::ContainerServiceServer,
};
use proto::cri::{NamespaceMode, PodSandboxConfig};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer,
    ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, path::Path, sync::Arc, time::Duration};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_stream::wrappers::TcpListenerStream;
use tonic::Status;
use tonic::server::NamedService;
use tonic::transport::{
    Certificate, Channel, ClientTlsConfig, Endpoint, Identity, Server,
    ServerTlsConfig,
};
use tonic_health::pb::{
    HealthCheckRequest, health_check_response::ServingStatus,
    health_client::HealthClient,
};

const GUEST: &str = "pod.aurae.internal";
const MAX_BOOT_BYTES: usize = 65536;
type Workloads = ContainerServiceServer<ContainerService>;

#[derive(Serialize, Deserialize)]
struct Boot {
    ca: String,
    cert: String,
    key: String,
    hostname: String,
    resolv_conf: String,
    share_pid: bool,
}

pub(super) struct GuestCredentials(ClientTlsConfig);

fn issue() -> Result<(GuestCredentials, Boot), rcgen::Error> {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate()?)?;
    let leaf = |name: &str, usage| -> Result<_, rcgen::Error> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![name.into()])?;
        params.extended_key_usages.push(usage);
        Ok((params.signed_by(&key, &ca)?.pem(), key.serialize_pem()))
    };
    let (host, host_key) =
        leaf("host.aurae.internal", ExtendedKeyUsagePurpose::ClientAuth)?;
    let (cert, key) = leaf(GUEST, ExtendedKeyUsagePurpose::ServerAuth)?;
    let client = ClientTlsConfig::new()
        .domain_name(GUEST)
        .ca_certificate(Certificate::from_pem(ca.pem()))
        .identity(Identity::from_pem(host, host_key));
    Ok((
        GuestCredentials(client),
        Boot {
            ca: ca.pem(),
            cert,
            key,
            hostname: String::new(),
            resolv_conf: String::new(),
            share_pid: false,
        },
    ))
}

fn internal(e: impl std::fmt::Display) -> Status {
    Status::internal(e.to_string())
}

pub(super) async fn provision(
    config: &PodSandboxConfig,
    path: &Path,
) -> Result<GuestCredentials, Status> {
    let (credentials, mut boot) = issue().map_err(internal)?;
    let name = config.hostname.as_str();
    if name.is_empty()
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(Status::invalid_argument("invalid guest hostname"));
    }
    boot.hostname = name.into();
    boot.share_pid = config
        .linux
        .as_ref()
        .and_then(|l| l.security_context.as_ref())
        .and_then(|s| s.namespace_options.as_ref())
        .is_some_and(|ns| ns.pid == NamespaceMode::Pod as i32);
    if let Some(dns) = &config.dns_config {
        for server in &dns.servers {
            let addr: IpAddr = server.parse().map_err(|_| {
                Status::invalid_argument("invalid DNS server address")
            })?;
            boot.resolv_conf.push_str(&format!("nameserver {addr}\n"));
        }
        for (key, values) in
            [("search", &dns.searches), ("options", &dns.options)]
        {
            if values.is_empty() {
                continue;
            }
            if values.iter().any(|s| {
                s.is_empty()
                    || !s.bytes().all(|b| {
                        b.is_ascii_graphic() && !matches!(b, b'#' | b';')
                    })
            }) {
                return Err(Status::invalid_argument(
                    "invalid DNS configuration",
                ));
            }
            boot.resolv_conf.push_str(&format!("{key} {}\n", values.join(" ")));
        }
    }
    let mut bytes = serde_json::to_vec(&boot).map_err(internal)?;
    if bytes.len() > MAX_BOOT_BYTES {
        return Err(Status::invalid_argument(
            "pod boot configuration too large",
        ));
    }
    bytes.resize(bytes.len().next_multiple_of(512), b' ');
    let mut disk = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .await
        .map_err(internal)?;
    disk.write_all(&bytes).await.map_err(internal)?;
    disk.sync_all().await.map_err(internal)?;
    Ok(credentials)
}

impl GuestCredentials {
    async fn probe(&self, address: &str) -> anyhow::Result<Channel> {
        let channel = Endpoint::from_shared(format!("https://{address}"))?
            .tls_config(self.0.clone())?
            .connect_timeout(Duration::from_secs(2))
            .connect()
            .await?;
        let response = HealthClient::new(channel.clone())
            .check(HealthCheckRequest { service: Workloads::NAME.into() })
            .await?;
        anyhow::ensure!(
            response.into_inner().status() == ServingStatus::Serving,
            "guest is not serving workloads"
        );
        Ok(channel)
    }

    pub(super) async fn connect(
        self,
        address: &str,
    ) -> Result<Channel, Status> {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                if let Ok(Ok(channel)) = tokio::time::timeout(
                    Duration::from_secs(3),
                    self.probe(address),
                )
                .await
                {
                    return channel;
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .map_err(|_| {
            Status::unavailable(
                "pod VM did not pass authenticated workload health check",
            )
        })
    }
}

async fn claim_boot(library: &Path) -> anyhow::Result<()> {
    // The writable root is private to this VM. A reboot must never reuse its
    // identity with an empty in-memory container table.
    fs::create_dir_all(library).await?;
    let marker = fs::File::create_new(library.join("pod.booted")).await?;
    marker.sync_all().await?;
    fs::File::open(library).await?.sync_all().await?;
    Ok(())
}

pub(crate) async fn serve_pod(
    runtime: &AuraedRuntime,
    stream: TcpListenerStream,
    cmdline: &str,
) -> anyhow::Result<()> {
    let ip: ipnet::Ipv6Net = cmdline
        .split_whitespace()
        .find_map(|arg| arg.strip_prefix("aurae.prefix_v6="))
        .ok_or_else(|| anyhow::anyhow!("pod requires guest address"))?
        .parse()?;
    claim_boot(&runtime.library_dir).await?;
    let mut bytes = Vec::new();
    let _ = fs::File::open("/dev/vdb")
        .await?
        .take(MAX_BOOT_BYTES as u64)
        .read_to_end(&mut bytes)
        .await?;
    let boot: Boot = serde_json::from_slice(&bytes)?;
    nix::unistd::sethostname(&boot.hostname)?;
    fs::create_dir_all("/etc").await?;
    fs::write(
        "/etc/hosts",
        format!(
            "127.0.0.1 localhost\n::1 localhost\n{} {}\n",
            ip.addr(),
            boot.hostname
        ),
    )
    .await?;
    // Cloud images can point resolv.conf at a resolver daemon that never starts.
    crate::images::metadata::atomic_write_bytes(
        Path::new("/etc/resolv.conf"),
        boot.resolv_conf.as_bytes(),
    )
    .await?;
    fs::create_dir_all("/dev/shm").await?;
    mount(
        Some("tmpfs"),
        "/dev/shm",
        Some("tmpfs"),
        MsFlags::MS_NODEV | MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("mode=1777,size=64m"),
    )?;
    let store = ImageStore::open(
        runtime.library_dir.clone(),
        runtime.runtime_dir.clone(),
    )?;
    serve(boot, Arc::new(store), stream).await
}

async fn serve(
    boot: Boot,
    store: Arc<ImageStore>,
    stream: TcpListenerStream,
) -> anyhow::Result<()> {
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(boot.cert, boot.key))
        .client_ca_root(Certificate::from_pem(boot.ca));
    let (reporter, health) = tonic_health::server::health_reporter();
    reporter.set_serving::<Workloads>().await;
    let workloads = ContainerService::new(store.clone(), boot.share_pid);
    Server::builder()
        .tls_config(tls)?
        .add_service(health)
        .add_service(
            Workloads::new(workloads)
                .max_encoding_message_size(34 * 1024 * 1024),
        )
        .add_service(ContainerImageDeliveryServiceServer::new(Delivery::new(
            store,
        )))
        .serve_with_incoming(stream)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::containers::{
        ContainerServiceListRequest,
        container_service_client::ContainerServiceClient,
    };

    #[tokio::test]
    async fn authenticated_guest_rejects_another_boot_and_excludes_host_services()
    -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("boot.raw");
        let mut config = PodSandboxConfig {
            hostname: "backend".into(),
            ..Default::default()
        };
        config.dns_config = Some(proto::cri::DnsConfig {
            servers: vec!["fd00::53".into()],
            searches: vec!["svc.cluster.local".into()],
            options: vec!["ndots:5".into()],
        });
        let host = provision(&config, &path).await?;
        let bytes = fs::read(&path).await?;
        assert_eq!(bytes.len() % 512, 0);
        let boot: Boot = serde_json::from_slice(&bytes)?;
        assert_eq!(
            boot.resolv_conf,
            "nameserver fd00::53\nsearch svc.cluster.local\noptions ndots:5\n"
        );
        assert!(!boot.share_pid);
        let library = temp.path().join("lib");
        claim_boot(&library).await?;
        assert!(claim_boot(&library).await.is_err());
        let store =
            Arc::new(ImageStore::open(library, temp.path().join("run"))?);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?.to_string();
        let server =
            tokio::spawn(serve(boot, store, TcpListenerStream::new(listener)));
        let channel = host.probe(&address).await?;
        let response = ContainerServiceClient::new(channel.clone())
            .list(ContainerServiceListRequest {})
            .await?;
        assert!(response.into_inner().containers.is_empty());
        let error =
            proto::cri::runtime_service_client::RuntimeServiceClient::new(
                channel,
            )
            .version(proto::cri::VersionRequest::default())
            .await
            .expect_err("guest must not serve CRI");
        assert_eq!(error.code(), tonic::Code::Unimplemented);
        let (other, _) = issue()?;
        assert!(other.probe(&address).await.is_err());
        server.abort();
        Ok(())
    }
}
