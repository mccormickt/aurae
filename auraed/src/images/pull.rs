/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██║██║   ██║██╔══██╗██╔══██╗██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

//! OCI registry pull helpers: authentication, multi-arch platform selection, and streaming pulls.

use super::error::{StoreError, StoreResult};
use super::layer::{LayerCompression, Sha256Reader, extract_layer_stream};
use super::metadata::{
    LayerMeta, StoreLayout, atomic_write_bytes, parse_sha256_hex,
    remove_tree_if_exists, sha256_digest,
};
use oci_client::client::{Certificate, ClientConfig, ClientProtocol};
use oci_client::manifest::{
    IMAGE_MANIFEST_LIST_MEDIA_TYPE, IMAGE_MANIFEST_MEDIA_TYPE, ImageIndexEntry,
    OCI_IMAGE_INDEX_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE, OciDescriptor,
    OciImageIndex, OciImageManifest, OciManifest,
};
use oci_client::secrets::RegistryAuth;
use oci_client::{Client, Reference};
use oci_spec::image::{Arch, ImageConfiguration, Os};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, BufReader};
use tokio_util::io::StreamReader;
use tracing::debug;
use uuid::Uuid;

/// Accepted manifest media types when fetching OCI or Docker v2 manifests and multi-arch indexes.
const ACCEPTED_MANIFEST_MEDIA_TYPES: &[&str] = &[
    OCI_IMAGE_INDEX_MEDIA_TYPE,
    IMAGE_MANIFEST_LIST_MEDIA_TYPE,
    OCI_IMAGE_MEDIA_TYPE,
    IMAGE_MANIFEST_MEDIA_TYPE,
];

/// Accepted manifest media types when resolving a single-platform manifest from an index.
const ACCEPTED_IMAGE_MANIFEST_MEDIA_TYPES: &[&str] =
    &[OCI_IMAGE_MEDIA_TYPE, IMAGE_MANIFEST_MEDIA_TYPE];

const ATTESTATION_TYPE_ANNOTATION: &str = "vnd.docker.reference.type";
const ATTESTATION_TYPE_VALUE: &str = "attestation-manifest";

/// Resolved manifest and configuration blobs returned by `pull_manifest_and_config`.
#[derive(Debug, Clone)]
pub struct PulledManifestAndConfig {
    /// Parsed single-platform OCI image manifest.
    pub manifest: OciImageManifest,
    /// Verified raw JSON bytes of the platform image manifest.
    pub manifest_bytes: Vec<u8>,
    /// Verified SHA-256 digest of the platform image manifest.
    pub manifest_digest: String,
    /// Optional raw JSON bytes and digest of the parent multi-arch image index.
    pub manifest_list: Option<(Vec<u8>, String)>,
    /// Parsed OCI image configuration.
    pub config: ImageConfiguration,
    /// Verified raw JSON bytes of the image configuration.
    pub config_bytes: Vec<u8>,
    /// Verified SHA-256 digest of the image configuration.
    pub config_digest: String,
}

/// Returns the OCI `Arch` matching the host CPU architecture on Linux.
pub fn current_linux_arch() -> Arch {
    match std::env::consts::ARCH {
        "x86_64" => Arch::Amd64,
        "aarch64" => Arch::ARM64,
        "arm" => Arch::ARM,
        "riscv64" => Arch::RISCV64,
        "s390x" => Arch::s390x,
        "powerpc64" => Arch::PowerPC64le,
        _ => Arch::default(),
    }
}

/// Builds a default `oci_client::client::ClientConfig` configured for the host Linux platform.
pub fn default_oci_client_config() -> ClientConfig {
    let target_arch = current_linux_arch();
    ClientConfig {
        platform_resolver: Some(Box::new(move |manifests| {
            select_linux_manifest_from_entries(manifests, &target_arch)
                .map(|entry| entry.digest.clone())
        })),
        ..ClientConfig::default()
    }
}

type PlatformResolverFn =
    dyn Fn(&[ImageIndexEntry]) -> Option<String> + Send + Sync;

/// Reusable factory that constructs a fresh `oci_client::Client` per pull.
///
/// `oci_client::Client` caches the first `RegistryAuth` per registry host for its
/// lifetime, so creating a fresh client per pull prevents credentials from sticking
/// or leaking between pulls against the same registry host.
#[derive(Clone)]
pub struct OciClientFactory {
    protocol: ClientProtocol,
    accept_invalid_certificates: bool,
    use_monolithic_push: bool,
    tls_certs_only: Vec<Certificate>,
    extra_root_certificates: Vec<Certificate>,
    platform_resolver: Option<Arc<PlatformResolverFn>>,
    max_concurrent_upload: usize,
    max_concurrent_download: usize,
    default_token_expiration_secs: usize,
    read_timeout: Option<Duration>,
    connect_timeout: Option<Duration>,
    user_agent: &'static str,
    https_proxy: Option<String>,
    http_proxy: Option<String>,
    no_proxy: Option<String>,
}

impl std::fmt::Debug for OciClientFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OciClientFactory")
            .field("protocol", &self.protocol)
            .field(
                "accept_invalid_certificates",
                &self.accept_invalid_certificates,
            )
            .finish_non_exhaustive()
    }
}

impl From<ClientConfig> for OciClientFactory {
    fn from(config: ClientConfig) -> Self {
        Self {
            protocol: config.protocol,
            accept_invalid_certificates: config.accept_invalid_certificates,
            use_monolithic_push: config.use_monolithic_push,
            tls_certs_only: config.tls_certs_only,
            extra_root_certificates: config.extra_root_certificates,
            platform_resolver: config.platform_resolver.map(Arc::from),
            max_concurrent_upload: config.max_concurrent_upload,
            max_concurrent_download: config.max_concurrent_download,
            default_token_expiration_secs: config.default_token_expiration_secs,
            read_timeout: config.read_timeout,
            connect_timeout: config.connect_timeout,
            user_agent: config.user_agent,
            https_proxy: config.https_proxy,
            http_proxy: config.http_proxy,
            no_proxy: config.no_proxy,
        }
    }
}

impl OciClientFactory {
    /// Builds a fresh `oci_client::Client` with empty auth and token caches.
    pub fn build_client(&self) -> Client {
        // reqwest needs an explicit provider. Use the same one as tonic and the VMM.
        if rustls::crypto::CryptoProvider::get_default().is_none() {
            #[allow(deprecated)]
            // ring is the workspace provider and does not support post-quantum algorithms.
            let _ = rustls::crypto::ring::default_provider().install_default();
        }
        let platform_resolver: Option<Box<PlatformResolverFn>> =
            self.platform_resolver.as_ref().map(|r| {
                let resolver = Arc::clone(r);
                let boxed: Box<PlatformResolverFn> =
                    Box::new(move |entries: &[ImageIndexEntry]| {
                        resolver(entries)
                    });
                boxed
            });

        let config = ClientConfig {
            protocol: self.protocol.clone(),
            accept_invalid_certificates: self.accept_invalid_certificates,
            use_monolithic_push: self.use_monolithic_push,
            tls_certs_only: self.tls_certs_only.clone(),
            extra_root_certificates: self.extra_root_certificates.clone(),
            platform_resolver,
            max_concurrent_upload: self.max_concurrent_upload,
            max_concurrent_download: self.max_concurrent_download,
            default_token_expiration_secs: self.default_token_expiration_secs,
            read_timeout: self.read_timeout,
            connect_timeout: self.connect_timeout,
            user_agent: self.user_agent,
            https_proxy: self.https_proxy.clone(),
            http_proxy: self.http_proxy.clone(),
            no_proxy: self.no_proxy.clone(),
        };
        Client::new(config)
    }
}

/// Selects a `linux/<target_arch>` manifest entry from an OCI image index or Docker manifest list.
pub fn select_linux_manifest<'a>(
    index: &'a OciImageIndex,
    target_arch: &Arch,
) -> StoreResult<&'a ImageIndexEntry> {
    select_linux_manifest_from_entries(&index.manifests, target_arch)
        .ok_or_else(|| StoreError::UnsupportedPlatform {
            os: Os::Linux.to_string(),
            arch: target_arch.to_string(),
        })
}

fn select_linux_manifest_from_entries<'a>(
    entries: &'a [ImageIndexEntry],
    target_arch: &Arch,
) -> Option<&'a ImageIndexEntry> {
    let is_attestation = |entry: &ImageIndexEntry| {
        entry.annotations.as_ref().is_some_and(|ann| {
            ann.get(ATTESTATION_TYPE_ANNOTATION).map(String::as_str)
                == Some(ATTESTATION_TYPE_VALUE)
        })
    };

    let mut fallback: Option<&ImageIndexEntry> = None;
    for entry in entries {
        if is_attestation(entry) {
            continue;
        }
        let Some(platform) = entry.platform.as_ref() else {
            continue;
        };
        if platform.os != Os::Linux || platform.architecture != *target_arch {
            continue;
        }

        if *target_arch == Arch::ARM64 {
            match platform.variant.as_deref() {
                Some("v8") | None => return Some(entry),
                _ => {
                    if fallback.is_none() {
                        fallback = Some(entry);
                    }
                }
            }
        } else {
            return Some(entry);
        }
    }
    fallback
}

/// Parses an image reference string into an `oci_client::Reference`.
pub fn parse_image_reference(image_ref: &str) -> StoreResult<Reference> {
    image_ref.trim().parse::<Reference>().map_err(|err| {
        StoreError::InvalidReference {
            reference: image_ref.to_string(),
            reason: err.to_string(),
        }
    })
}

/// Pulls the manifest (resolving multi-arch indexes for Linux + current arch) and config blob.
pub async fn pull_manifest_and_config(
    client: &Client,
    reference: &Reference,
    auth: &RegistryAuth,
) -> StoreResult<PulledManifestAndConfig> {
    let (raw_bytes, reported_digest) = client
        .pull_manifest_raw(reference, auth, ACCEPTED_MANIFEST_MEDIA_TYPES)
        .await?;
    let computed_digest = sha256_digest(&raw_bytes);

    if let Some(expected_ref_digest) = reference.digest() {
        if computed_digest != expected_ref_digest {
            return Err(StoreError::DigestMismatch {
                kind: "manifest",
                expected: expected_ref_digest.to_string(),
                actual: computed_digest,
            });
        }
    } else if !reported_digest.is_empty() && reported_digest != computed_digest
    {
        return Err(StoreError::DigestMismatch {
            kind: "manifest",
            expected: reported_digest,
            actual: computed_digest,
        });
    }

    let parsed: OciManifest =
        serde_json::from_slice(&raw_bytes).map_err(|source| {
            StoreError::Serialization {
                context: format!("parsing manifest for {reference}"),
                source,
            }
        })?;

    let (manifest, manifest_bytes, manifest_digest, manifest_list) =
        match parsed {
            OciManifest::Image(manifest) => {
                (manifest, raw_bytes.to_vec(), computed_digest, None)
            }
            OciManifest::ImageIndex(index) => {
                let target_arch = current_linux_arch();
                let entry = select_linux_manifest(&index, &target_arch)?;
                let platform_ref =
                    reference.clone_with_digest(entry.digest.clone());
                let (platform_raw, _platform_reported) = client
                    .pull_manifest_raw(
                        &platform_ref,
                        auth,
                        ACCEPTED_IMAGE_MANIFEST_MEDIA_TYPES,
                    )
                    .await?;
                let platform_computed = sha256_digest(&platform_raw);
                if platform_computed != entry.digest {
                    return Err(StoreError::DigestMismatch {
                        kind: "platform manifest",
                        expected: entry.digest.clone(),
                        actual: platform_computed,
                    });
                }
                if entry.size != platform_raw.len() as i64 {
                    return Err(StoreError::InvalidImage(
                        "platform manifest size mismatch",
                    ));
                }
                let image_manifest: OciImageManifest = serde_json::from_slice(
                    &platform_raw,
                )
                .map_err(|source| StoreError::Serialization {
                    context: format!(
                        "parsing platform manifest {}",
                        entry.digest
                    ),
                    source,
                })?;
                (
                    image_manifest,
                    platform_raw.to_vec(),
                    platform_computed,
                    Some((raw_bytes.to_vec(), computed_digest)),
                )
            }
        };

    let mut config_bytes = Vec::new();
    client.pull_blob(reference, &manifest.config, &mut config_bytes).await?;
    if manifest.config.size != config_bytes.len() as i64 {
        return Err(StoreError::InvalidImage("config size mismatch"));
    }
    let computed_config_digest = sha256_digest(&config_bytes);
    if computed_config_digest != manifest.config.digest {
        return Err(StoreError::DigestMismatch {
            kind: "image config",
            expected: manifest.config.digest.clone(),
            actual: computed_config_digest,
        });
    }

    let config: ImageConfiguration = serde_json::from_slice(&config_bytes)
        .map_err(|source| StoreError::Serialization {
            context: format!("parsing image config {}", manifest.config.digest),
            source,
        })?;

    Ok(PulledManifestAndConfig {
        manifest,
        manifest_bytes,
        manifest_digest,
        manifest_list,
        config,
        config_bytes,
        config_digest: computed_config_digest,
    })
}

/// A DiffID can have many compressed representations. Retain the exact
/// registry object, publishing it only after checking both digests.
pub(super) async fn pull_layer(
    layout: &StoreLayout,
    client: &Client,
    reference: &Reference,
    descriptor: &OciDescriptor,
    diff_id: &str,
) -> StoreResult<LayerMeta> {
    let path = layout.blob_path(&descriptor.digest)?;
    if path.is_file() {
        let file =
            File::open(&path).await.map_err(|e| StoreError::io(&path, e))?;
        return ensure_layer_unpacked(
            layout,
            diff_id,
            descriptor,
            BufReader::new(file),
        )
        .await;
    }

    // A cancelled pull must not leave a partial blob behind.
    struct PendingBlob(std::path::PathBuf);
    impl Drop for PendingBlob {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    let size = u64::try_from(descriptor.size)
        .map_err(|_| StoreError::InvalidImage("negative layer size"))?;
    let stream =
        open_registry_layer_stream(client, reference, descriptor).await?;
    let pending = PendingBlob(path.with_extension(Uuid::new_v4().to_string()));
    let mut file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&pending.0)
        .await
        .map_err(|e| StoreError::io(&pending.0, e))?;
    let actual = tokio::io::copy(&mut stream.take(size + 1), &mut file)
        .await
        .map_err(|e| StoreError::io(&pending.0, e))?;
    if actual != size {
        return Err(StoreError::InvalidImage("layer size mismatch"));
    }
    file.sync_all().await.map_err(|e| StoreError::io(&pending.0, e))?;
    let _ = file.rewind().await.map_err(|e| StoreError::io(&pending.0, e))?;
    let meta = ensure_layer_unpacked(
        layout,
        diff_id,
        descriptor,
        BufReader::new(file),
    )
    .await?;
    tokio::fs::rename(&pending.0, &path)
        .await
        .map_err(|e| StoreError::io(&path, e))?;
    Ok(meta)
}

/// Always consume and verify the entire supplied stream, even on a DiffID hit.
pub(super) async fn ensure_layer_unpacked<R: AsyncRead + Unpin>(
    layout: &StoreLayout,
    diff_id: &str,
    descriptor: &OciDescriptor,
    stream: R,
) -> StoreResult<LayerMeta> {
    let compressed_digest = &descriptor.digest;
    let media_type = &descriptor.media_type;
    let diff_hex = parse_sha256_hex(diff_id)?;
    let _ = parse_sha256_hex(compressed_digest)?;
    let compression = LayerCompression::from_media_type(media_type)?;

    let final_dir = layout.layer_dir(diff_id)?;
    let final_fs = layout.layer_fs_dir(diff_id)?;
    let final_meta = layout.layer_meta_path(diff_id)?;

    if final_fs.is_dir() && final_meta.is_file() {
        let meta = read_layer_meta(&final_meta).await?;
        // Only reuse a previously verified compressed digest -> DiffID pair.
        if meta.diff_id == diff_id
            && meta.compressed_digest == *compressed_digest
            && meta.media_type == *media_type
        {
            let mut reader = Sha256Reader::new(stream);
            let _ = tokio::io::copy(&mut reader, &mut tokio::io::sink())
                .await
                .map_err(|e| StoreError::io(&final_meta, e))?;
            let (actual, size) = reader.finalize();
            if actual != *compressed_digest {
                return Err(StoreError::DigestMismatch {
                    kind: "compressed layer",
                    expected: compressed_digest.clone(),
                    actual,
                });
            }
            if size != descriptor.size as u64 {
                return Err(StoreError::InvalidImage("layer size mismatch"));
            }
            debug!(diff_id = %diff_id, "reusing deduplicated unpacked layer");
            return Ok(meta);
        }
    }

    let staging_root = layout.layers_staging_dir();
    tokio::fs::create_dir_all(&staging_root)
        .await
        .map_err(|e| StoreError::io(&staging_root, e))?;

    let staging_dir =
        staging_root.join(format!("{diff_hex}-{}", Uuid::new_v4()));
    let staging_fs = staging_dir.join("fs");
    let staging_meta = staging_dir.join("meta.json");

    let extract_result: StoreResult<LayerMeta> = async {
        tokio::fs::create_dir_all(&staging_fs)
            .await
            .map_err(|e| StoreError::io(&staging_fs, e))?;

        let stats = extract_layer_stream(
            stream,
            compression,
            Some(compressed_digest),
            Some(diff_id),
            &staging_fs,
        )
        .await?;
        if stats.compressed_size != descriptor.size as u64 {
            return Err(StoreError::InvalidImage("layer size mismatch"));
        }

        let meta = LayerMeta {
            diff_id: stats.diff_id,
            compressed_digest: stats.compressed_digest,
            media_type: media_type.to_string(),
            compressed_size: stats.compressed_size,
            uncompressed_size: stats.uncompressed_size,
            unpacked_bytes: stats.unpacked_bytes,
        };
        let meta_bytes =
            serde_json::to_vec_pretty(&meta).map_err(|source| {
                StoreError::Serialization {
                    context: format!("encoding layer metadata for {diff_id}"),
                    source,
                }
            })?;
        atomic_write_bytes(&staging_meta, &meta_bytes).await?;

        match tokio::fs::rename(&staging_dir, &final_dir).await {
            Ok(()) => Ok(meta),
            Err(err) => {
                // Another pull or another encoding already supplied these files.
                if final_fs.is_dir() && final_meta.is_file() {
                    let _ = remove_tree_if_exists(&staging_dir).await;
                    Ok(meta)
                } else {
                    Err(StoreError::io(&final_dir, err))
                }
            }
        }
    }
    .await;

    if extract_result.is_err() {
        let _ = remove_tree_if_exists(&staging_dir).await;
    }

    extract_result
}

/// Opens a streaming reader for a remote OCI layer blob via `oci-client`.
pub async fn open_registry_layer_stream(
    client: &Client,
    reference: &Reference,
    descriptor: &oci_client::manifest::OciDescriptor,
) -> StoreResult<impl AsyncRead + Unpin> {
    let sized_stream = client.pull_blob_stream(reference, descriptor).await?;
    Ok(StreamReader::new(sized_stream))
}

async fn read_layer_meta(path: &Path) -> StoreResult<LayerMeta> {
    let bytes =
        tokio::fs::read(path).await.map_err(|e| StoreError::io(path, e))?;
    serde_json::from_slice(&bytes).map_err(|source| StoreError::Serialization {
        context: format!("reading layer metadata {}", path.display()),
        source,
    })
}
