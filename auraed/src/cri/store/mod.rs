/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

//! Persistent OCI image store, async layer extraction, and OverlayFS snapshotter for CRI.

pub mod error;
pub mod layer;
pub mod metadata;
pub mod overlay;
pub mod pull;

use crate::cri::store::error::{StoreError, StoreResult};
#[cfg(test)]
use crate::cri::store::metadata::sha256_digest;
use crate::cri::store::metadata::{
    FsUsage, ImageIndex, ImageRecord, LayerMeta, StoreLayout,
    atomic_write_bytes, remove_tree_if_exists,
};
use crate::cri::store::overlay::OverlaySnapshotter;
use crate::cri::store::pull::{
    OciClientFactory, auth_from_proto, default_oci_client_config,
    ensure_layer_unpacked, open_registry_layer_stream, parse_image_reference,
    pull_manifest_and_config,
};
use nix::sys::statvfs::statvfs;
use oci_client::Reference;
use oci_client::client::ClientConfig;
#[cfg(test)]
use oci_client::manifest::OciImageManifest;
use oci_spec::image::ImageConfiguration;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(test)]
use tokio::io::AsyncRead;
use tokio::sync::RwLock;

/// Descriptor and async payload source for importing a local layer into `ImageStore`.
#[cfg(test)]
pub struct LocalLayerSource<R> {
    /// Compressed layer SHA-256 digest (`sha256:<hex>`).
    pub compressed_digest: String,
    /// Layer OCI or Docker media type.
    pub media_type: String,
    /// Async stream yielding the compressed or uncompressed layer bytes.
    pub reader: R,
}

#[cfg(test)]
impl<R> std::fmt::Debug for LocalLayerSource<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalLayerSource")
            .field("compressed_digest", &self.compressed_digest)
            .field("media_type", &self.media_type)
            .finish_non_exhaustive()
    }
}

struct CommitImageInput<'a> {
    reference: &'a Reference,
    manifest_digest: &'a str,
    manifest_list_digest: Option<String>,
    config_digest: &'a str,
    config: &'a ImageConfiguration,
    layer_metas: &'a [LayerMeta],
    metadata_blob_bytes: u64,
}

/// Persistent OCI image store and OverlayFS rootfs manager.
#[derive(Clone)]
pub struct ImageStore {
    layout: StoreLayout,
    index: Arc<RwLock<ImageIndex>>,
    gc_lock: Arc<RwLock<()>>,
    client_factory: OciClientFactory,
    snapshotter: OverlaySnapshotter,
}

impl std::fmt::Debug for ImageStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageStore")
            .field("layout", &self.layout)
            .finish_non_exhaustive()
    }
}

impl ImageStore {
    /// Opens or initializes an `ImageStore` rooted at `library_dir` and `runtime_dir`.
    pub fn open(
        library_dir: PathBuf,
        runtime_dir: PathBuf,
    ) -> StoreResult<Self> {
        Self::open_with_client_config(
            library_dir,
            runtime_dir,
            default_oci_client_config(),
        )
    }

    /// Opens or initializes an `ImageStore` with a custom `oci-client` configuration.
    pub fn open_with_client_config(
        library_dir: PathBuf,
        runtime_dir: PathBuf,
        client_config: ClientConfig,
    ) -> StoreResult<Self> {
        let layout = StoreLayout::new(library_dir, runtime_dir);
        layout.ensure_base_dirs_sync()?;
        let index = ImageIndex::load_sync(&layout.index_path())?;
        let snapshotter = OverlaySnapshotter::new(layout.clone());
        let client_factory = OciClientFactory::from(client_config);

        Ok(Self {
            layout,
            index: Arc::new(RwLock::new(index)),
            gc_lock: Arc::new(RwLock::new(())),
            client_factory,
            snapshotter,
        })
    }

    /// Returns the store directory layout.
    pub fn layout(&self) -> &StoreLayout {
        &self.layout
    }

    /// Returns the OverlayFS snapshotter for preparing and cleaning up container rootfs mounts.
    pub fn snapshotter(&self) -> &OverlaySnapshotter {
        &self.snapshotter
    }

    /// Pulls an OCI image from a registry, unpacks missing layers, and persists index metadata.
    pub async fn pull_image(
        &self,
        image_ref: &str,
        auth: Option<&proto::cri::AuthConfig>,
    ) -> StoreResult<ImageRecord> {
        let _gc_guard = self.gc_lock.read().await;
        let reference = parse_image_reference(image_ref)?;
        let registry_auth = auth_from_proto(auth);
        let client = self.client_factory.build_client();

        let pulled =
            pull_manifest_and_config(&client, &reference, &registry_auth)
                .await?;

        let diff_ids = pulled.config.rootfs().diff_ids();
        if pulled.manifest.layers.len() != diff_ids.len() {
            return Err(StoreError::ManifestLayerCountMismatch {
                manifest_layers: pulled.manifest.layers.len(),
                diff_ids: diff_ids.len(),
            });
        }

        self.persist_blob(&pulled.manifest_digest, &pulled.manifest_bytes)
            .await?;
        if let Some((ref list_bytes, ref list_digest)) = pulled.manifest_list {
            self.persist_blob(list_digest, list_bytes).await?;
        }
        self.persist_blob(&pulled.config_digest, &pulled.config_bytes).await?;

        let mut layer_metas = Vec::with_capacity(pulled.manifest.layers.len());
        for (descriptor, diff_id) in
            pulled.manifest.layers.iter().zip(diff_ids.iter())
        {
            let meta = ensure_layer_unpacked(
                &self.layout,
                diff_id,
                &descriptor.digest,
                &descriptor.media_type,
                || open_registry_layer_stream(&client, &reference, descriptor),
            )
            .await?;
            layer_metas.push(meta);
        }

        let manifest_list_digest =
            pulled.manifest_list.map(|(_, digest)| digest);
        self.commit_image_record(CommitImageInput {
            reference: &reference,
            manifest_digest: &pulled.manifest_digest,
            manifest_list_digest,
            config_digest: &pulled.config_digest,
            config: &pulled.config,
            layer_metas: &layer_metas,
            metadata_blob_bytes: pulled.manifest_bytes.len() as u64
                + pulled.config_bytes.len() as u64,
        })
        .await
    }

    /// Imports a local manifest, image config, and layer streams through the full verification
    /// and deduplication pipeline without contacting a remote registry.
    #[cfg(test)]
    pub async fn import_local_image<R: AsyncRead + Unpin>(
        &self,
        image_ref: &str,
        manifest_bytes: &[u8],
        config_bytes: &[u8],
        layers: Vec<LocalLayerSource<R>>,
    ) -> StoreResult<ImageRecord> {
        let _gc_guard = self.gc_lock.read().await;
        let reference = parse_image_reference(image_ref)?;
        let manifest: OciImageManifest = serde_json::from_slice(manifest_bytes)
            .map_err(|source| StoreError::Serialization {
                context: format!("parsing local manifest for {image_ref}"),
                source,
            })?;
        let config: ImageConfiguration = serde_json::from_slice(config_bytes)
            .map_err(|source| {
            StoreError::Serialization {
                context: format!("parsing local config for {image_ref}"),
                source,
            }
        })?;

        let manifest_digest = sha256_digest(manifest_bytes);
        let config_digest = sha256_digest(config_bytes);
        if config_digest != manifest.config.digest {
            return Err(StoreError::DigestMismatch {
                kind: "image config",
                expected: manifest.config.digest.clone(),
                actual: config_digest,
            });
        }

        let diff_ids = config.rootfs().diff_ids();
        if manifest.layers.len() != diff_ids.len()
            || layers.len() != diff_ids.len()
        {
            return Err(StoreError::ManifestLayerCountMismatch {
                manifest_layers: manifest.layers.len().min(layers.len()),
                diff_ids: diff_ids.len(),
            });
        }

        self.persist_blob(&manifest_digest, manifest_bytes).await?;
        self.persist_blob(&config_digest, config_bytes).await?;

        let mut layer_metas = Vec::with_capacity(layers.len());
        for ((descriptor, diff_id), source) in
            manifest.layers.iter().zip(diff_ids.iter()).zip(layers.into_iter())
        {
            if source.compressed_digest != descriptor.digest {
                return Err(StoreError::DigestMismatch {
                    kind: "compressed layer",
                    expected: descriptor.digest.clone(),
                    actual: source.compressed_digest,
                });
            }
            let reader = source.reader;
            let meta = ensure_layer_unpacked(
                &self.layout,
                diff_id,
                &descriptor.digest,
                &source.media_type,
                || async move { Ok(reader) },
            )
            .await?;
            layer_metas.push(meta);
        }

        self.commit_image_record(CommitImageInput {
            reference: &reference,
            manifest_digest: &manifest_digest,
            manifest_list_digest: None,
            config_digest: &config_digest,
            config: &config,
            layer_metas: &layer_metas,
            metadata_blob_bytes: manifest_bytes.len() as u64
                + config_bytes.len() as u64,
        })
        .await
    }

    /// Lists stored images, optionally filtered by a CRI image reference.
    pub async fn list_images(
        &self,
        filter_ref: Option<&str>,
    ) -> StoreResult<Vec<ImageRecord>> {
        let index = self.index.read().await;
        Ok(index.list(filter_ref))
    }

    /// Returns stored image metadata and parsed `ImageConfiguration` for `image_ref`, if present.
    pub async fn image_status(
        &self,
        image_ref: &str,
    ) -> StoreResult<Option<(ImageRecord, ImageConfiguration)>> {
        let record = {
            let index = self.index.read().await;
            index.find_by_ref(image_ref).cloned()
        };
        let Some(record) = record else {
            return Ok(None);
        };
        let config = self.load_image_config(&record.config_digest).await?;
        Ok(Some((record, config)))
    }

    /// Removes an image or tag from the index and garbage-collects unreferenced layers and blobs.
    ///
    /// Returns `Ok(true)` if an entry matched and was removed, or `Ok(false)` if not found.
    pub async fn remove_image(&self, image_ref: &str) -> StoreResult<bool> {
        let _gc_guard = self.gc_lock.write().await;
        let outcome = {
            let mut index = self.index.write().await;
            let outcome = index.remove_by_ref(image_ref);
            if !outcome.removed {
                return Ok(false);
            }
            index.save(&self.layout.index_path()).await?;
            outcome
        };

        for diff_id in &outcome.unreferenced_diff_ids {
            let layer_dir = self.layout.layer_dir(diff_id)?;
            remove_tree_if_exists(&layer_dir).await?;
        }

        for digest in &outcome.unreferenced_blobs {
            let blob_path = self.layout.blob_path(digest)?;
            remove_file_if_exists(&blob_path).await?;
        }

        Ok(true)
    }

    /// Queries backing filesystem usage for `library_dir` using `statvfs(2)`.
    pub async fn image_fs_info(&self) -> StoreResult<FsUsage> {
        let path = self.layout.library_dir().to_path_buf();
        let stat = tokio::task::spawn_blocking({
            let path = path.clone();
            move || {
                statvfs(&path)
                    .map_err(|source| StoreError::Statvfs { path, source })
            }
        })
        .await??;

        let block_size = stat.fragment_size();
        let total_blocks = stat.blocks();
        let free_blocks = stat.blocks_free();
        let used_blocks = total_blocks.saturating_sub(free_blocks);
        let used_bytes = used_blocks.saturating_mul(block_size);

        let total_inodes = stat.files();
        let free_inodes = stat.files_free();
        let inodes_used = total_inodes.saturating_sub(free_inodes);

        let timestamp_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(1)
            .max(1);

        Ok(FsUsage {
            timestamp_nanos,
            mountpoint: path,
            used_bytes,
            inodes_used,
        })
    }

    /// Resolves a stored image into its `ImageConfiguration` and ordered layer `fs/` directories.
    ///
    /// Returned layer paths are ordered in OCI manifest order (`[base_layer, ..., top_layer]`),
    /// ready to pass directly to `OverlaySnapshotter::prepare_container_rootfs`.
    pub async fn resolve_image_layers(
        &self,
        image_ref: &str,
    ) -> StoreResult<(ImageConfiguration, Vec<PathBuf>)> {
        let record = {
            let index = self.index.read().await;
            index.find_by_ref(image_ref).cloned().ok_or_else(|| {
                StoreError::ImageNotFound(image_ref.to_string())
            })?
        };

        let config = self.load_image_config(&record.config_digest).await?;
        let mut layer_dirs = Vec::with_capacity(record.diff_ids.len());
        for diff_id in &record.diff_ids {
            let fs_dir = self.layout.layer_fs_dir(diff_id)?;
            if !fs_dir.is_dir() {
                return Err(StoreError::io(
                    &fs_dir,
                    std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("unpacked layer missing for diff_id {diff_id}"),
                    ),
                ));
            }
            layer_dirs.push(fs_dir);
        }

        Ok((config, layer_dirs))
    }

    async fn persist_blob(
        &self,
        digest: &str,
        bytes: &[u8],
    ) -> StoreResult<()> {
        let path = self.layout.blob_path(digest)?;
        if tokio::fs::try_exists(&path).await.unwrap_or(false) {
            return Ok(());
        }
        atomic_write_bytes(&path, bytes).await
    }

    async fn load_image_config(
        &self,
        config_digest: &str,
    ) -> StoreResult<ImageConfiguration> {
        let path = self.layout.blob_path(config_digest)?;
        let bytes = tokio::fs::read(&path)
            .await
            .map_err(|e| StoreError::io(&path, e))?;
        serde_json::from_slice(&bytes).map_err(|source| {
            StoreError::Serialization {
                context: format!("parsing stored image config {config_digest}"),
                source,
            }
        })
    }

    async fn commit_image_record(
        &self,
        input: CommitImageInput<'_>,
    ) -> StoreResult<ImageRecord> {
        let registry = input.reference.resolve_registry();
        let repository = input.reference.repository();

        let mut repo_tags = Vec::new();
        if input.reference.digest().is_none() || input.reference.tag().is_some()
        {
            let tag = input.reference.tag().unwrap_or("latest");
            repo_tags.push(format!("{registry}/{repository}:{tag}"));
        }

        let top_digest = input
            .manifest_list_digest
            .as_deref()
            .unwrap_or(input.manifest_digest);
        let repo_digests =
            vec![format!("{registry}/{repository}@{top_digest}")];

        let layer_bytes: u64 = input
            .layer_metas
            .iter()
            .map(|m| m.unpacked_bytes.max(m.uncompressed_size))
            .fold(0u64, u64::saturating_add);
        let size = layer_bytes.saturating_add(input.metadata_blob_bytes).max(1);

        let (uid, username) = metadata::parse_oci_user(
            input.config.config().as_ref().and_then(|c| c.user().as_deref()),
        );

        let created_at_unix_nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
            .unwrap_or(1);

        let record = ImageRecord {
            id: input.config_digest.to_string(),
            manifest_digest: input.manifest_digest.to_string(),
            manifest_list_digest: input.manifest_list_digest,
            config_digest: input.config_digest.to_string(),
            repo_tags,
            repo_digests,
            diff_ids: input.config.rootfs().diff_ids().clone(),
            size,
            uid,
            username,
            pinned: false,
            created_at_unix_nanos,
        };

        let mut index = self.index.write().await;
        let saved = index.upsert(record);
        index.save(&self.layout.index_path()).await?;
        Ok(saved)
    }
}

async fn remove_file_if_exists(path: &PathBuf) -> StoreResult<()> {
    match tokio::fs::remove_file(path).await {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io(path, err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::store::layer::{
        KernelOverlayWhiteoutHandler, LayerCompression, WhiteoutHandler,
        extract_layer_stream, extract_layer_stream_with_whiteout_handler,
    };
    use crate::cri::store::metadata::{
        IMAGE_INDEX_SCHEMA_VERSION, parse_oci_user, parse_sha256_hex,
    };
    use crate::cri::store::overlay::OverlayMountPlan;
    use crate::cri::store::pull::{
        auth_from_proto, current_linux_arch, select_linux_manifest,
    };
    use async_compression::tokio::write::{GzipEncoder, ZstdEncoder};
    use oci_client::manifest::{
        IMAGE_CONFIG_MEDIA_TYPE, IMAGE_LAYER_GZIP_MEDIA_TYPE,
        IMAGE_LAYER_MEDIA_TYPE, ImageIndexEntry, OCI_IMAGE_MEDIA_TYPE,
        OciDescriptor, OciImageIndex, OciImageManifest, Platform,
    };
    use oci_client::secrets::RegistryAuth;
    use oci_spec::image::{
        Arch, ConfigBuilder, ImageConfigurationBuilder, Os, RootFsBuilder,
    };
    use pathrs::Root;
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::Path;
    use std::sync::Mutex;
    use tar_framing::header::{
        CHECKSUM_RANGE, GID_RANGE, IDENTITY_RANGE, LINK_NAME_RANGE, MODE_RANGE,
        MTIME_RANGE, NAME_RANGE, SIZE_RANGE, TYPEFLAG_OFFSET, UID_RANGE,
        USTAR_IDENTITY,
    };
    use tar_framing::{BLOCK_SIZE, Block, PaxKeyword};
    use tempfile::TempDir;
    use tokio::io::AsyncWriteExt;

    const OCI_ZSTD_LAYER_MEDIA_TYPE: &str =
        "application/vnd.oci.image.layer.v1.tar+zstd";

    struct TarEntrySpec<'a> {
        path: &'a str,
        typeflag: u8,
        mode: u32,
        uid: u32,
        gid: u32,
        mtime: u64,
        linkname: &'a str,
        payload: &'a [u8],
        pax_records: Vec<(PaxKeyword, Vec<u8>)>,
    }

    impl<'a> TarEntrySpec<'a> {
        fn file(path: &'a str, payload: &'a [u8]) -> Self {
            Self {
                path,
                typeflag: b'0',
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                linkname: "",
                payload,
                pax_records: Vec::new(),
            }
        }

        fn dir(path: &'a str, mode: u32) -> Self {
            Self {
                path,
                typeflag: b'5',
                mode,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                linkname: "",
                payload: &[],
                pax_records: Vec::new(),
            }
        }

        fn symlink(path: &'a str, target: &'a str) -> Self {
            Self {
                path,
                typeflag: b'2',
                mode: 0o777,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                linkname: target,
                payload: &[],
                pax_records: Vec::new(),
            }
        }

        fn hardlink(path: &'a str, target: &'a str) -> Self {
            Self {
                path,
                typeflag: b'1',
                mode: 0o644,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                linkname: target,
                payload: &[],
                pax_records: Vec::new(),
            }
        }

        fn fifo(path: &'a str, mode: u32) -> Self {
            Self {
                path,
                typeflag: b'6',
                mode,
                uid: 0,
                gid: 0,
                mtime: 1_700_000_000,
                linkname: "",
                payload: &[],
                pax_records: Vec::new(),
            }
        }
    }

    fn write_octal(field: &mut [u8], value: u64) {
        let width = field.len() - 1;
        let encoded = format!("{value:0width$o}\0");
        assert_eq!(encoded.len(), field.len());
        field.copy_from_slice(encoded.as_bytes());
    }

    fn build_ustar_block_from_spec(
        entry: &TarEntrySpec<'_>,
        name_override: Option<&str>,
        typeflag_override: Option<u8>,
        size_override: Option<u64>,
        linkname_override: Option<&str>,
    ) -> Block {
        let name = name_override.unwrap_or(entry.path);
        let typeflag = typeflag_override.unwrap_or(entry.typeflag);
        let size = size_override.unwrap_or(entry.payload.len() as u64);
        let linkname = linkname_override.unwrap_or(entry.linkname);

        let mut block: Block = [0u8; BLOCK_SIZE];
        let name_bytes = name.as_bytes();
        let copy_name = name_bytes.len().min(NAME_RANGE.len());
        block[NAME_RANGE.start..NAME_RANGE.start + copy_name]
            .copy_from_slice(&name_bytes[..copy_name]);

        write_octal(&mut block[MODE_RANGE], u64::from(entry.mode));
        write_octal(&mut block[UID_RANGE], u64::from(entry.uid));
        write_octal(&mut block[GID_RANGE], u64::from(entry.gid));
        write_octal(&mut block[SIZE_RANGE], size);
        write_octal(&mut block[MTIME_RANGE], entry.mtime);
        block[TYPEFLAG_OFFSET] = typeflag;

        let link_bytes = linkname.as_bytes();
        let copy_link = link_bytes.len().min(LINK_NAME_RANGE.len());
        block[LINK_NAME_RANGE.start..LINK_NAME_RANGE.start + copy_link]
            .copy_from_slice(&link_bytes[..copy_link]);

        block[IDENTITY_RANGE].copy_from_slice(USTAR_IDENTITY);
        block[CHECKSUM_RANGE].fill(b' ');
        let sum: u64 = block.iter().map(|b| u64::from(*b)).sum();
        let checksum_str = format!("{sum:06o}\0 ");
        block[CHECKSUM_RANGE].copy_from_slice(checksum_str.as_bytes());
        block
    }

    fn append_padded(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(data);
        let rem = data.len() % BLOCK_SIZE;
        if rem != 0 {
            out.resize(out.len() + (BLOCK_SIZE - rem), 0);
        }
    }

    fn build_tar_archive(entries: &[TarEntrySpec<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if !entry.pax_records.is_empty() {
                let mut pax_payload = Vec::new();
                for (keyword, value) in &entry.pax_records {
                    tar_framing::write::append_pax_record(
                        &mut pax_payload,
                        keyword,
                        value,
                    )
                    .expect("valid pax record");
                }
                let pax_name = format!("PaxHeaders/{idx}");
                let pax_header = build_ustar_block_from_spec(
                    entry,
                    Some(&pax_name),
                    Some(b'x'),
                    Some(pax_payload.len() as u64),
                    Some(""),
                );
                out.extend_from_slice(&pax_header);
                append_padded(&mut out, &pax_payload);
            }

            let header =
                build_ustar_block_from_spec(entry, None, None, None, None);
            out.extend_from_slice(&header);
            append_padded(&mut out, entry.payload);
        }
        // Standard two-block EOF marker plus trailing zero block.
        out.resize(out.len() + BLOCK_SIZE * 3, 0);
        out
    }

    async fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut encoder = GzipEncoder::new(Vec::new());
        encoder.write_all(raw).await.expect("gzip write");
        encoder.shutdown().await.expect("gzip shutdown");
        encoder.into_inner()
    }

    async fn zstd_bytes(raw: &[u8]) -> Vec<u8> {
        let mut encoder = ZstdEncoder::new(Vec::new());
        encoder.write_all(raw).await.expect("zstd write");
        encoder.shutdown().await.expect("zstd shutdown");
        encoder.into_inner()
    }

    struct RecordingWhiteoutHandler {
        whiteouts: Mutex<Vec<PathBuf>>,
        opaque_dirs: Mutex<Vec<PathBuf>>,
    }

    impl RecordingWhiteoutHandler {
        fn new() -> Self {
            Self {
                whiteouts: Mutex::new(Vec::new()),
                opaque_dirs: Mutex::new(Vec::new()),
            }
        }
    }

    impl WhiteoutHandler for RecordingWhiteoutHandler {
        fn create_whiteout(
            &self,
            _root: &Root,
            target_rel: &Path,
        ) -> StoreResult<()> {
            self.whiteouts.lock().expect("lock").push(target_rel.to_path_buf());
            Ok(())
        }

        fn mark_opaque_dir(
            &self,
            root: &Root,
            dir_rel: &Path,
        ) -> StoreResult<()> {
            self.opaque_dirs.lock().expect("lock").push(dir_rel.to_path_buf());
            KernelOverlayWhiteoutHandler.mark_opaque_dir(root, dir_rel)
        }
    }

    fn build_manifest_and_config(
        user: Option<&str>,
        layers: &[(String, String, usize, String)],
    ) -> (Vec<u8>, Vec<u8>) {
        let diff_ids: Vec<String> =
            layers.iter().map(|(_, _, _, diff_id)| diff_id.clone()).collect();
        let rootfs = RootFsBuilder::default()
            .typ("layers")
            .diff_ids(diff_ids)
            .build()
            .expect("rootfs");
        let mut cfg_builder = ConfigBuilder::default();
        if let Some(u) = user {
            cfg_builder = cfg_builder.user(u);
        }
        let img_cfg = ImageConfigurationBuilder::default()
            .architecture(Arch::Amd64)
            .os(Os::Linux)
            .rootfs(rootfs)
            .config(cfg_builder.build().expect("config"))
            .build()
            .expect("image config");
        let config_bytes = serde_json::to_vec(&img_cfg).expect("config json");
        let config_digest = sha256_digest(&config_bytes);

        let manifest = OciImageManifest {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_MEDIA_TYPE.to_string()),
            config: OciDescriptor {
                media_type: IMAGE_CONFIG_MEDIA_TYPE.to_string(),
                digest: config_digest,
                size: config_bytes.len() as i64,
                urls: None,
                annotations: None,
                artifact_type: None,
            },
            layers: layers
                .iter()
                .map(|(media_type, compressed_digest, size, _)| OciDescriptor {
                    media_type: media_type.clone(),
                    digest: compressed_digest.clone(),
                    size: *size as i64,
                    urls: None,
                    annotations: None,
                    artifact_type: None,
                })
                .collect(),
            subject: None,
            artifact_type: None,
            annotations: None,
        };
        let manifest_bytes =
            serde_json::to_vec(&manifest).expect("manifest json");
        (manifest_bytes, config_bytes)
    }

    #[tokio::test]
    async fn extract_layer_preserves_files_modes_symlinks_hardlinks_mtime_and_xattrs()
     {
        let temp = TempDir::new().expect("tempdir");
        let dest_fs = temp.path().join("fs");

        let mut xattr_file = TarEntrySpec::file("bin/app", b"hello-aurae");
        xattr_file.mode = 0o755;
        xattr_file.mtime = 1_700_000_123;
        xattr_file.pax_records.push((
            PaxKeyword::Vendor {
                vendor: "SCHILY".into(),
                name: "xattr.user.aurae_test".into(),
            },
            b"verified-xattr".to_vec(),
        ));

        let mut readonly_dir = TarEntrySpec::dir("readonly/", 0o555);
        readonly_dir.mtime = 1_700_000_456;
        let inner_file = TarEntrySpec::file("readonly/inside.txt", b"ok");
        let abs_symlink = TarEntrySpec::symlink("bin/sh", "/bin/busybox");
        let rel_symlink = TarEntrySpec::symlink("lib/current", "../bin/app");
        let hardlink = TarEntrySpec::hardlink("bin/app-link", "./bin/app");
        let fifo = TarEntrySpec::fifo("run/pipe", 0o640);

        let tar_bytes = build_tar_archive(&[
            TarEntrySpec::dir(".", 0o755),
            TarEntrySpec::dir("bin/", 0o755),
            xattr_file,
            abs_symlink,
            rel_symlink,
            hardlink,
            readonly_dir,
            inner_file,
            fifo,
        ]);

        let expected_diff_id = sha256_digest(&tar_bytes);
        let gz_bytes = gzip_bytes(&tar_bytes).await;
        let expected_compressed = sha256_digest(&gz_bytes);

        let stats = extract_layer_stream(
            Cursor::new(gz_bytes.clone()),
            LayerCompression::Gzip,
            Some(&expected_compressed),
            Some(&expected_diff_id),
            &dest_fs,
        )
        .await
        .expect("gzip layer extraction succeeds");

        assert_eq!(stats.compressed_digest, expected_compressed);
        assert_eq!(stats.diff_id, expected_diff_id);
        assert_eq!(stats.compressed_size, gz_bytes.len() as u64);
        assert_eq!(stats.uncompressed_size, tar_bytes.len() as u64);
        assert_eq!(stats.unpacked_bytes, 13);

        let app_path = dest_fs.join("bin/app");
        let app_link_path = dest_fs.join("bin/app-link");
        assert_eq!(std::fs::read(&app_path).expect("read app"), b"hello-aurae");
        let app_meta = std::fs::symlink_metadata(&app_path).expect("stat app");
        let link_meta =
            std::fs::symlink_metadata(&app_link_path).expect("stat hardlink");
        assert_eq!(app_meta.permissions().mode() & 0o7777, 0o755);
        assert_eq!(app_meta.mtime(), 1_700_000_123);
        assert_eq!(app_meta.ino(), link_meta.ino());

        // Absolute and relative symlinks must be preserved verbatim.
        assert_eq!(
            std::fs::read_link(dest_fs.join("bin/sh")).expect("readlink abs"),
            PathBuf::from("/bin/busybox")
        );
        assert_eq!(
            std::fs::read_link(dest_fs.join("lib/current"))
                .expect("readlink rel"),
            PathBuf::from("../bin/app")
        );

        // Read-only directory must have accepted its child and restored mode 0o555 + mtime.
        let ro_dir = dest_fs.join("readonly");
        assert_eq!(
            std::fs::read(ro_dir.join("inside.txt")).expect("read inside"),
            b"ok"
        );
        let ro_meta = std::fs::symlink_metadata(&ro_dir).expect("stat ro");
        assert_eq!(ro_meta.permissions().mode() & 0o7777, 0o555);
        assert_eq!(ro_meta.mtime(), 1_700_000_456);
        // Restore owner write bit so TempDir cleanup succeeds when unprivileged.
        std::fs::set_permissions(
            &ro_dir,
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("restore perms for cleanup");

        // FIFO preserved.
        let fifo_meta =
            std::fs::symlink_metadata(dest_fs.join("run/pipe")).expect("fifo");
        assert!(fifo_meta.file_type().is_fifo());

        // PAX SCHILY.xattr.user.* preserved when backing filesystem supports user xattrs.
        if let Ok(Some(val)) = xattr::get(&app_path, "user.aurae_test") {
            assert_eq!(val, b"verified-xattr");
        }
    }

    #[tokio::test]
    async fn extract_layer_supports_zstd_and_uncompressed_and_rejects_digest_mismatch()
     {
        let tar_bytes = build_tar_archive(&[TarEntrySpec::file(
            "etc/greeting",
            b"zstd-payload",
        )]);
        let diff_id = sha256_digest(&tar_bytes);
        let zst_bytes = zstd_bytes(&tar_bytes).await;
        let zst_digest = sha256_digest(&zst_bytes);

        let temp = TempDir::new().expect("tempdir");
        let zst_fs = temp.path().join("zst");
        let stats = extract_layer_stream(
            Cursor::new(zst_bytes.clone()),
            LayerCompression::Zstd,
            Some(&zst_digest),
            Some(&diff_id),
            &zst_fs,
        )
        .await
        .expect("zstd extraction succeeds");
        assert_eq!(stats.diff_id, diff_id);
        assert_eq!(
            std::fs::read(zst_fs.join("etc/greeting")).expect("read"),
            b"zstd-payload"
        );

        let raw_fs = temp.path().join("raw");
        let raw_stats = extract_layer_stream(
            Cursor::new(tar_bytes.clone()),
            LayerCompression::Uncompressed,
            Some(&diff_id),
            Some(&diff_id),
            &raw_fs,
        )
        .await
        .expect("uncompressed extraction succeeds");
        assert_eq!(raw_stats.compressed_digest, diff_id);

        // Wrong compressed digest must fail.
        let bad_digest = format!("sha256:{}", "0".repeat(64));
        let err = extract_layer_stream(
            Cursor::new(zst_bytes),
            LayerCompression::Zstd,
            Some(&bad_digest),
            Some(&diff_id),
            &temp.path().join("bad_comp"),
        )
        .await
        .expect_err("compressed mismatch must error");
        assert!(matches!(
            err,
            StoreError::DigestMismatch { kind: "compressed layer", .. }
        ));

        // Wrong uncompressed diff_id must fail.
        let err = extract_layer_stream(
            Cursor::new(tar_bytes),
            LayerCompression::Uncompressed,
            None,
            Some(&bad_digest),
            &temp.path().join("bad_diff"),
        )
        .await
        .expect_err("diff_id mismatch must error");
        assert!(matches!(
            err,
            StoreError::DigestMismatch { kind: "uncompressed diff_id", .. }
        ));
    }

    #[tokio::test]
    async fn extract_layer_rejects_traversal_and_confines_symlinks() {
        let temp = TempDir::new().expect("tempdir");

        // Direct `../` member path traversal.
        let traversal_tar =
            build_tar_archive(&[TarEntrySpec::file("../escaped.txt", b"nope")]);
        let err = extract_layer_stream(
            Cursor::new(traversal_tar),
            LayerCompression::Uncompressed,
            None,
            None,
            &temp.path().join("case1"),
        )
        .await
        .expect_err("parent traversal must be rejected");
        assert!(matches!(err, StoreError::PathSecurity { .. }));

        // Nested `a/../../escaped` traversal.
        let nested_tar = build_tar_archive(&[TarEntrySpec::file(
            "a/../../escaped.txt",
            b"nope",
        )]);
        let err = extract_layer_stream(
            Cursor::new(nested_tar),
            LayerCompression::Uncompressed,
            None,
            None,
            &temp.path().join("case2"),
        )
        .await
        .expect_err("nested traversal must be rejected");
        assert!(matches!(err, StoreError::PathSecurity { .. }));

        // Hardlink target traversal.
        let hardlink_tar = build_tar_archive(&[TarEntrySpec::hardlink(
            "bin/evil",
            "../../etc/passwd",
        )]);
        let err = extract_layer_stream(
            Cursor::new(hardlink_tar),
            LayerCompression::Uncompressed,
            None,
            None,
            &temp.path().join("case3"),
        )
        .await
        .expect_err("hardlink traversal must be rejected");
        assert!(matches!(err, StoreError::PathSecurity { .. }));

        // Symlink pointing outside root must never write outside layer root.
        let outside_dir = temp.path().join("host_outside");
        std::fs::create_dir_all(&outside_dir).expect("outside dir");
        let outside_target = outside_dir.to_string_lossy().into_owned();
        let symlink_escape_tar = build_tar_archive(&[
            TarEntrySpec::symlink("escape", &outside_target),
            TarEntrySpec::file("escape/pwned.txt", b"should-not-escape"),
        ]);
        let case4_fs = temp.path().join("case4");
        let _ = extract_layer_stream(
            Cursor::new(symlink_escape_tar),
            LayerCompression::Uncompressed,
            None,
            None,
            &case4_fs,
        )
        .await;
        assert!(
            !outside_dir.join("pwned.txt").exists(),
            "symlink write must never escape layer root"
        );

        // Overwriting a leaf symlink with a regular file replaces the symlink instead of following it.
        let victim_file = outside_dir.join("victim.txt");
        std::fs::write(&victim_file, b"untouched").expect("victim");
        let victim_target = victim_file.to_string_lossy().into_owned();
        let leaf_overwrite_tar = build_tar_archive(&[
            TarEntrySpec::symlink("etc/target", &victim_target),
            TarEntrySpec::file("etc/target", b"replaced-in-layer"),
        ]);
        let case5_fs = temp.path().join("case5");
        let _ = extract_layer_stream(
            Cursor::new(leaf_overwrite_tar),
            LayerCompression::Uncompressed,
            None,
            None,
            &case5_fs,
        )
        .await
        .expect("leaf replacement succeeds");
        assert_eq!(std::fs::read(&victim_file).expect("victim"), b"untouched");
        assert_eq!(
            std::fs::read(case5_fs.join("etc/target")).expect("layer file"),
            b"replaced-in-layer"
        );
    }

    #[tokio::test]
    async fn extract_layer_handles_whiteouts_and_opaque_dirs() {
        let temp = TempDir::new().expect("tempdir");
        let dest_fs = temp.path().join("whiteout_fs");

        let tar_bytes = build_tar_archive(&[
            TarEntrySpec::dir("etc/", 0o755),
            TarEntrySpec::file("etc/.wh..wh..opq", b""),
            TarEntrySpec::file("etc/.wh..wh.aufs", b""),
            TarEntrySpec::file("etc/old.conf", b"stale"),
            TarEntrySpec::file("etc/.wh.old.conf", b""),
            TarEntrySpec::file("etc/new.conf", b"fresh"),
        ]);

        let recorder = RecordingWhiteoutHandler::new();
        let _ = extract_layer_stream_with_whiteout_handler(
            Cursor::new(tar_bytes),
            LayerCompression::Uncompressed,
            None,
            None,
            &dest_fs,
            &recorder,
        )
        .await
        .expect("whiteout extraction succeeds");

        // Marker files must never exist on disk.
        assert!(!dest_fs.join("etc/.wh..wh..opq").exists());
        assert!(!dest_fs.join("etc/.wh..wh.aufs").exists());
        assert!(!dest_fs.join("etc/.wh.old.conf").exists());
        assert!(!dest_fs.join("etc/old.conf").exists());
        assert_eq!(
            std::fs::read(dest_fs.join("etc/new.conf")).expect("new.conf"),
            b"fresh"
        );

        assert_eq!(
            *recorder.whiteouts.lock().expect("lock"),
            vec![PathBuf::from("etc/old.conf")]
        );
        assert_eq!(
            *recorder.opaque_dirs.lock().expect("lock"),
            vec![PathBuf::from("etc")]
        );

        let etc_dir = dest_fs.join("etc");
        let trusted =
            xattr::get(&etc_dir, "trusted.overlay.opaque").ok().flatten();
        let user = xattr::get(&etc_dir, "user.overlay.opaque").ok().flatten();
        assert!(
            trusted.as_deref() == Some(b"y") || user.as_deref() == Some(b"y"),
            "opaque xattr should be set on etc directory"
        );

        // Also test KernelOverlayWhiteoutHandler directly: Linux 5.8+ and root allow
        // creating char(0, 0) whiteout devices; older unprivileged kernels return EPERM.
        let kernel_fs = temp.path().join("kernel_whiteout");
        let single_wh =
            build_tar_archive(&[TarEntrySpec::file("dir/.wh.gone", b"")]);
        let kernel_res = extract_layer_stream(
            Cursor::new(single_wh),
            LayerCompression::Uncompressed,
            None,
            None,
            &kernel_fs,
        )
        .await;
        match kernel_res {
            Ok(_) => {
                let meta =
                    std::fs::symlink_metadata(kernel_fs.join("dir/gone"))
                        .expect("char device");
                assert!(meta.file_type().is_char_device());
                assert_eq!(meta.rdev(), 0);
            }
            Err(_) => {
                assert!(
                    !nix::unistd::geteuid().is_root(),
                    "root mknod whiteout must succeed"
                );
            }
        }
    }

    #[test]
    fn overlay_mount_plan_reverses_lowerdir_and_handles_single_layer_readonly()
    {
        let temp = TempDir::new().expect("tempdir");
        let layout =
            StoreLayout::new(temp.path().join("lib"), temp.path().join("run"));
        let snapshotter = OverlaySnapshotter::new(layout.clone());

        let base = PathBuf::from("/var/lib/aurae/cri/layers/base/fs");
        let mid = PathBuf::from("/var/lib/aurae/cri/layers/mid/fs");
        let top = PathBuf::from("/var/lib/aurae/cri/layers/top/fs");

        // Multi-layer writable: lowerdir must be top:mid:base.
        let rw_plan = snapshotter
            .plan_container_mount(
                "ctr-1",
                &[base.clone(), mid.clone(), top.clone()],
                false,
            )
            .expect("rw plan");
        match rw_plan {
            OverlayMountPlan::Overlay {
                options,
                readonly,
                upper_dir,
                work_dir,
                target,
            } => {
                assert!(!readonly);
                assert_eq!(
                    target,
                    layout.container_rootfs_dir("ctr-1").expect("rootfs")
                );
                let upper = upper_dir.expect("upper");
                let work = work_dir.expect("work");
                assert_eq!(
                    options,
                    format!(
                        "lowerdir={}:{}:{},upperdir={},workdir={}",
                        top.display(),
                        mid.display(),
                        base.display(),
                        upper.display(),
                        work.display()
                    )
                );
            }
            other => panic!("expected Overlay plan, got {other:?}"),
        }

        // Multi-layer read-only: reverse order lowerdir, no upperdir/workdir.
        let ro_multi = snapshotter
            .plan_container_mount("ctr-2", &[base.clone(), top.clone()], true)
            .expect("ro multi plan");
        match ro_multi {
            OverlayMountPlan::Overlay {
                options,
                readonly,
                upper_dir,
                work_dir,
                ..
            } => {
                assert!(readonly);
                assert!(upper_dir.is_none());
                assert!(work_dir.is_none());
                assert_eq!(
                    options,
                    format!("lowerdir={}:{}", top.display(), base.display())
                );
            }
            other => panic!("expected Overlay plan, got {other:?}"),
        }

        // Single-layer read-only uses ReadOnlyBind to satisfy Linux OverlayFS semantics.
        let ro_single = snapshotter
            .plan_container_mount("ctr-3", std::slice::from_ref(&base), true)
            .expect("ro single plan");
        assert_eq!(
            ro_single,
            OverlayMountPlan::ReadOnlyBind {
                source: base.clone(),
                target: layout.container_rootfs_dir("ctr-3").expect("rootfs"),
            }
        );

        // Single-layer writable uses normal overlay with upper/work.
        let rw_single = snapshotter
            .plan_container_mount("ctr-4", &[base], false)
            .expect("rw single plan");
        assert!(matches!(
            rw_single,
            OverlayMountPlan::Overlay { readonly: false, .. }
        ));

        // Escaping colons and commas in layer paths.
        let tricky = PathBuf::from("/tmp/dir:with,chars/fs");
        let opts =
            OverlaySnapshotter::format_overlay_options(&[tricky], None, None)
                .expect("escaped opts");
        assert_eq!(opts, r"lowerdir=/tmp/dir\:with\,chars/fs");

        // Error cases: empty layers and unsafe container IDs.
        assert!(matches!(
            snapshotter.plan_container_mount("ctr-empty", &[], false),
            Err(StoreError::EmptyLayers(_))
        ));
        for bad_id in ["", ".", "..", "a/b", "a:b", "a,b"] {
            assert!(matches!(
                snapshotter.plan_container_mount(
                    bad_id,
                    std::slice::from_ref(&top),
                    false
                ),
                Err(StoreError::InvalidContainerId(_))
            ));
        }

        // Cleanup is idempotent on non-mounted container directories.
        let upper = layout.container_upper_dir("ctr-cleanup").expect("upper");
        let rootfs =
            layout.container_rootfs_dir("ctr-cleanup").expect("rootfs");
        std::fs::create_dir_all(&upper).expect("create upper");
        std::fs::create_dir_all(&rootfs).expect("create rootfs");
        snapshotter
            .cleanup_container_rootfs("ctr-cleanup")
            .expect("cleanup succeeds");
        assert!(!upper.exists());
        assert!(!rootfs.exists());

        // Exercise prepare_container_rootfs error handling and failure cleanup.
        assert!(matches!(
            snapshotter.prepare_container_rootfs("ctr-empty-prep", &[], false),
            Err(StoreError::EmptyLayers(_))
        ));
        if !nix::unistd::geteuid().is_root() {
            let nonexistent = temp.path().join("nonexistent-layer");
            let err = snapshotter
                .prepare_container_rootfs(
                    "ctr-fail-mount",
                    &[nonexistent],
                    false,
                )
                .expect_err("unprivileged mount must fail");
            assert!(matches!(err, StoreError::OverlayMount { .. }));
            assert!(
                !layout
                    .container_state_dir("ctr-fail-mount")
                    .expect("state")
                    .exists()
            );
            assert!(
                !layout
                    .container_runtime_dir("ctr-fail-mount")
                    .expect("runtime")
                    .exists()
            );
        }
    }

    #[test]
    fn auth_and_multiarch_platform_resolution_work_as_expected() {
        assert_eq!(auth_from_proto(None), RegistryAuth::Anonymous);

        let basic_auth = proto::cri::AuthConfig {
            username: "alice".to_string(),
            password: "secret".to_string(),
            ..Default::default()
        };
        assert_eq!(
            auth_from_proto(Some(&basic_auth)),
            RegistryAuth::Basic("alice".to_string(), "secret".to_string())
        );

        // "bob:hunter2" in base64 = "Ym9iOmh1bnRlcjI="
        let encoded_auth = proto::cri::AuthConfig {
            auth: "Ym9iOmh1bnRlcjI=".to_string(),
            ..Default::default()
        };
        assert_eq!(
            auth_from_proto(Some(&encoded_auth)),
            RegistryAuth::Basic("bob".to_string(), "hunter2".to_string())
        );

        let bearer_auth = proto::cri::AuthConfig {
            registry_token: "tok-123".to_string(),
            ..Default::default()
        };
        assert_eq!(
            auth_from_proto(Some(&bearer_auth)),
            RegistryAuth::Bearer("tok-123".to_string())
        );

        let mut attestation_ann = BTreeMap::new();
        let _ = attestation_ann.insert(
            "vnd.docker.reference.type".to_string(),
            "attestation-manifest".to_string(),
        );
        let index = OciImageIndex {
            schema_version: 2,
            media_type: None,
            manifests: vec![
                ImageIndexEntry {
                    media_type: OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: format!("sha256:{}", "1".repeat(64)),
                    size: 100,
                    platform: Some(Platform {
                        architecture: Arch::Amd64,
                        os: Os::Linux,
                        os_version: None,
                        os_features: None,
                        variant: None,
                        features: None,
                    }),
                    annotations: Some(attestation_ann),
                    artifact_type: None,
                },
                ImageIndexEntry {
                    media_type: OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: format!("sha256:{}", "2".repeat(64)),
                    size: 200,
                    platform: Some(Platform {
                        architecture: Arch::Amd64,
                        os: Os::Linux,
                        os_version: None,
                        os_features: None,
                        variant: None,
                        features: None,
                    }),
                    annotations: None,
                    artifact_type: None,
                },
                ImageIndexEntry {
                    media_type: OCI_IMAGE_MEDIA_TYPE.to_string(),
                    digest: format!("sha256:{}", "3".repeat(64)),
                    size: 200,
                    platform: Some(Platform {
                        architecture: Arch::ARM64,
                        os: Os::Linux,
                        os_version: None,
                        os_features: None,
                        variant: Some("v8".to_string()),
                        features: None,
                    }),
                    annotations: None,
                    artifact_type: None,
                },
            ],
            artifact_type: None,
            annotations: None,
        };

        let amd64 = select_linux_manifest(&index, &Arch::Amd64).expect("amd64");
        assert_eq!(amd64.digest, format!("sha256:{}", "2".repeat(64)));

        let arm64 = select_linux_manifest(&index, &Arch::ARM64).expect("arm64");
        assert_eq!(arm64.digest, format!("sha256:{}", "3".repeat(64)));

        let missing = select_linux_manifest(&index, &Arch::s390x);
        assert!(matches!(missing, Err(StoreError::UnsupportedPlatform { .. })));
        let _ = current_linux_arch();

        // User parsing and digest validation checks.
        assert_eq!(
            parse_oci_user(Some("1000:2000")),
            (Some(1000), String::new())
        );
        assert_eq!(
            parse_oci_user(Some("nobody:nogroup")),
            (None, "nobody".to_string())
        );
        assert_eq!(parse_oci_user(None), (None, String::new()));
        assert!(parse_sha256_hex("md5:1234").is_err());
        assert!(
            LayerCompression::from_media_type("application/octet-stream")
                .is_err()
        );
        assert_eq!(IMAGE_INDEX_SCHEMA_VERSION, 1);
    }

    #[tokio::test]
    async fn image_store_dedup_persistence_reload_fs_info_and_refcounted_gc() {
        let temp = TempDir::new().expect("tempdir");
        let lib_dir = temp.path().join("var-lib-aurae");
        let run_dir = temp.path().join("var-run-aurae");

        let shared_tar =
            build_tar_archive(&[TarEntrySpec::file("base.txt", b"shared")]);
        let shared_diff = sha256_digest(&shared_tar);
        let shared_gz = gzip_bytes(&shared_tar).await;
        let shared_comp = sha256_digest(&shared_gz);

        let layer_a_tar =
            build_tar_archive(&[TarEntrySpec::file("a.txt", b"image-a")]);
        let layer_a_diff = sha256_digest(&layer_a_tar);
        let layer_a_zst = zstd_bytes(&layer_a_tar).await;
        let layer_a_comp = sha256_digest(&layer_a_zst);

        let layer_b_tar =
            build_tar_archive(&[TarEntrySpec::file("b.txt", b"image-b")]);
        let layer_b_diff = sha256_digest(&layer_b_tar);
        let layer_b_comp = layer_b_diff.clone();

        let (manifest_a, config_a) = build_manifest_and_config(
            Some("1000:1000"),
            &[
                (
                    IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    shared_comp.clone(),
                    shared_gz.len(),
                    shared_diff.clone(),
                ),
                (
                    OCI_ZSTD_LAYER_MEDIA_TYPE.to_string(),
                    layer_a_comp.clone(),
                    layer_a_zst.len(),
                    layer_a_diff.clone(),
                ),
            ],
        );

        let (manifest_b, config_b) = build_manifest_and_config(
            Some("appuser"),
            &[
                (
                    IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    shared_comp.clone(),
                    shared_gz.len(),
                    shared_diff.clone(),
                ),
                (
                    IMAGE_LAYER_MEDIA_TYPE.to_string(),
                    layer_b_comp.clone(),
                    layer_b_tar.len(),
                    layer_b_diff.clone(),
                ),
            ],
        );

        let store = ImageStore::open(lib_dir.clone(), run_dir.clone())
            .expect("open store");
        let rec_a = store
            .import_local_image(
                "example.io/demo/app:v1",
                &manifest_a,
                &config_a,
                vec![
                    LocalLayerSource {
                        compressed_digest: shared_comp.clone(),
                        media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(shared_gz.clone()),
                    },
                    LocalLayerSource {
                        compressed_digest: layer_a_comp.clone(),
                        media_type: OCI_ZSTD_LAYER_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(layer_a_zst.clone()),
                    },
                ],
            )
            .await
            .expect("import image A");

        assert_eq!(rec_a.uid, Some(1000));
        assert!(rec_a.username.is_empty());
        assert_eq!(rec_a.repo_tags, vec!["example.io/demo/app:v1"]);
        assert!(rec_a.size > 0);
        let proto_a = rec_a.to_proto();
        assert_eq!(proto_a.id, rec_a.id);

        // Import image B sharing `shared_diff`: pass corrupt bytes for the shared layer
        // to prove layer deduplication skips re-reading/re-extracting already unpacked layers.
        let rec_b = store
            .import_local_image(
                "example.io/demo/app:v2",
                &manifest_b,
                &config_b,
                vec![
                    LocalLayerSource {
                        compressed_digest: shared_comp.clone(),
                        media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(b"not-even-gzip".to_vec()),
                    },
                    LocalLayerSource {
                        compressed_digest: layer_b_comp.clone(),
                        media_type: IMAGE_LAYER_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(layer_b_tar.clone()),
                    },
                ],
            )
            .await
            .expect("import image B with deduplicated shared layer");

        assert_eq!(rec_b.uid, None);
        assert_eq!(rec_b.username, "appuser");

        // Re-import image B under a second tag to verify multi-tag merge and untagging.
        let rec_b_retagged = store
            .import_local_image(
                "example.io/demo/app:latest",
                &manifest_b,
                &config_b,
                vec![
                    LocalLayerSource {
                        compressed_digest: shared_comp.clone(),
                        media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(Vec::new()),
                    },
                    LocalLayerSource {
                        compressed_digest: layer_b_comp.clone(),
                        media_type: IMAGE_LAYER_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(Vec::new()),
                    },
                ],
            )
            .await
            .expect("retag image B");
        assert_eq!(rec_b_retagged.id, rec_b.id);
        assert_eq!(rec_b_retagged.repo_tags.len(), 2);

        // Reload store from disk and verify index persistence, status, layers, and fs_info.
        drop(store);
        let reloaded = ImageStore::open(lib_dir.clone(), run_dir.clone())
            .expect("reload store");

        let all = reloaded.list_images(None).await.expect("list all");
        assert_eq!(all.len(), 2);
        let filtered = reloaded
            .list_images(Some("example.io/demo/app:v1"))
            .await
            .expect("list filtered");
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, rec_a.id);

        let (status_rec, status_cfg) = reloaded
            .image_status(&rec_a.id)
            .await
            .expect("status")
            .expect("present");
        assert_eq!(status_rec.id, rec_a.id);
        assert_eq!(status_cfg.rootfs().diff_ids().len(), 2);

        let (_cfg, layer_dirs) = reloaded
            .resolve_image_layers("example.io/demo/app:v1")
            .await
            .expect("resolve layers");
        assert_eq!(
            layer_dirs,
            vec![
                reloaded.layout().layer_fs_dir(&shared_diff).expect("shared"),
                reloaded.layout().layer_fs_dir(&layer_a_diff).expect("layer a"),
            ]
        );
        assert_eq!(
            std::fs::read(layer_dirs[0].join("base.txt")).expect("base"),
            b"shared"
        );
        assert_eq!(
            std::fs::read(layer_dirs[1].join("a.txt")).expect("a"),
            b"image-a"
        );
        let _ = reloaded.snapshotter().plan_container_mount(
            "demo-ctr",
            &layer_dirs,
            false,
        );

        assert_eq!(reloaded.layout().runtime_dir(), run_dir.as_path());
        let fs_info = reloaded.image_fs_info().await.expect("fs info");
        assert!(fs_info.timestamp_nanos > 0);
        assert_eq!(fs_info.mountpoint, lib_dir);
        let proto_fs = fs_info.to_proto();
        assert_eq!(proto_fs.timestamp, fs_info.timestamp_nanos);

        // Remove image A: layer A and A's blobs are GC'd, shared layer stays for image B.
        assert!(
            reloaded
                .remove_image("example.io/demo/app:v1")
                .await
                .expect("remove A")
        );
        assert!(
            !reloaded
                .layout()
                .layer_dir(&layer_a_diff)
                .expect("a dir")
                .exists()
        );
        assert!(
            !reloaded
                .layout()
                .blob_path(&rec_a.config_digest)
                .expect("a cfg")
                .exists()
        );
        assert!(
            reloaded
                .layout()
                .layer_dir(&shared_diff)
                .expect("shared dir")
                .exists()
        );

        // Removing one tag of image B keeps image B and its layers intact.
        assert!(
            reloaded
                .remove_image("example.io/demo/app:latest")
                .await
                .expect("untag B")
        );
        assert!(
            reloaded
                .image_status("example.io/demo/app:v2")
                .await
                .expect("status B")
                .is_some()
        );
        assert!(
            reloaded.layout().layer_dir(&layer_b_diff).expect("b dir").exists()
        );

        // Removing last tag of image B deletes image B, layer B, and shared layer.
        assert!(
            reloaded
                .remove_image("example.io/demo/app:v2")
                .await
                .expect("remove B")
        );
        assert!(
            !reloaded
                .layout()
                .layer_dir(&layer_b_diff)
                .expect("b dir")
                .exists()
        );
        assert!(
            !reloaded
                .layout()
                .layer_dir(&shared_diff)
                .expect("shared dir")
                .exists()
        );
        assert!(
            !reloaded
                .remove_image("example.io/demo/nonexistent:v0")
                .await
                .expect("remove missing")
        );
    }

    #[tokio::test]
    async fn pull_image_rejects_invalid_reference_and_pulls_multiarch_from_local_registry()
     {
        use oci_client::client::ClientProtocol;
        use oci_client::manifest::OCI_IMAGE_INDEX_MEDIA_TYPE;
        use tokio::io::AsyncReadExt;

        let temp = TempDir::new().expect("tempdir");
        let mut client_cfg = default_oci_client_config();
        client_cfg.protocol = ClientProtocol::Http;

        let store = ImageStore::open_with_client_config(
            temp.path().join("lib"),
            temp.path().join("run"),
            client_cfg,
        )
        .expect("open store");

        let bad_ref = store.pull_image("INVALID:::REF", None).await;
        assert!(matches!(bad_ref, Err(StoreError::InvalidReference { .. })));

        // Spin up a minimal local HTTP OCI registry if loopback binding is permitted.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await
        else {
            return;
        };
        let addr = listener.local_addr().expect("local addr");

        let tar_bytes = build_tar_archive(&[TarEntrySpec::file(
            "hello.txt",
            b"pulled-from-registry",
        )]);
        let diff_id = sha256_digest(&tar_bytes);
        let gz_bytes = gzip_bytes(&tar_bytes).await;
        let gz_digest = sha256_digest(&gz_bytes);

        let (manifest_bytes, config_bytes) = build_manifest_and_config(
            Some("1001"),
            &[(
                IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                gz_digest.clone(),
                gz_bytes.len(),
                diff_id.clone(),
            )],
        );
        let manifest_digest = sha256_digest(&manifest_bytes);
        let config_digest = sha256_digest(&config_bytes);

        let index = OciImageIndex {
            schema_version: 2,
            media_type: Some(OCI_IMAGE_INDEX_MEDIA_TYPE.to_string()),
            manifests: vec![ImageIndexEntry {
                media_type: OCI_IMAGE_MEDIA_TYPE.to_string(),
                digest: manifest_digest.clone(),
                size: manifest_bytes.len() as i64,
                platform: Some(Platform {
                    architecture: current_linux_arch(),
                    os: Os::Linux,
                    os_version: None,
                    os_features: None,
                    variant: None,
                    features: None,
                }),
                annotations: None,
                artifact_type: None,
            }],
            artifact_type: None,
            annotations: None,
        };
        let index_bytes = serde_json::to_vec(&index).expect("index json");
        let index_digest = sha256_digest(&index_bytes);

        let routes: BTreeMap<String, (&'static str, String, Vec<u8>)> =
            BTreeMap::from([
                (
                    "/v2/test/app/manifests/v1".to_string(),
                    (
                        OCI_IMAGE_INDEX_MEDIA_TYPE,
                        index_digest.clone(),
                        index_bytes,
                    ),
                ),
                (
                    format!("/v2/test/app/manifests/{manifest_digest}"),
                    (
                        OCI_IMAGE_MEDIA_TYPE,
                        manifest_digest.clone(),
                        manifest_bytes,
                    ),
                ),
                (
                    format!("/v2/test/app/blobs/{config_digest}"),
                    (
                        IMAGE_CONFIG_MEDIA_TYPE,
                        config_digest.clone(),
                        config_bytes,
                    ),
                ),
                (
                    format!("/v2/test/app/blobs/{gz_digest}"),
                    (IMAGE_LAYER_GZIP_MEDIA_TYPE, gz_digest.clone(), gz_bytes),
                ),
            ]);

        let server = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0u8; 4096];
                let Ok(n) = socket.read(&mut req_buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                if let Some((ct, digest, body)) = routes.get(path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nDocker-Content-Digest: {digest}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                } else {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });

        let image_ref = format!("{addr}/test/app:v1");
        let record = store
            .pull_image(&image_ref, None)
            .await
            .expect("pull_image from local mock registry");
        server.abort();

        assert_eq!(record.id, config_digest);
        assert_eq!(record.manifest_digest, manifest_digest);
        assert_eq!(
            record.manifest_list_digest.as_deref(),
            Some(index_digest.as_str())
        );
        assert_eq!(record.uid, Some(1001));
        assert_eq!(record.diff_ids, vec![diff_id.clone()]);

        let (_cfg, layer_dirs) = store
            .resolve_image_layers(&image_ref)
            .await
            .expect("resolve pulled layers");
        assert_eq!(
            std::fs::read(layer_dirs[0].join("hello.txt")).expect("hello"),
            b"pulled-from-registry"
        );
    }

    #[tokio::test]
    async fn extract_layer_preserves_setuid_and_prunes_replaced_directories() {
        let temp = TempDir::new().expect("tempdir");
        let dest_fs = temp.path().join("fs");

        let mut setuid_bin = TarEntrySpec::file("usr/bin/su", b"su-binary");
        setuid_bin.mode = 0o4755;

        let mut victim_target = TarEntrySpec::dir("victim_target/", 0o755);
        victim_target.mtime = 1_700_000_222;

        let mut sym_dir = TarEntrySpec::dir("sym_dir/", 0o500);
        sym_dir.mtime = 1_700_000_999;

        let tar_bytes = build_tar_archive(&[
            TarEntrySpec::dir("usr/", 0o755),
            TarEntrySpec::dir("usr/bin/", 0o755),
            setuid_bin,
            // Directory with nested child later replaced by a regular file.
            TarEntrySpec::dir("replaced_by_file/", 0o750),
            TarEntrySpec::dir("replaced_by_file/nested/", 0o555),
            TarEntrySpec::file("replaced_by_file/nested/old.txt", b"old"),
            TarEntrySpec::file("replaced_by_file", b"now-a-file"),
            // Directory later replaced by a symlink pointing to another directory in root.
            victim_target,
            sym_dir,
            TarEntrySpec::dir("sym_dir/child/", 0o555),
            TarEntrySpec::symlink("sym_dir", "victim_target"),
            // Directory later removed by a whiteout entry.
            TarEntrySpec::dir("wh_dir/", 0o555),
            TarEntrySpec::dir("wh_dir/sub/", 0o555),
            TarEntrySpec::file(".wh.wh_dir", b""),
        ]);

        let recorder = RecordingWhiteoutHandler::new();
        let _ = extract_layer_stream_with_whiteout_handler(
            Cursor::new(tar_bytes),
            LayerCompression::Uncompressed,
            None,
            None,
            &dest_fs,
            &recorder,
        )
        .await
        .expect("extraction with replaced directories succeeds");

        // Verify setuid bit (0o4755) is preserved.
        let su_meta = std::fs::symlink_metadata(dest_fs.join("usr/bin/su"))
            .expect("stat su");
        assert_eq!(su_meta.permissions().mode() & 0o7777, 0o4755);

        // Verify directory replaced by regular file is now a regular file.
        assert_eq!(
            std::fs::read(dest_fs.join("replaced_by_file")).expect("read file"),
            b"now-a-file"
        );

        // Verify directory replaced by symlink did not clobber victim_target's mode or mtime.
        assert_eq!(
            std::fs::read_link(dest_fs.join("sym_dir")).expect("readlink"),
            PathBuf::from("victim_target")
        );
        let victim_meta =
            std::fs::symlink_metadata(dest_fs.join("victim_target"))
                .expect("stat victim_target");
        assert_eq!(victim_meta.permissions().mode() & 0o7777, 0o755);
        assert_eq!(victim_meta.mtime(), 1_700_000_222);

        // Verify whiteout directory was removed and recorded.
        assert!(!dest_fs.join("wh_dir").exists());
        assert_eq!(
            *recorder.whiteouts.lock().expect("lock"),
            vec![PathBuf::from("wh_dir")]
        );
    }

    #[tokio::test]
    async fn remove_image_deletes_layers_containing_readonly_directories() {
        let temp = TempDir::new().expect("tempdir");
        let lib_dir = temp.path().join("lib");
        let run_dir = temp.path().join("run");

        let tar_bytes = build_tar_archive(&[
            TarEntrySpec::dir("readonly/", 0o555),
            TarEntrySpec::dir("readonly/nested/", 0o555),
            TarEntrySpec::file("readonly/nested/secret.txt", b"locked"),
        ]);
        let diff_id = sha256_digest(&tar_bytes);
        let gz_bytes = gzip_bytes(&tar_bytes).await;
        let comp_digest = sha256_digest(&gz_bytes);

        let (manifest_bytes, config_bytes) = build_manifest_and_config(
            None,
            &[(
                IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                comp_digest.clone(),
                gz_bytes.len(),
                diff_id.clone(),
            )],
        );

        let store = ImageStore::open(lib_dir, run_dir).expect("open store");
        let _ = store
            .import_local_image(
                "example.io/demo/ro-dirs:v1",
                &manifest_bytes,
                &config_bytes,
                vec![LocalLayerSource {
                    compressed_digest: comp_digest.clone(),
                    media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    reader: Cursor::new(gz_bytes.clone()),
                }],
            )
            .await
            .expect("import image with 0o555 dirs");

        let layer_dir = store.layout().layer_dir(&diff_id).expect("layer dir");
        let ro_meta = std::fs::symlink_metadata(layer_dir.join("fs/readonly"))
            .expect("stat readonly");
        assert_eq!(ro_meta.permissions().mode() & 0o7777, 0o555);

        // Unprivileged removal must succeed even with non-empty 0o555 directories.
        assert!(
            store
                .remove_image("example.io/demo/ro-dirs:v1")
                .await
                .expect("remove image with 0o555 dirs")
        );
        assert!(!layer_dir.exists());

        // Failed staging cleanup with a non-empty 0o555 dir must also leave staging clean.
        let wrong_diff = format!("sha256:{}", "f".repeat(64));
        let staging_err = ensure_layer_unpacked(
            store.layout(),
            &wrong_diff,
            &comp_digest,
            IMAGE_LAYER_GZIP_MEDIA_TYPE,
            || async move { Ok(Cursor::new(gz_bytes)) },
        )
        .await
        .expect_err("wrong diff_id must fail");
        assert!(matches!(
            staging_err,
            StoreError::DigestMismatch { kind: "uncompressed diff_id", .. }
        ));
        let leftover: Vec<_> =
            std::fs::read_dir(store.layout().layers_staging_dir())
                .expect("read staging")
                .collect();
        assert!(
            leftover.is_empty(),
            "staging dir must be empty after failed extraction with 0o555 dirs"
        );
    }

    #[tokio::test]
    async fn pull_image_isolates_credentials_between_anonymous_and_authenticated_pulls_on_same_host()
     {
        use oci_client::client::ClientProtocol;
        use oci_client::errors::OciDistributionError;
        use tokio::io::AsyncReadExt;

        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await
        else {
            return;
        };
        let addr = listener.local_addr().expect("local addr");

        let tar_bytes =
            build_tar_archive(&[TarEntrySpec::file("secret.txt", b"private")]);
        let diff_id = sha256_digest(&tar_bytes);
        let gz_bytes = gzip_bytes(&tar_bytes).await;
        let gz_digest = sha256_digest(&gz_bytes);

        let (manifest_bytes, config_bytes) = build_manifest_and_config(
            Some("1000"),
            &[(
                IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                gz_digest.clone(),
                gz_bytes.len(),
                diff_id.clone(),
            )],
        );
        let manifest_digest = sha256_digest(&manifest_bytes);
        let config_digest = sha256_digest(&config_bytes);

        let routes: BTreeMap<String, (&'static str, String, Vec<u8>)> =
            BTreeMap::from([
                (
                    "/v2/demo/private/manifests/v1".to_string(),
                    (
                        OCI_IMAGE_MEDIA_TYPE,
                        manifest_digest.clone(),
                        manifest_bytes.clone(),
                    ),
                ),
                (
                    "/v2/demo/private2/manifests/v1".to_string(),
                    (
                        OCI_IMAGE_MEDIA_TYPE,
                        manifest_digest.clone(),
                        manifest_bytes,
                    ),
                ),
                (
                    format!("/v2/demo/private/blobs/{config_digest}"),
                    (
                        IMAGE_CONFIG_MEDIA_TYPE,
                        config_digest.clone(),
                        config_bytes.clone(),
                    ),
                ),
                (
                    format!("/v2/demo/private/blobs/{gz_digest}"),
                    (IMAGE_LAYER_GZIP_MEDIA_TYPE, gz_digest.clone(), gz_bytes),
                ),
            ]);

        let observed_auth_for_private2: Arc<Mutex<Vec<Option<String>>>> =
            Arc::new(Mutex::new(Vec::new()));
        let observed_clone = Arc::clone(&observed_auth_for_private2);

        let server = tokio::spawn(async move {
            for _ in 0..24 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let Ok(n) = socket.read(&mut buf).await else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
                let auth_header = req_text
                    .lines()
                    .find(|line| {
                        line.to_ascii_lowercase().starts_with("authorization:")
                    })
                    .map(|line| line.trim().to_string());

                if path.contains("/demo/private2/") {
                    observed_clone
                        .lock()
                        .expect("lock")
                        .push(auth_header.clone());
                }

                // Only `alice:secret` (`YWxpY2U6c2VjcmV0`) is authorized.
                let authorized = auth_header.as_deref().is_some_and(|h| {
                    h.eq_ignore_ascii_case(
                        "authorization: basic ywxpy2u6c2vjcmv0",
                    )
                });
                if !authorized {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"aurae-test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                    continue;
                }

                if path == "/v2/" {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else if let Some((ct, digest, body)) = routes.get(path) {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nDocker-Content-Digest: {digest}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                } else {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });

        let temp = TempDir::new().expect("tempdir");
        let mut client_cfg = default_oci_client_config();
        client_cfg.protocol = ClientProtocol::Http;
        let store = ImageStore::open_with_client_config(
            temp.path().join("lib"),
            temp.path().join("run"),
            client_cfg,
        )
        .expect("open store");

        let private_ref = format!("{addr}/demo/private:v1");
        let private2_ref = format!("{addr}/demo/private2:v1");

        // 1. Anonymous pull fails with Unauthorized.
        let anon_err = store
            .pull_image(&private_ref, None)
            .await
            .expect_err("anonymous pull must fail");
        assert!(matches!(
            anon_err,
            StoreError::Registry(
                OciDistributionError::UnauthorizedError { .. }
            )
        ));

        // 2. Authenticated pull on the SAME ImageStore and SAME host succeeds
        //    (proving the earlier anonymous pull did not stick).
        let valid_auth = proto::cri::AuthConfig {
            username: "alice".to_string(),
            password: "secret".to_string(),
            ..Default::default()
        };
        let rec = store
            .pull_image(&private_ref, Some(&valid_auth))
            .await
            .expect("authenticated pull on same host must succeed");
        assert_eq!(rec.id, config_digest);

        // 3. Subsequent anonymous pull on the SAME host must NOT inherit credentials.
        let anon_after_auth = store
            .pull_image(&private2_ref, None)
            .await
            .expect_err("anonymous pull after auth must still fail");
        assert!(matches!(
            anon_after_auth,
            StoreError::Registry(
                OciDistributionError::UnauthorizedError { .. }
            )
        ));

        // 4. Subsequent pull with wrong credentials on the SAME host must NOT reuse valid credentials.
        let wrong_auth = proto::cri::AuthConfig {
            username: "alice".to_string(),
            password: "wrong".to_string(),
            ..Default::default()
        };
        let wrong_err = store
            .pull_image(&private2_ref, Some(&wrong_auth))
            .await
            .expect_err("wrong credentials must fail");
        assert!(matches!(
            wrong_err,
            StoreError::Registry(
                OciDistributionError::UnauthorizedError { .. }
            )
        ));

        server.abort();

        // Confirm the anonymous request for private2 carried no Authorization header.
        let seen = observed_auth_for_private2.lock().expect("lock");
        assert!(
            seen.iter().any(Option::is_none),
            "anonymous pull must not send leaked Authorization header: {seen:?}"
        );
    }
}
