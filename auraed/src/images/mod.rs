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

//! Persistent OCI image store and async layer extraction.

pub mod error;
pub mod layer;
pub mod metadata;
pub mod pull;

#[cfg(test)]
pub(crate) mod tests;
use self::error::{StoreError, StoreResult};
use self::metadata::{
    FsUsage, ImageIndex, ImageRecord, LayerMeta, StoreLayout,
    atomic_write_bytes, remove_tree_if_exists, sha256_digest,
};
use self::pull::{
    OciClientFactory, default_oci_client_config, ensure_layer_unpacked,
    parse_image_reference, pull_layer, pull_manifest_and_config,
};
use nix::sys::statvfs::statvfs;
use oci_client::Reference;
use oci_client::client::ClientConfig;
use oci_client::manifest::{
    IMAGE_CONFIG_MEDIA_TYPE, IMAGE_DOCKER_CONFIG_MEDIA_TYPE,
    IMAGE_MANIFEST_MEDIA_TYPE, OCI_IMAGE_MEDIA_TYPE, OciImageManifest,
};
use oci_spec::image::ImageConfiguration;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::RwLock;

/// Open files pin the exact blobs across concurrent GC without a store lock.
#[derive(Debug)]
pub(crate) struct ImageExport {
    pub manifest_digest: String,
    pub manifest: Vec<u8>,
    pub config: Vec<u8>,
    pub layers: Vec<File>,
}

const MAX_METADATA_BYTES: u64 = 3 * 1024 * 1024;

fn transfer_manifest(
    manifest: &[u8],
    config: &[u8],
) -> StoreResult<OciImageManifest> {
    if manifest.len() + config.len() > MAX_METADATA_BYTES as usize {
        return Err(StoreError::InvalidImage("image metadata too large"));
    }
    let manifest: OciImageManifest =
        serde_json::from_slice(manifest).map_err(|source| {
            StoreError::Serialization {
                context: "parsing local manifest".into(),
                source,
            }
        })?;
    if manifest.schema_version != 2
        || !matches!(
            manifest.media_type.as_deref(),
            None | Some(OCI_IMAGE_MEDIA_TYPE | IMAGE_MANIFEST_MEDIA_TYPE)
        )
        || !matches!(
            manifest.config.media_type.as_str(),
            IMAGE_CONFIG_MEDIA_TYPE | IMAGE_DOCKER_CONFIG_MEDIA_TYPE
        )
        || manifest.config.size != config.len() as i64
    {
        return Err(StoreError::InvalidImage(
            "invalid manifest or config descriptor",
        ));
    }
    let mut remaining = 16_i64 * 1024 * 1024 * 1024;
    if manifest.layers.len() > 128 {
        return Err(StoreError::InvalidImage("too many layers"));
    }
    for layer in &manifest.layers {
        if layer.size <= 0 || layer.size > remaining {
            return Err(StoreError::InvalidImage(
                "invalid or excessive layer size",
            ));
        }
        remaining -= layer.size;
        let _ = metadata::parse_sha256_hex(&layer.digest)?;
        let _ = layer::LayerCompression::from_media_type(&layer.media_type)?;
    }
    Ok(manifest)
}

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
    reference: Option<&'a Reference>,
    manifest_digest: &'a str,
    manifest_list_digest: Option<String>,
    config_digest: &'a str,
    config: &'a ImageConfiguration,
    layer_metas: &'a [LayerMeta],
    metadata_blob_bytes: u64,
}

/// Persistent OCI image store.
#[derive(Clone)]
pub struct ImageStore {
    layout: StoreLayout,
    index: Arc<RwLock<ImageIndex>>,
    gc_lock: Arc<RwLock<()>>,
    client_factory: OciClientFactory,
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
        let client_factory = OciClientFactory::from(client_config);

        Ok(Self {
            layout,
            index: Arc::new(RwLock::new(index)),
            gc_lock: Arc::new(RwLock::new(())),
            client_factory,
        })
    }

    /// Returns the store directory layout.
    pub fn layout(&self) -> &StoreLayout {
        &self.layout
    }

    /// Pulls an OCI image from a registry, unpacks missing layers, and persists index metadata.
    pub async fn pull_image(
        &self,
        image_ref: &str,
        auth: &oci_client::secrets::RegistryAuth,
    ) -> StoreResult<ImageRecord> {
        let _gc_guard = self.gc_lock.read().await;
        let reference = parse_image_reference(image_ref)?;
        let client = self.client_factory.build_client();

        let pulled =
            pull_manifest_and_config(&client, &reference, auth).await?;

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
            let meta = pull_layer(
                &self.layout,
                &client,
                &reference,
                descriptor,
                diff_id,
            )
            .await?;
            layer_metas.push(meta);
        }

        let manifest_list_digest =
            pulled.manifest_list.map(|(_, digest)| digest);
        self.commit_image_record(CommitImageInput {
            reference: Some(&reference),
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

    /// Open all layers in manifest order before allowing GC to unlink them.
    pub(crate) async fn export_image(
        &self,
        image_id: &str,
    ) -> StoreResult<ImageExport> {
        let _gc_guard = self.gc_lock.read().await;
        let record = self
            .index
            .read()
            .await
            .images
            .get(image_id)
            .cloned()
            .ok_or_else(|| StoreError::ImageNotFound(image_id.into()))?;
        let manifest = self.read_metadata(&record.manifest_digest).await?;
        let config = self.read_metadata(image_id).await?;
        let parsed = transfer_manifest(&manifest, &config)?;
        if parsed.config.digest != image_id {
            return Err(StoreError::InvalidImage("wrong image ID"));
        }
        let mut layers = Vec::with_capacity(parsed.layers.len());
        for layer in parsed.layers {
            let path = self.layout.blob_path(&layer.digest)?;
            let file = File::open(&path)
                .await
                .map_err(|e| StoreError::io(&path, e))?;
            if file
                .metadata()
                .await
                .map_err(|e| StoreError::io(&path, e))?
                .len()
                != layer.size as u64
            {
                return Err(StoreError::InvalidImage("layer size mismatch"));
            }
            layers.push(file);
        }
        Ok(ImageExport {
            manifest_digest: record.manifest_digest,
            manifest,
            config,
            layers,
        })
    }

    async fn read_metadata(&self, digest: &str) -> StoreResult<Vec<u8>> {
        let path = self.layout.blob_path(digest)?;
        let mut bytes = Vec::new();
        let file =
            File::open(&path).await.map_err(|e| StoreError::io(&path, e))?;
        let _ = file
            .take(MAX_METADATA_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|e| StoreError::io(&path, e))?;
        let actual = sha256_digest(&bytes);
        if actual != digest {
            return Err(StoreError::DigestMismatch {
                kind: "image metadata",
                expected: digest.into(),
                actual,
            });
        }
        Ok(bytes)
    }

    /// Imports a named image from local layer streams for tests.
    #[cfg(test)]
    pub async fn import_local_image<R: AsyncRead + Unpin>(
        &self,
        image_ref: &str,
        manifest_bytes: &[u8],
        config_bytes: &[u8],
        layers: Vec<LocalLayerSource<R>>,
    ) -> StoreResult<ImageRecord> {
        use futures::StreamExt;
        use tokio_util::io::{ReaderStream, StreamReader};
        let manifest = transfer_manifest(manifest_bytes, config_bytes)?;
        if manifest.layers.len() != layers.len()
            || manifest.layers.iter().zip(&layers).any(
                |(descriptor, source)| {
                    descriptor.digest != source.compressed_digest
                        || descriptor.media_type != source.media_type
                },
            )
        {
            return Err(StoreError::InvalidImage(
                "incorrect local layer descriptors",
            ));
        }
        let stream = futures::stream::iter(layers)
            .flat_map(|source| ReaderStream::new(source.reader));
        self.import_image_stream(
            Some(parse_image_reference(image_ref)?),
            manifest_bytes,
            config_bytes,
            StreamReader::new(stream),
        )
        .await
    }

    /// Import the concatenated layer blobs described by a platform manifest.
    /// No registry access or second copy of compressed blobs is needed here.
    pub(crate) async fn import_image_stream<R: AsyncRead + Unpin>(
        &self,
        reference: Option<Reference>,
        manifest_bytes: &[u8],
        config_bytes: &[u8],
        mut layers: R,
    ) -> StoreResult<ImageRecord> {
        let _gc_guard = self.gc_lock.read().await;
        let manifest = transfer_manifest(manifest_bytes, config_bytes)?;
        let config = serde_json::from_slice::<ImageConfiguration>(config_bytes)
            .map_err(|source| StoreError::Serialization {
                context: "parsing local config".into(),
                source,
            })?;

        let manifest_digest = sha256_digest(manifest_bytes);
        if let Some(expected) = reference.as_ref().and_then(Reference::digest)
            && manifest_digest != expected
        {
            return Err(StoreError::DigestMismatch {
                kind: "manifest",
                expected: expected.into(),
                actual: manifest_digest,
            });
        }
        let config_digest = sha256_digest(config_bytes);
        if config_digest != manifest.config.digest {
            return Err(StoreError::DigestMismatch {
                kind: "image config",
                expected: manifest.config.digest.clone(),
                actual: config_digest,
            });
        }

        let diff_ids = config.rootfs().diff_ids();
        if manifest.layers.len() != diff_ids.len() {
            return Err(StoreError::ManifestLayerCountMismatch {
                manifest_layers: manifest.layers.len(),
                diff_ids: diff_ids.len(),
            });
        }

        let mut layer_metas = Vec::with_capacity(diff_ids.len());
        for (descriptor, diff_id) in manifest.layers.iter().zip(diff_ids) {
            let meta = ensure_layer_unpacked(
                &self.layout,
                diff_id,
                descriptor,
                (&mut layers).take(descriptor.size as u64),
            )
            .await?;
            layer_metas.push(meta);
        }
        if layers
            .read(&mut [0])
            .await
            .map_err(|e| StoreError::io("layer stream", e))?
            != 0
        {
            return Err(StoreError::InvalidImage("trailing layer data"));
        }
        self.persist_blob(&manifest_digest, manifest_bytes).await?;
        self.persist_blob(&config_digest, config_bytes).await?;

        self.commit_image_record(CommitImageInput {
            reference: reference.as_ref(),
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

    /// Lists stored images, optionally filtered by an image reference.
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
        self.remove(image_ref, false).await
    }

    /// Resolve the reference and delete all aliases in one index transaction.
    pub(crate) async fn remove_all_aliases(
        &self,
        image_ref: &str,
    ) -> StoreResult<bool> {
        self.remove(image_ref, true).await
    }

    async fn remove(
        &self,
        image_ref: &str,
        all_aliases: bool,
    ) -> StoreResult<bool> {
        let _gc_guard = self.gc_lock.write().await;
        let outcome = {
            let mut index = self.index.write().await;
            let id = if all_aliases {
                index.find_by_ref(image_ref).map(|record| record.id.clone())
            } else {
                None
            };
            let outcome =
                index.remove_by_ref(id.as_deref().unwrap_or(image_ref));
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
    /// Returned layer paths are ordered in OCI manifest order (`[base_layer, ..., top_layer]`).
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
        let mut repo_tags = Vec::new();
        let mut repo_digests = Vec::new();
        if let Some(reference) = input.reference {
            let registry = reference.resolve_registry();
            let repository = reference.repository();
            if reference.digest().is_none() || reference.tag().is_some() {
                let tag = reference.tag().unwrap_or("latest");
                repo_tags.push(format!("{registry}/{repository}:{tag}"));
            }
            let top_digest = input
                .manifest_list_digest
                .as_deref()
                .unwrap_or(input.manifest_digest);
            repo_digests.push(format!("{registry}/{repository}@{top_digest}"));
        }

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
            additional_blobs: input
                .layer_metas
                .iter()
                .map(|m| m.compressed_digest.clone())
                .collect(),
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
