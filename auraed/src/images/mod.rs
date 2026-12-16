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
mod tests;
use self::error::{StoreError, StoreResult};
#[cfg(test)]
use self::metadata::sha256_digest;
use self::metadata::{
    FsUsage, ImageIndex, ImageRecord, LayerMeta, StoreLayout,
    atomic_write_bytes, remove_tree_if_exists,
};
use self::pull::{
    OciClientFactory, default_oci_client_config, ensure_layer_unpacked,
    open_registry_layer_stream, parse_image_reference,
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
