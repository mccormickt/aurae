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

//! On-disk directory layout, image index persistence, and CRI metadata types.

use crate::cri::store::error::{StoreError, StoreResult};
use oci_client::Reference;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

/// Current JSON schema version for `<library_dir>/cri/images/index.json`.
pub const IMAGE_INDEX_SCHEMA_VERSION: u32 = 1;

/// Validates a `sha256:<64 lowercase hex>` digest and returns the 64-character hex suffix.
pub fn parse_sha256_hex(digest: &str) -> StoreResult<&str> {
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return Err(StoreError::InvalidDigest {
            digest: digest.to_string(),
            reason: "digest must start with 'sha256:'".to_string(),
        });
    };
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(StoreError::InvalidDigest {
            digest: digest.to_string(),
            reason: "sha256 digest must contain exactly 64 lowercase hex chars"
                .to_string(),
        });
    }
    Ok(hex_part)
}

/// Computes a `sha256:<hex>` digest over a byte slice.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let sum = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(sum))
}

/// Parses an OCI image `Config.User` string into mutually exclusive CRI `(uid, username)`.
///
/// Numeric UID values (for example `"1000"` or `"1000:1000"`) set `uid` and leave
/// `username` empty. Non-numeric names (for example `"nobody"` or `"app:app"`) leave
/// `uid` unset and populate `username`.
pub fn parse_oci_user(user: Option<&str>) -> (Option<i64>, String) {
    let Some(raw) = user.map(str::trim).filter(|s| !s.is_empty()) else {
        return (None, String::new());
    };
    let user_part = raw.split(':').next().unwrap_or("").trim();
    if user_part.is_empty() {
        return (None, String::new());
    }
    match user_part.parse::<i64>() {
        Ok(uid) if uid >= 0 => (Some(uid), String::new()),
        _ => (None, user_part.to_string()),
    }
}

/// Validates a container ID so it is safe as a single path component.
pub fn validate_container_id(container_id: &str) -> StoreResult<()> {
    if container_id.is_empty()
        || container_id == "."
        || container_id == ".."
        || container_id.contains('/')
        || container_id.contains('\0')
        || container_id.contains(':')
        || container_id.contains(',')
    {
        return Err(StoreError::InvalidContainerId(container_id.to_string()));
    }
    Ok(())
}

/// Directory layout helper rooted at `library_dir` (persistent) and `runtime_dir` (ephemeral).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLayout {
    library_dir: PathBuf,
    runtime_dir: PathBuf,
}

impl StoreLayout {
    /// Creates a new layout rooted at `library_dir` and `runtime_dir`.
    pub fn new(library_dir: PathBuf, runtime_dir: PathBuf) -> Self {
        Self { library_dir, runtime_dir }
    }

    /// Returns the persistent library base directory.
    pub fn library_dir(&self) -> &Path {
        &self.library_dir
    }

    /// Returns the ephemeral runtime base directory.
    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    /// Returns `<library_dir>/cri`.
    pub fn cri_library_dir(&self) -> PathBuf {
        self.library_dir.join("cri")
    }

    /// Returns `<library_dir>/cri/blobs/sha256`.
    pub fn blobs_sha256_dir(&self) -> PathBuf {
        self.cri_library_dir().join("blobs").join("sha256")
    }

    /// Returns `<library_dir>/cri/blobs/sha256/<hex>` for a validated SHA-256 digest.
    pub fn blob_path(&self, digest: &str) -> StoreResult<PathBuf> {
        let hex = parse_sha256_hex(digest)?;
        Ok(self.blobs_sha256_dir().join(hex))
    }

    /// Returns `<library_dir>/cri/layers`.
    pub fn layers_dir(&self) -> PathBuf {
        self.cri_library_dir().join("layers")
    }

    /// Returns `<library_dir>/cri/layers/.staging`.
    pub fn layers_staging_dir(&self) -> PathBuf {
        self.layers_dir().join(".staging")
    }

    /// Returns `<library_dir>/cri/layers/<diff_id_hex>`.
    ///
    /// Storing layers by the 64-character hex hash avoids `:` in OverlayFS `lowerdir` paths.
    pub fn layer_dir(&self, diff_id: &str) -> StoreResult<PathBuf> {
        let hex = parse_sha256_hex(diff_id)?;
        Ok(self.layers_dir().join(hex))
    }

    /// Returns `<library_dir>/cri/layers/<diff_id_hex>/fs`.
    pub fn layer_fs_dir(&self, diff_id: &str) -> StoreResult<PathBuf> {
        Ok(self.layer_dir(diff_id)?.join("fs"))
    }

    /// Returns `<library_dir>/cri/layers/<diff_id_hex>/meta.json`.
    pub fn layer_meta_path(&self, diff_id: &str) -> StoreResult<PathBuf> {
        Ok(self.layer_dir(diff_id)?.join("meta.json"))
    }

    /// Returns `<library_dir>/cri/images`.
    pub fn images_dir(&self) -> PathBuf {
        self.cri_library_dir().join("images")
    }

    /// Returns `<library_dir>/cri/images/index.json`.
    pub fn index_path(&self) -> PathBuf {
        self.images_dir().join("index.json")
    }

    /// Returns `<library_dir>/cri/containers/<container_id>`.
    pub fn container_state_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        validate_container_id(container_id)?;
        Ok(self.cri_library_dir().join("containers").join(container_id))
    }

    /// Returns `<library_dir>/cri/containers/<container_id>/upper`.
    pub fn container_upper_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        Ok(self.container_state_dir(container_id)?.join("upper"))
    }

    /// Returns `<library_dir>/cri/containers/<container_id>/work`.
    pub fn container_work_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        Ok(self.container_state_dir(container_id)?.join("work"))
    }

    /// Returns `<runtime_dir>/cri/containers/<container_id>`.
    pub fn container_runtime_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        validate_container_id(container_id)?;
        Ok(self.runtime_dir.join("cri").join("containers").join(container_id))
    }

    /// Returns `<runtime_dir>/cri/containers/<container_id>/bundle`.
    pub fn container_bundle_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        Ok(self.container_runtime_dir(container_id)?.join("bundle"))
    }

    /// Returns `<runtime_dir>/cri/containers/<container_id>/bundle/rootfs`.
    pub fn container_rootfs_dir(
        &self,
        container_id: &str,
    ) -> StoreResult<PathBuf> {
        Ok(self.container_bundle_dir(container_id)?.join("rootfs"))
    }

    /// Creates the base CRI storage directories if they do not exist.
    pub fn ensure_base_dirs_sync(&self) -> StoreResult<()> {
        for dir in [
            self.blobs_sha256_dir(),
            self.layers_dir(),
            self.layers_staging_dir(),
            self.images_dir(),
            self.cri_library_dir().join("containers"),
            self.runtime_dir.join("cri").join("containers"),
        ] {
            std::fs::create_dir_all(&dir)
                .map_err(|e| StoreError::io(&dir, e))?;
        }
        Ok(())
    }
}

/// Metadata written alongside each unpacked layer in `layers/<diff_id_hex>/meta.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayerMeta {
    /// Uncompressed tar SHA-256 digest (`sha256:<hex>`).
    pub diff_id: String,
    /// Compressed blob SHA-256 digest (`sha256:<hex>`).
    pub compressed_digest: String,
    /// Layer OCI or Docker media type.
    pub media_type: String,
    /// Compressed blob byte size.
    pub compressed_size: u64,
    /// Uncompressed tar stream byte size.
    pub uncompressed_size: u64,
    /// Sum of extracted regular file payload bytes on disk.
    pub unpacked_bytes: u64,
}

/// Persistent metadata record for one pulled OCI image.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageRecord {
    /// Image ID (config blob SHA-256 digest).
    pub id: String,
    /// Resolved platform image manifest SHA-256 digest.
    pub manifest_digest: String,
    /// Optional multi-arch image index digest if pulled from an index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_list_digest: Option<String>,
    /// OCI image configuration blob SHA-256 digest.
    pub config_digest: String,
    /// Canonical repository tags referencing this image.
    #[serde(default)]
    pub repo_tags: Vec<String>,
    /// Repository digests (`<repo>@<digest>`) referencing this image.
    #[serde(default)]
    pub repo_digests: Vec<String>,
    /// Ordered uncompressed layer `diff_id`s in manifest order (base layer first).
    pub diff_ids: Vec<String>,
    /// Total image byte size (> 0 for non-empty images).
    pub size: u64,
    /// Default numeric UID from the image config, mutually exclusive with `username`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<i64>,
    /// Default username from the image config, mutually exclusive with `uid`.
    #[serde(default)]
    pub username: String,
    /// Recommendation flag indicating whether GC should skip this image.
    #[serde(default)]
    pub pinned: bool,
    /// Creation timestamp in nanoseconds since the Unix epoch.
    pub created_at_unix_nanos: i64,
}

impl ImageRecord {
    /// Converts this store record into a CRI `proto::cri::Image`.
    pub fn to_proto(&self) -> proto::cri::Image {
        proto::cri::Image {
            id: self.id.clone(),
            repo_tags: self.repo_tags.clone(),
            repo_digests: self.repo_digests.clone(),
            size: self.size,
            uid: self.uid.map(|value| proto::cri::Int64Value { value }),
            username: self.username.clone(),
            spec: Some(proto::cri::ImageSpec {
                image: self
                    .repo_tags
                    .first()
                    .or_else(|| self.repo_digests.first())
                    .cloned()
                    .unwrap_or_else(|| self.id.clone()),
                annotations: std::collections::HashMap::new(),
                ..Default::default()
            }),
            pinned: self.pinned,
        }
    }
}

/// Filesystem usage snapshot returned by `ImageStore::image_fs_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsUsage {
    /// Collection timestamp in nanoseconds since the Unix epoch.
    pub timestamp_nanos: i64,
    /// Directory path identifying the backing filesystem.
    pub mountpoint: PathBuf,
    /// Bytes used on the backing filesystem.
    pub used_bytes: u64,
    /// Inodes used on the backing filesystem.
    pub inodes_used: u64,
}

impl FsUsage {
    /// Converts this usage snapshot into a CRI `proto::cri::FilesystemUsage`.
    pub fn to_proto(&self) -> proto::cri::FilesystemUsage {
        proto::cri::FilesystemUsage {
            timestamp: self.timestamp_nanos,
            fs_id: Some(proto::cri::FilesystemIdentifier {
                mountpoint: self.mountpoint.to_string_lossy().into_owned(),
            }),
            used_bytes: Some(proto::cri::UInt64Value {
                value: self.used_bytes,
            }),
            inodes_used: Some(proto::cri::UInt64Value {
                value: self.inodes_used,
            }),
        }
    }
}

/// Outcome of removing an image reference from `ImageIndex`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalOutcome {
    /// Whether any image or tag entry matched and was modified.
    pub removed: bool,
    /// Layer `diff_id`s no longer referenced by any remaining image.
    pub unreferenced_diff_ids: Vec<String>,
    /// Blob digests (manifests and configs) no longer referenced by any remaining image.
    pub unreferenced_blobs: Vec<String>,
}

/// Persistent OCI image index serialized to `<library_dir>/cri/images/index.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ImageIndex {
    /// Index schema version.
    pub schema_version: u32,
    /// Stored image records keyed by image ID (config digest).
    pub images: BTreeMap<String, ImageRecord>,
}

impl Default for ImageIndex {
    fn default() -> Self {
        Self {
            schema_version: IMAGE_INDEX_SCHEMA_VERSION,
            images: BTreeMap::new(),
        }
    }
}

impl ImageIndex {
    /// Loads the image index from disk, returning an empty index if the file does not exist.
    pub fn load_sync(path: &Path) -> StoreResult<Self> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|source| {
                StoreError::Serialization {
                    context: format!("reading image index {}", path.display()),
                    source,
                }
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                Ok(Self::default())
            }
            Err(err) => Err(StoreError::io(path, err)),
        }
    }

    /// Atomically persists the image index to disk via write-temp, sync, and rename.
    pub async fn save(&self, path: &Path) -> StoreResult<()> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|source| {
            StoreError::Serialization {
                context: format!("encoding image index {}", path.display()),
                source,
            }
        })?;
        atomic_write_bytes(path, &bytes).await
    }

    /// Inserts or merges an `ImageRecord` by its config digest ID.
    ///
    /// When the same image ID already exists, new `repo_tags` and `repo_digests` are merged
    /// without duplicates, and conflicting tags on other image IDs are reassigned to this image.
    pub fn upsert(&mut self, mut record: ImageRecord) -> ImageRecord {
        for tag in &record.repo_tags {
            for (other_id, other) in &mut self.images {
                if other_id != &record.id {
                    other.repo_tags.retain(|t| t != tag);
                }
            }
        }

        if let Some(existing) = self.images.get(&record.id) {
            let mut merged_tags: BTreeSet<String> =
                existing.repo_tags.iter().cloned().collect();
            for tag in &record.repo_tags {
                let _ = merged_tags.insert(tag.clone());
            }
            let mut merged_digests: BTreeSet<String> =
                existing.repo_digests.iter().cloned().collect();
            for digest in &record.repo_digests {
                let _ = merged_digests.insert(digest.clone());
            }
            record.repo_tags = merged_tags.into_iter().collect();
            record.repo_digests = merged_digests.into_iter().collect();
        } else {
            record.repo_tags.sort();
            record.repo_tags.dedup();
            record.repo_digests.sort();
            record.repo_digests.dedup();
        }

        let _ = self.images.insert(record.id.clone(), record.clone());
        record
    }

    /// Finds an image by ID, manifest digest, exact tag/digest, or normalized OCI reference.
    pub fn find_by_ref(&self, image_ref: &str) -> Option<&ImageRecord> {
        let trimmed = image_ref.trim();
        if trimmed.is_empty() {
            return None;
        }

        if let Some(record) = self.images.get(trimmed) {
            return Some(record);
        }

        if trimmed.len() == 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            let prefixed = format!("sha256:{trimmed}");
            if let Some(record) = self.images.get(&prefixed) {
                return Some(record);
            }
        }

        let normalized = normalize_reference_for_lookup(trimmed);

        self.images.values().find(|record| {
            record.id == trimmed
                || record.manifest_digest == trimmed
                || record
                    .manifest_list_digest
                    .as_deref()
                    .is_some_and(|d| d == trimmed)
                || record.repo_tags.iter().any(|t| {
                    t == trimmed
                        || normalized.as_deref().is_some_and(|n| t == n)
                })
                || record.repo_digests.iter().any(|d| {
                    d == trimmed
                        || normalized.as_deref().is_some_and(|n| d == n)
                })
        })
    }

    /// Lists all images, optionally filtered by a CRI image reference filter.
    pub fn list(&self, filter_ref: Option<&str>) -> Vec<ImageRecord> {
        match filter_ref.map(str::trim).filter(|s| !s.is_empty()) {
            Some(reference) => {
                self.find_by_ref(reference).cloned().into_iter().collect()
            }
            None => self.images.values().cloned().collect(),
        }
    }

    /// Removes an image or tag reference and reports unreferenced layers and blobs for GC.
    ///
    /// Removing by tag untags only that tag when other tags still reference the same image ID.
    /// Removing by image ID, manifest digest, or the last remaining tag deletes the image record.
    pub fn remove_by_ref(&mut self, image_ref: &str) -> RemovalOutcome {
        let Some(target) = self.find_by_ref(image_ref).cloned() else {
            return RemovalOutcome {
                removed: false,
                unreferenced_diff_ids: Vec::new(),
                unreferenced_blobs: Vec::new(),
            };
        };

        let trimmed = image_ref.trim();
        let normalized = normalize_reference_for_lookup(trimmed);
        let matched_by_id = target.id == trimmed
            || target.manifest_digest == trimmed
            || target
                .manifest_list_digest
                .as_deref()
                .is_some_and(|d| d == trimmed)
            || format!("sha256:{trimmed}") == target.id;

        if !matched_by_id && let Some(entry) = self.images.get_mut(&target.id) {
            let before = entry.repo_tags.len();
            entry.repo_tags.retain(|t| {
                t != trimmed && normalized.as_deref().is_none_or(|n| t != n)
            });
            if entry.repo_tags.len() < before && !entry.repo_tags.is_empty() {
                return RemovalOutcome {
                    removed: true,
                    unreferenced_diff_ids: Vec::new(),
                    unreferenced_blobs: Vec::new(),
                };
            }
        }

        let _ = self.images.remove(&target.id);

        let unreferenced_diff_ids = self.unreferenced_layers(&target.diff_ids);
        let mut candidate_blobs =
            vec![target.manifest_digest, target.config_digest];
        if let Some(list_digest) = target.manifest_list_digest {
            candidate_blobs.push(list_digest);
        }
        let unreferenced_blobs = self.unreferenced_blobs(&candidate_blobs);

        RemovalOutcome {
            removed: true,
            unreferenced_diff_ids,
            unreferenced_blobs,
        }
    }

    /// Returns all `diff_id`s from `candidates` no longer referenced by any remaining image.
    pub fn unreferenced_layers(&self, candidates: &[String]) -> Vec<String> {
        let referenced: BTreeSet<&str> = self
            .images
            .values()
            .flat_map(|img| img.diff_ids.iter().map(String::as_str))
            .collect();

        let mut seen = BTreeSet::new();
        candidates
            .iter()
            .filter(|diff_id| {
                !referenced.contains(diff_id.as_str())
                    && seen.insert(diff_id.as_str())
            })
            .cloned()
            .collect()
    }

    /// Returns all blob digests from `candidates` no longer referenced by any remaining image.
    pub fn unreferenced_blobs(&self, candidates: &[String]) -> Vec<String> {
        let mut referenced: BTreeSet<&str> = BTreeSet::new();
        for img in self.images.values() {
            let _ = referenced.insert(img.manifest_digest.as_str());
            let _ = referenced.insert(img.config_digest.as_str());
            if let Some(list_digest) = img.manifest_list_digest.as_deref() {
                let _ = referenced.insert(list_digest);
            }
        }

        let mut seen = BTreeSet::new();
        candidates
            .iter()
            .filter(|digest| {
                !referenced.contains(digest.as_str())
                    && seen.insert(digest.as_str())
            })
            .cloned()
            .collect()
    }
}

/// Normalizes a user-supplied image reference into canonical `<registry>/<repository>:<tag>`
/// or `<registry>/<repository>@<digest>` form for index lookup.
pub fn normalize_reference_for_lookup(image_ref: &str) -> Option<String> {
    let parsed: Reference = image_ref.parse().ok()?;
    Some(canonical_reference_string(&parsed))
}

/// Formats a parsed OCI `Reference` with explicit registry and default `latest` tag when untagged.
pub fn canonical_reference_string(reference: &Reference) -> String {
    let registry = reference.resolve_registry();
    let repo = reference.repository();
    if let Some(digest) = reference.digest() {
        format!("{registry}/{repo}@{digest}")
    } else {
        let tag = reference.tag().unwrap_or("latest");
        format!("{registry}/{repo}:{tag}")
    }
}

/// Atomically writes `bytes` to `path` by writing a sibling temp file, fsyncing, and renaming.
pub async fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> StoreResult<()> {
    let parent = path.parent().ok_or_else(|| {
        StoreError::io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "path has no parent directory",
            ),
        )
    })?;
    tokio::fs::create_dir_all(parent)
        .await
        .map_err(|e| StoreError::io(parent, e))?;

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", Uuid::new_v4()));

    let write_result: StoreResult<()> = async {
        let mut file = tokio::fs::File::create(&tmp_path)
            .await
            .map_err(|e| StoreError::io(&tmp_path, e))?;
        file.write_all(bytes)
            .await
            .map_err(|e| StoreError::io(&tmp_path, e))?;
        file.sync_all().await.map_err(|e| StoreError::io(&tmp_path, e))?;
        drop(file);

        tokio::fs::rename(&tmp_path, path)
            .await
            .map_err(|e| StoreError::io(path, e))?;
        Ok(())
    }
    .await;

    if write_result.is_err() {
        let _ = tokio::fs::remove_file(&tmp_path).await;
    }

    write_result
}

/// Removes a directory tree if it exists, ensuring directories are owner-writable first.
///
/// Unpacked OCI layers can contain read-only (`0o555` or `0o000`) directories that reject
/// unprivileged `unlinkat`. This helper adds `0o700` to real directories (never following
/// symlinks) before removing the tree.
pub async fn remove_tree_if_exists(path: &Path) -> StoreResult<()> {
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || remove_tree_if_exists_sync(&target))
        .await?
}

fn remove_tree_if_exists_sync(path: &Path) -> StoreResult<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(());
        }
        Err(err) => return Err(StoreError::io(path, err)),
    };

    if meta.file_type().is_dir() {
        make_dirs_writable_recursive(path);
        match std::fs::remove_dir_all(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::io(path, err)),
        }
    } else {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(StoreError::io(path, err)),
        }
    }
}

fn make_dirs_writable_recursive(dir: &Path) {
    if let Ok(meta) = std::fs::symlink_metadata(dir) {
        if !meta.file_type().is_dir() {
            return;
        }
        let mode = meta.permissions().mode() & 0o7777;
        if (mode & 0o700) != 0o700 {
            let _ = std::fs::set_permissions(
                dir,
                std::fs::Permissions::from_mode(mode | 0o700),
            );
        }
    } else {
        return;
    }

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if let Ok(file_type) = entry.file_type()
                && file_type.is_dir()
            {
                make_dirs_writable_recursive(&entry_path);
            }
        }
    }
}
