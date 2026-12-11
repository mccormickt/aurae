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

//! Error types for the CRI OCI image store and OverlayFS snapshotter.

use std::path::PathBuf;
use thiserror::Error;

/// Result alias for CRI store operations.
pub type StoreResult<T> = Result<T, StoreError>;

/// Errors returned by CRI image storage, registry pull, layer extraction, and OverlayFS mounts.
#[derive(Debug, Error)]
pub enum StoreError {
    /// Filesystem I/O operation failed.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path associated with the failed I/O operation.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON serialization or deserialization failed.
    #[error("serialization error ({context}): {source}")]
    Serialization {
        /// Operation context describing the JSON document.
        context: String,
        /// Underlying `serde_json` error.
        #[source]
        source: serde_json::Error,
    },

    /// OCI image reference string is invalid.
    #[error("invalid image reference '{reference}': {reason}")]
    InvalidReference {
        /// Original reference string.
        reference: String,
        /// Parse failure reason.
        reason: String,
    },

    /// Content digest string is malformed or uses an unsupported algorithm.
    #[error("invalid digest '{digest}': {reason}")]
    InvalidDigest {
        /// Rejected digest string.
        digest: String,
        /// Validation failure reason.
        reason: String,
    },

    /// Computed SHA-256 digest does not match the expected digest.
    #[error("{kind} digest mismatch: expected {expected}, got {actual}")]
    DigestMismatch {
        /// Artifact kind whose digest failed verification.
        kind: &'static str,
        /// Expected digest value.
        expected: String,
        /// Actual computed digest value.
        actual: String,
    },

    /// OCI registry communication failed.
    #[error("OCI registry error: {0}")]
    Registry(#[from] oci_client::errors::OciDistributionError),

    /// Multi-arch image index does not contain a manifest for the target platform.
    #[error("no manifest found in image index for platform {os}/{arch}")]
    UnsupportedPlatform {
        /// Target operating system.
        os: String,
        /// Target CPU architecture.
        arch: String,
    },

    /// Layer or manifest media type is not supported.
    #[error("unsupported OCI media type '{0}'")]
    UnsupportedMediaType(String),

    /// Manifest layer count differs from image configuration `rootfs.diff_ids` count.
    #[error(
        "manifest layer count ({manifest_layers}) does not match config diff_ids count ({diff_ids})"
    )]
    ManifestLayerCountMismatch {
        /// Number of layer descriptors in the manifest.
        manifest_layers: usize,
        /// Number of `diff_id` entries in the image config.
        diff_ids: usize,
    },

    /// Tar framing or header validation failed during layer extraction.
    #[error("tar framing error: {0}")]
    TarFraming(#[from] tar_framing::FrameError),

    /// Archive member path or link target violates layer containment rules.
    #[error("unsafe archive path '{path}': {reason}")]
    PathSecurity {
        /// Member or target path from the archive.
        path: String,
        /// Security violation reason.
        reason: String,
    },

    /// Confined VFS operation via `pathrs` failed.
    #[error("confined filesystem error for '{path}': {source}")]
    Pathrs {
        /// Relative path inside the layer root.
        path: String,
        /// Underlying `pathrs` error.
        #[source]
        source: pathrs::error::Error,
    },

    /// Requested image does not exist in the local store.
    #[error("image not found: '{0}'")]
    ImageNotFound(String),

    /// OverlayFS or bind mount failed while preparing a container rootfs.
    #[error("failed to mount container rootfs at {target}: {reason}")]
    OverlayMount {
        /// Target rootfs mountpoint.
        target: PathBuf,
        /// Failure details.
        reason: String,
    },

    /// Unmounting a container rootfs failed.
    #[error("failed to unmount container rootfs at {target}: {reason}")]
    OverlayUnmount {
        /// Target rootfs mountpoint.
        target: PathBuf,
        /// Failure details.
        reason: String,
    },

    /// Container identifier contains unsafe path characters.
    #[error("invalid container ID '{0}'")]
    InvalidContainerId(String),

    /// Layer path cannot be encoded into OverlayFS mount options.
    #[error("invalid layer path for OverlayFS mount: {0}")]
    InvalidLayerPath(PathBuf),

    /// Container rootfs preparation was requested without any layers.
    #[error("cannot prepare rootfs for container '{0}' with zero layers")]
    EmptyLayers(String),

    /// Querying filesystem statistics failed.
    #[error("statvfs failed for {path}: {source}")]
    Statvfs {
        /// Directory queried with `statvfs`.
        path: PathBuf,
        /// Underlying `nix` error.
        #[source]
        source: nix::Error,
    },

    /// Blocking background task panicked or was cancelled.
    #[error("store background task failed: {0}")]
    TaskJoin(#[from] tokio::task::JoinError),
}

impl StoreError {
    /// Construct an I/O error attached to a path.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io { path: path.into(), source }
    }
}
