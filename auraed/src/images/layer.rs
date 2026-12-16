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

//! Strict async OCI layer extraction using `tar-framing` and `pathrs`.

use super::error::{StoreError, StoreResult};
use async_compression::tokio::bufread::{GzipDecoder, ZstdDecoder};
use nix::errno::Errno;
use nix::fcntl::AtFlags;
use nix::sys::stat::{
    FchmodatFlags, Mode, UtimensatFlags, fchmod, fchmodat, futimens, makedev,
    utimensat,
};
use nix::sys::time::{TimeSpec, TimeValLike};
use nix::unistd::{Gid, Uid, fchown, fchownat};
use pathrs::flags::OpenFlags;
use pathrs::{InodeType, Root};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::Permissions;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use tar_framing::logical::{MemberExtensions, MemberFrame, TarReader};
use tar_framing::{
    PaxKeyword, PaxKind, PaxRecord, PaxValue, StreamPolicy, TrailingDataPolicy,
    UstarKind,
};
use tokio::io::{AsyncRead, AsyncWriteExt, BufReader, ReadBuf};
use tracing::{debug, warn};
use xattr::FileExt;

const OPAQUE_WHITEOUT_NAME: &str = ".wh..wh..opq";
const WHITEOUT_PREFIX: &str = ".wh.";
const AUFS_META_PREFIX: &str = ".wh..wh.";
const TRUSTED_OVERLAY_OPAQUE: &str = "trusted.overlay.opaque";
const USER_OVERLAY_OPAQUE: &str = "user.overlay.opaque";
const PAYLOAD_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_FILE_MODE: u32 = 0o644;
const DEFAULT_DIR_MODE: u32 = 0o755;

/// Supported compression encodings for OCI and Docker image layer blobs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LayerCompression {
    /// Uncompressed tar archive.
    Uncompressed,
    /// Gzip-compressed tar archive.
    Gzip,
    /// Zstandard-compressed tar archive.
    Zstd,
}

impl LayerCompression {
    /// Detects layer compression from an OCI or Docker layer descriptor `mediaType`.
    pub fn from_media_type(media_type: &str) -> StoreResult<Self> {
        match media_type {
            "application/vnd.oci.image.layer.v1.tar"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar"
            | "application/vnd.docker.image.rootfs.diff.tar" => {
                Ok(Self::Uncompressed)
            }
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => {
                Ok(Self::Gzip)
            }
            "application/vnd.oci.image.layer.v1.tar+zstd"
            | "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd"
            | "application/vnd.docker.image.rootfs.diff.tar.zstd" => {
                Ok(Self::Zstd)
            }
            other => Err(StoreError::UnsupportedMediaType(other.to_string())),
        }
    }
}

/// Statistics and verified digests produced by extracting one OCI layer stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerExtractionStats {
    /// Verified compressed stream SHA-256 digest (`sha256:<hex>`).
    pub compressed_digest: String,
    /// Number of compressed bytes read from the source stream.
    pub compressed_size: u64,
    /// Verified uncompressed tar SHA-256 digest (`sha256:<hex>`).
    pub diff_id: String,
    /// Number of uncompressed tar bytes processed.
    pub uncompressed_size: u64,
    /// Total regular-file payload bytes written to disk.
    pub unpacked_bytes: u64,
}

/// Strategy for translating OCI whiteout entries into filesystem markers inside a layer root.
pub trait WhiteoutHandler: Send + Sync {
    /// Creates an OverlayFS whiteout entry at `target_rel` inside `root` for `.wh.<name>`.
    fn create_whiteout(
        &self,
        root: &Root,
        target_rel: &Path,
    ) -> StoreResult<()>;

    /// Marks `dir_rel` inside `root` as an opaque OverlayFS directory for `.wh..wh..opq`.
    fn mark_opaque_dir(&self, root: &Root, dir_rel: &Path) -> StoreResult<()>;
}

/// Linux OverlayFS whiteout implementation using `char(0, 0)` devices and opaque xattrs.
#[derive(Debug, Default, Clone, Copy)]
pub struct KernelOverlayWhiteoutHandler;

impl WhiteoutHandler for KernelOverlayWhiteoutHandler {
    fn create_whiteout(
        &self,
        root: &Root,
        target_rel: &Path,
    ) -> StoreResult<()> {
        let dev = makedev(0, 0);
        let inode =
            InodeType::CharacterDevice(Permissions::from_mode(0o000), dev);
        root.create(target_rel, &inode).map_err(|source| StoreError::Pathrs {
            path: target_rel.display().to_string(),
            source,
        })
    }

    fn mark_opaque_dir(&self, root: &Root, dir_rel: &Path) -> StoreResult<()> {
        let lookup = if dir_rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            dir_rel
        };
        let handle = root.resolve(lookup).map_err(|source| {
            StoreError::Pathrs { path: lookup.display().to_string(), source }
        })?;
        let dir_file = handle
            .reopen(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY)
            .map_err(|source| StoreError::Pathrs {
                path: lookup.display().to_string(),
                source,
            })?;

        match dir_file.set_xattr(TRUSTED_OVERLAY_OPAQUE, b"y") {
            Ok(()) => Ok(()),
            Err(err) if is_xattr_privilege_error(&err) => {
                debug!(
                    path = %lookup.display(),
                    error = %err,
                    "falling back to user.overlay.opaque xattr without CAP_SYS_ADMIN"
                );
                dir_file.set_xattr(USER_OVERLAY_OPAQUE, b"y").map_err(
                    |fallback_err| StoreError::io(lookup, fallback_err),
                )
            }
            Err(err) => Err(StoreError::io(lookup, err)),
        }
    }
}

/// Streams, verifies, decompresses, and extracts an OCI layer archive into `dest_fs`.
///
/// Both the compressed stream digest and the uncompressed tar `diff_id` are computed on the fly
/// and checked against `expected_compressed_digest` and `expected_diff_id` when supplied.
pub async fn extract_layer_stream<R: AsyncRead + Unpin>(
    reader: R,
    compression: LayerCompression,
    expected_compressed_digest: Option<&str>,
    expected_diff_id: Option<&str>,
    dest_fs: &Path,
) -> StoreResult<LayerExtractionStats> {
    extract_layer_stream_with_whiteout_handler(
        reader,
        compression,
        expected_compressed_digest,
        expected_diff_id,
        dest_fs,
        &KernelOverlayWhiteoutHandler,
    )
    .await
}

/// Streams, verifies, decompresses, and extracts an OCI layer archive with a custom whiteout handler.
pub async fn extract_layer_stream_with_whiteout_handler<
    R: AsyncRead + Unpin,
>(
    reader: R,
    compression: LayerCompression,
    expected_compressed_digest: Option<&str>,
    expected_diff_id: Option<&str>,
    dest_fs: &Path,
    whiteouts: &dyn WhiteoutHandler,
) -> StoreResult<LayerExtractionStats> {
    let compressed_hasher = Sha256Reader::new(reader);

    let (
        unpacked_bytes,
        diff_id,
        uncompressed_size,
        compressed_digest,
        compressed_size,
    ) = match compression {
        LayerCompression::Uncompressed => {
            let mut hasher = compressed_hasher;
            let unpacked_bytes =
                extract_uncompressed_tar(&mut hasher, dest_fs, whiteouts)
                    .await?;
            drain_to_eof(&mut hasher, dest_fs).await?;
            let (digest, size) = hasher.finalize();
            (unpacked_bytes, digest.clone(), size, digest, size)
        }
        LayerCompression::Gzip => {
            let buf_reader = BufReader::new(compressed_hasher);
            let mut decoder = GzipDecoder::new(buf_reader);
            decoder.multiple_members(true);
            let mut uncompressed_hasher = Sha256Reader::new(decoder);
            let unpacked_bytes = extract_uncompressed_tar(
                &mut uncompressed_hasher,
                dest_fs,
                whiteouts,
            )
            .await?;
            drain_to_eof(&mut uncompressed_hasher, dest_fs).await?;
            let (diff_id, uncompressed_size, decoder) =
                uncompressed_hasher.finalize_into_inner();
            let mut compressed_hasher = decoder.into_inner().into_inner();
            drain_to_eof(&mut compressed_hasher, dest_fs).await?;
            let (compressed_digest, compressed_size) =
                compressed_hasher.finalize();
            (
                unpacked_bytes,
                diff_id,
                uncompressed_size,
                compressed_digest,
                compressed_size,
            )
        }
        LayerCompression::Zstd => {
            let buf_reader = BufReader::new(compressed_hasher);
            let mut decoder = ZstdDecoder::new(buf_reader);
            decoder.multiple_members(true);
            let mut uncompressed_hasher = Sha256Reader::new(decoder);
            let unpacked_bytes = extract_uncompressed_tar(
                &mut uncompressed_hasher,
                dest_fs,
                whiteouts,
            )
            .await?;
            drain_to_eof(&mut uncompressed_hasher, dest_fs).await?;
            let (diff_id, uncompressed_size, decoder) =
                uncompressed_hasher.finalize_into_inner();
            let mut compressed_hasher = decoder.into_inner().into_inner();
            drain_to_eof(&mut compressed_hasher, dest_fs).await?;
            let (compressed_digest, compressed_size) =
                compressed_hasher.finalize();
            (
                unpacked_bytes,
                diff_id,
                uncompressed_size,
                compressed_digest,
                compressed_size,
            )
        }
    };

    if let Some(expected) = expected_compressed_digest
        && compressed_digest != expected
    {
        return Err(StoreError::DigestMismatch {
            kind: "compressed layer",
            expected: expected.to_string(),
            actual: compressed_digest,
        });
    }

    if let Some(expected) = expected_diff_id
        && diff_id != expected
    {
        return Err(StoreError::DigestMismatch {
            kind: "uncompressed diff_id",
            expected: expected.to_string(),
            actual: diff_id,
        });
    }

    Ok(LayerExtractionStats {
        compressed_digest,
        compressed_size,
        diff_id,
        uncompressed_size,
        unpacked_bytes,
    })
}

async fn drain_to_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    context_path: &Path,
) -> StoreResult<()> {
    let mut sink = tokio::io::sink();
    let _ = tokio::io::copy(reader, &mut sink)
        .await
        .map_err(|e| StoreError::io(context_path, e))?;
    Ok(())
}

/// Async reader wrapper computing a streaming SHA-256 digest and byte count.
///
/// Once EOF is observed, subsequent reads return `Ok(())` with 0 bytes without
/// polling the inner reader again (preserving single-EOF stream invariants such
/// as `oci_client`'s `VerifyingStream`).
pub(super) struct Sha256Reader<R> {
    inner: R,
    hasher: Sha256,
    bytes_read: u64,
    eof: bool,
}

impl<R> Sha256Reader<R> {
    pub(super) fn new(inner: R) -> Self {
        Self { inner, hasher: Sha256::new(), bytes_read: 0, eof: false }
    }

    pub(super) fn finalize(self) -> (String, u64) {
        let digest = format!("sha256:{}", hex::encode(self.hasher.finalize()));
        (digest, self.bytes_read)
    }

    fn finalize_into_inner(self) -> (String, u64, R) {
        let digest = format!("sha256:{}", hex::encode(self.hasher.finalize()));
        (digest, self.bytes_read, self.inner)
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for Sha256Reader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.eof || buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let newly_filled = &buf.filled()[before..];
            if newly_filled.is_empty() {
                this.eof = true;
            } else {
                this.hasher.update(newly_filled);
                this.bytes_read =
                    this.bytes_read.saturating_add(newly_filled.len() as u64);
            }
        }
        poll
    }
}

struct DeferredDirMeta {
    rel_path: PathBuf,
    depth: usize,
    meta: EntryMetadata,
}

struct EntryMetadata {
    mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
    mtime: Option<u64>,
    xattrs: BTreeMap<String, Vec<u8>>,
}

fn oci_tar_policy() -> StreamPolicy {
    StreamPolicy::default()
        .trailing_data_policy(TrailingDataPolicy::Ignore)
        .allow_pax_base256_uid_and_gid(true)
        .allow_header_uname_and_gname_without_terminator(true)
        .allow_gnu_extensions_without_terminator(true)
}

async fn extract_uncompressed_tar<R: AsyncRead + Unpin>(
    reader: R,
    dest_fs: &Path,
    whiteouts: &dyn WhiteoutHandler,
) -> StoreResult<u64> {
    std::fs::create_dir_all(dest_fs).map_err(|e| StoreError::io(dest_fs, e))?;
    let root = Root::open(dest_fs).map_err(|source| StoreError::Pathrs {
        path: dest_fs.display().to_string(),
        source,
    })?;

    let mut tar = TarReader::new(reader).with_policy(oci_tar_policy());
    let mut global_xattrs: BTreeMap<String, Option<Vec<u8>>> = BTreeMap::new();
    let mut deferred_dirs: Vec<DeferredDirMeta> = Vec::new();
    let mut chunk_buf: Vec<u8> = Vec::with_capacity(PAYLOAD_CHUNK_SIZE);
    let mut unpacked_bytes: u64 = 0;

    while let Some(mut member) = tar.next_frame().await? {
        let kind = member.header.kind;
        let raw_path = member.effective_path()?.to_vec();
        let meta = extract_member_metadata(&member, &mut global_xattrs);

        let normalized = normalize_member_path(&raw_path, kind)?;
        let Some(rel_path) = normalized else {
            // Root directory entry (`.` or `/`).
            deferred_dirs.push(DeferredDirMeta {
                rel_path: PathBuf::new(),
                depth: 0,
                meta,
            });
            member.payload.skip().await?;
            continue;
        };

        let file_name = rel_path.file_name().and_then(|n| n.to_str());
        let parent_rel = rel_path.parent().unwrap_or_else(|| Path::new(""));

        if let Some(name) = file_name {
            if name == OPAQUE_WHITEOUT_NAME {
                ensure_parent_dirs(&root, parent_rel)?;
                whiteouts.mark_opaque_dir(&root, parent_rel)?;
                member.payload.skip().await?;
                continue;
            }
            if name.starts_with(AUFS_META_PREFIX) {
                member.payload.skip().await?;
                continue;
            }
            if let Some(target_name) = name.strip_prefix(WHITEOUT_PREFIX) {
                if target_name.is_empty()
                    || target_name == "."
                    || target_name == ".."
                {
                    return Err(StoreError::PathSecurity {
                        path: String::from_utf8_lossy(&raw_path).into_owned(),
                        reason: "invalid OCI whiteout target name".to_string(),
                    });
                }
                ensure_parent_dirs(&root, parent_rel)?;
                let target_rel = parent_rel.join(target_name);
                remove_existing_entry(&root, &target_rel)?;
                prune_deferred_dirs(&mut deferred_dirs, &target_rel);
                whiteouts.create_whiteout(&root, &target_rel)?;
                member.payload.skip().await?;
                continue;
            }
        }

        match kind {
            UstarKind::Directory => {
                ensure_parent_dirs(&root, parent_rel)?;
                ensure_directory_entry(&root, &rel_path, meta.mode)?;
                deferred_dirs.retain(|d| d.rel_path != rel_path);
                let depth = rel_path.components().count();
                deferred_dirs.push(DeferredDirMeta { rel_path, depth, meta });
                member.payload.skip().await?;
            }
            UstarKind::Regular | UstarKind::Contiguous => {
                ensure_parent_dirs(&root, parent_rel)?;
                remove_existing_entry(&root, &rel_path)?;
                prune_deferred_dirs(&mut deferred_dirs, &rel_path);

                let std_file = root
                    .create_file(
                        &rel_path,
                        OpenFlags::O_WRONLY
                            | OpenFlags::O_CREAT
                            | OpenFlags::O_EXCL
                            | OpenFlags::O_NOFOLLOW,
                        &Permissions::from_mode(0o600),
                    )
                    .map_err(|source| StoreError::Pathrs {
                        path: rel_path.display().to_string(),
                        source,
                    })?;

                let mut async_file = tokio::fs::File::from_std(std_file);
                while member
                    .payload
                    .next_chunk(&mut chunk_buf, PAYLOAD_CHUNK_SIZE)
                    .await?
                {
                    async_file
                        .write_all(&chunk_buf)
                        .await
                        .map_err(|e| StoreError::io(&rel_path, e))?;
                    unpacked_bytes =
                        unpacked_bytes.saturating_add(chunk_buf.len() as u64);
                }
                async_file
                    .flush()
                    .await
                    .map_err(|e| StoreError::io(&rel_path, e))?;
                let std_file = async_file.into_std().await;

                apply_fd_metadata(
                    &std_file,
                    &rel_path,
                    &meta,
                    DEFAULT_FILE_MODE,
                )?;
            }
            UstarKind::SymbolicLink => {
                let raw_link = member.effective_link_path()?.to_vec();
                if raw_link.is_empty() {
                    return Err(StoreError::PathSecurity {
                        path: rel_path.display().to_string(),
                        reason: "symbolic link target is empty".to_string(),
                    });
                }
                ensure_parent_dirs(&root, parent_rel)?;
                remove_existing_entry(&root, &rel_path)?;
                prune_deferred_dirs(&mut deferred_dirs, &rel_path);

                // Preserve symlink target verbatim (including absolute paths like `/bin/busybox`).
                let target =
                    PathBuf::from(OsStr::from_bytes(&raw_link).to_os_string());
                root.create(&rel_path, &InodeType::Symlink(target)).map_err(
                    |source| StoreError::Pathrs {
                        path: rel_path.display().to_string(),
                        source,
                    },
                )?;
                apply_non_follow_metadata(
                    &root, parent_rel, &rel_path, &meta, false,
                )?;
                member.payload.skip().await?;
            }
            UstarKind::HardLink => {
                let raw_link = member.effective_link_path()?.to_vec();
                let target_rel = normalize_hardlink_target(&raw_link)?;
                ensure_parent_dirs(&root, parent_rel)?;
                remove_existing_entry(&root, &rel_path)?;
                prune_deferred_dirs(&mut deferred_dirs, &rel_path);
                root.create(&rel_path, &InodeType::Hardlink(target_rel))
                    .map_err(|source| StoreError::Pathrs {
                        path: rel_path.display().to_string(),
                        source,
                    })?;
                member.payload.skip().await?;
            }
            UstarKind::Fifo => {
                ensure_parent_dirs(&root, parent_rel)?;
                remove_existing_entry(&root, &rel_path)?;
                prune_deferred_dirs(&mut deferred_dirs, &rel_path);
                let mode = meta.mode.unwrap_or(DEFAULT_FILE_MODE) & 0o7777;
                root.create(
                    &rel_path,
                    &InodeType::Fifo(Permissions::from_mode(mode)),
                )
                .map_err(|source| StoreError::Pathrs {
                    path: rel_path.display().to_string(),
                    source,
                })?;
                apply_non_follow_metadata(
                    &root, parent_rel, &rel_path, &meta, true,
                )?;
                member.payload.skip().await?;
            }
            UstarKind::CharacterDevice | UstarKind::BlockDevice => {
                warn!(
                    path = %rel_path.display(),
                    kind = ?kind,
                    "skipping device node entry in OCI layer tar"
                );
                member.payload.skip().await?;
            }
        }
    }

    // Apply directory ownership, exact modes, xattrs, and mtimes bottom-up so read-only
    // directories do not block child creation and child writes do not clobber parent mtime.
    deferred_dirs.sort_by(|a, b| b.depth.cmp(&a.depth));
    for dir in deferred_dirs {
        let (lookup, handle) = if dir.rel_path.as_os_str().is_empty() {
            let root_path = Path::new(".");
            let handle = root.resolve(root_path).map_err(|source| {
                StoreError::Pathrs {
                    path: root_path.display().to_string(),
                    source,
                }
            })?;
            (root_path, handle)
        } else {
            let path = dir.rel_path.as_path();
            let handle = root.resolve_nofollow(path).map_err(|source| {
                StoreError::Pathrs { path: path.display().to_string(), source }
            })?;
            (path, handle)
        };
        let dir_file = handle
            .reopen(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY)
            .map_err(|source| StoreError::Pathrs {
                path: lookup.display().to_string(),
                source,
            })?;
        apply_fd_metadata(&dir_file, lookup, &dir.meta, DEFAULT_DIR_MODE)?;
    }

    Ok(unpacked_bytes)
}

fn prune_deferred_dirs(
    deferred_dirs: &mut Vec<DeferredDirMeta>,
    removed_rel: &Path,
) {
    if removed_rel.as_os_str().is_empty() {
        return;
    }
    deferred_dirs.retain(|dir| !dir.rel_path.starts_with(removed_rel));
}

fn extract_member_metadata<R>(
    member: &MemberFrame<'_, R>,
    global_xattrs: &mut BTreeMap<String, Option<Vec<u8>>>,
) -> EntryMetadata {
    let mut uid = member.header.uid;
    let mut gid = member.header.gid;
    let mut mtime = member.header.mtime;
    let mut xattrs: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    if let MemberExtensions::Pax(pax) = &member.extensions {
        if let Some(PaxRecord::Uid(val)) =
            pax.effective_record(&PaxKeyword::Uid)
        {
            uid = match val {
                PaxValue::Value(v) => Some(*v),
                PaxValue::Deleted => None,
            };
        }
        if let Some(PaxRecord::Gid(val)) =
            pax.effective_record(&PaxKeyword::Gid)
        {
            gid = match val {
                PaxValue::Value(v) => Some(*v),
                PaxValue::Deleted => None,
            };
        }
        if let Some(PaxRecord::Mtime(val)) =
            pax.effective_record(&PaxKeyword::Mtime)
        {
            mtime = match val {
                PaxValue::Value(v) => Some(*v),
                PaxValue::Deleted => None,
            };
        }

        let mut local_xattrs: BTreeMap<String, Option<Vec<u8>>> =
            BTreeMap::new();
        for ext in pax.extensions() {
            for record in ext.records() {
                if let PaxRecord::Vendor { vendor, name, value } = record
                    && vendor.as_ref() == "SCHILY"
                    && let Some(attr_name) = name.strip_prefix("xattr.")
                    && !attr_name.is_empty()
                {
                    let attr_val = match value {
                        PaxValue::Value(bytes) => Some(bytes.to_vec()),
                        PaxValue::Deleted => None,
                    };
                    match ext.kind {
                        PaxKind::Global => {
                            let _ = global_xattrs
                                .insert(attr_name.to_string(), attr_val);
                        }
                        PaxKind::Local => {
                            let _ = local_xattrs
                                .insert(attr_name.to_string(), attr_val);
                        }
                    }
                }
            }
        }

        for (name, val) in global_xattrs.iter() {
            if let Some(bytes) = val {
                let _ = xattrs.insert(name.clone(), bytes.clone());
            }
        }
        for (name, val) in local_xattrs {
            match val {
                Some(bytes) => {
                    let _ = xattrs.insert(name, bytes);
                }
                None => {
                    let _ = xattrs.remove(&name);
                }
            }
        }
    }

    EntryMetadata {
        mode: member.header.mode.map(|m| (m as u32) & 0o7777),
        uid: uid.and_then(|v| u32::try_from(v).ok()),
        gid: gid.and_then(|v| u32::try_from(v).ok()),
        mtime,
        xattrs,
    }
}

/// Validates and normalizes an archive member path relative to the layer root.
///
/// Returns `Ok(None)` for root directory entries (`.`, `./`, `/`).
/// Rejects any `..` traversal component or non-directory path ending with `/`.
pub(crate) fn normalize_member_path(
    raw_path: &[u8],
    kind: UstarKind,
) -> StoreResult<Option<PathBuf>> {
    if raw_path.is_empty() || raw_path.contains(&0) {
        return Err(StoreError::PathSecurity {
            path: String::from_utf8_lossy(raw_path).into_owned(),
            reason: "empty path or embedded NUL byte".to_string(),
        });
    }

    let has_trailing_slash = raw_path.ends_with(b"/");
    if has_trailing_slash && kind != UstarKind::Directory {
        return Err(StoreError::PathSecurity {
            path: String::from_utf8_lossy(raw_path).into_owned(),
            reason: "non-directory member path ends with '/'".to_string(),
        });
    }

    let path = Path::new(OsStr::from_bytes(raw_path));
    let mut cleaned = PathBuf::new();

    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => cleaned.push(part),
            Component::ParentDir => {
                return Err(StoreError::PathSecurity {
                    path: String::from_utf8_lossy(raw_path).into_owned(),
                    reason: "parent directory traversal ('..') is forbidden"
                        .to_string(),
                });
            }
            Component::Prefix(_) => {
                return Err(StoreError::PathSecurity {
                    path: String::from_utf8_lossy(raw_path).into_owned(),
                    reason: "path prefix is forbidden".to_string(),
                });
            }
        }
    }

    if cleaned.as_os_str().is_empty() {
        if kind == UstarKind::Directory {
            return Ok(None);
        }
        return Err(StoreError::PathSecurity {
            path: String::from_utf8_lossy(raw_path).into_owned(),
            reason: "non-directory member resolves to layer root".to_string(),
        });
    }

    Ok(Some(cleaned))
}

/// Validates and normalizes an archive hardlink target relative to the layer root.
pub(crate) fn normalize_hardlink_target(
    raw_target: &[u8],
) -> StoreResult<PathBuf> {
    if raw_target.is_empty()
        || raw_target.contains(&0)
        || raw_target.ends_with(b"/")
    {
        return Err(StoreError::PathSecurity {
            path: String::from_utf8_lossy(raw_target).into_owned(),
            reason: "invalid hardlink target path".to_string(),
        });
    }

    let path = Path::new(OsStr::from_bytes(raw_target));
    let mut cleaned = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(part) => cleaned.push(part),
            Component::ParentDir | Component::Prefix(_) => {
                return Err(StoreError::PathSecurity {
                    path: String::from_utf8_lossy(raw_target).into_owned(),
                    reason: "hardlink target contains forbidden traversal"
                        .to_string(),
                });
            }
        }
    }

    if cleaned.as_os_str().is_empty() {
        return Err(StoreError::PathSecurity {
            path: String::from_utf8_lossy(raw_target).into_owned(),
            reason: "hardlink target resolves to layer root".to_string(),
        });
    }

    Ok(cleaned)
}

fn ensure_parent_dirs(root: &Root, parent_rel: &Path) -> StoreResult<()> {
    if parent_rel.as_os_str().is_empty() {
        return Ok(());
    }
    let _ = root
        .mkdir_all(parent_rel, &Permissions::from_mode(DEFAULT_DIR_MODE))
        .map_err(|source| StoreError::Pathrs {
            path: parent_rel.display().to_string(),
            source,
        })?;
    Ok(())
}

fn ensure_directory_entry(
    root: &Root,
    rel_path: &Path,
    mode: Option<u32>,
) -> StoreResult<()> {
    // Keep directories owner-writable during extraction; final exact mode is applied at the end.
    let working_mode = (mode.unwrap_or(DEFAULT_DIR_MODE) & 0o7777) | 0o700;
    match root.create(
        rel_path,
        &InodeType::Directory(Permissions::from_mode(working_mode)),
    ) {
        Ok(()) => Ok(()),
        Err(err) if is_pathrs_already_exists(&err) => {
            if let Ok(handle) = root.resolve_nofollow(rel_path)
                && handle
                    .reopen(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY)
                    .is_ok()
            {
                return Ok(());
            }
            root.remove_all(rel_path).map_err(|source| StoreError::Pathrs {
                path: rel_path.display().to_string(),
                source,
            })?;
            root.create(
                rel_path,
                &InodeType::Directory(Permissions::from_mode(working_mode)),
            )
            .map_err(|source| StoreError::Pathrs {
                path: rel_path.display().to_string(),
                source,
            })
        }
        Err(source) => Err(StoreError::Pathrs {
            path: rel_path.display().to_string(),
            source,
        }),
    }
}

fn remove_existing_entry(root: &Root, rel_path: &Path) -> StoreResult<()> {
    match root.resolve_nofollow(rel_path) {
        Ok(_) => root.remove_all(rel_path).map_err(|source| {
            StoreError::Pathrs { path: rel_path.display().to_string(), source }
        }),
        Err(err) if is_pathrs_not_found(&err) => Ok(()),
        Err(source) => Err(StoreError::Pathrs {
            path: rel_path.display().to_string(),
            source,
        }),
    }
}

fn apply_fd_metadata(
    file: &std::fs::File,
    rel_path: &Path,
    meta: &EntryMetadata,
    default_mode: u32,
) -> StoreResult<()> {
    // 1. Apply ownership first so subsequent fchmod and xattr writes are not cleared by chown.
    if meta.uid.is_some() || meta.gid.is_some() {
        let uid = meta.uid.map(Uid::from_raw);
        let gid = meta.gid.map(Gid::from_raw);
        if let Err(err) = fchown(file, uid, gid) {
            if matches!(err, Errno::EPERM | Errno::EINVAL) {
                debug!(
                    path = %rel_path.display(),
                    uid = ?meta.uid,
                    gid = ?meta.gid,
                    error = %err,
                    "ignoring unprivileged fchown failure"
                );
            } else {
                return Err(StoreError::io(rel_path, err.into()));
            }
        }
    }

    // 2. Apply full 12-bit Unix mode (setuid/setgid/sticky + rwx), bypassing process umask.
    let mode_bits = meta.mode.unwrap_or(default_mode) & 0o7777;
    if let Err(err) = fchmod(file, Mode::from_bits_truncate(mode_bits)) {
        return Err(StoreError::io(rel_path, err.into()));
    }

    // 3. Apply PAX SCHILY.xattr.* records after chown so security.capability is preserved.
    for (name, value) in &meta.xattrs {
        if let Err(err) = file.set_xattr(name, value) {
            if is_xattr_ignorable_error(&err, name) {
                debug!(
                    path = %rel_path.display(),
                    xattr = %name,
                    error = %err,
                    "skipping xattr unsupported in current privilege context"
                );
            } else {
                return Err(StoreError::io(rel_path, err));
            }
        }
    }

    // 4. Apply modification time last so writes and xattr updates do not overwrite mtime.
    if let Some(mtime) = meta.mtime
        && let Ok(secs) = i64::try_from(mtime)
    {
        let ts = TimeSpec::seconds(secs);
        if let Err(err) = futimens(file, &ts, &ts) {
            return Err(StoreError::io(rel_path, err.into()));
        }
    }

    Ok(())
}

fn apply_non_follow_metadata(
    root: &Root,
    parent_rel: &Path,
    rel_path: &Path,
    meta: &EntryMetadata,
    apply_mode: bool,
) -> StoreResult<()> {
    let Some(leaf_name) = rel_path.file_name() else {
        return Ok(());
    };
    let parent_lookup = if parent_rel.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_rel
    };
    let parent_handle = root.resolve(parent_lookup).map_err(|source| {
        StoreError::Pathrs { path: parent_lookup.display().to_string(), source }
    })?;
    let parent_dir = parent_handle
        .reopen(OpenFlags::O_RDONLY | OpenFlags::O_DIRECTORY)
        .map_err(|source| StoreError::Pathrs {
            path: parent_lookup.display().to_string(),
            source,
        })?;
    let leaf_os = OsString::from(leaf_name);

    if meta.uid.is_some() || meta.gid.is_some() {
        let uid = meta.uid.map(Uid::from_raw);
        let gid = meta.gid.map(Gid::from_raw);
        if let Err(err) = fchownat(
            &parent_dir,
            leaf_os.as_os_str(),
            uid,
            gid,
            AtFlags::AT_SYMLINK_NOFOLLOW,
        ) {
            if matches!(err, Errno::EPERM | Errno::EINVAL) {
                debug!(
                    path = %rel_path.display(),
                    error = %err,
                    "ignoring unprivileged fchownat failure"
                );
            } else {
                return Err(StoreError::io(rel_path, err.into()));
            }
        }
    }

    if apply_mode
        && let Some(mode_bits) = meta.mode
        && let Err(err) = fchmodat(
            &parent_dir,
            leaf_os.as_os_str(),
            Mode::from_bits_truncate(mode_bits & 0o7777),
            FchmodatFlags::FollowSymlink,
        )
    {
        return Err(StoreError::io(rel_path, err.into()));
    }

    if let Some(mtime) = meta.mtime
        && let Ok(secs) = i64::try_from(mtime)
    {
        let ts = TimeSpec::seconds(secs);
        if let Err(err) = utimensat(
            &parent_dir,
            leaf_os.as_os_str(),
            &ts,
            &ts,
            UtimensatFlags::NoFollowSymlink,
        ) {
            return Err(StoreError::io(rel_path, err.into()));
        }
    }

    Ok(())
}

fn is_pathrs_not_found(err: &pathrs::error::Error) -> bool {
    err.kind() == pathrs::error::ErrorKind::OsError(Some(Errno::ENOENT as i32))
}

fn is_pathrs_already_exists(err: &pathrs::error::Error) -> bool {
    err.kind() == pathrs::error::ErrorKind::OsError(Some(Errno::EEXIST as i32))
}

fn is_xattr_privilege_error(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(code) if code == Errno::EPERM as i32 || code == Errno::EACCES as i32
    )
}

fn is_xattr_ignorable_error(err: &std::io::Error, name: &str) -> bool {
    let privileged_ns = name.starts_with("trusted.")
        || name.starts_with("security.")
        || name.starts_with("system.");
    let code = err.raw_os_error();
    if privileged_ns
        && matches!(
            code,
            Some(c) if c == Errno::EPERM as i32 || c == Errno::EACCES as i32
        )
    {
        return true;
    }
    matches!(
        code,
        Some(c) if c == Errno::EOPNOTSUPP as i32 || c == Errno::ENOTSUP as i32
    )
}
