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

//! OverlayFS mount manager for CRI container root filesystems.

use crate::cri::store::error::{StoreError, StoreResult};
use crate::cri::store::metadata::StoreLayout;
use nix::errno::Errno;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use std::path::{Path, PathBuf};

/// Computed mount strategy for a container rootfs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverlayMountPlan {
    /// Mount Linux `overlay` filesystem using `options` onto `target`.
    Overlay {
        /// Encoded OverlayFS mount option string (`lowerdir=...[,upperdir=...,workdir=...]`).
        options: String,
        /// Whether the overlay mount is read-only (`MS_RDONLY`, no upper/work directories).
        readonly: bool,
        /// Optional writable upper directory created under `<library_dir>/cri/containers/<id>/upper`.
        upper_dir: Option<PathBuf>,
        /// Optional OverlayFS work directory created under `<library_dir>/cri/containers/<id>/work`.
        work_dir: Option<PathBuf>,
        /// Target bundle rootfs mountpoint.
        target: PathBuf,
    },
    /// Read-only recursive bind mount used for single-layer read-only containers.
    ///
    /// Linux OverlayFS without `upperdir`/`workdir` requires at least two `lowerdir` entries on
    /// kernels before 6.8, so single-layer read-only rootfs uses a read-only bind mount instead.
    ReadOnlyBind {
        /// Single unpacked read-only layer `fs/` directory.
        source: PathBuf,
        /// Target bundle rootfs mountpoint.
        target: PathBuf,
    },
}

/// Manages OverlayFS rootfs mounts and cleanup for CRI containers.
#[derive(Debug, Clone)]
pub struct OverlaySnapshotter {
    layout: StoreLayout,
}

impl OverlaySnapshotter {
    /// Creates an OverlayFS snapshotter backed by `layout`.
    pub fn new(layout: StoreLayout) -> Self {
        Self { layout }
    }

    /// Formats the Linux OverlayFS mount option string from manifest-ordered `layer_dirs`.
    ///
    /// `layer_dirs` must be ordered from base layer to topmost layer (OCI manifest order).
    /// This function reverses the order to produce `lowerdir=<top>:...:<base>`.
    pub fn format_overlay_options(
        layer_dirs: &[PathBuf],
        upper_dir: Option<&Path>,
        work_dir: Option<&Path>,
    ) -> StoreResult<String> {
        if layer_dirs.is_empty() {
            return Err(StoreError::EmptyLayers("<unnamed>".to_string()));
        }

        let mut encoded_lowers = Vec::with_capacity(layer_dirs.len());
        for dir in layer_dirs.iter().rev() {
            encoded_lowers.push(escape_overlay_option_path(dir)?);
        }

        let mut options = format!("lowerdir={}", encoded_lowers.join(":"));
        match (upper_dir, work_dir) {
            (Some(upper), Some(work)) => {
                let encoded_upper = escape_overlay_option_path(upper)?;
                let encoded_work = escape_overlay_option_path(work)?;
                options.push_str(",upperdir=");
                options.push_str(&encoded_upper);
                options.push_str(",workdir=");
                options.push_str(&encoded_work);
            }
            (None, None) => {}
            _ => {
                return Err(StoreError::OverlayMount {
                    target: PathBuf::new(),
                    reason: "upperdir and workdir must both be set or both be omitted"
                        .to_string(),
                });
            }
        }
        Ok(options)
    }

    /// Plans the mount operation for `container_id` without performing syscalls.
    ///
    /// `layer_dirs` are expected in OCI manifest order (`[base_layer, ..., top_layer]`).
    pub fn plan_container_mount(
        &self,
        container_id: &str,
        layer_dirs: &[PathBuf],
        readonly: bool,
    ) -> StoreResult<OverlayMountPlan> {
        let target = self.layout.container_rootfs_dir(container_id)?;
        if layer_dirs.is_empty() {
            return Err(StoreError::EmptyLayers(container_id.to_string()));
        }

        if readonly && layer_dirs.len() == 1 {
            let source = layer_dirs[0].clone();
            let _ = escape_overlay_option_path(&source)?;
            return Ok(OverlayMountPlan::ReadOnlyBind { source, target });
        }

        if readonly {
            let options = Self::format_overlay_options(layer_dirs, None, None)?;
            return Ok(OverlayMountPlan::Overlay {
                options,
                readonly: true,
                upper_dir: None,
                work_dir: None,
                target,
            });
        }

        let upper_dir = self.layout.container_upper_dir(container_id)?;
        let work_dir = self.layout.container_work_dir(container_id)?;
        let options = Self::format_overlay_options(
            layer_dirs,
            Some(&upper_dir),
            Some(&work_dir),
        )?;

        Ok(OverlayMountPlan::Overlay {
            options,
            readonly: false,
            upper_dir: Some(upper_dir),
            work_dir: Some(work_dir),
            target,
        })
    }

    /// Prepares directories and mounts the container rootfs for `container_id`.
    ///
    /// `layer_dirs` must be passed in OCI manifest order (`[base_layer, ..., top_layer]`).
    /// On mount failure, any created container directories are removed before returning an error.
    pub fn prepare_container_rootfs(
        &self,
        container_id: &str,
        layer_dirs: &[PathBuf],
        readonly: bool,
    ) -> StoreResult<PathBuf> {
        let plan =
            self.plan_container_mount(container_id, layer_dirs, readonly)?;

        match plan {
            OverlayMountPlan::Overlay {
                options,
                readonly,
                upper_dir,
                work_dir,
                target,
            } => {
                if let Err(err) = std::fs::create_dir_all(&target) {
                    return Err(StoreError::io(&target, err));
                }
                if let Some(ref upper) = upper_dir
                    && let Err(err) = std::fs::create_dir_all(upper)
                {
                    self.cleanup_dirs_best_effort(container_id);
                    return Err(StoreError::io(upper, err));
                }
                if let Some(ref work) = work_dir
                    && let Err(err) = std::fs::create_dir_all(work)
                {
                    self.cleanup_dirs_best_effort(container_id);
                    return Err(StoreError::io(work, err));
                }

                let flags = if readonly {
                    MsFlags::MS_RDONLY
                } else {
                    MsFlags::empty()
                };

                if let Err(err) = mount(
                    Some("overlay"),
                    &target,
                    Some("overlay"),
                    flags,
                    Some(options.as_str()),
                ) {
                    self.cleanup_dirs_best_effort(container_id);
                    return Err(StoreError::OverlayMount {
                        target,
                        reason: format!("overlay mount failed: {err}"),
                    });
                }

                Ok(target)
            }
            OverlayMountPlan::ReadOnlyBind { source, target } => {
                if let Err(err) = std::fs::create_dir_all(&target) {
                    return Err(StoreError::io(&target, err));
                }

                if let Err(err) = mount(
                    Some(&source),
                    &target,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REC,
                    None::<&str>,
                ) {
                    self.cleanup_dirs_best_effort(container_id);
                    return Err(StoreError::OverlayMount {
                        target,
                        reason: format!(
                            "bind mount from {} failed: {err}",
                            source.display()
                        ),
                    });
                }

                if let Err(err) = mount(
                    None::<&str>,
                    &target,
                    None::<&str>,
                    MsFlags::MS_BIND | MsFlags::MS_REMOUNT | MsFlags::MS_RDONLY,
                    None::<&str>,
                ) {
                    let _ = umount2(&target, MntFlags::MNT_DETACH);
                    self.cleanup_dirs_best_effort(container_id);
                    return Err(StoreError::OverlayMount {
                        target,
                        reason: format!("read-only remount failed: {err}"),
                    });
                }

                Ok(target)
            }
        }
    }

    /// Unmounts the container rootfs with `MNT_DETACH` and removes container upper/work/bundle dirs.
    ///
    /// Cleanup is idempotent when the mountpoint is already unmounted or directories are absent.
    pub fn cleanup_container_rootfs(
        &self,
        container_id: &str,
    ) -> StoreResult<()> {
        let rootfs = self.layout.container_rootfs_dir(container_id)?;
        let state_dir = self.layout.container_state_dir(container_id)?;
        let runtime_dir = self.layout.container_runtime_dir(container_id)?;

        let should_unmount = match is_mountpoint(&rootfs) {
            Some(mounted) => mounted,
            None => rootfs.exists(),
        };

        if should_unmount
            && let Err(err) = umount2(&rootfs, MntFlags::MNT_DETACH)
            && !matches!(err, Errno::EINVAL | Errno::ENOENT)
        {
            return Err(StoreError::OverlayUnmount {
                target: rootfs,
                reason: err.to_string(),
            });
        }

        remove_dir_if_exists(&runtime_dir)?;
        remove_dir_if_exists(&state_dir)?;
        Ok(())
    }

    fn cleanup_dirs_best_effort(&self, container_id: &str) {
        if let Ok(runtime_dir) = self.layout.container_runtime_dir(container_id)
        {
            let _ = std::fs::remove_dir_all(runtime_dir);
        }
        if let Ok(state_dir) = self.layout.container_state_dir(container_id) {
            let _ = std::fs::remove_dir_all(state_dir);
        }
    }
}

fn escape_overlay_option_path(path: &Path) -> StoreResult<String> {
    let raw = path
        .to_str()
        .ok_or_else(|| StoreError::InvalidLayerPath(path.to_path_buf()))?;
    if raw.is_empty() || raw.contains('\0') {
        return Err(StoreError::InvalidLayerPath(path.to_path_buf()));
    }
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '\\' | ':' | ',') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    Ok(escaped)
}

fn remove_dir_if_exists(dir: &Path) -> StoreResult<()> {
    match std::fs::remove_dir_all(dir) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StoreError::io(dir, err)),
    }
}

/// Checks `/proc/self/mountinfo` to determine whether `path` is currently a mountpoint.
///
/// Returns `None` if `/proc/self/mountinfo` cannot be read.
fn is_mountpoint(path: &Path) -> Option<bool> {
    if !path.exists() {
        return Some(false);
    }
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let canonical =
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let target = canonical.to_string_lossy();
    let raw_target = path.to_string_lossy();

    for line in mountinfo.lines() {
        let mut fields = line.split(' ');
        // Field 5 (0-indexed: 4) in /proc/self/mountinfo is the mount point path.
        let Some(mount_point) = fields.nth(4) else {
            continue;
        };
        let unescaped = unescape_mountinfo_path(mount_point);
        if unescaped == target || unescaped == raw_target {
            return Some(true);
        }
    }
    Some(false)
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
