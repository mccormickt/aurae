// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

use std::{
    fs::{DirBuilder, File},
    io::{self, Read},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use nix::errno::Errno;
use nix::unistd::{Whence, lseek};
use proto::vms::{DriveMount, RootDrive, VirtualMachine};
use tonic::Status;

/// Only `dir` is owned by this pod. Neither the shared kernel nor the
/// pristine image is ever opened for writing or removed by teardown.
#[derive(Debug)]
pub(super) struct Files {
    dir: PathBuf,
    kernel: PathBuf,
    template: PathBuf,
}

impl Files {
    pub(super) fn sources(vm_dir: &Path) -> Result<(PathBuf, PathBuf), Status> {
        let vm_dir = vm_dir.canonicalize().map_err(missing_artifact)?;
        let artifact = |name: &str| {
            let path =
                vm_dir.join(name).canonicalize().map_err(missing_artifact)?;
            let meta = path.metadata().map_err(missing_artifact)?;
            if !path.starts_with(&vm_dir) || !meta.is_file() || meta.len() == 0
            {
                return Err(Status::failed_precondition(format!(
                    "invalid VM artifact: {name}"
                )));
            }
            Ok(path)
        };
        Ok((artifact("kernel/vmlinux.bin")?, artifact("image/disk.raw")?))
    }

    pub(super) fn create(vm_dir: &Path, id: &str) -> Result<Self, Status> {
        let (kernel, template) = Self::sources(vm_dir)?;
        // `plan` validated id as one Cell label. Never adopt a pre-existing
        // directory, even after a daemon restart.
        let dir = vm_dir.join(id);
        DirBuilder::new().mode(0o700).create(&dir).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                Status::already_exists("pod VM artifacts already exist")
            } else {
                Status::internal(format!("create pod VM directory: {error}"))
            }
        })?;
        Ok(Self { dir, kernel, template })
    }

    pub(super) fn boot(&self) -> PathBuf {
        self.dir.join("boot.raw")
    }

    pub(super) async fn copy_root(&self) -> Result<(), Status> {
        let template = self.template.clone();
        let root = self.dir.join("disk.raw");
        tokio::task::spawn_blocking(move || copy_sparse(&template, &root))
            .await
            .map_err(|e| Status::internal(format!("pod root copy task: {e}")))?
            .map_err(|e| Status::internal(format!("copy pod root disk: {e}")))
    }

    pub(super) fn attach(&self, vm: &mut VirtualMachine) -> Result<(), Status> {
        let boot = self.boot();
        let meta = boot.symlink_metadata().map_err(missing_artifact)?;
        if !meta.is_file() || meta.len() == 0 || meta.len() % 512 != 0 {
            return Err(Status::failed_precondition("invalid pod boot disk"));
        }
        vm.kernel_img_path = vm_path(&self.kernel)?;
        vm.root_drive = Some(RootDrive {
            image_path: vm_path(&self.dir.join("disk.raw"))?,
            read_only: false,
        });
        // VmService attaches disks in order; the first additional drive is
        // /dev/vdb. The guest reads raw sectors, not a mounted filesystem.
        vm.drive_mounts = vec![DriveMount {
            image_path: vm_path(&boot)?,
            read_only: true,
            ..Default::default()
        }];
        Ok(())
    }

    pub(super) async fn remove(&self) -> Result<(), Status> {
        match tokio::fs::remove_dir_all(&self.dir).await {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => {
                Err(Status::internal(format!("remove pod VM artifacts: {e}")))
            }
        }
    }
}

fn missing_artifact(error: io::Error) -> Status {
    Status::failed_precondition(format!("VM artifact unavailable: {error}"))
}

fn vm_path(path: &Path) -> Result<String, Status> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        Status::failed_precondition("VM artifact path is not UTF-8")
    })
}

fn copy_sparse(template: &Path, root: &Path) -> io::Result<()> {
    let mut src = File::open(template)?;
    let mut dst =
        File::options().write(true).create_new(true).mode(0o600).open(root)?;
    // Preserve trailing holes (and all-hole files) without filling them.
    dst.set_len(src.metadata()?.len())?;
    let mut offset = 0;
    loop {
        let start = match lseek(&src, offset, Whence::SeekData) {
            Ok(start) => start,
            Err(Errno::ENXIO) => return Ok(()), // no more data
            Err(error) => return Err(error.into()),
        };
        offset = lseek(&src, start, Whence::SeekHole)?;
        let _ = lseek(&src, start, Whence::SeekSet)?;
        let _ = lseek(&dst, start, Whence::SeekSet)?;
        let length = (offset - start) as u64;
        if io::copy(&mut src.by_ref().take(length), &mut dst)? != length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short VM image",
            ));
        }
    }
}
