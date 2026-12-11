/* -------------------------------------------------------------------------- *\
 *                |   █████╗ ██╗   ██╗██████╗  █████╗ ███████╗ |              *
 *                |  ██╔══██╗██║   ██║██╔══██╗██╔══██╗██╔════╝ |              *
 *                |  ███████║██║   ██║██████╔╝███████║█████╗   |              *
 *                |  ██╔══██║██║   ██║██╔══██╗██╔══██║██╔══╝   |              *
 *                |  ██║  ██║╚██████╔╝██║  ██║██║  ██║███████╗ |              *
 *                |  ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ |              *
 *                +--------------------------------------------+              *
 *                                                                            *
 *                         Distributed Systems Runtime                        *
 * -------------------------------------------------------------------------- *
 * Copyright 2022 - 2024, the aurae contributors                              *
 * SPDX-License-Identifier: Apache-2.0                                        *
\* -------------------------------------------------------------------------- */

use crate::cri::store::error::StoreError;
use client::ClientError;
use thiserror::Error;
use tonic::Status;
use tracing::error;

pub(crate) type Result<T> = std::result::Result<T, RuntimeServiceError>;

/// Errors returned by CRI runtime service operations and OCI spec translation.
#[derive(Debug, Error)]
pub enum RuntimeServiceError {
    /// A pod sandbox with this identifier already exists in the cache.
    #[error("sandbox '{sandbox_id}' already exists")]
    SandboxExists {
        /// Identifier of the existing pod sandbox.
        sandbox_id: String,
    },
    /// No pod sandbox with this identifier exists in the cache.
    #[error("sandbox '{sandbox_id}' not found")]
    SandboxNotFound {
        /// Identifier of the missing pod sandbox.
        sandbox_id: String,
    },
    /// The pod sandbox must be stopped before this operation can proceed.
    #[error("sandbox '{sandbox_id}' not in exited state")]
    SandboxNotExited {
        /// Identifier of the running pod sandbox.
        sandbox_id: String,
    },
    /// A workload container with this identifier already exists in the cache.
    #[error("container '{container_id}' already exists")]
    ContainerExists {
        /// Identifier of the existing container.
        container_id: String,
    },
    /// No workload container with this identifier exists in the cache.
    #[error("container '{container_id}' not found")]
    ContainerNotFound {
        /// Identifier of the missing container.
        container_id: String,
    },
    /// The pod sandbox must be ready before creating containers in it.
    #[error("sandbox '{sandbox_id}' is not in ready state")]
    SandboxNotReady {
        /// Identifier of the non-ready pod sandbox.
        sandbox_id: String,
    },
    /// The workload container must be stopped before this operation can proceed.
    #[error("container '{container_id}' not in exited state")]
    ContainerNotExited {
        /// Identifier of the running container.
        container_id: String,
    },
    /// The workload container must be running for this operation.
    #[error("container '{container_id}' is not running")]
    ContainerNotRunning {
        /// Identifier of the non-running container.
        container_id: String,
    },
    /// A CRI image store or OverlayFS operation failed.
    #[error("CRI image store error: {0}")]
    Store(#[from] StoreError),
    /// The CRI configuration contains an invalid or unsupported value.
    #[error("invalid CRI configuration: {reason}")]
    InvalidConfig {
        /// Explanation of why the configuration is invalid.
        reason: String,
    },
    /// Building or validating the OCI runtime specification failed.
    #[error("failed to build OCI spec: {0}")]
    OciSpec(#[from] oci_spec::OciSpecError),
    /// Killing a pod sandbox or container process failed.
    #[error("Failed to kill sandbox '{sandbox_id}': {error}")]
    KillError {
        /// Identifier of the sandbox that failed to stop.
        sandbox_id: String,
        /// Underlying error description.
        error: String,
    },
    /// A filesystem or stream I/O operation failed.
    #[error("CRI I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// An internal Aurae client call failed.
    #[error(transparent)]
    ClientError(#[from] ClientError),
}

impl From<RuntimeServiceError> for Status {
    fn from(err: RuntimeServiceError) -> Self {
        let msg = err.to_string();
        error!("{msg}");
        match err {
            RuntimeServiceError::SandboxExists { .. }
            | RuntimeServiceError::ContainerExists { .. } => {
                Status::already_exists(msg)
            }
            RuntimeServiceError::SandboxNotFound { .. }
            | RuntimeServiceError::ContainerNotFound { .. } => {
                Status::not_found(msg)
            }
            RuntimeServiceError::SandboxNotExited { .. }
            | RuntimeServiceError::SandboxNotReady { .. }
            | RuntimeServiceError::ContainerNotExited { .. }
            | RuntimeServiceError::ContainerNotRunning { .. } => {
                Status::failed_precondition(msg)
            }
            RuntimeServiceError::InvalidConfig { .. } => {
                Status::invalid_argument(msg)
            }
            RuntimeServiceError::Store(store_err) => match store_err {
                StoreError::ImageNotFound(_) => Status::not_found(msg),
                StoreError::InvalidReference { .. }
                | StoreError::InvalidDigest { .. }
                | StoreError::InvalidContainerId(_)
                | StoreError::EmptyLayers(_) => Status::invalid_argument(msg),
                _ => Status::internal(msg),
            },
            RuntimeServiceError::OciSpec(_)
            | RuntimeServiceError::KillError { .. }
            | RuntimeServiceError::Io(_) => Status::internal(msg),
            RuntimeServiceError::ClientError(e) => match e {
                ClientError::ConnectionError(_) => Status::unavailable(msg),
                ClientError::Other(_) => Status::unknown(msg),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tonic::Code;

    #[test]
    fn runtime_service_error_maps_to_expected_grpc_codes() {
        let cases: Vec<(RuntimeServiceError, Code)> = vec![
            (
                RuntimeServiceError::SandboxExists { sandbox_id: "s1".into() },
                Code::AlreadyExists,
            ),
            (
                RuntimeServiceError::SandboxNotFound {
                    sandbox_id: "s1".into(),
                },
                Code::NotFound,
            ),
            (
                RuntimeServiceError::SandboxNotExited {
                    sandbox_id: "s1".into(),
                },
                Code::FailedPrecondition,
            ),
            (
                RuntimeServiceError::ContainerExists {
                    container_id: "c1".into(),
                },
                Code::AlreadyExists,
            ),
            (
                RuntimeServiceError::ContainerNotFound {
                    container_id: "c1".into(),
                },
                Code::NotFound,
            ),
            (
                RuntimeServiceError::ContainerNotExited {
                    container_id: "c1".into(),
                },
                Code::FailedPrecondition,
            ),
            (
                RuntimeServiceError::SandboxNotReady {
                    sandbox_id: "s1".into(),
                },
                Code::FailedPrecondition,
            ),
            (
                RuntimeServiceError::ContainerNotRunning {
                    container_id: "c1".into(),
                },
                Code::FailedPrecondition,
            ),
            (
                RuntimeServiceError::Store(StoreError::ImageNotFound(
                    "alpine:latest".into(),
                )),
                Code::NotFound,
            ),
            (
                RuntimeServiceError::InvalidConfig { reason: "bad".into() },
                Code::InvalidArgument,
            ),
            (
                RuntimeServiceError::KillError {
                    sandbox_id: "s1".into(),
                    error: "eperm".into(),
                },
                Code::Internal,
            ),
            (
                RuntimeServiceError::Io(std::io::Error::other("disk full")),
                Code::Internal,
            ),
            (
                RuntimeServiceError::OciSpec(oci_spec::OciSpecError::Other(
                    "spec error".into(),
                )),
                Code::Internal,
            ),
        ];

        for (err, expected_code) in cases {
            let status: Status = err.into();
            assert_eq!(status.code(), expected_code);
        }
    }
}
