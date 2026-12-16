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

//! Kubernetes CRI `ImageService` gRPC server backed by [`ImageStore`].

use crate::images::ImageStore;
use crate::images::error::StoreError;
use crate::images::metadata::{FsUsage, ImageRecord};
use base64::{Engine, engine::general_purpose::STANDARD};
use oci_client::errors::{OciDistributionError, OciErrorCode};
use oci_client::secrets::RegistryAuth;
use proto::cri::{
    ImageFsInfoRequest, ImageFsInfoResponse, ImageStatusRequest,
    ImageStatusResponse, ListImagesRequest, ListImagesResponse,
    PullImageRequest, PullImageResponse, RemoveImageRequest,
    RemoveImageResponse, StreamImagesRequest, StreamImagesResponse,
    image_service_server,
};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

const STREAM_IMAGES_BATCH_SIZE: usize = 64;

/// gRPC implementation of the Kubernetes CRI `ImageService` backed by [`ImageStore`].
#[derive(Debug, Clone)]
pub struct ImageService {
    store: Arc<ImageStore>,
}

impl ImageService {
    /// Creates a new CRI `ImageService` backed by `store`.
    pub fn new(store: Arc<ImageStore>) -> Self {
        Self { store }
    }
}

#[tonic::async_trait]
impl image_service_server::ImageService for ImageService {
    async fn list_images(
        &self,
        request: Request<ListImagesRequest>,
    ) -> Result<Response<ListImagesResponse>, Status> {
        let filter_ref = request
            .into_inner()
            .filter
            .and_then(|filter| filter.image)
            .map(|spec| spec.image);

        let records = self
            .store
            .list_images(filter_ref.as_deref())
            .await
            .map_err(store_error_to_status)?;

        let images = records.into_iter().map(|r| r.to_proto()).collect();
        Ok(Response::new(ListImagesResponse { images }))
    }

    type StreamImagesStream =
        ReceiverStream<Result<StreamImagesResponse, Status>>;

    async fn stream_images(
        &self,
        request: Request<StreamImagesRequest>,
    ) -> Result<Response<Self::StreamImagesStream>, Status> {
        let filter_ref = request
            .into_inner()
            .filter
            .and_then(|filter| filter.image)
            .map(|spec| spec.image);

        let records = self
            .store
            .list_images(filter_ref.as_deref())
            .await
            .map_err(store_error_to_status)?;

        let images: Vec<proto::cri::Image> =
            records.into_iter().map(|r| r.to_proto()).collect();

        let (tx, rx) = mpsc::channel(4);
        let _handle = tokio::spawn(async move {
            for chunk in images.chunks(STREAM_IMAGES_BATCH_SIZE) {
                let batch = StreamImagesResponse { images: chunk.to_vec() };
                if tx.send(Ok(batch)).await.is_err() {
                    break;
                }
            }
        });

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn image_status(
        &self,
        request: Request<ImageStatusRequest>,
    ) -> Result<Response<ImageStatusResponse>, Status> {
        let req = request.into_inner();
        let image_ref = require_image_ref(req.image)?;

        let status = self
            .store
            .image_status(&image_ref)
            .await
            .map_err(store_error_to_status)?;

        let Some((record, config)) = status else {
            return Ok(Response::new(ImageStatusResponse {
                image: None,
                info: HashMap::new(),
            }));
        };

        let mut info = HashMap::new();
        if req.verbose {
            let verbose_payload = serde_json::json!({
                "imageSpec": config,
                "manifestDigest": record.manifest_digest,
                "configDigest": record.config_digest,
                "diffIds": record.diff_ids,
            });
            let encoded =
                serde_json::to_string(&verbose_payload).map_err(|err| {
                    Status::internal(format!(
                        "failed to encode verbose image info: {err}"
                    ))
                })?;
            let _ = info.insert("info".to_string(), encoded);
        }

        Ok(Response::new(ImageStatusResponse {
            image: Some(record.to_proto()),
            info,
        }))
    }

    async fn pull_image(
        &self,
        request: Request<PullImageRequest>,
    ) -> Result<Response<PullImageResponse>, Status> {
        let req = request.into_inner();
        let image_ref = require_image_ref(req.image)?;

        let record = self
            .store
            .pull_image(&image_ref, &auth_from_proto(req.auth.as_ref()))
            .await
            .map_err(store_error_to_status)?;

        Ok(Response::new(PullImageResponse { image_ref: record.id }))
    }

    async fn remove_image(
        &self,
        request: Request<RemoveImageRequest>,
    ) -> Result<Response<RemoveImageResponse>, Status> {
        let req = request.into_inner();
        let image_ref = require_image_ref(req.image)?;

        let _removed = self
            .store
            .remove_all_aliases(&image_ref)
            .await
            .map_err(store_error_to_status)?;

        Ok(Response::new(RemoveImageResponse {}))
    }

    async fn image_fs_info(
        &self,
        _request: Request<ImageFsInfoRequest>,
    ) -> Result<Response<ImageFsInfoResponse>, Status> {
        let usage =
            self.store.image_fs_info().await.map_err(store_error_to_status)?;

        Ok(Response::new(ImageFsInfoResponse {
            image_filesystems: vec![usage.to_proto()],
            container_filesystems: Vec::new(),
        }))
    }
}

fn require_image_ref(
    spec: Option<proto::cri::ImageSpec>,
) -> Result<String, Status> {
    let image_ref =
        spec.map(|s| s.image).map(|s| s.trim().to_string()).unwrap_or_default();
    if image_ref.is_empty() {
        return Err(Status::invalid_argument("image spec is required"));
    }
    Ok(image_ref)
}

fn store_error_to_status(err: StoreError) -> Status {
    let message = err.to_string();
    match err {
        StoreError::InvalidReference { .. }
        | StoreError::InvalidDigest { .. }
        | StoreError::InvalidImage(_)
        | StoreError::UnsupportedMediaType(_)
        | StoreError::UnsupportedPlatform { .. }
        | StoreError::PathSecurity { .. } => Status::invalid_argument(message),

        StoreError::ImageNotFound(_) => Status::not_found(message),

        StoreError::Io { source, .. } => match source.kind() {
            ErrorKind::NotFound => Status::not_found(message),
            ErrorKind::PermissionDenied => Status::permission_denied(message),
            ErrorKind::InvalidInput => Status::invalid_argument(message),
            _ => Status::internal(message),
        },

        StoreError::Registry(ref oci_err) => match oci_err {
            OciDistributionError::AuthenticationFailure(_)
            | OciDistributionError::UnauthorizedError { .. } => {
                Status::permission_denied(message)
            }
            OciDistributionError::ImageManifestNotFoundError(_) => {
                Status::not_found(message)
            }
            OciDistributionError::ServerError { code: 401 | 403, .. } => {
                Status::permission_denied(message)
            }
            OciDistributionError::ServerError { code: 404, .. } => {
                Status::not_found(message)
            }
            OciDistributionError::RegistryError { envelope, .. } => {
                if envelope.errors.iter().any(|e| {
                    matches!(
                        e.code,
                        OciErrorCode::Unauthorized | OciErrorCode::Denied
                    )
                }) {
                    Status::permission_denied(message)
                } else if envelope.errors.iter().any(|e| {
                    matches!(
                        e.code,
                        OciErrorCode::ManifestUnknown
                            | OciErrorCode::NameUnknown
                            | OciErrorCode::BlobUnknown
                            | OciErrorCode::ManifestBlobUnknown
                            | OciErrorCode::NotFound
                    )
                }) {
                    Status::not_found(message)
                } else if envelope.errors.iter().any(|e| {
                    matches!(
                        e.code,
                        OciErrorCode::NameInvalid
                            | OciErrorCode::TagInvalid
                            | OciErrorCode::DigestInvalid
                            | OciErrorCode::ManifestInvalid
                            | OciErrorCode::SizeInvalid
                    )
                }) {
                    Status::invalid_argument(message)
                } else {
                    Status::internal(message)
                }
            }
            _ => Status::internal(message),
        },

        StoreError::Serialization { .. }
        | StoreError::DigestMismatch { .. }
        | StoreError::ManifestLayerCountMismatch { .. }
        | StoreError::TarFraming(_)
        | StoreError::Pathrs { .. }
        | StoreError::Statvfs { .. }
        | StoreError::TaskJoin(_) => Status::internal(message),
    }
}

/// Maps a CRI `AuthConfig` into an `oci_client::secrets::RegistryAuth`.
fn auth_from_proto(auth: Option<&proto::cri::AuthConfig>) -> RegistryAuth {
    let Some(cfg) = auth else {
        return RegistryAuth::Anonymous;
    };

    if !cfg.registry_token.is_empty() {
        return RegistryAuth::Bearer(cfg.registry_token.clone());
    }

    if !cfg.username.is_empty() || !cfg.password.is_empty() {
        return RegistryAuth::Basic(cfg.username.clone(), cfg.password.clone());
    }

    if !cfg.auth.is_empty()
        && let Some((username, password)) = decode_basic_auth(&cfg.auth)
    {
        return RegistryAuth::Basic(username, password);
    }

    if !cfg.identity_token.is_empty() {
        return RegistryAuth::Bearer(cfg.identity_token.clone());
    }

    RegistryAuth::Anonymous
}
/// Decodes a standard base64-encoded `username:password` Docker auth string.
fn decode_basic_auth(encoded: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}
impl ImageRecord {
    /// Converts this store record into a CRI `proto::cri::Image`.
    fn to_proto(&self) -> proto::cri::Image {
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

impl FsUsage {
    /// Converts this usage snapshot into a CRI `proto::cri::FilesystemUsage`.
    fn to_proto(&self) -> proto::cri::FilesystemUsage {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::LocalLayerSource;
    use crate::images::metadata::sha256_digest;
    use crate::images::pull::default_oci_client_config;
    use async_compression::tokio::write::GzipEncoder;
    use oci_client::client::ClientProtocol;
    use oci_client::errors::{OciEnvelope, OciError};
    use oci_client::manifest::{
        IMAGE_CONFIG_MEDIA_TYPE, IMAGE_LAYER_GZIP_MEDIA_TYPE,
        OCI_IMAGE_MEDIA_TYPE, OciDescriptor, OciImageManifest,
    };
    use oci_spec::image::{
        Arch, ConfigBuilder, ImageConfigurationBuilder, Os, RootFsBuilder,
    };
    use proto::cri::image_service_server::ImageService as CriImageService;
    use proto::cri::{AuthConfig, ImageFilter, ImageSpec};
    use std::collections::BTreeMap;
    use std::io::Cursor;
    use std::path::PathBuf;
    use tar_framing::header::{
        CHECKSUM_RANGE, GID_RANGE, IDENTITY_RANGE, MODE_RANGE, MTIME_RANGE,
        NAME_RANGE, SIZE_RANGE, TYPEFLAG_OFFSET, UID_RANGE, USTAR_IDENTITY,
    };
    use tar_framing::{BLOCK_SIZE, Block};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_stream::StreamExt;
    use tonic::Code;

    fn write_octal(field: &mut [u8], value: u64) {
        let width = field.len() - 1;
        let encoded = format!("{value:0width$o}\0");
        field.copy_from_slice(encoded.as_bytes());
    }

    fn build_single_file_tar(name: &str, payload: &[u8]) -> Vec<u8> {
        let mut block: Block = [0u8; BLOCK_SIZE];
        let name_bytes = name.as_bytes();
        block[NAME_RANGE.start..NAME_RANGE.start + name_bytes.len()]
            .copy_from_slice(name_bytes);
        write_octal(&mut block[MODE_RANGE], 0o644);
        write_octal(&mut block[UID_RANGE], 0);
        write_octal(&mut block[GID_RANGE], 0);
        write_octal(&mut block[SIZE_RANGE], payload.len() as u64);
        write_octal(&mut block[MTIME_RANGE], 1_700_000_000);
        block[TYPEFLAG_OFFSET] = b'0';
        block[IDENTITY_RANGE].copy_from_slice(USTAR_IDENTITY);
        block[CHECKSUM_RANGE].fill(b' ');
        let sum: u64 = block.iter().map(|b| u64::from(*b)).sum();
        let checksum_str = format!("{sum:06o}\0 ");
        block[CHECKSUM_RANGE].copy_from_slice(checksum_str.as_bytes());

        let mut out = Vec::new();
        out.extend_from_slice(&block);
        out.extend_from_slice(payload);
        let rem = payload.len() % BLOCK_SIZE;
        if rem != 0 {
            out.resize(out.len() + (BLOCK_SIZE - rem), 0);
        }
        out.resize(out.len() + BLOCK_SIZE * 2, 0);
        out
    }

    async fn gzip_bytes(raw: &[u8]) -> Vec<u8> {
        let mut encoder = GzipEncoder::new(Vec::new());
        encoder.write_all(raw).await.expect("gzip write");
        encoder.shutdown().await.expect("gzip shutdown");
        encoder.into_inner()
    }

    async fn build_synthetic_image(
        file_name: &str,
        payload: &[u8],
        user: Option<&str>,
    ) -> (Vec<u8>, Vec<u8>, Vec<u8>, String) {
        let tar = build_single_file_tar(file_name, payload);
        let diff_id = sha256_digest(&tar);
        let gz = gzip_bytes(&tar).await;
        let gz_digest = sha256_digest(&gz);

        let rootfs = RootFsBuilder::default()
            .typ("layers")
            .diff_ids(vec![diff_id])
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
            layers: vec![OciDescriptor {
                media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                digest: gz_digest.clone(),
                size: gz.len() as i64,
                urls: None,
                annotations: None,
                artifact_type: None,
            }],
            subject: None,
            artifact_type: None,
            annotations: None,
        };
        let manifest_bytes =
            serde_json::to_vec(&manifest).expect("manifest json");
        (manifest_bytes, config_bytes, gz, gz_digest)
    }

    fn image_spec(image: &str) -> ImageSpec {
        ImageSpec { image: image.to_string(), ..Default::default() }
    }

    #[tokio::test]
    async fn list_status_stream_remove_and_fs_info_rpcs_work_end_to_end() {
        let temp = TempDir::new().expect("tempdir");
        let lib_dir = temp.path().join("lib");
        let run_dir = temp.path().join("run");
        let store = Arc::new(
            ImageStore::open(lib_dir.clone(), run_dir).expect("open store"),
        );
        let service = ImageService::new(Arc::clone(&store));

        // Empty store returns empty list and empty stream.
        let empty_list = service
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .expect("list empty")
            .into_inner();
        assert!(empty_list.images.is_empty());

        let mut empty_stream = service
            .stream_images(Request::new(StreamImagesRequest { filter: None }))
            .await
            .expect("stream empty")
            .into_inner();
        assert!(empty_stream.next().await.is_none());

        // Missing image_status returns empty ImageStatusResponse (not an error).
        let missing_status = service
            .image_status(Request::new(ImageStatusRequest {
                image: Some(image_spec("example.io/demo/missing:v1")),
                verbose: true,
            }))
            .await
            .expect("missing status returns Ok")
            .into_inner();
        assert!(missing_status.image.is_none());
        assert!(missing_status.info.is_empty());

        // Empty ImageSpec is rejected with InvalidArgument.
        let invalid_status = service
            .image_status(Request::new(ImageStatusRequest {
                image: None,
                verbose: false,
            }))
            .await
            .expect_err("missing spec fails");
        assert_eq!(invalid_status.code(), Code::InvalidArgument);

        // Import two distinct images.
        let (manifest_a, config_a, gz_a, digest_a) =
            build_synthetic_image("app-a.txt", b"payload-a", Some("1000:1000"))
                .await;
        let rec_a = store
            .import_local_image(
                "example.io/demo/alpha:v1",
                &manifest_a,
                &config_a,
                vec![LocalLayerSource {
                    compressed_digest: digest_a,
                    media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    reader: Cursor::new(gz_a),
                }],
            )
            .await
            .expect("import alpha");

        let (manifest_b, config_b, gz_b, digest_b) =
            build_synthetic_image("app-b.txt", b"payload-b", Some("worker"))
                .await;
        let rec_b = store
            .import_local_image(
                "example.io/demo/beta:v2",
                &manifest_b,
                &config_b,
                vec![LocalLayerSource {
                    compressed_digest: digest_b,
                    media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                    reader: Cursor::new(gz_b),
                }],
            )
            .await
            .expect("import beta");

        // list_images unfiltered and filtered.
        let all = service
            .list_images(Request::new(ListImagesRequest { filter: None }))
            .await
            .expect("list all")
            .into_inner();
        assert_eq!(all.images.len(), 2);

        let filtered = service
            .list_images(Request::new(ListImagesRequest {
                filter: Some(ImageFilter {
                    image: Some(image_spec("example.io/demo/alpha:v1")),
                }),
            }))
            .await
            .expect("list filtered")
            .into_inner();
        assert_eq!(filtered.images.len(), 1);
        assert_eq!(filtered.images[0].id, rec_a.id);
        assert_eq!(
            filtered.images[0].uid.as_ref().map(|u| u.value),
            Some(1000)
        );
        assert!(filtered.images[0].username.is_empty());
        assert!(filtered.images[0].size > 0);

        // stream_images returns all images and respects filter.
        let mut stream = service
            .stream_images(Request::new(StreamImagesRequest { filter: None }))
            .await
            .expect("stream all")
            .into_inner();
        let mut streamed_ids = Vec::new();
        while let Some(batch) = stream.next().await {
            let batch = batch.expect("stream item");
            for img in batch.images {
                streamed_ids.push(img.id);
            }
        }
        streamed_ids.sort();
        let mut expected_ids = vec![rec_a.id.clone(), rec_b.id.clone()];
        expected_ids.sort();
        assert_eq!(streamed_ids, expected_ids);

        let mut filtered_stream = service
            .stream_images(Request::new(StreamImagesRequest {
                filter: Some(ImageFilter {
                    image: Some(image_spec(&rec_b.id)),
                }),
            }))
            .await
            .expect("stream filtered")
            .into_inner();
        let batch =
            filtered_stream.next().await.expect("one batch").expect("ok batch");
        assert_eq!(batch.images.len(), 1);
        assert_eq!(batch.images[0].id, rec_b.id);
        assert_eq!(batch.images[0].username, "worker");
        assert!(filtered_stream.next().await.is_none());

        // image_status with verbose=false vs verbose=true.
        let non_verbose = service
            .image_status(Request::new(ImageStatusRequest {
                image: Some(image_spec("example.io/demo/alpha:v1")),
                verbose: false,
            }))
            .await
            .expect("status non-verbose")
            .into_inner();
        assert_eq!(
            non_verbose.image.as_ref().map(|i| i.id.as_str()),
            Some(rec_a.id.as_str())
        );
        assert!(non_verbose.info.is_empty());

        let verbose = service
            .image_status(Request::new(ImageStatusRequest {
                image: Some(image_spec(&rec_a.id)),
                verbose: true,
            }))
            .await
            .expect("status verbose")
            .into_inner();
        let info_json = verbose.info.get("info").expect("verbose info key");
        let parsed: serde_json::Value =
            serde_json::from_str(info_json).expect("valid json");
        assert_eq!(
            parsed["configDigest"].as_str(),
            Some(rec_a.config_digest.as_str())
        );
        assert_eq!(
            parsed["manifestDigest"].as_str(),
            Some(rec_a.manifest_digest.as_str())
        );
        assert!(parsed["imageSpec"].is_object());

        // image_fs_info returns backing library_dir usage.
        let fs_info = service
            .image_fs_info(Request::new(ImageFsInfoRequest {}))
            .await
            .expect("fs info")
            .into_inner();
        assert_eq!(fs_info.image_filesystems.len(), 1);
        let usage = &fs_info.image_filesystems[0];
        assert!(usage.timestamp > 0);
        assert_eq!(
            usage.fs_id.as_ref().map(|id| id.mountpoint.as_str()),
            Some(lib_dir.to_string_lossy().as_ref())
        );
        assert!(usage.used_bytes.is_some());
        assert!(usage.inodes_used.is_some());

        // CRI removes all aliases, but keeps a layer used by another config.
        for (name, user) in [
            ("mirror.io/alpha:v2", "1000:1000"),
            ("mirror.io/worker:v1", "worker"),
        ] {
            let (manifest, config, layer, digest) =
                build_synthetic_image("app-a.txt", b"payload-a", Some(user))
                    .await;
            let _ = store
                .import_local_image(
                    name,
                    &manifest,
                    &config,
                    vec![LocalLayerSource {
                        compressed_digest: digest,
                        media_type: IMAGE_LAYER_GZIP_MEDIA_TYPE.to_string(),
                        reader: Cursor::new(layer),
                    }],
                )
                .await
                .expect("import shared layer");
        }
        let _ = service
            .remove_image(Request::new(RemoveImageRequest {
                image: Some(image_spec("example.io/demo/alpha:v1")),
            }))
            .await
            .expect("remove existing");
        let after_remove = service
            .image_status(Request::new(ImageStatusRequest {
                image: Some(image_spec("example.io/demo/alpha:v1")),
                verbose: false,
            }))
            .await
            .expect("status after remove")
            .into_inner();
        assert!(after_remove.image.is_none());
        assert!(
            store
                .image_status("mirror.io/alpha:v2")
                .await
                .expect("alias")
                .is_none()
        );
        let _ = store
            .resolve_image_layers("mirror.io/worker:v1")
            .await
            .expect("shared layer");

        let _ = service
            .remove_image(Request::new(RemoveImageRequest {
                image: Some(image_spec("example.io/demo/alpha:v1")),
            }))
            .await
            .expect("idempotent remove of missing image");

        let empty_remove = service
            .remove_image(Request::new(RemoveImageRequest { image: None }))
            .await
            .expect_err("empty remove fails");
        assert_eq!(empty_remove.code(), Code::InvalidArgument);
    }

    #[tokio::test]
    async fn pull_image_rpc_handles_validation_auth_and_registry_pull() {
        let temp = TempDir::new().expect("tempdir");
        let mut client_cfg = default_oci_client_config();
        client_cfg.protocol = ClientProtocol::Http;

        let store = Arc::new(
            ImageStore::open_with_client_config(
                temp.path().join("lib"),
                temp.path().join("run"),
                client_cfg,
            )
            .expect("open store"),
        );
        let service = ImageService::new(Arc::clone(&store));

        // Empty spec and invalid reference return InvalidArgument.
        let empty_pull = service
            .pull_image(Request::new(PullImageRequest {
                image: None,
                auth: None,
                sandbox_config: None,
            }))
            .await
            .expect_err("empty pull fails");
        assert_eq!(empty_pull.code(), Code::InvalidArgument);

        let bad_pull = service
            .pull_image(Request::new(PullImageRequest {
                image: Some(image_spec("INVALID:::REF")),
                auth: None,
                sandbox_config: None,
            }))
            .await
            .expect_err("invalid ref fails");
        assert_eq!(bad_pull.code(), Code::InvalidArgument);

        // Local mock HTTP registry requiring Basic auth (`alice:secret` -> `YWxpY2U6c2VjcmV0`).
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await
        else {
            return;
        };
        let addr = listener.local_addr().expect("local addr");

        let (manifest_bytes, config_bytes, gz_bytes, gz_digest) =
            build_synthetic_image("hi.txt", b"pulled-via-rpc", Some("42"))
                .await;
        let manifest_digest = sha256_digest(&manifest_bytes);
        let config_digest = sha256_digest(&config_bytes);

        let routes: BTreeMap<String, (&'static str, String, Vec<u8>)> =
            BTreeMap::from([
                (
                    "/v2/demo/svc/manifests/v1".to_string(),
                    (
                        OCI_IMAGE_MEDIA_TYPE,
                        manifest_digest.clone(),
                        manifest_bytes,
                    ),
                ),
                (
                    format!("/v2/demo/svc/blobs/{config_digest}"),
                    (
                        IMAGE_CONFIG_MEDIA_TYPE,
                        config_digest.clone(),
                        config_bytes,
                    ),
                ),
                (
                    format!("/v2/demo/svc/blobs/{gz_digest}"),
                    (IMAGE_LAYER_GZIP_MEDIA_TYPE, gz_digest.clone(), gz_bytes),
                ),
            ]);

        let server = tokio::spawn(async move {
            for _ in 0..16 {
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
                let authorized = req_text.lines().any(|line| {
                    line.eq_ignore_ascii_case(
                        "authorization: basic ywxpy2u6c2vjcmv0",
                    )
                });
                if !authorized {
                    let resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"aurae-test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                    continue;
                }
                let path = req_text
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1))
                    .unwrap_or("");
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

        let image_ref = format!("{addr}/demo/svc:v1");

        // Unauthenticated pull returns PermissionDenied.
        let unauth_err = service
            .pull_image(Request::new(PullImageRequest {
                image: Some(image_spec(&image_ref)),
                auth: None,
                sandbox_config: None,
            }))
            .await
            .expect_err("unauthenticated pull fails");
        assert_eq!(unauth_err.code(), Code::PermissionDenied);

        // Fresh ImageStore/ImageService client for authenticated pull.
        let mut auth_client_cfg = default_oci_client_config();
        auth_client_cfg.protocol = ClientProtocol::Http;
        let auth_store = Arc::new(
            ImageStore::open_with_client_config(
                temp.path().join("lib-auth"),
                temp.path().join("run-auth"),
                auth_client_cfg,
            )
            .expect("open auth store"),
        );
        let auth_service = ImageService::new(auth_store);

        // Authenticated pull succeeds and returns config digest as image_ref.
        let pulled = auth_service
            .pull_image(Request::new(PullImageRequest {
                image: Some(image_spec(&image_ref)),
                auth: Some(AuthConfig {
                    username: "alice".to_string(),
                    password: "secret".to_string(),
                    ..Default::default()
                }),
                sandbox_config: None,
            }))
            .await
            .expect("authenticated pull succeeds")
            .into_inner();
        server.abort();

        assert_eq!(pulled.image_ref, config_digest);

        let status = auth_service
            .image_status(Request::new(ImageStatusRequest {
                image: Some(image_spec(&pulled.image_ref)),
                verbose: false,
            }))
            .await
            .expect("status after pull")
            .into_inner();
        let img = status.image.expect("image stored");
        assert_eq!(img.id, config_digest);
        assert_eq!(img.uid.as_ref().map(|u| u.value), Some(42));
    }

    #[test]
    fn store_error_status_mapping_covers_invalid_not_found_permission_and_internal()
     {
        assert_eq!(
            store_error_to_status(StoreError::InvalidReference {
                reference: "bad".to_string(),
                reason: "invalid".to_string(),
            })
            .code(),
            Code::InvalidArgument
        );
        assert_eq!(
            store_error_to_status(StoreError::ImageNotFound("x".to_string()))
                .code(),
            Code::NotFound
        );
        assert_eq!(
            store_error_to_status(StoreError::io(
                PathBuf::from("/denied"),
                std::io::Error::new(ErrorKind::PermissionDenied, "denied"),
            ))
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            store_error_to_status(StoreError::Registry(
                OciDistributionError::UnauthorizedError {
                    url: "https://reg.example/v2/".to_string(),
                }
            ))
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            store_error_to_status(StoreError::Registry(
                OciDistributionError::RegistryError {
                    envelope: OciEnvelope {
                        errors: vec![OciError {
                            code: OciErrorCode::ManifestUnknown,
                            message: "missing".to_string(),
                            detail: serde_json::Value::Null,
                        }],
                    },
                    url: "https://reg.example/v2/".to_string(),
                }
            ))
            .code(),
            Code::NotFound
        );
        assert_eq!(
            store_error_to_status(StoreError::DigestMismatch {
                kind: "manifest",
                expected: "a".to_string(),
                actual: "b".to_string(),
            })
            .code(),
            Code::Internal
        );
    }
}
