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

//! Deliver the already selected host image over the authenticated pod channel.

use crate::images::{ImageStore, error::StoreError, metadata::sha256_digest};
use futures::StreamExt;
use proto::containers::{
    DeliverRequest, DeliverResponse, ImageHeader,
    container_image_delivery_service_client::ContainerImageDeliveryServiceClient,
    container_image_delivery_service_server::ContainerImageDeliveryService,
    deliver_request::Part,
};
use std::io;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::io::{ReaderStream, StreamReader};
use tonic::{Request, Response, Status, Streaming, transport::Channel};

/// Export by config digest, never by a tag that another pull can move.
pub(crate) async fn deliver(
    store: &ImageStore,
    image_id: &str,
    channel: Channel,
) -> Result<(), Status> {
    let image = store.export_image(image_id).await.map_err(delivery_error)?;
    let header = ImageHeader {
        image_id: image_id.into(),
        manifest_digest: image.manifest_digest,
        manifest: image.manifest.into(),
        config: image.config.into(),
    };
    // Bound read-ahead and cancel the file reads with the RPC. Tonic client
    // streams can't carry local I/O errors, so join the producer explicitly.
    let (tx, rx) = mpsc::channel(2);
    let produce = async move {
        let send = |part| tx.send(DeliverRequest { part: Some(part) });
        let closed = |_| Status::cancelled("image stream closed");
        send(Part::Header(header)).await.map_err(closed)?;
        for file in image.layers {
            let mut chunks = ReaderStream::with_capacity(file, 128 * 1024);
            while let Some(chunk) = chunks.next().await {
                let bytes =
                    chunk.map_err(|e| Status::internal(e.to_string()))?;
                send(Part::Chunk(bytes)).await.map_err(closed)?;
            }
        }
        Ok::<_, Status>(())
    };
    let mut client = ContainerImageDeliveryServiceClient::new(channel);
    let (response, ()) =
        tokio::try_join!(client.deliver(ReceiverStream::new(rx)), produce)?;
    if response.into_inner().image_id != image_id {
        return Err(Status::data_loss("guest imported a different image"));
    }
    Ok(())
}

/// Guest receiver. The guest neither resolves names nor calls a registry.
#[derive(Debug)]
pub(crate) struct Delivery {
    store: Arc<ImageStore>,
}

impl Delivery {
    pub(crate) fn new(store: Arc<ImageStore>) -> Self {
        Self { store }
    }
}

#[tonic::async_trait]
impl ContainerImageDeliveryService for Delivery {
    async fn deliver(
        &self,
        request: Request<Streaming<DeliverRequest>>,
    ) -> Result<Response<DeliverResponse>, Status> {
        let mut stream = request.into_inner();
        let Some(Part::Header(header)) =
            stream.message().await?.and_then(|message| message.part)
        else {
            return Err(Status::invalid_argument("expected image header"));
        };
        if sha256_digest(&header.manifest) != header.manifest_digest {
            return Err(Status::data_loss("manifest digest mismatch"));
        }
        if sha256_digest(&header.config) != header.image_id {
            return Err(Status::data_loss("config digest mismatch"));
        }
        let chunks = stream.map(|message| {
            match message.map_err(io::Error::other)?.part {
                Some(Part::Chunk(bytes)) if !bytes.is_empty() => Ok(bytes),
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "expected nonempty layer chunk",
                )),
            }
        });
        let record = self
            .store
            .import_image_stream(
                None,
                &header.manifest,
                &header.config,
                StreamReader::new(chunks),
            )
            .await
            .map_err(delivery_error)?;
        Ok(Response::new(DeliverResponse { image_id: record.id }))
    }
}

fn delivery_error(error: StoreError) -> Status {
    let message = error.to_string();
    match error {
        StoreError::ImageNotFound(_) => Status::not_found(message),
        StoreError::DigestMismatch { .. } => Status::data_loss(message),
        StoreError::Io { source, .. }
            if source.kind() == io::ErrorKind::InvalidData =>
        {
            Status::invalid_argument(message)
        }
        StoreError::Io { .. } | StoreError::TaskJoin(_) => {
            Status::internal(message)
        }
        _ => Status::invalid_argument(message),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::images::tests::pull_multiarch_fixture;
    use bytes::Bytes;
    use oci_client::manifest::OciImageManifest;
    use proto::containers::container_image_delivery_service_server::ContainerImageDeliveryServiceServer;
    use tempfile::TempDir;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;
    use tonic::{Code, transport::Server};

    #[tokio::test]
    async fn offline_delivery_after_retag_verifies_the_selected_image() {
        let temp = TempDir::new().expect("tempdir");
        let registry =
            TcpListener::bind("127.0.0.1:0").await.expect("registry");
        // The fixture stops the registry and reopens the store from disk.
        let (host, tag, selected) =
            pull_multiarch_fixture(&temp, registry).await;
        let mut export = host.export_image(&selected.id).await.expect("export");
        let mut layer = Vec::new();
        let _ = export.layers[0].read_to_end(&mut layer).await.expect("layer");
        let layer = Bytes::from(layer);
        let header = ImageHeader {
            image_id: selected.id.clone(),
            manifest_digest: selected.manifest_digest.clone(),
            manifest: export.manifest.into(),
            config: export.config.into(),
        };
        let mut config: serde_json::Value =
            serde_json::from_slice(&header.config).expect("config");
        let mut manifest: OciImageManifest =
            serde_json::from_slice(&header.manifest).expect("manifest");
        config["config"]["User"] = "2002".into();
        let replacement = with_config(&mut manifest, &config);
        let replaced = host
            .import_image_stream(
                Some(tag.parse().expect("reference")),
                &replacement.manifest,
                &replacement.config,
                layer.as_ref(),
            )
            .await
            .expect("retag");
        assert_ne!(replaced.id, selected.id);
        assert_eq!(
            host.list_images(Some(&tag)).await.expect("tag"),
            [replaced]
        );

        let guest = Arc::new(
            ImageStore::open(
                temp.path().join("guest"),
                temp.path().join("guest-run"),
            )
            .expect("open guest"),
        );
        let listener =
            TcpListener::bind("127.0.0.1:0").await.expect("guest listener");
        let addr = listener.local_addr().expect("address");
        let server = tokio::spawn(
            Server::builder()
                .add_service(ContainerImageDeliveryServiceServer::new(
                    Delivery::new(guest.clone()),
                ))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let channel = Channel::from_shared(format!("http://{addr}"))
            .expect("endpoint")
            .connect()
            .await
            .expect("connect");
        let mut client =
            ContainerImageDeliveryServiceClient::new(channel.clone());

        // Isolate each check: when testing a layer or DiffID mismatch, the
        // outer config and manifest digests must still be valid.
        let mut wrong_manifest = header.clone();
        wrong_manifest.manifest_digest = sha256_digest(b"wrong manifest");
        let mut wrong_id = header.clone();
        wrong_id.image_id = replacement.image_id.clone();
        let mut wrong_descriptor = manifest.clone();
        wrong_descriptor.layers[0].digest = sha256_digest(b"wrong gzip");
        let wrong_layer = with_config(&mut wrong_descriptor, &config);
        let mut oversized = manifest.clone();
        oversized.layers[0].size += 1;
        let wrong_size = with_config(&mut oversized, &config);
        config["rootfs"]["diff_ids"][0] = sha256_digest(b"wrong tar").into();
        let wrong_diff = with_config(&mut manifest, &config);
        for (invalid, code, reason) in [
            (wrong_manifest, Code::DataLoss, "manifest digest"),
            (wrong_id, Code::DataLoss, "config digest"),
            (wrong_layer, Code::DataLoss, "compressed layer"),
            (wrong_diff, Code::DataLoss, "uncompressed diff_id"),
            (wrong_size, Code::InvalidArgument, "layer size mismatch"),
        ] {
            let stream = tokio_stream::iter([
                DeliverRequest { part: Some(Part::Header(invalid)) },
                DeliverRequest { part: Some(Part::Chunk(layer.clone())) },
            ]);
            let err = client.deliver(stream).await.expect_err("must reject");
            assert_eq!(err.code(), code, "{err}");
            assert!(err.message().contains(reason), "{err}");
        }
        assert!(guest.list_images(None).await.expect("list").is_empty());

        deliver(&host, &selected.id, channel).await.expect("offline delivery");
        let records = guest.list_images(None).await.expect("list");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].id, selected.id);
        assert_eq!(records[0].manifest_digest, selected.manifest_digest);
        assert_eq!(records[0].uid, Some(1001));
        assert!(records[0].repo_tags.is_empty());
        let (_, dirs) = guest
            .resolve_image_layers(&selected.id)
            .await
            .expect("resolve image");
        assert_eq!(
            std::fs::read(dirs[0].join("hello.txt")).expect("file"),
            b"pulled-from-registry"
        );

        // Even a cache hit must consume exactly the declared layer bytes.
        let trailing = tokio_stream::iter([
            DeliverRequest { part: Some(Part::Header(replacement)) },
            DeliverRequest { part: Some(Part::Chunk(layer)) },
            DeliverRequest {
                part: Some(Part::Chunk(Bytes::from_static(b"extra"))),
            },
        ]);
        let err =
            client.deliver(trailing).await.expect_err("trailing layer data");
        assert_eq!(err.code(), Code::InvalidArgument);
        assert_eq!(guest.list_images(None).await.expect("list"), records);
        server.abort();
    }

    fn with_config(
        manifest: &mut OciImageManifest,
        config: &serde_json::Value,
    ) -> ImageHeader {
        let config = serde_json::to_vec(config).expect("encode config");
        manifest.config.digest = sha256_digest(&config);
        manifest.config.size = config.len() as i64;
        let bytes = serde_json::to_vec(manifest).expect("encode manifest");
        ImageHeader {
            image_id: manifest.config.digest.clone(),
            manifest_digest: sha256_digest(&bytes),
            manifest: bytes.into(),
            config: config.into(),
        }
    }
}
