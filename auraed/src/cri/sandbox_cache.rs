// Copyright 2022 - 2024, the aurae contributors
// SPDX-License-Identifier: Apache-2.0

//! Indexes only. Never wait for a pod lock or an RPC with this lock held.

use super::sandbox::{Phase, Sandbox};
use proto::cri::{PodSandboxConfig, PodSandboxMetadata};
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, OwnedMutexGuard};
use tonic::Status;

type Pod = Arc<Mutex<Sandbox>>;

#[derive(Debug, Default)]
struct Index {
    by_id: HashMap<String, Pod>,
    by_attempt: HashMap<PodSandboxMetadata, Pod>,
    by_container: HashMap<String, Pod>,
}

#[derive(Debug, Default)]
pub(super) struct SandboxCache(Mutex<Index>);

impl SandboxCache {
    pub async fn reserve(
        &self,
        config: &PodSandboxConfig,
    ) -> Result<OwnedMutexGuard<Sandbox>, Status> {
        let metadata = config
            .metadata
            .as_ref()
            .filter(|m| !m.name.is_empty())
            .ok_or_else(|| {
                Status::invalid_argument("pod metadata with name required")
            })?;
        let pod = {
            let mut index = self.0.lock().await;
            if let Some(pod) = index.by_attempt.get(metadata) {
                pod.clone()
            } else {
                let sandbox = Sandbox::new(config.clone());
                let id = sandbox.id.clone();
                let pod = Arc::new(Mutex::new(sandbox));
                let _ = index.by_id.insert(id, pod.clone());
                let _ = index.by_attempt.insert(metadata.clone(), pod.clone());
                pod
            }
        };
        let pod = pod.lock_owned().await;
        if pod.config != *config {
            return Err(Status::already_exists(
                "different configuration for same pod attempt",
            ));
        }
        Ok(pod)
    }

    pub async fn pod(
        &self,
        id: &str,
    ) -> Result<OwnedMutexGuard<Sandbox>, Status> {
        let pod = self
            .0
            .lock()
            .await
            .by_id
            .get(id)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown pod sandbox"))?;
        let pod = pod.lock_owned().await;
        if pod.removed() {
            return Err(Status::not_found("pod sandbox was removed"));
        }
        Ok(pod)
    }

    pub async fn container(
        &self,
        id: &str,
    ) -> Result<OwnedMutexGuard<Sandbox>, Status> {
        let pod = self
            .0
            .lock()
            .await
            .by_container
            .get(id)
            .cloned()
            .ok_or_else(|| Status::not_found("unknown container"))?;
        let pod = pod.lock_owned().await;
        if pod.removed() || !pod.containers.contains_key(id) {
            return Err(Status::not_found("container was removed"));
        }
        Ok(pod)
    }

    pub async fn list(&self, pod_id: &str) -> Vec<Pod> {
        let index = self.0.lock().await;
        if pod_id.is_empty() {
            index.by_id.values().cloned().collect()
        } else {
            index.by_id.get(pod_id).cloned().into_iter().collect()
        }
    }

    pub async fn index_container(&self, pod_id: &str, id: String) {
        let mut index = self.0.lock().await;
        let pod = index.by_id[pod_id].clone();
        let _ = index.by_container.insert(id, pod);
    }

    pub async fn forget_container(&self, id: &str) {
        let _ = self.0.lock().await.by_container.remove(id);
    }

    pub async fn forget(&self, pod: &mut Sandbox) {
        let mut index = self.0.lock().await;
        // A lookup could already have cloned this pod and be waiting for
        // its lock. Invalidate those references along with all three indexes.
        pod.phase = Phase::Removed;
        let _ = index.by_id.remove(&pod.id);
        if let Some(key) = &pod.config.metadata {
            let _ = index.by_attempt.remove(key);
        }
        for id in pod.containers.keys() {
            let _ = index.by_container.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::sandbox::ManagedContainer;
    use tonic::Code;

    #[tokio::test]
    async fn pending_lookups_release_index_and_recheck_removal()
    -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let cache = SandboxCache::default();
        let config = PodSandboxConfig {
            metadata: Some(PodSandboxMetadata {
                name: "pod".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut pod = cache.reserve(&config).await?;
        let id = pod.id.clone();
        let c = ManagedContainer::new(
            Default::default(),
            "image".into(),
            dir.path().into(),
        )
        .await?;
        let cid = c.id.clone();
        cache.index_container(&id, cid.clone()).await;
        let _ = pod.containers.insert(cid.clone(), c);
        let mut by_id = std::pin::pin!(cache.pod(&id));
        let mut by_container = std::pin::pin!(cache.container(&cid));
        assert!(futures::poll!(&mut by_id).is_pending());
        assert!(futures::poll!(&mut by_container).is_pending());
        assert!(cache.0.try_lock().is_ok());
        cache.forget(&mut pod).await;
        drop(pod);
        assert_eq!(by_id.await.expect_err("stale pod").code(), Code::NotFound);
        assert_eq!(
            by_container.await.expect_err("stale container").code(),
            Code::NotFound
        );
        assert!(cache.list("").await.is_empty());
        assert!(cache.container(&cid).await.is_err());
        assert_ne!(cache.reserve(&config).await?.id, id);
        Ok(())
    }
}
