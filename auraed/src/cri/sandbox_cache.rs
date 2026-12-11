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

//! In-memory indexed store for CRI pod sandboxes and their workload containers.

use super::error::{Result, RuntimeServiceError};
use crate::cri::sandbox::{ManagedContainer, Sandbox};
use proto::cri::{ContainerFilter, PodSandboxFilter};
use std::collections::HashMap;

/// Indexed cache of active CRI pod sandboxes and workload containers.
///
/// Supports O(1) lookup and removal by both `sandbox_id` and `container_id`.
#[derive(Debug, Clone, Default)]
pub struct SandboxCache {
    cache: HashMap<String, Sandbox>,
    container_to_sandbox: HashMap<String, String>,
}

impl SandboxCache {
    /// Inserts a new pod sandbox into the cache.
    pub fn add(&mut self, sandbox_id: String, sandbox: Sandbox) -> Result<()> {
        if self.cache.contains_key(&sandbox_id) {
            return Err(RuntimeServiceError::SandboxExists { sandbox_id });
        }
        for container_id in sandbox.containers.keys() {
            if self.container_to_sandbox.contains_key(container_id) {
                return Err(RuntimeServiceError::ContainerExists {
                    container_id: container_id.clone(),
                });
            }
        }
        for container_id in sandbox.containers.keys() {
            let _ = self
                .container_to_sandbox
                .insert(container_id.clone(), sandbox_id.clone());
        }
        let _ = self.cache.insert(sandbox_id, sandbox);
        Ok(())
    }

    /// Returns a mutable reference to the sandbox with `sandbox_id`.
    pub fn get_mut(&mut self, sandbox_id: &str) -> Result<&mut Sandbox> {
        let Some(sandbox) = self.cache.get_mut(sandbox_id) else {
            return Err(RuntimeServiceError::SandboxNotFound {
                sandbox_id: sandbox_id.to_string(),
            });
        };
        Ok(sandbox)
    }

    /// Returns a shared reference to the sandbox with `sandbox_id`.
    pub fn get(&self, sandbox_id: &str) -> Result<&Sandbox> {
        let Some(sandbox) = self.cache.get(sandbox_id) else {
            return Err(RuntimeServiceError::SandboxNotFound {
                sandbox_id: sandbox_id.to_string(),
            });
        };
        Ok(sandbox)
    }

    /// Lists all sandboxes in the cache.
    pub fn list(&self) -> Result<Vec<&Sandbox>> {
        Ok(self.cache.values().collect())
    }

    /// Lists sandboxes matching an optional CRI [`PodSandboxFilter`].
    pub fn list_filtered(
        &self,
        filter: Option<&PodSandboxFilter>,
    ) -> Vec<&Sandbox> {
        self.cache
            .values()
            .filter(|sb| filter.is_none_or(|f| sb.matches_filter(f)))
            .collect()
    }

    /// Removes a pod sandbox and clears its container index entries.
    pub fn remove(&mut self, sandbox_id: &str) -> Result<()> {
        let Some(removed) = self.cache.remove(sandbox_id) else {
            return Err(RuntimeServiceError::SandboxNotFound {
                sandbox_id: sandbox_id.to_string(),
            });
        };
        for container_id in removed.containers.keys() {
            let _ = self.container_to_sandbox.remove(container_id);
        }
        Ok(())
    }

    /// Registers a workload container under its parent pod sandbox.
    pub fn add_container(&mut self, container: ManagedContainer) -> Result<()> {
        if self.container_to_sandbox.contains_key(&container.id) {
            return Err(RuntimeServiceError::ContainerExists {
                container_id: container.id,
            });
        }
        let sandbox_id = container.pod_sandbox_id.clone();
        let Some(sandbox) = self.cache.get_mut(&sandbox_id) else {
            return Err(RuntimeServiceError::SandboxNotFound { sandbox_id });
        };
        let container_id = container.id.clone();
        let _ =
            self.container_to_sandbox.insert(container_id.clone(), sandbox_id);
        let _ = sandbox.containers.insert(container_id, container);
        Ok(())
    }

    /// Looks up a container by `container_id`.
    pub fn get_container(
        &self,
        container_id: &str,
    ) -> Result<&ManagedContainer> {
        let Some(sandbox_id) = self.container_to_sandbox.get(container_id)
        else {
            return Err(RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            });
        };
        self.cache
            .get(sandbox_id)
            .and_then(|sb| sb.containers.get(container_id))
            .ok_or_else(|| RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            })
    }

    /// Looks up a mutable container reference by `container_id`.
    pub fn get_container_mut(
        &mut self,
        container_id: &str,
    ) -> Result<&mut ManagedContainer> {
        let Some(sandbox_id) =
            self.container_to_sandbox.get(container_id).cloned()
        else {
            return Err(RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            });
        };
        self.cache
            .get_mut(&sandbox_id)
            .and_then(|sb| sb.containers.get_mut(container_id))
            .ok_or_else(|| RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            })
    }

    /// Looks up the parent [`Sandbox`] for a given `container_id`.
    pub fn get_sandbox_for_container(
        &self,
        container_id: &str,
    ) -> Result<&Sandbox> {
        let Some(sandbox_id) = self.container_to_sandbox.get(container_id)
        else {
            return Err(RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            });
        };
        self.get(sandbox_id)
    }

    /// Removes a container by `container_id` and returns it.
    pub fn remove_container(
        &mut self,
        container_id: &str,
    ) -> Result<ManagedContainer> {
        let Some(sandbox_id) = self.container_to_sandbox.remove(container_id)
        else {
            return Err(RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            });
        };
        self.cache
            .get_mut(&sandbox_id)
            .and_then(|sb| sb.containers.remove(container_id))
            .ok_or_else(|| RuntimeServiceError::ContainerNotFound {
                container_id: container_id.to_string(),
            })
    }

    /// Lists all workload containers across all sandboxes.
    pub fn list_containers(&self) -> Vec<&ManagedContainer> {
        self.cache.values().flat_map(|sb| sb.containers.values()).collect()
    }

    /// Lists all workload containers belonging to `sandbox_id`.
    pub fn list_containers_for_sandbox(
        &self,
        sandbox_id: &str,
    ) -> Result<Vec<&ManagedContainer>> {
        let sandbox = self.get(sandbox_id)?;
        Ok(sandbox.containers.values().collect())
    }

    /// Lists workload containers matching an optional CRI [`ContainerFilter`].
    pub fn list_containers_filtered(
        &self,
        filter: Option<&ContainerFilter>,
    ) -> Vec<&ManagedContainer> {
        self.cache
            .values()
            .flat_map(|sb| sb.containers.values())
            .filter(|c| filter.is_none_or(|f| c.matches_filter(f)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cri::sandbox::SandboxBuilder;
    use libcontainer::container::Container;
    use proto::cri::{
        ContainerMetadata, ContainerState, ContainerStateValue, ImageSpec,
        PodSandboxState, PodSandboxStateValue,
    };
    use std::path::PathBuf;

    fn test_sandbox(id: &str, label: (&str, &str)) -> Sandbox {
        SandboxBuilder::new(id.to_string(), Container::default())
            .with_labels(HashMap::from([(
                label.0.to_string(),
                label.1.to_string(),
            )]))
            .build()
    }

    fn test_container(
        id: &str,
        sandbox_id: &str,
        label: (&str, &str),
    ) -> ManagedContainer {
        let mut c = ManagedContainer::new(
            id.to_string(),
            sandbox_id.to_string(),
            Some(ContainerMetadata { name: id.to_string(), attempt: 0 }),
            Some(ImageSpec {
                image: "alpine:3.20".into(),
                ..Default::default()
            }),
            "sha256:1234".into(),
            PathBuf::from(format!("/var/log/pods/{sandbox_id}/{id}.log")),
            PathBuf::from(format!("/var/run/aurae/cri/{id}")),
        );
        let _ = c.labels.insert(label.0.to_string(), label.1.to_string());
        c
    }

    #[test]
    fn sandbox_and_container_indexing_crud_and_filtering() {
        let mut cache = SandboxCache::default();

        cache
            .add("sb-1".into(), test_sandbox("sb-1", ("app", "web")))
            .expect("add sb-1");
        cache
            .add("sb-2".into(), test_sandbox("sb-2", ("app", "db")))
            .expect("add sb-2");

        // Duplicate sandbox rejected.
        assert!(matches!(
            cache.add("sb-1".into(), test_sandbox("sb-1", ("app", "web"))),
            Err(RuntimeServiceError::SandboxExists { .. })
        ));

        // Add containers across both sandboxes.
        cache
            .add_container(test_container("c-1", "sb-1", ("role", "frontend")))
            .expect("add c-1");
        cache
            .add_container(test_container("c-2", "sb-1", ("role", "sidecar")))
            .expect("add c-2");
        cache
            .add_container(test_container("c-3", "sb-2", ("role", "primary")))
            .expect("add c-3");

        // Duplicate container ID rejected even under a different sandbox.
        assert!(matches!(
            cache.add_container(test_container("c-1", "sb-2", ("role", "dup"))),
            Err(RuntimeServiceError::ContainerExists { .. })
        ));

        // Container under missing sandbox rejected.
        assert!(matches!(
            cache.add_container(test_container(
                "c-x",
                "sb-missing",
                ("role", "x")
            )),
            Err(RuntimeServiceError::SandboxNotFound { .. })
        ));

        // Lookup by container_id and mutate state.
        assert_eq!(
            cache.get_container("c-1").expect("get c-1").pod_sandbox_id,
            "sb-1"
        );
        assert_eq!(
            cache.get_sandbox_for_container("c-3").expect("parent sb").id(),
            "sb-2"
        );
        cache
            .get_container_mut("c-1")
            .expect("mut c-1")
            .mark_started(123, None, None);
        assert_eq!(
            cache.get_container("c-1").expect("get c-1").state,
            ContainerState::ContainerRunning
        );

        // Listing and filtering.
        assert_eq!(cache.list().expect("list").len(), 2);
        assert_eq!(cache.list_containers().len(), 3);
        assert_eq!(
            cache
                .list_containers_for_sandbox("sb-1")
                .expect("sb-1 containers")
                .len(),
            2
        );

        let running_only =
            cache.list_containers_filtered(Some(&ContainerFilter {
                id: String::new(),
                pod_sandbox_id: String::new(),
                state: Some(ContainerStateValue {
                    state: ContainerState::ContainerRunning as i32,
                }),
                label_selector: HashMap::new(),
            }));
        assert_eq!(running_only.len(), 1);
        assert_eq!(running_only[0].id, "c-1");

        let web_pods = cache.list_filtered(Some(&PodSandboxFilter {
            id: String::new(),
            state: Some(PodSandboxStateValue {
                state: PodSandboxState::SandboxReady as i32,
            }),
            label_selector: HashMap::from([("app".into(), "web".into())]),
        }));
        assert_eq!(web_pods.len(), 1);
        assert_eq!(web_pods[0].id(), "sb-1");

        // Remove single container.
        let removed = cache.remove_container("c-2").expect("remove c-2");
        assert_eq!(removed.id, "c-2");
        assert!(matches!(
            cache.get_container("c-2"),
            Err(RuntimeServiceError::ContainerNotFound { .. })
        ));
        assert_eq!(
            cache
                .list_containers_for_sandbox("sb-1")
                .expect("sb-1 containers")
                .len(),
            1
        );

        // Removing a sandbox cleans up secondary index entries for its containers.
        cache.remove("sb-1").expect("remove sb-1");
        assert!(matches!(
            cache.get("sb-1"),
            Err(RuntimeServiceError::SandboxNotFound { .. })
        ));
        assert!(matches!(
            cache.get_container("c-1"),
            Err(RuntimeServiceError::ContainerNotFound { .. })
        ));
        assert_eq!(cache.list_containers().len(), 1);
    }
}
