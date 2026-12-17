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
use nix::unistd::{AccessFlags, access};
use std::env;
use std::fmt::{Display, Formatter};
use std::io;
use std::path::PathBuf;

const PROC_SELF_EXE: &str = "/proc/self/exe";

/// Helper type to locate the auraed exe path.
#[derive(Debug, Clone)]
pub struct AuraedPath(Option<PathBuf>);

impl AuraedPath {
    /// Set an explicit path to the auraed exe
    pub fn from_path<P: Into<PathBuf>>(path: P) -> Self {
        Self(Some(path.into()))
    }
}

impl Default for AuraedPath {
    /// Defaults to reading the symbolic link from "/proc/self/exe".
    /// During testing (i.e., `#[cfg(test)]`), the path is set to "auraed".
    fn default() -> Self {
        let path = {
            // We use `None` to delay reading the symbolic link from /proc/self/exe, as /proc may not be mounted yet
            #[cfg(not(test))]
            let path = None;

            // In unit tests, we cannot use /proc/self/exe since main.rs is not part of the test binary.
            #[cfg(test)]
            let path = Some("auraed".into());

            path
        };

        Self(path)
    }
}

impl TryFrom<AuraedPath> for PathBuf {
    type Error = io::Error;

    /// Resolve bare names before clone3. The child can only call execv.
    fn try_from(value: AuraedPath) -> Result<Self, Self::Error> {
        match value.0 {
            Some(name) if name.file_name() == Some(name.as_os_str()) => {
                let path = env::var_os("PATH")
                    .unwrap_or_else(|| "/bin:/usr/bin".into());
                env::split_paths(&path)
                    .map(|dir| dir.join(&name))
                    .find(|p| {
                        p.is_file() && access(p, AccessFlags::X_OK).is_ok()
                    })
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            format!(
                                "{} not executable in PATH",
                                name.display()
                            ),
                        )
                    })
            }
            Some(p) => Ok(p),
            None => std::fs::read_link(PROC_SELF_EXE),
        }
    }
}

impl Display for AuraedPath {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Some(path) => path.display().fmt(f),
            None => std::fmt::Display::fmt(PROC_SELF_EXE, f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bare_names_use_path() -> std::io::Result<()> {
        let shell = PathBuf::try_from(AuraedPath::from_path("sh"))?;
        assert!(shell.is_file(), "expected a resolved executable: {shell:?}");
        let explicit = PathBuf::try_from(AuraedPath::from_path("./sh"))?;
        assert_eq!(explicit, PathBuf::from("./sh"));
        let missing = PathBuf::try_from(AuraedPath::from_path(
            "auraed-missing-executable",
        ));
        assert_eq!(
            missing.expect_err("missing binary").kind(),
            io::ErrorKind::NotFound
        );
        Ok(())
    }
}
