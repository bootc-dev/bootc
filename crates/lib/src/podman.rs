use anyhow::{Context, Result, ensure};
use camino::{Utf8Path, Utf8PathBuf};
use cap_std_ext::cap_std::fs::Dir;
use cap_std_ext::dirext::CapStdExtDirExt;
use serde::Deserialize;

/// Where we look inside our container to find our own image
/// for use with `bootc install`.
pub(crate) const CONTAINER_STORAGE: &str = "/var/lib/containers";

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct Inspect {
    pub(crate) digest: String,
    pub(crate) id: String,
}

/// This is output from `podman image list --format=json`.
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct ImageListEntry {
    pub(crate) id: String,
    pub(crate) names: Option<Vec<String>>,
}

/// Given an image ID, return its manifest digest
pub(crate) fn imageid_to_digest(imgid: &str) -> Result<String> {
    use bootc_utils::CommandRunExt;
    let o: Vec<Inspect> = crate::install::run_in_host_mountns(bootc_utils::podman_bin())?
        .args(["inspect", imgid])
        .run_and_parse_json()?;
    let i = o
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("No images returned for inspect"))?;
    Ok(i.digest)
}

/// Given an image ID, return its manifest digest from an image-only inspection.
#[allow(dead_code)]
fn imageid_to_image_digest(imgid: &str) -> Result<String> {
    use bootc_utils::CommandRunExt;
    let o: Vec<Inspect> = crate::install::run_in_host_mountns(bootc_utils::podman_bin())?
        .args(["image", "inspect", imgid])
        .run_and_parse_json()?;
    let [i] = o.as_slice() else {
        anyhow::bail!("Expected exactly one image from inspect, got {}", o.len());
    };
    ensure!(
        !i.digest.is_empty(),
        "Podman returned an empty image digest"
    );
    Ok(i.digest.clone())
}

fn verify_image_digest(actual: &str, expected: &str) -> Result<()> {
    ensure!(
        !expected.is_empty(),
        "Missing expected container image digest"
    );
    ensure!(
        actual == expected,
        "Container image ID no longer resolves to the source image digest (expected {expected}, got {actual})"
    );
    Ok(())
}

fn parse_image_mount_path(output: &str) -> Result<Utf8PathBuf> {
    let path = output.trim_end_matches(['\n', '\r']);
    ensure!(
        !path.is_empty(),
        "Podman image mount returned an empty path"
    );
    ensure!(
        !path.contains(['\n', '\r']),
        "Podman image mount returned more than one path"
    );
    ensure!(
        path.starts_with('/'),
        "Podman image mount returned a non-absolute path: {path}"
    );
    Ok(Utf8PathBuf::from(path))
}

/// Resolve a host Podman mount path through PID 1's root before opening it.
///
/// `open_tree_from_pidns` switches mount namespaces, but keeps the caller's
/// filesystem root. In a container that root can expose a private
/// `/var/lib/containers` bind instead of the host-only mount Podman returned.
/// Using `/proc/1/root` makes path lookup start from the host root while still
/// resolving the mount in PID 1's mount namespace.
fn path_through_pid1_root(path: &Utf8Path) -> Result<Utf8PathBuf> {
    ensure!(
        path.is_absolute(),
        "Host Podman mount path must be absolute: {path}"
    );

    let mut rooted_path = Utf8PathBuf::from("/proc/1/root");
    for component in path.as_std_path().components() {
        match component {
            std::path::Component::RootDir => {}
            std::path::Component::Normal(component) => rooted_path.push(
                component
                    .to_str()
                    .context("Host Podman mount path is not valid UTF-8")?,
            ),
            _ => anyhow::bail!("Host Podman mount path is not contained beneath /: {path}"),
        }
    }
    Ok(rooted_path)
}

/// A private capability view of a host Podman image mount.
///
/// The host-side image mount is retained only while its installer-namespace
/// clone is in use. Call [`Self::unmount`] to report cleanup failures; `Drop`
/// retries cleanup on every early-return path.
#[allow(dead_code)]
pub(crate) struct MountedImage {
    image_id: String,
    mount: Option<bootc_mount::tempmount::TempMount>,
    podman_mounted: bool,
}

#[allow(dead_code)]
impl MountedImage {
    /// Verify the recorded image identity, mount it in the host mount
    /// namespace, and clone that mount into the current namespace.
    pub(crate) fn mount(image_id: &str, expected_digest: &str) -> Result<Self> {
        ensure!(!image_id.is_empty(), "Missing host container image ID");
        let actual_digest =
            imageid_to_image_digest(image_id).context("Verifying source image ID")?;
        verify_image_digest(&actual_digest, expected_digest)?;

        use bootc_utils::CommandRunExt;
        let output = crate::install::run_in_host_mountns(bootc_utils::podman_bin())?
            .args(["image", "mount", image_id])
            .run_get_string()
            .context("Mounting source image with host Podman")?;

        // Establish the guard before parsing the output: once Podman reports a
        // successful mount, every subsequent error must attempt to unmount it.
        let mut mounted = Self {
            image_id: image_id.to_owned(),
            mount: None,
            podman_mounted: true,
        };
        let mount_path = parse_image_mount_path(&output)?;
        let mount_path = path_through_pid1_root(&mount_path)?;
        let host_pid = rustix::process::Pid::from_raw(1)
            .ok_or_else(|| anyhow::anyhow!("Host PID 1 is unavailable"))?;
        let mount_fd = bootc_mount::open_tree_from_pidns(host_pid, &mount_path, false)
            .context("Cloning source image mount from host mount namespace")?;
        mounted.mount = Some(
            bootc_mount::tempmount::TempMount::mount_fd(mount_fd)
                .context("Attaching source image mount in installer namespace")?,
        );
        Ok(mounted)
    }

    /// Open a directory from the mounted image as a capability-safe handle.
    pub(crate) fn open_etc(&self) -> Result<Dir> {
        let root = &self
            .mount
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Source image mount is already unmounted"))?
            .fd;
        open_etc_from_root(root)
    }

    /// Open the OCI image root `/etc` as the fallback immutable baseline.
    pub(crate) fn open_root_etc(&self) -> Result<Dir> {
        let root = &self
            .mount
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Source image mount is already unmounted"))?
            .fd;
        open_root_etc_from_root(root)
    }

    /// Open the mounted image root for reading image metadata such as policy.
    pub(crate) fn open_root(&self) -> Result<Dir> {
        self.mount
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("Source image mount is already unmounted"))?
            .fd
            .try_clone()
            .context("Cloning mounted source image root")
    }

    /// Unmount the installer clone and verify that host Podman accepts the
    /// corresponding unmount operation.
    pub(crate) fn unmount(&mut self) -> Result<()> {
        // Release our cloned mount first so Podman can unmount its host view.
        drop(self.mount.take());
        if !self.podman_mounted {
            return Ok(());
        }

        use bootc_utils::CommandRunExt;
        crate::install::run_in_host_mountns(bootc_utils::podman_bin())?
            .args(["image", "unmount", &self.image_id])
            .run_capture_stderr()
            .context("Unmounting source image with host Podman")?;
        self.podman_mounted = false;
        Ok(())
    }
}

fn open_etc_from_root(root: &Dir) -> Result<Dir> {
    if root.symlink_metadata_optional("usr/etc")?.is_none() {
        return root
            .open_dir("etc")
            .context("Opening root /etc fallback from mounted source image");
    }
    root.open_dir("usr/etc")
        .context("Opening /usr/etc from mounted source image")
}

fn open_root_etc_from_root(root: &Dir) -> Result<Dir> {
    match root.symlink_metadata_optional("etc")? {
        Some(_) => root
            .open_dir("etc")
            .context("Opening root /etc from mounted source image"),
        None => root
            .open_dir("usr/etc")
            .context("Opening /usr/etc as the fallback immutable baseline"),
    }
}

impl Drop for MountedImage {
    fn drop(&mut self) {
        // Ensure the local clone is detached before asking Podman to unmount
        // the host-side image mount.
        drop(self.mount.take());
        if self.podman_mounted {
            use bootc_utils::CommandRunExt;
            match crate::install::run_in_host_mountns(bootc_utils::podman_bin()).and_then(
                |mut cmd| {
                    cmd.args(["image", "unmount", &self.image_id])
                        .run_capture_stderr()
                },
            ) {
                Ok(()) => self.podman_mounted = false,
                Err(error) => tracing::error!(
                    image_id = %self.image_id,
                    "Failed to unmount source image during cleanup: {error:#}"
                ),
            }
        }
    }
}

/// Return true if there is apparently an active container store at the target path.
pub(crate) fn storage_exists(root: &Dir, path: impl AsRef<Utf8Path>) -> Result<bool> {
    fn impl_storage_exists(root: &Dir, path: &Utf8Path) -> Result<bool> {
        let lock = "storage.lock";
        root.try_exists(path.join(lock)).map_err(Into::into)
    }
    impl_storage_exists(root, path.as_ref())
}

/// Return true if there is apparently an active container store in the default path
/// for the target root.
///
/// Note this does not attempt to parse the root filesystem's container storage configuration,
/// this uses a hardcoded default path.
pub(crate) fn storage_exists_default(root: &Dir) -> Result<bool> {
    storage_exists(root, CONTAINER_STORAGE.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::{
        open_etc_from_root, open_root_etc_from_root, parse_image_mount_path,
        path_through_pid1_root, verify_image_digest,
    };
    use camino::Utf8Path;
    use cap_std_ext::cap_std::{ambient_authority, fs::Dir};

    #[test]
    fn image_identity_requires_exact_digest_match() {
        assert!(verify_image_digest("sha256:expected", "sha256:expected").is_ok());
        assert!(verify_image_digest("sha256:other", "sha256:expected").is_err());
        assert!(verify_image_digest("sha256:expected", "").is_err());
    }

    #[test]
    fn image_mount_path_requires_one_absolute_path() {
        assert_eq!(
            parse_image_mount_path("/var/lib/containers/storage/overlay/merged\n").unwrap(),
            "/var/lib/containers/storage/overlay/merged"
        );
        assert!(parse_image_mount_path("").is_err());
        assert!(parse_image_mount_path("relative/path\n").is_err());
        assert!(parse_image_mount_path("/first\n/second\n").is_err());
    }

    #[test]
    fn image_mount_path_is_resolved_through_pid1_root() {
        assert_eq!(
            path_through_pid1_root(Utf8Path::new("/var/lib/containers/storage/overlay/merged"))
                .unwrap(),
            "/proc/1/root/var/lib/containers/storage/overlay/merged"
        );
        assert!(path_through_pid1_root(Utf8Path::new("relative/path")).is_err());
        assert!(path_through_pid1_root(Utf8Path::new("/var/lib/../etc")).is_err());
    }

    #[test]
    fn open_etc_falls_back_to_root_etc_only_when_usr_etc_is_missing() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        std::fs::create_dir(temp.path().join("etc"))?;
        std::fs::write(temp.path().join("etc/root.conf"), b"root")?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        let etc = open_etc_from_root(&root)?;
        assert_eq!(etc.read("root.conf")?, b"root");

        std::fs::write(temp.path().join("usr"), b"not a directory")?;
        assert!(open_etc_from_root(&root).is_err());
        Ok(())
    }

    #[test]
    fn open_root_etc_falls_back_to_usr_etc_only_when_root_etc_is_absent() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        std::fs::create_dir_all(temp.path().join("usr/etc"))?;
        std::fs::write(temp.path().join("usr/etc/usr.conf"), b"usr")?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        let root_etc = open_root_etc_from_root(&root)?;
        assert_eq!(root_etc.read("usr.conf")?, b"usr");

        std::fs::create_dir(temp.path().join("etc"))?;
        std::fs::write(temp.path().join("etc/root.conf"), b"root")?;
        std::fs::write(temp.path().join("etc/shared.conf"), b"root")?;
        std::fs::write(temp.path().join("usr/etc/shared.conf"), b"usr")?;
        let root_etc = open_root_etc_from_root(&root)?;
        assert_eq!(root_etc.read("root.conf")?, b"root");
        assert!(open_etc_from_root(&root)?.open("usr.conf").is_ok());
        assert_eq!(open_etc_from_root(&root)?.read("shared.conf")?, b"usr");
        std::fs::remove_dir_all(temp.path().join("usr"))?;
        assert_eq!(open_root_etc_from_root(&root)?.read("root.conf")?, b"root");
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_root_etc_rejects_dangling_root_etc_and_missing_baselines() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        std::fs::create_dir_all(temp.path().join("usr/etc"))?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;
        symlink("missing", temp.path().join("etc"))?;
        assert!(open_root_etc_from_root(&root).is_err());
        std::fs::remove_file(temp.path().join("etc"))?;
        std::fs::remove_dir_all(temp.path().join("usr"))?;
        assert!(open_root_etc_from_root(&root).is_err());
        std::fs::write(temp.path().join("etc"), b"not a directory")?;
        assert!(open_root_etc_from_root(&root).is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn open_etc_does_not_fall_back_for_dangling_usr_etc_symlink() -> anyhow::Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        std::fs::create_dir(temp.path().join("etc"))?;
        std::fs::write(temp.path().join("etc/root.conf"), b"root")?;
        std::fs::create_dir(temp.path().join("usr"))?;
        symlink("missing", temp.path().join("usr/etc"))?;
        let root = Dir::open_ambient_dir(temp.path(), ambient_authority())?;

        assert!(open_etc_from_root(&root).is_err());
        Ok(())
    }
}
