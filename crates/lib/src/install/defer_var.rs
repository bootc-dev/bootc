//! `install to-filesystem --defer-var`: install without seeding the
//! stateroot's /var from the image.

use anyhow::{Context, Result};
use camino::Utf8Path;
use cap_std_ext::cap_std::fs::{Dir, Permissions, PermissionsExt as _};
use cap_std_ext::dirext::CapStdExtDirExt;
use ostree_ext::ostree;
use rustix::io::Errno;

/// Listed by `bootc --version`, so that tools preparing a target for
/// `install to-filesystem` know they can pass `--defer-var`.
pub(crate) const FEATURE: &str = "defer-var";

/// The extended attribute that marks a stateroot var which bootc left
/// without the image's /var. Set before the first deployment, it keeps
/// bootc's composefs deployment from seeding it, and it stays as a record
/// that /var was deferred. Its value is empty. It is in the `user.`
/// namespace because the kernel refuses `system.` names that the filesystem
/// doesn't implement itself (such as POSIX ACLs) with EOPNOTSUPP.
pub(crate) const XATTR: &str = "user.bootc.defer-var";

/// The stamp libostree writes into the stateroot var once it labeled it.
const OSTREE_SELABELED: &str = ".ostree-selabeled";

/// The deployment backend whose stateroot var [`mark`] prepares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Backend {
    Ostree,
    Composefs,
}

/// Mark the stateroot var at `var` (relative to `root`, created if needed)
/// as deferred, before the first deployment.
///
/// On ostree the attribute isn't enough: libostree seeds the stateroot var
/// on every deployment for as long as it is empty
/// (`prepare_deployment_var()`). So it also gets libostree's
/// `.ostree-selabeled` stamp, which libostree writes there itself on the
/// first deployment anyway, once it labeled /var; it then leaves that
/// labeling to the caller. With a `policy`, the directory (and the stamp)
/// are labeled as /var: nothing else labels a stateroot var that isn't
/// seeded.
pub(crate) fn mark(
    root: &Dir,
    var: &Utf8Path,
    backend: Backend,
    policy: Option<&ostree::SePolicy>,
) -> Result<()> {
    root.create_dir_all(var)
        .with_context(|| format!("Creating {var}"))?;
    // Like the image's /var, whatever the umask
    root.set_permissions(var, Permissions::from_mode(0o755))
        .with_context(|| format!("Setting the mode of {var}"))?;
    root.setxattr(var, XATTR, b"").with_context(|| {
        format!("Setting {XATTR} on {var} (--defer-var needs user extended attributes)")
    })?;
    if backend == Backend::Ostree {
        let dir = root
            .open_dir(var)
            .with_context(|| format!("Opening {var}"))?;
        dir.atomic_write_with_perms(OSTREE_SELABELED, b"", Permissions::from_mode(0o644))
            .with_context(|| format!("Writing {var}/{OSTREE_SELABELED}"))?;
    }
    if let Some(policy) = policy {
        crate::lsm::relabel_recurse(root, var, Some("/var".into()), policy)
            .with_context(|| format!("SELinux labeling of {var}"))?;
    }
    Ok(())
}

/// Whether the stateroot var `var` was marked as deferred. A filesystem
/// without user extended attributes can't have been.
pub(crate) fn is_marked(var: &Dir) -> Result<bool> {
    // Through /proc/self/fd, since fgetxattr() refuses the O_PATH fd that
    // cap-std opens directories with
    match var.getxattr(".", XATTR) {
        Ok(value) => Ok(value.is_some()),
        Err(e) if e.raw_os_error() == Some(Errno::NOTSUP.raw_os_error()) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("Querying {XATTR} of the stateroot var")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cap_std_ext::cap_std::fs::MetadataExt as _;

    #[test]
    fn mark_stateroot_var() -> Result<()> {
        for (backend, entries) in [
            (Backend::Composefs, &[][..]),
            (Backend::Ostree, &[OSTREE_SELABELED][..]),
        ] {
            let temp = tempfile::tempdir()?;
            let td = Dir::open_ambient_dir(temp.path(), cap_std_ext::cap_std::ambient_authority())?;
            let var = Utf8Path::new("state/os/default/var");
            td.create_dir_all(var)?;
            assert!(!is_marked(&td.open_dir(var)?)?);
            td.remove_dir(var)?;
            mark(&td, var, backend, None)?;
            assert!(is_marked(&td.open_dir(var)?)?, "{backend:?}");
            assert_eq!(td.getxattr(var, XATTR)?.as_deref(), Some(&b""[..]));
            assert_eq!(td.metadata(var)?.mode() & 0o7777, 0o755);
            let dir = td.open_dir(var)?;
            let names = dir
                .entries()?
                .map(|e| Ok(e?.file_name().into_string().unwrap()))
                .collect::<Result<Vec<_>>>()?;
            assert_eq!(names, entries, "{backend:?}");
            for name in entries {
                let meta = dir.metadata(name)?;
                assert!(meta.is_file());
                assert_eq!(meta.len(), 0);
                assert_eq!(meta.mode() & 0o7777, 0o644);
            }
            // Marking again, e.g. after an interrupted installation, is fine,
            // and the mode doesn't depend on how the directory was created
            td.set_permissions(var, Permissions::from_mode(0o700))?;
            mark(&td, var, backend, None)?;
            assert!(is_marked(&td.open_dir(var)?)?);
            assert_eq!(dir.entries()?.count(), entries.len());
            assert_eq!(td.metadata(var)?.mode() & 0o7777, 0o755);
        }
        Ok(())
    }
}
