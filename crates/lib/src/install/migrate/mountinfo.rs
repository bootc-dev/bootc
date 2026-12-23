//! Read `/proc/self/mountinfo` and select mounts nested beneath the source `/var`.

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result};
use bootc_mount::mountinfo;

/// Read one snapshot and return the paths of mounts nested beneath `src_var`.
///
/// `src_var` is the canonical path used to open the source directory;
/// mountinfo paths are already kernel-canonical.
pub(super) fn nested_mountpoints_for(src_var: &Path) -> Result<BTreeSet<PathBuf>> {
    let mounts = mountinfo::read_self().context("Reading installer mounts for /var migration")?;
    nested_mountpoints(src_var, mounts.into_iter().map(|m| m.mountpoint))
}

fn nested_mountpoints(
    src_var: &Path,
    mountpoints: impl IntoIterator<Item = PathBuf>,
) -> Result<BTreeSet<PathBuf>> {
    anyhow::ensure!(src_var.is_absolute(), "Source /var path must be absolute");
    let mut nested = BTreeSet::new();
    for mountpoint in mountpoints {
        let Ok(relative) = mountpoint.strip_prefix(src_var) else {
            continue;
        };
        // The mount on /var itself is not a nested mount. Only child paths are
        // filtered; Path::strip_prefix provides component-safe containment.
        if relative.as_os_str().is_empty() {
            continue;
        }
        anyhow::ensure!(
            relative
                .components()
                .all(|component| matches!(component, Component::Normal(_))),
            "Invalid nested mountpoint below {}: {}",
            src_var.display(),
            mountpoint.display()
        );
        nested.insert(relative.to_path_buf());
    }
    Ok(nested)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::ffi::OsStrExt};

    fn parse_mountinfo(data: &[u8]) -> Result<Vec<PathBuf>> {
        let mounts = mountinfo::parse(data)?;
        Ok(mounts.into_iter().map(|m| m.mountpoint).collect())
    }

    #[test]
    fn mountinfo_decodes_escaped_and_non_utf8_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("var");
        fs::create_dir(&src_var)?;
        let source = src_var.as_os_str().as_bytes();
        let mut mountinfo = format!(
            "36 0 0:32 / {0} rw,relatime - tmpfs tmpfs rw\n37 25 0:33 / {0}/rpc\\040pipefs rw - nfs nfs rw\n",
            src_var.display()
        )
        .into_bytes();
        mountinfo.extend_from_slice(b"38 25 0:34 / ");
        mountinfo.extend_from_slice(source);
        mountinfo.extend_from_slice(b"/\xffstate rw - tmpfs tmpfs rw\n");
        let parsed = parse_mountinfo(&mountinfo)?;
        let escaped_name = src_var.join("rpc pipefs");
        assert_eq!(parsed[1], escaped_name);
        let mut non_utf8 = source.to_vec();
        non_utf8.extend_from_slice(b"/\xffstate");
        assert_eq!(parsed[2].as_os_str().as_bytes(), non_utf8);

        let nested = nested_mountpoints(&src_var, parsed)?;
        assert_eq!(
            nested,
            BTreeSet::from([
                PathBuf::from("rpc pipefs"),
                PathBuf::from(std::ffi::OsStr::from_bytes(b"\xffstate"))
            ])
        );
        Ok(())
    }

    #[test]
    fn unrelated_mount_records_do_not_change_nested_mount_selection() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("target/var");
        fs::create_dir_all(&src_var)?;
        let base = format!(
            "36 0 0:32 / {0} rw - tmpfs tmpfs rw\n37 25 0:33 / {0}/lib/data rw - nfs nfs rw\n",
            src_var.display()
        );
        let with_unrelated = format!(
            "21 0 0:21 / / rw - overlay overlay rw\n{base}38 25 0:34 / /unrelated rw - tmpfs tmpfs rw\n"
        );

        let selected = |mountinfo: &str| -> Result<BTreeSet<PathBuf>> {
            nested_mountpoints(&src_var, parse_mountinfo(mountinfo.as_bytes())?)
        };
        assert_eq!(
            selected(&base)?,
            BTreeSet::from([PathBuf::from("lib/data")])
        );
        assert_eq!(selected(&with_unrelated)?, selected(&base)?);
        Ok(())
    }

    #[test]
    fn mountinfo_allows_relative_and_noncanonical_roots_with_valid_nested_mountpoints() -> Result<()>
    {
        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("target/var");
        fs::create_dir_all(&src_var)?;

        for root in ["/some/../root", "relative/root"] {
            let mountinfo = format!(
                "36 0 0:32 / {0} rw - tmpfs tmpfs rw\n37 25 0:33 {1} {0}/lib/data rw - nfs nfs rw\n",
                src_var.display(),
                root
            );

            assert_eq!(
                nested_mountpoints(&src_var, parse_mountinfo(mountinfo.as_bytes())?)?,
                BTreeSet::from([PathBuf::from("lib/data")]),
                "root field {root:?} should not affect mountpoint selection"
            );
        }
        Ok(())
    }

    #[test]
    fn mountinfo_ignores_empty_source_and_unrelated_malformed_trailing_fields() -> Result<()> {
        let parsed = parse_mountinfo(
            b"36 25 0:32 / /target/var rw - tmpfs tmpfs rw\n\
              37 36 0:33 / /target/var/lib/mounted rw,relatime shared:1 - tmpfs  rw\n\
              38 36 0:34 / /unrelated rw - missing-fields\n",
        )?;
        assert_eq!(
            parsed,
            [
                PathBuf::from("/target/var"),
                PathBuf::from("/target/var/lib/mounted"),
                PathBuf::from("/unrelated")
            ]
        );
        let nested = nested_mountpoints(Path::new("/target/var"), parsed)?;
        assert_eq!(nested, BTreeSet::from([PathBuf::from("lib/mounted")]));
        Ok(())
    }

    #[test]
    fn nested_mountpoint_detection_is_component_safe() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("target/var");
        fs::create_dir_all(&src_var)?;
        let alias = temp.path().join("var-alias");
        symlink(&src_var, &alias)?;
        let paths = [
            src_var.clone(),
            src_var.join("lib/data"),
            temp.path().join("target/var-old/other"),
            PathBuf::from("/elsewhere/var/mount"),
        ];
        let canonical_src_var = fs::canonicalize(&alias)?;
        assert_eq!(
            nested_mountpoints(&canonical_src_var, paths)?,
            BTreeSet::from([PathBuf::from("lib/data")])
        );
        Ok(())
    }
}
