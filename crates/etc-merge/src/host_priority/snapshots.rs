use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use composefs_ctl::composefs::generic_tree::{Directory, FileSystem, Inode, LeafContent, Stat};

use crate::CustomMetadata;

/// Metadata and content observed by the host-priority traversal for one entry.
/// Install preflight uses this to ensure staging did not copy a concurrently
/// changed entry after planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPriorityEntrySnapshot {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub xattrs: BTreeMap<OsString, Vec<u8>>,
    pub content_sha256: Option<String>,
    /// Measured fs-verity digest for regular files, if enabled.
    pub verity: Option<String>,
    pub symlink_target: Option<OsString>,
}

/// Deterministic snapshot of a complete host-priority `/etc` tree.
///
/// The root directory metadata is kept separately; `entries` contains every
/// descendant in sorted path order, including directories and leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPriorityTreeFingerprint {
    root: HostPriorityEntrySnapshot,
    entries: Vec<(PathBuf, HostPriorityEntrySnapshot)>,
}

/// Return a deterministic fingerprint of the tree recorded by a host-priority
/// traversal. Regular-file contents and fs-verity state, symlink targets, entry
/// metadata, xattrs, directory metadata, and complete path membership are included.
pub fn host_priority_tree_fingerprint(
    tree: &FileSystem<CustomMetadata>,
) -> anyhow::Result<HostPriorityTreeFingerprint> {
    fn snapshot_stat(
        stat: &Stat,
        content_sha256: Option<String>,
        verity: Option<String>,
        symlink_target: Option<OsString>,
    ) -> HostPriorityEntrySnapshot {
        HostPriorityEntrySnapshot {
            mode: stat.st_mode,
            uid: stat.st_uid,
            gid: stat.st_gid,
            xattrs: stat
                .xattrs
                .iter()
                .map(|(name, value)| (name.to_os_string(), value.to_vec()))
                .collect(),
            content_sha256,
            verity,
            symlink_target,
        }
    }

    fn append_entries(
        directory: &Directory<CustomMetadata>,
        tree: &FileSystem<CustomMetadata>,
        path: &mut PathBuf,
        entries: &mut Vec<(PathBuf, HostPriorityEntrySnapshot)>,
    ) -> anyhow::Result<()> {
        for (name, inode) in directory.sorted_entries() {
            path.push(name);
            match inode {
                Inode::Directory(child) => {
                    entries.push((path.clone(), snapshot_stat(&child.stat, None, None, None)));
                    append_entries(child, tree, path, entries)?;
                }
                Inode::Leaf(id, _) => {
                    let leaf = &tree.leaves[id.0];
                    let (content, verity, target) = match &leaf.content {
                        LeafContent::Regular(metadata) => (
                            Some(metadata.content_hash.clone()),
                            metadata.verity.clone(),
                            None,
                        ),
                        LeafContent::Symlink(target) => {
                            (None, None, Some(OsString::from(target.as_ref())))
                        }
                        _ => anyhow::bail!("Unsupported leaf in host-priority tree at {path:?}"),
                    };
                    entries.push((
                        path.clone(),
                        snapshot_stat(&leaf.stat, content, verity, target),
                    ));
                }
            }
            path.pop();
        }
        Ok(())
    }

    let root = snapshot_stat(&tree.root.stat, None, None, None);
    let mut entries = Vec::new();
    append_entries(&tree.root, tree, &mut PathBuf::new(), &mut entries)?;
    Ok(HostPriorityTreeFingerprint { root, entries })
}

/// Return the content and metadata fingerprint recorded during a host-priority
/// tree traversal. Directories have no content fingerprint or fs-verity state.
pub fn host_priority_entry_snapshot(
    tree: &FileSystem<CustomMetadata>,
    path: &Path,
) -> Option<HostPriorityEntrySnapshot> {
    let mut components = path.components();
    let mut directory = &tree.root;
    loop {
        let Component::Normal(name) = components.next()? else {
            return None;
        };
        match directory.lookup(name)? {
            Inode::Directory(child) => {
                if components.clone().next().is_none() {
                    return Some(HostPriorityEntrySnapshot {
                        mode: child.stat.st_mode,
                        uid: child.stat.st_uid,
                        gid: child.stat.st_gid,
                        xattrs: child
                            .stat
                            .xattrs
                            .iter()
                            .map(|(name, value)| (name.to_os_string(), value.to_vec()))
                            .collect(),
                        content_sha256: None,
                        verity: None,
                        symlink_target: None,
                    });
                }
                directory = child;
            }
            Inode::Leaf(id, _) if components.next().is_none() => {
                let leaf = &tree.leaves[id.0];
                let (content_sha256, verity, symlink_target) = match &leaf.content {
                    LeafContent::Regular(metadata) => (
                        Some(metadata.content_hash.clone()),
                        metadata.verity.clone(),
                        None,
                    ),
                    LeafContent::Symlink(target) => {
                        (None, None, Some(OsString::from(target.as_ref())))
                    }
                    _ => return None,
                };
                return Some(HostPriorityEntrySnapshot {
                    mode: leaf.stat.st_mode,
                    uid: leaf.stat.st_uid,
                    gid: leaf.stat.st_gid,
                    xattrs: leaf
                        .stat
                        .xattrs
                        .iter()
                        .map(|(name, value)| (name.to_os_string(), value.to_vec()))
                        .collect(),
                    content_sha256,
                    verity,
                    symlink_target,
                });
            }
            Inode::Leaf(..) => return None,
        }
    }
}

/// Return the metadata snapshot for the `/etc` root directory itself.
pub fn host_priority_root_snapshot(tree: &FileSystem<CustomMetadata>) -> HostPriorityEntrySnapshot {
    HostPriorityEntrySnapshot {
        mode: tree.root.stat.st_mode,
        uid: tree.root.stat.st_uid,
        gid: tree.root.stat.st_gid,
        xattrs: tree
            .root
            .stat
            .xattrs
            .iter()
            .map(|(name, value)| (name.to_os_string(), value.to_vec()))
            .collect(),
        content_sha256: None,
        verity: None,
        symlink_target: None,
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::Path;

    use cap_std_ext::cap_std;
    use composefs_ctl::composefs::generic_tree::{Inode, LeafContent};

    use super::*;
    use crate::host_priority::traverse_etc_dir;

    #[test]
    fn host_priority_tree_fingerprint_includes_fsverity_state() -> anyhow::Result<()> {
        let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        tempdir.write("settings", b"settings")?;

        let mut tree = traverse_etc_dir(&tempdir)?;
        let before = host_priority_tree_fingerprint(&tree)?;
        let leaf_id = match tree.root.lookup(OsStr::new("settings")).unwrap() {
            Inode::Leaf(id, _) => id.0,
            Inode::Directory(..) => anyhow::bail!("expected a regular settings file"),
        };
        let LeafContent::Regular(metadata) = &mut tree.leaves[leaf_id].content else {
            anyhow::bail!("expected a regular settings file");
        };
        metadata.verity = Some("test-verity-digest".to_string());

        let entry = host_priority_entry_snapshot(&tree, Path::new("settings")).unwrap();
        let after = host_priority_tree_fingerprint(&tree)?;

        assert_eq!(entry.verity.as_deref(), Some("test-verity-digest"));
        assert_ne!(before, after);
        Ok(())
    }
}
