use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use composefs_ctl::composefs::generic_tree::{Directory, Inode};

use crate::{CustomMetadata, UnmergablePaths};

pub(super) fn collect_account_paths(
    image: &Directory<CustomMetadata>,
    host: &Directory<CustomMetadata>,
) -> Vec<PathBuf> {
    [image, host]
        .into_iter()
        .flat_map(|root| root.sorted_entries())
        .filter_map(|(name, _)| {
            let path = PathBuf::from(name);
            let image_inode = image.lookup(name);
            let host_inode = host.lookup(name);
            (is_account_path(&path)
                && (matches!(image_inode, Some(Inode::Leaf(..)))
                    || matches!(host_inode, Some(Inode::Leaf(..))))
                && !matches!(image_inode, Some(Inode::Directory(..)))
                && !matches!(host_inode, Some(Inode::Directory(..))))
            .then_some(path)
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(super) fn collect_account_path_conflicts(
    image: &Directory<CustomMetadata>,
    host: &Directory<CustomMetadata>,
    conflicts: &mut Vec<UnmergablePaths>,
) {
    for root in [image, host] {
        for (name, inode) in root.sorted_entries() {
            let path = Path::new(name);
            if is_account_path(path)
                && matches!(inode, Inode::Directory(..))
                && !conflicts.iter().any(|conflict| conflict.path == path)
            {
                conflicts.push(UnmergablePaths {
                    path: path.to_path_buf(),
                    reason: "top-level account path conflicts with a directory".to_string(),
                });
            }
        }
    }
}
pub(super) fn is_account_path(path: &Path) -> bool {
    path == Path::new("passwd")
        || path == Path::new("group")
        || path == Path::new("shadow")
        || path == Path::new("gshadow")
}
