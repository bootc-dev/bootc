//! Host-priority `/etc` reconciliation planning and traversal.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io::BufReader;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::Context;
use cap_std_ext::cap_std::fs::Dir as CapStdDir;
use composefs::fsverity::{FsVerityHashValue, Sha256HashValue, Sha512HashValue};
use composefs::generic_tree::{Directory, FileSystem, Inode, Leaf, LeafContent, LeafId};
use composefs_ctl::composefs;
use rustix::fs::readlinkat;

use crate::{CustomMetadata, MyStat, UnmergablePaths};

mod accounts;
mod snapshots;
mod xattrs;

#[cfg(test)]
mod tests;

pub use snapshots::{
    HostPriorityEntrySnapshot, HostPriorityTreeFingerprint, host_priority_entry_snapshot,
    host_priority_root_snapshot, host_priority_tree_fingerprint,
};
pub use xattrs::{collect_xattrs_consistently_with, collect_xattrs_with};

use accounts::{collect_account_path_conflicts, collect_account_paths, is_account_path};
use xattrs::collect_host_priority_xattrs;

/// A path whose inode type cannot be reconciled by host-priority `/etc` merge.
/// This typed error lets callers report the path without parsing diagnostics.
#[derive(Debug, thiserror::Error)]
#[error(
    "Unsupported inode type at {context}{path:?}; expected a regular file, directory, or symlink"
)]
pub struct UnsupportedInodeType {
    /// Safe only after validating as a relative path before serialization.
    pub path: PathBuf,
    pub(crate) context: &'static str,
}

/// A host-priority reconciliation plan for `install to-existing-root --merge-etc`.
///
/// Image-only paths are not part of the plan. Shared directory metadata is
/// reported when that directory receives a carried host-only addition.
#[derive(Debug)]
pub struct HostPriorityReconciliationPlan {
    added: Vec<PathBuf>,
    overwritten: Vec<PathBuf>,
    host_metadata_directories: Vec<PathBuf>,
    account_paths: Vec<PathBuf>,
    unmergable_paths: Vec<UnmergablePaths>,
}

/// The immutable image layer that supplies an effective `/etc` path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageEtcLayer {
    /// The OCI image root `/etc`, used when `/usr/etc` does not supply a path.
    RootEtc,
    /// `/usr/etc`, which takes precedence over the OCI image root `/etc`.
    UsrEtc,
}

/// Effective immutable image `/etc` tree with provenance for every path.
#[derive(Debug)]
pub struct LayeredHostPriorityTree {
    tree: FileSystem<CustomMetadata>,
    layers: BTreeMap<PathBuf, ImageEtcLayer>,
}

impl LayeredHostPriorityTree {
    pub fn tree(&self) -> &FileSystem<CustomMetadata> {
        &self.tree
    }

    /// Return the immutable image directory that supplies an effective path.
    pub fn layer(&self, path: &Path) -> Option<ImageEtcLayer> {
        self.layers.get(path).copied()
    }
}

/// A host-priority plan retaining the image layer selected for each effective
/// image path. The legacy single-tree planner remains available separately.
#[derive(Debug)]
pub struct LayeredHostPriorityReconciliationPlan {
    plan: HostPriorityReconciliationPlan,
    layers: BTreeMap<PathBuf, ImageEtcLayer>,
}

impl LayeredHostPriorityReconciliationPlan {
    pub fn added_paths(&self) -> &[PathBuf] {
        self.plan.added_paths()
    }

    pub fn overwritten_paths(&self) -> &[PathBuf] {
        self.plan.overwritten_paths()
    }

    /// Shared directories that contain carried additions and whose host
    /// metadata differs from the image metadata.
    pub fn host_metadata_directories(&self) -> &[PathBuf] {
        self.plan.host_metadata_directories()
    }

    pub fn account_paths(&self) -> &[PathBuf] {
        self.plan.account_paths()
    }

    pub fn unmergable_paths(&self) -> &[UnmergablePaths] {
        self.plan.unmergable_paths()
    }

    pub fn image_layer(&self, path: &Path) -> Option<ImageEtcLayer> {
        self.layers.get(path).copied()
    }
}

impl HostPriorityReconciliationPlan {
    /// Host-only paths to add from the host tree.
    pub fn added_paths(&self) -> &[PathBuf] {
        &self.added
    }

    /// Non-account paths where differing host content is overwritten by the image.
    pub fn overwritten_paths(&self) -> &[PathBuf] {
        &self.overwritten
    }

    /// Shared directories that contain carried additions and whose host
    /// metadata differs from the image metadata.
    pub fn host_metadata_directories(&self) -> &[PathBuf] {
        &self.host_metadata_directories
    }

    /// Top-level account files reserved for handling by `bootc-sysusers`.
    pub fn account_paths(&self) -> &[PathBuf] {
        &self.account_paths
    }

    /// Paths which cannot be safely reconciled automatically.
    pub fn unmergable_paths(&self) -> &[UnmergablePaths] {
        &self.unmergable_paths
    }
}

/// Traverses image and host `/etc` trees for host-priority reconciliation,
/// rejecting inode types that the reconciliation planner cannot represent.
///
/// Unsupported entries, such as sockets and FIFOs, fail with a path-specific
/// error before a plan can be created.
pub fn traverse_etc_host_priority(
    image_etc: &CapStdDir,
    host_etc: &CapStdDir,
) -> anyhow::Result<(FileSystem<CustomMetadata>, FileSystem<CustomMetadata>)> {
    traverse_etc_rejecting_unsupported(image_etc, host_etc)
}

/// Traverse the immutable image `/etc` baseline as the union of OCI root
/// `/etc` and `/usr/etc`. `/usr/etc` supplies overlapping entries and directory
/// metadata; children present only in root `/etc` remain as importer fallbacks.
pub fn traverse_etc_host_priority_layered(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
) -> anyhow::Result<(LayeredHostPriorityTree, FileSystem<CustomMetadata>)> {
    let root_stat = MyStat::from((
        &usr_etc.metadata(".")?,
        collect_host_priority_xattrs(usr_etc, ".")?,
    ))
    .0;
    let mut tree = FileSystem::new(root_stat);
    let mut layers = BTreeMap::new();
    recurse_layered_dir(
        Some(root_etc),
        Some(usr_etc),
        &mut tree.root,
        &mut tree.leaves,
        &mut layers,
        Path::new(""),
    )
    .context("Recursing layered immutable image /etc baseline")?;
    let image = LayeredHostPriorityTree { tree, layers };
    let host = traverse_etc_dir(host_etc).context(format!("Recursing host etc {host_etc:?}"))?;
    Ok((image, host))
}

fn recurse_layered_dir(
    root_etc: Option<&CapStdDir>,
    usr_etc: Option<&CapStdDir>,
    tree: &mut Directory<CustomMetadata>,
    leaves: &mut Vec<Leaf<CustomMetadata>>,
    layers: &mut BTreeMap<PathBuf, ImageEtcLayer>,
    relative_path: &Path,
) -> anyhow::Result<()> {
    let mut root_entries = BTreeMap::new();
    if let Some(dir) = root_etc {
        for entry in dir.entries()? {
            let entry = entry.context("Getting root image /etc entry")?;
            root_entries.insert(entry.file_name(), entry);
        }
    }
    let mut usr_entries = BTreeMap::new();
    if let Some(dir) = usr_etc {
        for entry in dir.entries()? {
            let entry = entry.context("Getting /usr/etc image entry")?;
            usr_entries.insert(entry.file_name(), entry);
        }
    }

    let names = root_entries
        .keys()
        .chain(usr_entries.keys())
        .cloned()
        .collect::<BTreeSet<_>>();
    for name in names {
        let root_entry = root_entries.get(&name);
        let usr_entry = usr_entries.get(&name);
        let selected = usr_entry
            .or(root_entry)
            .expect("name came from a source tree");
        let layer = if usr_entry.is_some() {
            ImageEtcLayer::UsrEtc
        } else {
            ImageEtcLayer::RootEtc
        };
        let path = relative_path.join(&name);
        let entry_type = selected.file_type()?;
        // Reject before metadata/xattr collection so those reads cannot mask
        // the path-specific unsupported-inode error.
        if !(entry_type.is_dir() || entry_type.is_symlink() || entry_type.is_file()) {
            return Err(UnsupportedInodeType {
                path,
                context: "image /etc/",
            }
            .into());
        }
        let metadata = selected
            .metadata()
            .with_context(|| format!("Getting metadata for image /etc/{path:?}"))?;
        let xattrs = if layer == ImageEtcLayer::UsrEtc {
            collect_host_priority_xattrs(
                usr_etc.expect("selected usr entry has usr directory"),
                &name,
            )?
        } else {
            collect_host_priority_xattrs(
                root_etc.expect("selected root entry has root directory"),
                &name,
            )?
        };
        layers.insert(path.clone(), layer);

        if entry_type.is_dir() {
            let mut directory = Directory::new(MyStat::from((&metadata, xattrs)).0);
            let root_child = match (root_entry, root_etc) {
                (Some(entry), Some(parent)) if entry.file_type()?.is_dir() => {
                    Some(parent.open_dir(&name)?)
                }
                _ => None,
            };
            let usr_child = match (usr_entry, usr_etc) {
                (Some(entry), Some(parent)) if entry.file_type()?.is_dir() => {
                    Some(parent.open_dir(&name)?)
                }
                _ => None,
            };
            recurse_layered_dir(
                root_child.as_ref(),
                usr_child.as_ref(),
                &mut directory,
                leaves,
                layers,
                &path,
            )?;
            tree.insert(&name, Inode::Directory(Box::new(directory)));
            continue;
        }

        let source = if layer == ImageEtcLayer::UsrEtc {
            usr_etc.expect("selected usr entry has usr directory")
        } else {
            root_etc.expect("selected root entry has root directory")
        };
        if entry_type.is_symlink() {
            let target = readlinkat(source, &name, vec![])
                .with_context(|| format!("Reading image /etc/{path:?} symlink"))?;
            let id = LeafId(leaves.len());
            leaves.push(Leaf {
                stat: MyStat::from((&metadata, xattrs)).0,
                content: LeafContent::Symlink(Box::from(OsStr::from_bytes(target.as_bytes()))),
            });
            tree.insert(&name, Inode::leaf(id));
            continue;
        }
        if !entry_type.is_file() {
            return Err(UnsupportedInodeType {
                path,
                context: "image /etc/",
            }
            .into());
        }

        let file = selected
            .open()
            .with_context(|| format!("Opening image /etc/{path:?}"))?;
        let measured_verity =
            match composefs::fsverity::measure_verity_opt::<Sha256HashValue>(file.try_clone()?) {
                Ok(verity) => verity.map(|verity| verity.to_hex()),
                Err(composefs::fsverity::MeasureVerityError::InvalidDigestAlgorithm { .. }) => {
                    composefs::fsverity::measure_verity_opt::<Sha512HashValue>(file.try_clone()?)?
                        .map(|verity| verity.to_hex())
                }
                Err(error) => return Err(error.into()),
            };
        let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())?;
        let mut reader = BufReader::new(file);
        std::io::copy(&mut reader, &mut hasher)?;
        let digest = hex::encode(hasher.finish()?);
        let id = LeafId(leaves.len());
        leaves.push(Leaf {
            stat: MyStat::from((&metadata, xattrs)).0,
            content: LeafContent::Regular(CustomMetadata::new(digest, measured_verity)),
        });
        tree.insert(&name, Inode::leaf(id));
    }
    Ok(())
}

fn traverse_etc_rejecting_unsupported(
    image_etc: &CapStdDir,
    host_etc: &CapStdDir,
) -> anyhow::Result<(FileSystem<CustomMetadata>, FileSystem<CustomMetadata>)> {
    let image_etc_files =
        traverse_etc_dir(image_etc).context(format!("Recursing image etc {image_etc:?}"))?;
    let host_etc_files =
        traverse_etc_dir(host_etc).context(format!("Recursing host etc {host_etc:?}"))?;

    Ok((image_etc_files, host_etc_files))
}

fn traverse_etc_dir(dir: &CapStdDir) -> anyhow::Result<FileSystem<CustomMetadata>> {
    let root_stat = MyStat::from((&dir.metadata(".")?, collect_host_priority_xattrs(dir, ".")?)).0;
    let mut files = FileSystem::new(root_stat);
    recurse_host_priority_dir(dir, &mut files.root, &mut files.leaves, Path::new(""))?;
    Ok(files)
}

fn recurse_host_priority_dir(
    dir: &CapStdDir,
    root: &mut Directory<CustomMetadata>,
    leaves: &mut Vec<Leaf<CustomMetadata>>,
    relative_path: &Path,
) -> anyhow::Result<()> {
    for entry in dir.entries()? {
        let entry = entry.context("Getting entry")?;
        let entry_name = entry.file_name();
        let entry_path = relative_path.join(&entry_name);
        let entry_type = entry.file_type()?;

        // Host-priority traversal rejects unsupported types before metadata or
        // xattr collection; the legacy three-way traversal deliberately skips
        // these entries instead.
        if !(entry_type.is_symlink() || entry_type.is_dir() || entry_type.is_file()) {
            return Err(UnsupportedInodeType {
                path: entry_path,
                context: "",
            }
            .into());
        }

        let entry_meta = entry
            .metadata()
            .with_context(|| format!("Getting metadata for {entry_name:?}"))?;
        let xattrs = collect_host_priority_xattrs(dir, &entry_name)?;

        if entry_type.is_symlink() {
            let target = readlinkat(dir, &entry_name, vec![])
                .with_context(|| format!("readlinkat {entry_name:?}"))?;
            let id = LeafId(leaves.len());
            leaves.push(Leaf {
                stat: MyStat::from((&entry_meta, xattrs)).0,
                content: LeafContent::Symlink(Box::from(OsStr::from_bytes(target.as_bytes()))),
            });
            root.insert(&entry_name, Inode::leaf(id));
            continue;
        }

        if entry_type.is_dir() {
            let child = dir
                .open_dir(&entry_name)
                .with_context(|| format!("Opening dir {entry_name:?} inside {dir:?}"))?;
            let mut directory = Directory::new(MyStat::from((&entry_meta, xattrs)).0);
            recurse_host_priority_dir(&child, &mut directory, leaves, &entry_path)?;
            root.insert(&entry_name, Inode::Directory(Box::new(directory)));
            continue;
        }

        let measured_verity =
            match composefs::fsverity::measure_verity_opt::<Sha256HashValue>(entry.open()?) {
                Ok(verity) => verity.map(|verity| verity.to_hex()),
                Err(composefs::fsverity::MeasureVerityError::InvalidDigestAlgorithm { .. }) => {
                    composefs::fsverity::measure_verity_opt::<Sha512HashValue>(entry.open()?)?
                        .map(|verity| verity.to_hex())
                }
                Err(error) => return Err(error.into()),
            };
        let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())?;
        let mut reader = BufReader::new(entry.open()?);
        std::io::copy(&mut reader, &mut hasher)?;
        let digest = hex::encode(hasher.finish()?);
        let id = LeafId(leaves.len());
        leaves.push(Leaf {
            stat: MyStat::from((&entry_meta, xattrs)).0,
            content: LeafContent::Regular(CustomMetadata::new(digest, measured_verity)),
        });
        root.insert(&entry_name, Inode::leaf(id));
    }
    Ok(())
}

/// Plans a host-priority `/etc` reconciliation without applying it.
///
/// Host-only paths are additions, differing same-path leaves are reported as
/// overwritten by the image, and identical leaves are unchanged. Image-only
/// paths remain untouched. Shared directories receiving carried additions are
/// reported when their host metadata differs from the image's. Top-level
/// account files are
/// returned separately for `bootc-sysusers` rather than being added or
/// replaced here. Unsupported inode types encountered by
/// [`traverse_etc_host_priority`] fail there with a path-specific error before
/// this planner runs; they are not returned as plan conflicts in that flow.
pub fn plan_host_priority_reconciliation(
    image_etc_files: &FileSystem<CustomMetadata>,
    host_etc_files: &FileSystem<CustomMetadata>,
) -> anyhow::Result<HostPriorityReconciliationPlan> {
    let mut plan = HostPriorityReconciliationPlan {
        added: vec![],
        overwritten: vec![],
        host_metadata_directories: vec![],
        account_paths: collect_account_paths(&image_etc_files.root, &host_etc_files.root),
        unmergable_paths: vec![],
    };

    collect_account_path_conflicts(
        &image_etc_files.root,
        &host_etc_files.root,
        &mut plan.unmergable_paths,
    );

    // Caller-supplied snapshots may contain unsupported leaves. Report those
    // as conflicts even when they have no corresponding host entry. Trees from
    // traverse_etc_host_priority reject them before reaching this planner.
    collect_unsupported_paths(
        &image_etc_files.root,
        &image_etc_files.leaves,
        PathBuf::new(),
        &mut plan.unmergable_paths,
    );

    plan_host_priority_directory(
        Some(&image_etc_files.root),
        &host_etc_files.root,
        &image_etc_files.leaves,
        &host_etc_files.leaves,
        PathBuf::new(),
        &mut plan,
    );
    collect_host_metadata_directories(
        Some(&image_etc_files.root),
        &host_etc_files.root,
        PathBuf::new(),
        &plan.added,
        &mut plan.host_metadata_directories,
    );

    Ok(plan)
}

fn collect_host_metadata_directories(
    image: Option<&Directory<CustomMetadata>>,
    host: &Directory<CustomMetadata>,
    mut path: PathBuf,
    additions: &[PathBuf],
    result: &mut Vec<PathBuf>,
) {
    if let Some(image_directory) = image
        && additions.iter().any(|addition| addition.starts_with(&path))
        && !directory_metadata_eq(&image_directory.stat, &host.stat)
    {
        result.push(path.clone());
    }
    for (name, host_inode) in host.sorted_entries() {
        let Inode::Directory(host_directory) = host_inode else {
            continue;
        };
        path.push(name);
        if let Some(Inode::Directory(image_directory)) =
            image.and_then(|directory| directory.lookup(name))
        {
            collect_host_metadata_directories(
                Some(image_directory),
                host_directory,
                path.clone(),
                additions,
                result,
            );
        } else {
            collect_host_metadata_directories(
                None,
                host_directory,
                path.clone(),
                additions,
                result,
            );
        }
        path.pop();
    }
}

fn directory_metadata_eq(
    image: &composefs::generic_tree::Stat,
    host: &composefs::generic_tree::Stat,
) -> bool {
    image.st_uid == host.st_uid
        && image.st_gid == host.st_gid
        && image.st_mode == host.st_mode
        && image
            .xattrs
            .iter()
            .filter(|(name, _)| name.as_ref() != OsStr::new("security.selinux"))
            .eq(host
                .xattrs
                .iter()
                .filter(|(name, _)| name.as_ref() != OsStr::new("security.selinux")))
}

/// Plan host-priority reconciliation against the effective layered immutable
/// image baseline while retaining the selected image source for every path.
pub fn plan_host_priority_reconciliation_layered(
    image: &LayeredHostPriorityTree,
    host_etc_files: &FileSystem<CustomMetadata>,
) -> anyhow::Result<LayeredHostPriorityReconciliationPlan> {
    Ok(LayeredHostPriorityReconciliationPlan {
        plan: plan_host_priority_reconciliation(&image.tree, host_etc_files)?,
        layers: image.layers.clone(),
    })
}

fn plan_host_priority_directory(
    image: Option<&Directory<CustomMetadata>>,
    host: &Directory<CustomMetadata>,
    image_leaves: &[Leaf<CustomMetadata>],
    host_leaves: &[Leaf<CustomMetadata>],
    mut current_path: PathBuf,
    plan: &mut HostPriorityReconciliationPlan,
) {
    for (name, host_inode) in host.sorted_entries() {
        current_path.push(name);
        let image_inode = image.and_then(|directory| directory.lookup(name));

        if is_account_path(&current_path)
            && (matches!(host_inode, Inode::Directory(..))
                || matches!(image_inode, Some(Inode::Directory(..))))
        {
            push_host_priority_conflict(
                plan,
                &current_path,
                "top-level account path conflicts with a directory",
            );
            current_path.pop();
            continue;
        }

        match (host_inode, image_inode) {
            (Inode::Directory(host_dir), None) => {
                plan.added.push(current_path.clone());
                plan_host_priority_directory(
                    None,
                    host_dir,
                    image_leaves,
                    host_leaves,
                    current_path.clone(),
                    plan,
                );
            }
            (Inode::Directory(host_dir), Some(Inode::Directory(image_dir))) => {
                // Deliberately ignore metadata on directories present in both
                // trees; image metadata remains authoritative.
                plan_host_priority_directory(
                    Some(image_dir),
                    host_dir,
                    image_leaves,
                    host_leaves,
                    current_path.clone(),
                    plan,
                );
            }
            (Inode::Directory(..), Some(Inode::Leaf(..))) => {
                push_host_priority_conflict(
                    plan,
                    &current_path,
                    "host directory conflicts with an image file or symlink",
                );
            }
            (Inode::Leaf(host_id, _), None) => {
                let host_leaf = &host_leaves[host_id.0];
                if !is_supported_reconciliation_leaf(host_leaf) {
                    push_host_priority_conflict(plan, &current_path, "unsupported host inode type");
                } else if !is_account_path(&current_path)
                    && !is_machine_generated_path(&current_path)
                {
                    plan.added.push(current_path.clone());
                }
            }
            (Inode::Leaf(..), Some(Inode::Directory(..))) => {
                push_host_priority_conflict(
                    plan,
                    &current_path,
                    "host file or symlink conflicts with an image directory",
                );
            }
            (Inode::Leaf(host_id, _), Some(Inode::Leaf(image_id, _))) => {
                let host_leaf = &host_leaves[host_id.0];
                let image_leaf = &image_leaves[image_id.0];
                if !is_supported_reconciliation_leaf(host_leaf)
                    || !is_supported_reconciliation_leaf(image_leaf)
                {
                    push_host_priority_conflict(plan, &current_path, "unsupported inode type");
                } else if !host_priority_leaf_eq(image_leaf, host_leaf) {
                    if !is_account_path(&current_path) {
                        plan.overwritten.push(current_path.clone());
                    }
                }
            }
        }

        current_path.pop();
    }
}

/// Paths that only exist because machine tooling regenerates them on demand.
/// Carrying them into a deployment whose regeneration machinery just reset
/// them would suppress the first-boot updates they exist to trigger.
fn is_machine_generated_path(path: &Path) -> bool {
    // systemd's ConditionNeedsUpdate marker: ostree's finalize deliberately
    // removes it so first-boot ldconfig/sysusers/hwdb updates run.
    path == Path::new(".updated")
}

fn collect_unsupported_paths(
    directory: &Directory<CustomMetadata>,
    leaves: &[Leaf<CustomMetadata>],
    mut current_path: PathBuf,
    conflicts: &mut Vec<UnmergablePaths>,
) {
    for (name, inode) in directory.sorted_entries() {
        current_path.push(name);
        match inode {
            Inode::Directory(directory) => {
                collect_unsupported_paths(directory, leaves, current_path.clone(), conflicts);
            }
            Inode::Leaf(leaf_id, _) => {
                if !is_supported_reconciliation_leaf(&leaves[leaf_id.0])
                    && !conflicts
                        .iter()
                        .any(|conflict| conflict.path == current_path)
                {
                    conflicts.push(UnmergablePaths {
                        path: current_path.clone(),
                        reason: "unsupported image inode type".to_string(),
                    });
                }
            }
        }
        current_path.pop();
    }
}

fn is_supported_reconciliation_leaf(leaf: &Leaf<CustomMetadata>) -> bool {
    matches!(
        &leaf.content,
        LeafContent::Regular(..) | LeafContent::Symlink(..)
    )
}

fn host_priority_leaf_eq(image: &Leaf<CustomMetadata>, host: &Leaf<CustomMetadata>) -> bool {
    image.stat.st_uid == host.stat.st_uid
        && image.stat.st_gid == host.stat.st_gid
        && image.stat.st_mode == host.stat.st_mode
        && image
            .stat
            .xattrs
            .iter()
            .filter(|(name, _)| name.as_ref() != OsStr::new("security.selinux"))
            .eq(host
                .stat
                .xattrs
                .iter()
                .filter(|(name, _)| name.as_ref() != OsStr::new("security.selinux")))
        && match (&image.content, &host.content) {
            (LeafContent::Regular(image), LeafContent::Regular(host)) => {
                image.content_hash == host.content_hash && image.verity == host.verity
            }
            (LeafContent::Symlink(image), LeafContent::Symlink(host)) => image == host,
            _ => false,
        }
}

fn push_host_priority_conflict(
    plan: &mut HostPriorityReconciliationPlan,
    path: &Path,
    reason: &str,
) {
    if plan
        .unmergable_paths
        .iter()
        .any(|conflict| conflict.path == path)
    {
        return;
    }
    plan.unmergable_paths.push(UnmergablePaths {
        path: path.to_path_buf(),
        reason: reason.to_string(),
    });
}
