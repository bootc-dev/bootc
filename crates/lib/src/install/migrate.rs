//! # Package-mode to image-mode migration helpers
//!
//! This module implements the post-install state-preservation steps that make
//! `bootc install to-existing-root` useful for converting a live package-mode
//! (RPM/DEB) system to a bootc image-mode deployment without losing data.
//!
//! This migration is triggered by passing `--preserve-var` to
//! `bootc install to-existing-root`. It runs **after** the core install
//! (ostree deploy + bootupd) completes but **before** the first reboot, while
//! the package-mode environment is still the running OS.
//!
//! ## `/var` preservation (`--preserve-var`)
//!
//! After a plain `bootc install to-existing-root`, the new deployment's `/var`
//! is bound from `<sysroot>/ostree/deploy/<stateroot>/var/` — an initially-empty
//! directory.  The old package-mode `/var` is stranded at `<root_path>/var`
//! (inside the container, the host root is mounted at `root_path`).
//!
//! Two strategies are tried in order:
//!
//! - **Strategy C — reflink copy** (btrfs / XFS with reflinks): `cp --reflink=auto`
//!   clones files copy-on-write where possible and falls back to a regular copy
//!   for individual files that cannot be cloned. Files are handled individually,
//!   so this is not an atomic snapshot of the `/var` tree or of a live database.
//!
//! - **Strategy D — plain copy** (ext4 and other non-reflink filesystems):
//!   `cp -a` copies each non-ephemeral subdirectory of `/var` into the new
//!   deployment's stateroot `var/`.  This is correct but slow for large `/var`
//!   trees, and **unsafe for live databases** (see the known-limitation comment
//!   on `preserve_var_copy_mounts`).
//!
//! Nested mountpoints are selected from one `/proc/self/mountinfo` snapshot
//! before the copy. This is a point-in-time, best-effort snapshot, not a
//! race-free guard: mounts added or removed beneath `/var` during copying can
//! race with the copy, just like concurrent file changes.
//! Each missing entry is copied to a unique sibling staging directory and
//! published atomically without replacing an existing destination. A failed
//! entry leaves no partial final entry and can be retried; there is no global
//! rollback, so entries completely published before a later failure remain.
//!
//! The built-in exclusions are `tmp`, `cache`, `log/journal`, and
//! `lib/containers`. Additional exclusions can be supplied through
//! configuration or repeated `--preserve-var-skip` options; `lib/rpm` is not
//! excluded unless explicitly configured.
//!
//! Staging directories use names beginning `.bootc-preserve-var.` beneath the
//! destination `/var`. They are cleaned up during normal success and error
//! handling, but an abrupt termination can leave them behind. They are not
//! automatically removed on a later run because a matching entry could be
//! unrelated. Before manually removing one, ensure no migration is running and
//! verify the individual entry is an artifact of an interrupted migration; do
//! not blindly remove every similarly named entry.
//!
//! Staged rename publication is atomic for namespace visibility, but this code
//! does not fsync copied files or directories. It therefore makes no guarantee
//! that a published entry survives sudden power loss or kernel failure. This is
//! per-entry publication, not a transaction: entries published before a later
//! error remain.
//!
//! Rollback preservation is intentionally independent from `/var` migration.
//! This step is triggered by `--merge-etc` to `bootc install to-existing-root`.
//! It runs before the first reboot, while the package-mode environment is still
//! the running OS.
//!
//! ## `/etc` reconciliation (`--merge-etc`)
//!
//! Image-only paths remain, host-only entries are added, and the complete host
//! leaf wins for ordinary differing same-path entries. The displaced image leaf
//! is kept in an adjacent digest-named backup. Account files are reconciled by
//! record, with host records winning matching names only when IDs agree. Shared
//! directory metadata remains image-owned. The full tree is preflighted before
//! boot changes, and conflicts prevent changes to the new deployment's `/etc`.
//!

mod mountinfo;

use std::os::unix::fs::MetadataExt as UnixMetadataExt;
use std::os::unix::fs::PermissionsExt as StdPermissionsExt;
use std::path::{Component, Path};
use std::{
    collections::{BTreeSet, HashMap},
    ffi::{OsStr, OsString},
    os::fd::{AsFd, AsRawFd, OwnedFd},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use crate::store::reflink::supports_reflink;
use anyhow::{Context, Result};
use bootc_sysusers::nameservice::reconcile::{
    AccountFileError, AccountFiles, AltfilesAccountError, reconcile_account_files,
    reconcile_account_files_with_altfiles,
};
use cap_std_ext::cap_std::ambient_authority;
#[cfg(test)]
use cap_std_ext::cap_std::fs::OpenOptions;
use cap_std_ext::cap_std::fs::{
    Dir as CapStdDir, Metadata, MetadataExt, Permissions, PermissionsExt,
};
use cap_std_ext::cap_std::io_lifetimes::AsFilelike;
use cap_std_ext::cmdext::{CapStdExtCommandExt, CmdFds};
use cap_std_ext::dirext::CapStdExtDirExt;
use etc_merge::ReplacementBackup;
#[cfg(test)]
use fn_error_context::context;
#[cfg(test)]
use rustix::fs::mkfifoat;
use rustix::fs::{
    AtFlags, Gid, Mode, OFlags, RenameFlags, Uid, XattrFlags, chownat, fsync, lgetxattr,
    llistxattr, lremovexattr, lsetxattr, mkdirat, openat, renameat_with, symlinkat, unlinkat,
};
use serde::Serialize;
use std::io::{Read, Write};
use uuid::Uuid;

/// Paths below `/var` which `--preserve-var` never copies.
const ALWAYS_EXCLUDED: &[&str] = &["tmp", "cache", "log/journal", "lib/containers"];

/// Source-side work identified before the install starts. Copying remains a
/// post-install operation and can still fail (for example, due to space or
/// concurrent source changes).
#[derive(Debug)]
pub(crate) struct VarMigrationPlan {
    /// Canonical path of the running system's `/var`.
    src_var: PathBuf,
    /// Mounts below `src_var`, relative to it, which get empty placeholders.
    nested_mounts: BTreeSet<PathBuf>,
    /// Built-in and requested exclusions, relative to `src_var`.
    exclusions: Vec<String>,
}

impl VarMigrationPlan {
    /// Resolve and inspect source `/var` before installation touches the target.
    pub(crate) fn prepare(src_var: &Path, exclusions: &[String]) -> Result<Self> {
        let canonical_src_var = std::fs::canonicalize(src_var)
            .with_context(|| format!("Canonicalizing source /var {}", src_var.display()))?;
        let source = CapStdDir::open_ambient_dir(&canonical_src_var, ambient_authority())
            .with_context(|| format!("Opening source {}", canonical_src_var.display()))?;
        for entry in source
            .entries()
            .with_context(|| format!("Listing source {}", canonical_src_var.display()))?
        {
            entry.with_context(|| format!("Reading source {}", canonical_src_var.display()))?;
        }

        let nested_mounts = mountinfo::nested_mountpoints_for(&canonical_src_var)?;
        let exclusions = ALWAYS_EXCLUDED
            .iter()
            .map(|path| (*path).to_string())
            .chain(exclusions.iter().cloned())
            .collect::<Vec<_>>();

        validate_mountpoint_types(&canonical_src_var, &exclusions, &nested_mounts)?;

        Ok(Self {
            src_var: canonical_src_var,
            nested_mounts,
            exclusions,
        })
    }
}

/// Only directories and regular files can receive safe placeholders. Do not
/// inspect mountpoints the filtered copy will never reach.
fn validate_mountpoint_types(
    src_var: &Path,
    exclusions: &[String],
    nested_mounts: &BTreeSet<PathBuf>,
) -> Result<()> {
    for mount in nested_mounts {
        let is_excluded = exclusions
            .iter()
            .any(|excluded| mount.starts_with(excluded));
        let is_below_another_mount = nested_mounts
            .iter()
            .any(|other| other != mount && mount.starts_with(other));
        if is_excluded || is_below_another_mount {
            continue;
        }
        let metadata = std::fs::symlink_metadata(src_var.join(mount))
            .with_context(|| format!("Inspecting mountpoint /var/{}", mount.display()))?;
        anyhow::ensure!(
            metadata.is_dir() || metadata.is_file(),
            "/var/{} is a mountpoint that is neither a directory nor a file; exclude it with --preserve-var-skip",
            mount.display()
        );
    }
    Ok(())
}

/// Preserve the running `/var` into the new deployment's `var/` directory.
///
/// `new_var` is the new deployment's `var/` directory, which may have
/// image-seeded content.
pub(crate) fn preserve_var(
    plan: &VarMigrationPlan,
    new_var: &Path,
    policy: Option<&ostree_ext::ostree::SePolicy>,
) -> Result<()> {
    let src_var = CapStdDir::open_ambient_dir(&plan.src_var, ambient_authority())
        .with_context(|| format!("Opening source {}", plan.src_var.display()))?;
    let new_var = open_or_create_var_dir(new_var)?;
    let labeler = policy.map(|policy| TargetPolicyLabeler { policy });
    let labeler = labeler
        .as_ref()
        .map(|labeler| labeler as &dyn StagedLabeler);

    let effective_exclusions = &plan.exclusions;
    let nested_mounts = &plan.nested_mounts;

    let copy_result = if supports_reflink(&src_var, &new_var)? {
        println!("  Filesystem supports reflinks — using copy-on-write clone (Strategy C)");
        preserve_var_reflink_mounts_labeled(
            &src_var,
            &new_var,
            effective_exclusions,
            nested_mounts,
            labeler,
        )
    } else {
        println!("  Filesystem does not support reflinks — falling back to full copy (Strategy D)");
        preserve_var_copy_mounts_labeled(
            &src_var,
            &new_var,
            effective_exclusions,
            nested_mounts,
            labeler,
        )
    };
    copy_result?;

    Ok(())
}

/// Open the destination through its parent capability, creating just the
/// final `/var` directory if needed. The caller-supplied parent is the initial
/// ambient authority; all subsequent traversal is relative to opened handles.
fn open_or_create_var_dir(path: &Path) -> Result<CapStdDir> {
    let parent = path.parent().context("Destination /var has no parent")?;
    let name = path
        .file_name()
        .context("Destination /var has no final path component")?;
    let parent = CapStdDir::open_ambient_dir(parent, ambient_authority())
        .with_context(|| format!("Opening destination parent {}", parent.display()))?;
    match parent.create_dir(name) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::ensure!(
                parent.symlink_metadata(name)?.is_dir(),
                "Destination {} exists and is not a directory",
                path.display()
            );
        }
        Err(e) => return Err(e).with_context(|| format!("Creating {}", path.display())),
    }
    open_child_dir_nofollow(&parent, name)
        .with_context(|| format!("Opening destination {}", path.display()))
}

pub(crate) fn deployment_var_path(deploy_dir: &Path) -> Result<std::path::PathBuf> {
    let deploy_parent = deploy_dir
        .parent()
        .context("Deployment path has no parent")?;
    let stateroot = deploy_parent
        .parent()
        .context("Deployment path has no stateroot")?;
    Ok(stateroot.join("var"))
}

/// Run GNU cp with directory handles inherited as fixed descriptors. Each
/// operand is `/proc/self/fd/N[/entry]`; cp's top-level paths therefore remain
/// rooted in the opened capabilities even if the original paths are renamed.
/// GNU cp still performs its own recursive traversal beneath each operand, so
/// this is not race-safe against a concurrent writer replacing entries while
/// the copy is in progress.
fn run_cp(
    cp_program: &OsStr,
    src_root: &CapStdDir,
    src_names: &[&OsStr],
    dst_root: &CapStdDir,
    dst_name: Option<&OsStr>,
    options: &[&str],
    stdout: Stdio,
    stderr: Stdio,
) -> Result<std::process::ExitStatus> {
    let src_fd = Arc::new(
        src_root
            .as_filelike_view::<std::fs::File>()
            .as_fd()
            .try_clone_to_owned()?,
    );
    let dst_fd = Arc::new(
        dst_root
            .as_filelike_view::<std::fs::File>()
            .as_fd()
            .try_clone_to_owned()?,
    );
    let mut fds = CmdFds::new();
    fds.take_fd_n(src_fd, 3);
    fds.take_fd_n(dst_fd, 4);

    let src_paths = src_names.iter().map(|name| {
        let mut path = PathBuf::from("/proc/self/fd/3");
        path.push(name);
        path
    });
    let mut dst_path = PathBuf::from("/proc/self/fd/4");
    if let Some(name) = dst_name {
        dst_path.push(name);
    }

    let status = Command::new(cp_program)
        .args(options)
        .arg("--")
        .args(src_paths)
        .arg(dst_path)
        .stdout(stdout)
        .stderr(stderr)
        .take_fds(fds)
        .status()
        .context("Running cp")?;
    Ok(status)
}

/// Strategy C: reflink-copy each top-level entry under `src_var` into `new_var`.
///
/// Skips well-known ephemeral subdirectories.
#[cfg(test)]
#[context("Reflink-copying /var into new deployment (Strategy C)")]
fn preserve_var_reflink(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
) -> Result<()> {
    preserve_var_reflink_mounts(src_var, new_var, exclusions, &BTreeSet::new())
}

#[cfg(test)]
fn preserve_var_reflink_mounts(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
) -> Result<()> {
    preserve_var_reflink_mounts_labeled(src_var, new_var, exclusions, mountpoints, None)
}

fn preserve_var_reflink_mounts_labeled(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
    labeler: Option<&dyn StagedLabeler>,
) -> Result<()> {
    copy_var_filtered(
        src_var,
        new_var,
        Path::new(""),
        exclusions,
        mountpoints,
        true,
        false,
        labeler,
        labeler.is_some(),
        OsStr::new(GNU_CP),
    )
    .context("Reflink-copying /var into new deployment (Strategy C)")?;
    println!("  /var reflink copy complete.");
    Ok(())
}

/// Copy a directory's ordinary children together with cp -a, recursing only
/// into directories whose descendants contain a mountpoint or exclusion.
/// Batching ordinary siblings in one cp invocation retains hardlinks between
/// those entries. Hardlinks crossing a mountpoint or exclusion split, or
/// crossing separate copies while merging into an existing destination
/// directory, may not remain linked. Untouched subtrees remain entirely under
/// cp -a's control.
fn copy_var_filtered(
    src_dir: &CapStdDir,
    dst_dir: &CapStdDir,
    relative_dir: &Path,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
    reflink: bool,
    destination_created: bool,
    labeler: Option<&dyn StagedLabeler>,
    target_policy_available: bool,
    cp_program: &OsStr,
) -> Result<()> {
    // Existing directories are merged in place, so capture their own metadata
    // before reading or copying children can alter their atime/mtime. The same
    // wrapper restores source metadata on newly-created destination directories.
    let source_metadata = if destination_created {
        Some(snapshot_directory_metadata(src_dir).with_context(|| {
            format!(
                "Snapshotting source metadata for /var/{}",
                relative_dir.display()
            )
        })?)
    } else {
        None
    };
    let destination_metadata = if destination_created {
        None
    } else {
        Some(dst_dir.metadata(".").with_context(|| {
            format!(
                "Snapshotting existing destination timestamps for /var/{}",
                relative_dir.display()
            )
        })?)
    };

    let copy_result = copy_var_filtered_inner(
        src_dir,
        dst_dir,
        relative_dir,
        exclusions,
        mountpoints,
        reflink,
        labeler,
        target_policy_available,
        cp_program,
    );
    let restore_result = match (source_metadata.as_ref(), destination_metadata.as_ref()) {
        (Some(metadata), _) => restore_directory_metadata(dst_dir, metadata),
        (None, Some(metadata)) => restore_directory_timestamps(dst_dir, metadata),
        (None, None) => Ok(()),
    }
    .with_context(|| {
        format!(
            "Restoring directory metadata for /var/{}",
            relative_dir.display()
        )
    });

    match (copy_result, restore_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(restore_error)) => Err(restore_error),
        (Err(copy_error), Ok(())) => Err(copy_error),
        (Err(copy_error), Err(restore_error)) => Err(copy_error.context(format!(
            "Additionally failed to restore /var/{} metadata: {restore_error:#}",
            relative_dir.display()
        ))),
    }
}

fn copy_var_filtered_inner(
    src_dir: &CapStdDir,
    dst_dir: &CapStdDir,
    relative_dir: &Path,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
    reflink: bool,
    labeler: Option<&dyn StagedLabeler>,
    target_policy_available: bool,
    cp_program: &OsStr,
) -> Result<()> {
    let entries = src_dir
        .read_dir(".")
        .with_context(|| format!("Reading /var/{}", relative_dir.display()))?;

    let mut included_entries = Vec::new();
    for entry in entries {
        let entry = entry.context("Reading entry in /var during migration")?;
        let name = entry.file_name();
        let relative = relative_dir.join(&name);

        if exclusions
            .iter()
            .any(|excluded| Path::new(excluded) == relative)
        {
            println!("    Skipping {} (excluded)", relative.display());
            continue;
        }

        if mountpoints.contains(&relative) {
            println!(
                "    Creating empty mountpoint placeholder for {}",
                relative.display()
            );
            create_staged_placeholder(
                src_dir,
                dst_dir,
                &name,
                &relative,
                labeler,
                target_policy_available,
            )?;
            continue;
        }

        let has_nested_mount = mountpoints
            .iter()
            .any(|mountpoint| mountpoint != &relative && mountpoint.starts_with(&relative));
        let has_nested_exclusion = exclusions.iter().any(|excluded| {
            let excluded = Path::new(excluded);
            excluded != relative && excluded.starts_with(&relative)
        });
        let source_metadata = src_dir.symlink_metadata(&name)?;
        if source_metadata.is_dir() {
            let child_src = open_child_dir_nofollow(src_dir, &name)
                .with_context(|| format!("Opening /var/{}", relative.display()))?;
            // Use the opened directory as the source of truth for metadata.
            // This keeps the directory metadata and xattrs tied to the same
            // inode even if its parent entry is replaced after the open.
            let existing_dst = open_existing_child_dir(dst_dir, &name)?;
            if let Some(child_dst) = existing_dst {
                copy_var_filtered(
                    &child_src,
                    &child_dst,
                    &relative,
                    exclusions,
                    mountpoints,
                    reflink,
                    false,
                    labeler,
                    target_policy_available,
                    cp_program,
                )?;
            } else if destination_entry_exists(dst_dir, &name)? {
                // A destination of a different type is an existing entry, not
                // permission to replace it with the source directory.
                println!(
                    "    Skipping destination collision at /var path {:?}",
                    relative
                );
                continue;
            } else if has_nested_mount || has_nested_exclusion {
                copy_filtered_directory_staged(
                    &child_src,
                    dst_dir,
                    &name,
                    &relative,
                    exclusions,
                    mountpoints,
                    reflink,
                    labeler,
                    target_policy_available,
                    cp_program,
                )?;
            } else {
                included_entries.push(name);
            }
            continue;
        }
        if destination_entry_exists(dst_dir, &name)? {
            // Match cp --no-clobber without ever opening the existing object.
            println!(
                "    Skipping destination collision at /var path {:?}",
                relative
            );
            continue;
        }
        included_entries.push(name);
    }

    if !included_entries.is_empty() {
        let names = included_entries
            .iter()
            .map(|name| name.as_os_str())
            .collect::<Vec<_>>();
        copy_batch_staged(
            cp_program,
            src_dir,
            &names,
            dst_dir,
            reflink,
            relative_dir,
            mountpoints,
            labeler,
        )?;
    }

    Ok(())
}

static NEXT_STAGING_ID: AtomicU64 = AtomicU64::new(0);
// Bound collision retries so a pathological destination cannot make staging
// allocation loop forever. The process id plus monotonic id makes collisions
// exceptional; one hundred attempts leave room for stale entries while still
// failing promptly if the namespace is obstructed.
const STAGING_NAME_ATTEMPTS: u32 = 100;

// Do not resolve privileged copy commands through a caller-controlled PATH.
// Lower-level helpers still accept an executable parameter for test injection.
const GNU_CP: &str = "/usr/bin/cp";
const CP_REFLINK_OPTIONS: &[&str] = &["--reflink=auto", "-a"];

/// Make an empty, uniquely-named staging directory beneath the destination
/// capability. Publishing from the same parent keeps the final rename atomic.
fn create_staging_dir(parent: &CapStdDir) -> Result<(std::ffi::OsString, CapStdDir)> {
    use rustix::fs::{Mode, mkdirat};

    let parent_fd = parent.as_filelike_view::<std::fs::File>();
    for _ in 0..STAGING_NAME_ATTEMPTS {
        let id = NEXT_STAGING_ID.fetch_add(1, Ordering::Relaxed);
        let name =
            std::ffi::OsString::from(format!(".bootc-preserve-var.{}.{}", std::process::id(), id));
        match mkdirat(parent_fd.as_fd(), &name, Mode::from_bits_truncate(0o700)) {
            Ok(()) => match open_child_dir_nofollow(parent, &name) {
                Ok(directory) => return Ok((name, directory)),
                Err(error) => {
                    parent.remove_dir_all(&name).with_context(|| {
                        format!("Cleaning staging directory after open failure: {error}")
                    })?;
                    return Err(error).context("Opening /var migration staging directory");
                }
            },
            Err(error) if error == rustix::io::Errno::EXIST => continue,
            Err(error) => {
                return Err(error).context("Creating /var migration staging directory");
            }
        }
    }
    anyhow::bail!("Unable to allocate a unique /var migration staging directory")
}

/// Ensure temporary staging entries are removed on both success and failure.
/// Any entries already published remain complete; there is no global rollback
/// of earlier successful publications.
fn with_staging_dir<T>(
    parent: &CapStdDir,
    operation: impl FnOnce(&OsStr, &CapStdDir) -> Result<T>,
) -> Result<T> {
    let (name, directory) = create_staging_dir(parent)?;
    let result = operation(&name, &directory);
    drop(directory);
    let cleanup = parent
        .remove_dir_all(&name)
        .context("Removing /var migration staging data");
    match (result, cleanup) {
        (Ok(value), Ok(())) => Ok(value),
        (Err(error), Ok(())) => Err(error),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Err(cleanup_error)) => Err(error.context(format!(
            "Additionally failed to clean migration staging data: {cleanup_error:#}"
        ))),
    }
}

fn destination_entry_exists(parent: &CapStdDir, name: &OsStr) -> Result<bool> {
    match parent.symlink_metadata(name) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn publish_staged_entry(
    staging: &CapStdDir,
    destination: &CapStdDir,
    name: &OsStr,
    relative: &Path,
) -> Result<bool> {
    use rustix::fs::{RenameFlags, renameat_with};

    match renameat_with(staging, name, destination, name, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(true),
        // A destination can appear after the initial no-clobber check. Merge
        // staged directories into a same-type destination without replacing
        // existing children; other collisions remain untouched.
        Err(error) if error == rustix::io::Errno::EXIST => {
            println!(
                "    Destination collision at /var path {:?}; keeping existing entries",
                relative
            );
            if staging.symlink_metadata(name)?.is_dir() {
                if let Some(destination_dir) = open_existing_child_dir(destination, name)? {
                    let staging_dir = open_child_dir_nofollow(staging, name)
                        .context("Opening staged directory after publish collision")?;
                    merge_staged_directory(&staging_dir, &destination_dir, relative)?;
                }
            }
            Ok(false)
        }
        Err(error) => Err(error.into()),
    }
}

/// The target used to apply a policy label to one staged inode. Regular files
/// and directories use an already-open fd; symlinks and other special files
/// use a no-follow path anchored at the opened parent directory.
enum StagedLabelTarget<'a> {
    Fd(std::os::fd::BorrowedFd<'a>),
    NoFollowPath(&'a CapStdDir, &'a OsStr),
}

trait StagedLabeler {
    fn lookup(&self, logical_path: &Path, mode: u32) -> Result<Option<Vec<u8>>>;
    fn apply(&self, logical_path: &Path, target: StagedLabelTarget<'_>, label: &[u8])
    -> Result<()>;
}

struct TargetPolicyLabeler<'a> {
    policy: &'a ostree_ext::ostree::SePolicy,
}

impl StagedLabeler for TargetPolicyLabeler<'_> {
    fn lookup(&self, logical_path: &Path, mode: u32) -> Result<Option<Vec<u8>>> {
        crate::lsm::optional_label_os(self.policy, logical_path, mode)
    }

    fn apply(
        &self,
        _logical_path: &Path,
        target: StagedLabelTarget<'_>,
        label: &[u8],
    ) -> Result<()> {
        match target {
            StagedLabelTarget::Fd(fd) => crate::lsm::set_security_selinux(fd, label),
            StagedLabelTarget::NoFollowPath(parent, name) => {
                let parent_fd = parent.as_filelike_view::<std::fs::File>();
                let mut path = PathBuf::from(format!("/proc/self/fd/{}", parent_fd.as_raw_fd()));
                path.push(name);
                rustix::fs::lsetxattr(path, SELINUX_XATTR, label, rustix::fs::XattrFlags::empty())
                    .context("lsetxattr(security.selinux)")?;
                Ok(())
            }
        }
    }
}

const VAR_LOGICAL_ROOT: &str = "/var";

fn logical_var_path(relative: &Path) -> PathBuf {
    Path::new(VAR_LOGICAL_ROOT).join(relative)
}

type StagedLabels = HashMap<PathBuf, Option<Vec<u8>>>;
type RegularFileLabels = HashMap<(libc::dev_t, libc::ino_t), (PathBuf, Vec<u8>)>;

fn collect_label(
    labeler: &dyn StagedLabeler,
    logical_path: &Path,
    mode: u32,
    regular_file_id: Option<(libc::dev_t, libc::ino_t)>,
    allow_missing_label: bool,
    labels: &mut StagedLabels,
    regular_file_labels: &mut RegularFileLabels,
) -> Result<()> {
    let label = labeler.lookup(logical_path, mode)?;
    let Some(label) = label else {
        anyhow::ensure!(
            allow_missing_label,
            "No SELinux policy label for {logical_path:?}"
        );
        labels.insert(logical_path.to_owned(), None);
        return Ok(());
    };

    if let Some(file_id) = regular_file_id {
        if let Some((alias_path, alias_label)) = regular_file_labels.get(&file_id) {
            anyhow::ensure!(
                alias_label == &label,
                "Hardlinked staged regular files {alias_path:?} and {logical_path:?} resolve to different SELinux labels"
            );
        } else {
            regular_file_labels.insert(file_id, (logical_path.to_owned(), label.clone()));
        }
    }
    labels.insert(logical_path.to_owned(), Some(label));
    Ok(())
}

fn apply_staged_label(
    labeler: &dyn StagedLabeler,
    labels: &StagedLabels,
    logical_path: &Path,
    target: StagedLabelTarget<'_>,
) -> Result<()> {
    let label = labels
        .get(logical_path)
        .with_context(|| format!("No collected SELinux label for {logical_path:?}"))?;
    if let Some(label) = label {
        labeler.apply(logical_path, target, label)
    } else {
        Ok(())
    }
}

/// Relabel only staged entries. Logical lookup paths are composed from the
/// source-relative path, never from the private staging directory name.
fn relabel_staged_names(
    labeler: &dyn StagedLabeler,
    staging: &CapStdDir,
    names: &[&OsStr],
    relative_dir: &Path,
    mountpoints: &BTreeSet<PathBuf>,
) -> Result<()> {
    let staging_device = staging.metadata(".")?.dev();
    let mut labels = StagedLabels::new();
    let mut regular_file_labels = RegularFileLabels::new();
    for name in names {
        let relative_path = relative_dir.join(name);
        collect_staged_entry_labels(
            labeler,
            staging,
            name,
            &logical_var_path(&relative_path),
            mountpoints,
            Some(staging_device),
            false,
            &mut labels,
            &mut regular_file_labels,
        )?;
    }
    for name in names {
        let relative_path = relative_dir.join(name);
        apply_staged_entry_labels(
            labeler,
            staging,
            name,
            &logical_var_path(&relative_path),
            mountpoints,
            Some(staging_device),
            false,
            &labels,
        )?;
    }
    Ok(())
}

/// Look up labels for staged entries without applying them. Regular-file inode
/// identities are grouped across this staging tree so aliases must agree
/// before any labels are changed.
fn collect_staged_entry_labels(
    labeler: &dyn StagedLabeler,
    parent: &CapStdDir,
    name: &OsStr,
    logical_path: &Path,
    mountpoints: &BTreeSet<PathBuf>,
    root_device: Option<libc::dev_t>,
    stop_at_entry: bool,
    labels: &mut StagedLabels,
    regular_file_labels: &mut RegularFileLabels,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat};

    let metadata = parent
        .symlink_metadata(name)
        .with_context(|| format!("Inspecting staged /var entry {logical_path:?} before relabel"))?;
    if metadata.is_dir() {
        let directory = open_child_dir_nofollow(parent, name)
            .with_context(|| format!("Opening staged directory {logical_path:?}"))?;
        let metadata = directory.metadata(".")?;
        let device = root_device.unwrap_or_else(|| metadata.dev());
        let relative = logical_path
            .strip_prefix(VAR_LOGICAL_ROOT)
            .with_context(|| format!("Invalid logical migration path {logical_path:?}"))?;
        let is_placeholder = mountpoints.contains(relative);
        let is_empty_placeholder = if is_placeholder {
            let mut entries = directory
                .read_dir(".")
                .with_context(|| format!("Reading staged mountpoint directory {logical_path:?}"))?;
            entries
                .next()
                .transpose()
                .with_context(|| format!("Reading staged mountpoint directory {logical_path:?}"))?
                .is_none()
        } else {
            false
        };
        collect_label(
            labeler,
            logical_path,
            metadata.mode(),
            None,
            is_empty_placeholder,
            labels,
            regular_file_labels,
        )?;

        if stop_at_entry || metadata.dev() != device || mountpoints.contains(relative) {
            return Ok(());
        }
        for entry in directory.read_dir(".")? {
            let entry = entry?;
            let child_name = entry.file_name();
            collect_staged_entry_labels(
                labeler,
                &directory,
                &child_name,
                &logical_path.join(&child_name),
                mountpoints,
                Some(device),
                false,
                labels,
                regular_file_labels,
            )?;
        }
        return Ok(());
    }

    if metadata.is_symlink() {
        return collect_label(
            labeler,
            logical_path,
            metadata.mode(),
            None,
            false,
            labels,
            regular_file_labels,
        );
    }

    if metadata.is_file() {
        let fd = openat(
            parent.as_filelike_view::<std::fs::File>().as_fd(),
            name,
            OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY,
            Mode::empty(),
        )
        .with_context(|| format!("Opening staged file {logical_path:?} without following links"))?;
        let stat = rustix::fs::fstat(&fd)?;
        anyhow::ensure!(
            stat.st_mode & libc::S_IFMT == libc::S_IFREG,
            "Staged entry {logical_path:?} changed type before relabel"
        );
        return collect_label(
            labeler,
            logical_path,
            stat.st_mode,
            Some((stat.st_dev, stat.st_ino)),
            stat.st_size == 0
                && logical_path
                    .strip_prefix(VAR_LOGICAL_ROOT)
                    .is_ok_and(|relative| mountpoints.contains(relative)),
            labels,
            regular_file_labels,
        );
    }

    collect_label(
        labeler,
        logical_path,
        metadata.mode(),
        None,
        false,
        labels,
        regular_file_labels,
    )
}

/// Apply previously collected labels to staged entries without following
/// symlinks. This is intentionally a separate walk from label lookup so all
/// hardlink aliases can be checked before the first inode is relabeled.
fn apply_staged_entry_labels(
    labeler: &dyn StagedLabeler,
    parent: &CapStdDir,
    name: &OsStr,
    logical_path: &Path,
    mountpoints: &BTreeSet<PathBuf>,
    root_device: Option<libc::dev_t>,
    stop_at_entry: bool,
    labels: &StagedLabels,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags, openat};

    let metadata = parent
        .symlink_metadata(name)
        .with_context(|| format!("Inspecting staged /var entry {logical_path:?} before relabel"))?;
    if metadata.is_dir() {
        let directory = open_child_dir_nofollow(parent, name)
            .with_context(|| format!("Opening staged directory {logical_path:?}"))?;
        let metadata = directory.metadata(".")?;
        let device = root_device.unwrap_or_else(|| metadata.dev());
        let fd = directory.as_filelike_view::<std::fs::File>();
        apply_staged_label(
            labeler,
            labels,
            logical_path,
            StagedLabelTarget::Fd(fd.as_fd()),
        )?;

        let relative = logical_path
            .strip_prefix(VAR_LOGICAL_ROOT)
            .with_context(|| format!("Invalid logical migration path {logical_path:?}"))?;
        if stop_at_entry || metadata.dev() != device || mountpoints.contains(relative) {
            return Ok(());
        }
        for entry in directory.read_dir(".")? {
            let entry = entry?;
            let child_name = entry.file_name();
            apply_staged_entry_labels(
                labeler,
                &directory,
                &child_name,
                &logical_path.join(&child_name),
                mountpoints,
                Some(device),
                false,
                labels,
            )?;
        }
        return Ok(());
    }

    if metadata.is_symlink() {
        return apply_staged_label(
            labeler,
            labels,
            logical_path,
            StagedLabelTarget::NoFollowPath(parent, name),
        );
    }

    if metadata.is_file() {
        let fd = openat(
            parent.as_filelike_view::<std::fs::File>().as_fd(),
            name,
            OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY,
            Mode::empty(),
        )
        .with_context(|| format!("Opening staged file {logical_path:?} without following links"))?;
        let stat = rustix::fs::fstat(&fd)?;
        anyhow::ensure!(
            stat.st_mode & libc::S_IFMT == libc::S_IFREG,
            "Staged entry {logical_path:?} changed type before relabel"
        );
        return apply_staged_label(
            labeler,
            labels,
            logical_path,
            StagedLabelTarget::Fd(fd.as_fd()),
        );
    }

    apply_staged_label(
        labeler,
        labels,
        logical_path,
        StagedLabelTarget::NoFollowPath(parent, name),
    )
}

fn relabel_staged_entry(
    labeler: &dyn StagedLabeler,
    parent: &CapStdDir,
    name: &OsStr,
    logical_path: &Path,
    mountpoints: &BTreeSet<PathBuf>,
    root_device: Option<libc::dev_t>,
    stop_at_entry: bool,
) -> Result<()> {
    let mut labels = StagedLabels::new();
    let mut regular_file_labels = RegularFileLabels::new();
    collect_staged_entry_labels(
        labeler,
        parent,
        name,
        logical_path,
        mountpoints,
        root_device,
        stop_at_entry,
        &mut labels,
        &mut regular_file_labels,
    )?;
    apply_staged_entry_labels(
        labeler,
        parent,
        name,
        logical_path,
        mountpoints,
        root_device,
        stop_at_entry,
        &labels,
    )
}

/// Move staged children into an existing destination directory without
/// replacing entries already present there. Keep the destination directory's
/// metadata unchanged; moving children updates its timestamps, so restore its
/// original metadata after the merge.
fn merge_staged_directory(
    staging: &CapStdDir,
    destination: &CapStdDir,
    relative_dir: &Path,
) -> Result<()> {
    let metadata = snapshot_directory_metadata(destination)?;
    let names = staging
        .read_dir(".")?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<std::io::Result<Vec<_>>>()?;

    let merge_result = (|| {
        for name in names {
            publish_staged_entry(staging, destination, &name, &relative_dir.join(&name))?;
        }
        Ok(())
    })();
    let restore_result = restore_directory_metadata(destination, &metadata);

    match (merge_result, restore_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(error)) => Err(error),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(restore_error)) => Err(error.context(format!(
            "Additionally failed to restore merged destination directory metadata: {restore_error:#}"
        ))),
    }
}

fn copy_batch_staged(
    cp_program: &OsStr,
    source: &CapStdDir,
    names: &[&OsStr],
    destination: &CapStdDir,
    reflink: bool,
    relative_dir: &Path,
    mountpoints: &BTreeSet<PathBuf>,
    labeler: Option<&dyn StagedLabeler>,
) -> Result<()> {
    with_staging_dir(destination, |_, staging| {
        let options = if reflink {
            CP_REFLINK_OPTIONS
        } else {
            &["-a"][..]
        };
        let status = run_cp(
            cp_program,
            source,
            names,
            staging,
            None,
            options,
            Stdio::inherit(),
            Stdio::inherit(),
        )?;
        anyhow::ensure!(
            status.success(),
            "cp failed while copying /var/{}",
            relative_dir.display()
        );

        if let Some(labeler) = labeler {
            relabel_staged_names(labeler, staging, names, relative_dir, mountpoints)?;
        }

        for name in names {
            publish_staged_entry(staging, destination, name, &relative_dir.join(name))?;
        }
        Ok(())
    })
}

fn copy_filtered_directory_staged(
    source: &CapStdDir,
    destination_parent: &CapStdDir,
    name: &OsStr,
    relative: &Path,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
    reflink: bool,
    labeler: Option<&dyn StagedLabeler>,
    target_policy_available: bool,
    cp_program: &OsStr,
) -> Result<()> {
    with_staging_dir(destination_parent, |_, staging| {
        staging.create_dir(name)?;
        let destination = open_child_dir_nofollow(staging, name)?;
        copy_var_filtered(
            source,
            &destination,
            relative,
            exclusions,
            mountpoints,
            reflink,
            true,
            None,
            target_policy_available,
            cp_program,
        )?;
        if let Some(labeler) = labeler {
            relabel_staged_entry(
                labeler,
                staging,
                name,
                &logical_var_path(relative),
                mountpoints,
                Some(staging.metadata(".")?.dev()),
                false,
            )?;
        }
        publish_staged_entry(staging, destination_parent, name, relative)?;
        Ok(())
    })
}

fn create_staged_placeholder(
    src_parent: &CapStdDir,
    dst_parent: &CapStdDir,
    name: &OsStr,
    relative: &Path,
    labeler: Option<&dyn StagedLabeler>,
    target_policy_available: bool,
) -> Result<()> {
    with_staging_dir(dst_parent, |_, staging| {
        create_mountpoint_placeholder(src_parent, staging, name, target_policy_available)?;
        if let Some(labeler) = labeler {
            relabel_staged_entry(
                labeler,
                staging,
                name,
                &logical_var_path(relative),
                &BTreeSet::from([relative.to_owned()]),
                Some(staging.metadata(".")?.dev()),
                true,
            )?;
        }
        if !publish_staged_entry(staging, dst_parent, name, relative)? {
            validate_existing_placeholder(
                dst_parent,
                name,
                relative,
                src_parent.symlink_metadata(name)?,
            )?;
        }
        Ok(())
    })
}

fn validate_existing_placeholder(
    destination_parent: &CapStdDir,
    name: &OsStr,
    relative: &Path,
    source_metadata: Metadata,
) -> Result<()> {
    let destination_metadata = destination_parent.symlink_metadata(name)?;
    let same_type = (source_metadata.is_dir() && destination_metadata.is_dir())
        || (source_metadata.is_file() && destination_metadata.is_file());
    anyhow::ensure!(
        same_type,
        "Mountpoint placeholder /var/{} already exists in the new deployment with a different type",
        relative.display()
    );
    let has_content = if destination_metadata.is_dir() {
        open_child_dir_nofollow(destination_parent, name)?
            .entries()?
            .next()
            .is_some()
    } else {
        destination_metadata.len() > 0
    };
    if has_content {
        println!(
            "    Keeping the image's content at mountpoint /var/{}; the mount hides it at boot",
            relative.display()
        );
    }
    Ok(())
}

fn create_mountpoint_placeholder(
    src_parent: &CapStdDir,
    dst_parent: &CapStdDir,
    name: &OsStr,
    target_policy_available: bool,
) -> Result<()> {
    let metadata = src_parent.symlink_metadata(name)?;
    if metadata.is_dir() {
        let src_dir = open_child_dir_nofollow(src_parent, name)
            .context("Opening mountpoint source directory")?;
        let directory_metadata = src_dir
            .metadata(".")
            .context("Reading mountpoint source directory metadata")?;
        dst_parent.create_dir(name).with_context(|| {
            format!(
                "Creating mountpoint directory placeholder {}",
                name.to_string_lossy()
            )
        })?;
        let dst_dir = open_child_dir_nofollow(dst_parent, name)
            .context("Opening mountpoint directory placeholder")?;
        preserve_directory_metadata(
            &src_dir,
            &dst_dir,
            &directory_metadata,
            target_policy_available,
        )
        .context("Preserving mountpoint directory metadata")?;
        return Ok(());
    }
    anyhow::ensure!(
        metadata.is_file(),
        "Cannot create safe placeholder for non-file mountpoint {}",
        name.to_string_lossy()
    );
    use cap_std_ext::cap_std::fs::OpenOptions;
    let dst_file = dst_parent
        .open_with(name, OpenOptions::new().write(true).create_new(true))
        .context("Creating empty mountpoint file placeholder")?;
    preserve_metadata(
        src_parent,
        name,
        &metadata,
        dst_file.as_filelike_view::<std::fs::File>().as_fd(),
        target_policy_available,
    )
    .context("Preserving mountpoint file metadata")
}

/// Reproduce metadata for a directory which was split into filtered children
/// instead of being copied by `cp -a` as one subtree.
fn preserve_directory_metadata(
    src_dir: &CapStdDir,
    dst_dir: &CapStdDir,
    metadata: &Metadata,
    target_policy_available: bool,
) -> Result<()> {
    let mut snapshot = snapshot_directory_metadata_from_source(src_dir, metadata)?;
    snapshot
        .xattrs
        .retain(|(name, _)| should_copy_placeholder_xattr(name, target_policy_available));
    restore_directory_metadata(dst_dir, &snapshot)
}

struct DirectoryMetadataSnapshot {
    metadata: Metadata,
    xattrs: Vec<(std::ffi::OsString, Vec<u8>)>,
}

fn snapshot_directory_metadata(directory: &CapStdDir) -> Result<DirectoryMetadataSnapshot> {
    let metadata = directory.metadata(".")?;
    snapshot_directory_metadata_from_source(directory, &metadata)
}

fn snapshot_directory_metadata_from_source(
    directory: &CapStdDir,
    metadata: &Metadata,
) -> Result<DirectoryMetadataSnapshot> {
    use cap_std_ext::dirext::CapStdExtDirExt;

    let mut xattrs = Vec::new();
    for attribute in directory.listxattrs(".")?.iter() {
        if let Some(value) = directory.getxattr(".", attribute)? {
            xattrs.push((attribute.to_os_string(), value));
        }
    }
    Ok(DirectoryMetadataSnapshot {
        metadata: metadata.clone(),
        xattrs,
    })
}

fn restore_directory_metadata(
    directory: &CapStdDir,
    snapshot: &DirectoryMetadataSnapshot,
) -> Result<()> {
    use rustix::fs::{Mode, fchmod};

    let dst_fd = open_directory_for_metadata(directory)?;
    let mut errors = Vec::new();
    if let Err(error) = preserve_metadata_owner(&snapshot.metadata, &dst_fd) {
        errors.push(format!("owner/group: {error:#}"));
    }
    if let Err(error) = fchmod(
        &dst_fd,
        Mode::from_bits_truncate(snapshot.metadata.mode() & 0o7777),
    ) {
        errors.push(format!("mode: {error:#}"));
    }
    if let Err(error) = apply_xattrs_exact(&dst_fd, &snapshot.xattrs) {
        errors.push(format!("xattrs: {error:#}"));
    }
    if let Err(error) = preserve_metadata_timestamps(&snapshot.metadata, &dst_fd) {
        errors.push(format!("timestamps: {error:#}"));
    }
    if !errors.is_empty() {
        anyhow::bail!("restoring directory metadata failed: {}", errors.join("; "));
    }
    Ok(())
}

fn restore_directory_timestamps(directory: &CapStdDir, metadata: &Metadata) -> Result<()> {
    let dst_fd = open_directory_for_metadata(directory)?;
    preserve_metadata_timestamps(metadata, &dst_fd)
}

/// Open a usable fd for fd-based metadata operations while remaining anchored
/// to the pinned directory capability. CapStdDir may hold an O_PATH fd, which
/// cannot be used with fchmod, xattr, or timestamp operations.
fn open_directory_for_metadata(directory: &CapStdDir) -> Result<std::os::fd::OwnedFd> {
    use rustix::fs::{Mode, OFlags, openat};

    let directory_file = directory.as_filelike_view::<std::fs::File>();
    Ok(openat(
        directory_file.as_fd(),
        ".",
        OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY,
        Mode::empty(),
    )?)
}

/// Preserve ownership, mode, timestamps, and available xattrs (including ACL
/// and SELinux labels) on a newly-created destination object. Callers only use
/// this for objects created by this migration, preserving the no-clobber rule.
/// For mountpoint file placeholders, source metadata and xattrs still use the
/// parent/name pair captured before the destination is opened; replacing that
/// source entry concurrently can therefore race those reads. Destination
/// updates remain anchored to the opened destination fd. Split directory
/// metadata and xattrs instead use the opened source directory handle.
fn preserve_metadata<Fd: AsFd>(
    src_parent: &CapStdDir,
    src_name: &OsStr,
    metadata: &Metadata,
    dst_fd: Fd,
    target_policy_available: bool,
) -> Result<()> {
    use cap_std_ext::dirext::CapStdExtDirExt;

    let mut source_xattrs = Vec::new();
    for attribute in src_parent.listxattrs(src_name)?.iter() {
        let attribute_name = attribute.to_os_string();
        if !should_copy_placeholder_xattr(&attribute_name, target_policy_available) {
            continue;
        }
        if let Some(value) = src_parent.getxattr(src_name, attribute)? {
            source_xattrs.push((attribute.to_os_string(), value));
        }
    }
    preserve_metadata_owner_and_mode(metadata, &dst_fd)?;
    apply_xattrs_exact(&dst_fd, &source_xattrs)?;
    preserve_metadata_timestamps(metadata, &dst_fd)
}

const SELINUX_XATTR: &str = "security.selinux";

fn should_copy_placeholder_xattr(name: &OsStr, target_policy_available: bool) -> bool {
    !target_policy_available || name != OsStr::new(SELINUX_XATTR)
}

/// Make the destination xattr set match the source snapshot, except that a
/// destination SELinux label is retained when the source has no label.
/// Removing extras first matters for inherited ACLs and labels as well as user
/// xattrs.
fn apply_xattrs_exact<Fd: AsFd>(
    destination: Fd,
    source_xattrs: &[(std::ffi::OsString, Vec<u8>)],
) -> Result<()> {
    use rustix::fs::{fremovexattr, fsetxattr};
    use std::collections::BTreeSet;

    let destination_names = list_fd_xattrs(&destination)?;
    let source_names = source_xattrs
        .iter()
        .map(|(name, _)| name.as_os_str())
        .collect::<BTreeSet<_>>();
    for name in destination_names {
        if !source_names.contains(name.as_os_str()) && name.as_os_str() != OsStr::new(SELINUX_XATTR)
        {
            fremovexattr(&destination, &name).with_context(|| {
                format!("Removing destination xattr {}", name.to_string_lossy())
            })?;
        }
    }
    for (name, value) in source_xattrs {
        fsetxattr(&destination, name, value, rustix::fs::XattrFlags::empty())
            .with_context(|| format!("Setting source xattr {}", name.to_string_lossy()))?;
    }
    Ok(())
}

fn list_fd_xattrs<Fd: AsFd>(fd: Fd) -> Result<Vec<std::ffi::OsString>> {
    use std::os::unix::ffi::OsStringExt;

    // Linux caps the complete xattr-name list at XATTR_LIST_MAX (64 KiB).
    let mut names = vec![0; 64 * 1024];
    let length = rustix::fs::flistxattr(fd, &mut names[..])?;
    names.truncate(length);
    if names.is_empty() {
        return Ok(Vec::new());
    }
    anyhow::ensure!(names.last() == Some(&0), "Malformed xattr name list");
    names.pop();
    names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
        .map(|name| Ok(std::ffi::OsString::from_vec(name.to_vec())))
        .collect()
}

fn preserve_metadata_owner_and_mode<Fd: AsFd>(metadata: &Metadata, dst_fd: Fd) -> Result<()> {
    use rustix::fs::{Mode, fchmod};

    preserve_metadata_owner(metadata, &dst_fd)?;
    fchmod(&dst_fd, Mode::from_bits_truncate(metadata.mode() & 0o7777))?;
    Ok(())
}

fn preserve_metadata_owner<Fd: AsFd>(metadata: &Metadata, dst_fd: Fd) -> Result<()> {
    use rustix::fs::{Gid, Uid, fchown};

    let destination_metadata = rustix::fs::fstat(&dst_fd)?;
    if destination_metadata.st_uid != metadata.uid()
        || destination_metadata.st_gid != metadata.gid()
    {
        fchown(
            &dst_fd,
            Some(Uid::from_raw(metadata.uid())),
            Some(Gid::from_raw(metadata.gid())),
        )?;
    }
    Ok(())
}

fn preserve_metadata_timestamps<Fd: AsFd>(metadata: &Metadata, dst_fd: Fd) -> Result<()> {
    use rustix::fs::{Timestamps, futimens};
    use rustix::time::Timespec;

    futimens(
        &dst_fd,
        &Timestamps {
            last_access: Timespec {
                tv_sec: metadata.atime(),
                tv_nsec: metadata.atime_nsec() as _,
            },
            last_modification: Timespec {
                tv_sec: metadata.mtime(),
                tv_nsec: metadata.mtime_nsec() as _,
            },
        },
    )?;
    Ok(())
}

#[cfg(test)]
#[context("Copying /var into new deployment (Strategy D)")]
fn preserve_var_copy(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
) -> Result<()> {
    preserve_var_copy_mounts(src_var, new_var, exclusions, &BTreeSet::new())
}

/// Strategy D: plain recursive copy of `/var` for filesystems without reflink support.
///
/// This performs `cp -a` for included state and is **unsafe for databases and
/// other applications with open write handles into `/var`** (for example,
/// PostgreSQL in `/var/lib/pgsql`, MySQL/MariaDB in `/var/lib/mysql`, or SQLite
/// databases under `/var/lib/*`). A live database copy may be corrupted.
/// Stop stateful services before copying, or use a consistent snapshot.
/// Reflinks (Strategy C) also clone files individually and are not an atomic
/// snapshot of `/var` or a live database.
///
/// Additional exclusions can be configured or supplied with repeated
/// `--preserve-var-skip` options. Paths are relative to `/var`, with one
/// component or exactly one child component allowed. Excluded state is not
/// migrated and must be handled separately. Exclusions do not make a copied
/// live database consistent.
///
/// See: <https://github.com/bootc-dev/bootc/issues/2220>
#[cfg(test)]
fn preserve_var_copy_mounts(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
) -> Result<()> {
    preserve_var_copy_mounts_labeled(src_var, new_var, exclusions, mountpoints, None)
}

fn preserve_var_copy_mounts_labeled(
    src_var: &CapStdDir,
    new_var: &CapStdDir,
    exclusions: &[String],
    mountpoints: &BTreeSet<PathBuf>,
    labeler: Option<&dyn StagedLabeler>,
) -> Result<()> {
    copy_var_filtered(
        src_var,
        new_var,
        Path::new(""),
        exclusions,
        mountpoints,
        false,
        false,
        labeler,
        labeler.is_some(),
        OsStr::new(GNU_CP),
    )
    .context("Copying /var into new deployment (Strategy D)")?;
    println!("  /var copy complete.");
    Ok(())
}

/// Open a single source child directory without following a symlink swapped
/// into place after the caller's metadata check. The entry name comes directly
/// from `read_dir`, so this is one path component beneath the capability root.
fn open_child_dir_nofollow(parent: &CapStdDir, name: &OsStr) -> std::io::Result<CapStdDir> {
    use rustix::fs::{Mode, OFlags};

    let fd = rustix::fs::openat(
        parent.as_filelike_view::<std::fs::File>().as_fd(),
        name,
        OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY,
        Mode::empty(),
    )?;
    Ok(CapStdDir::from_std_file(std::fs::File::from(fd)))
}

#[cfg(test)]
fn open_or_create_child_dir(parent: &CapStdDir, name: &OsStr) -> Result<(CapStdDir, bool)> {
    let created = match parent.create_dir(name) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            anyhow::ensure!(
                parent.symlink_metadata(name)?.is_dir(),
                "Destination child {} exists and is not a directory",
                name.to_string_lossy()
            );
            false
        }
        Err(e) => return Err(e).context("Creating destination child directory"),
    };
    let dir =
        open_child_dir_nofollow(parent, name).context("Opening destination child directory")?;
    Ok((dir, created))
}

/// Open an existing destination directory without following symlinks. The
/// opened handle pins the directory used for the recursive merge.
fn open_existing_child_dir(parent: &CapStdDir, name: &OsStr) -> Result<Option<CapStdDir>> {
    let existing: Result<Option<CapStdDir>> = match open_child_dir_nofollow(parent, name) {
        Ok(directory) => Ok(Some(directory)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) || error.raw_os_error() == Some(libc::ELOOP) =>
        {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    };
    existing.with_context(|| {
        format!(
            "Opening existing destination directory {}",
            name.to_string_lossy()
        )
    })
}

/// Validate exclusions before touching either tree. Paths are relative to `/var`.
pub(crate) fn validate_exclusions(exclusions: &[String]) -> Result<Vec<String>> {
    exclusions
        .iter()
        .map(|path| {
            let path = path.trim_end_matches('/');
            anyhow::ensure!(!path.is_empty(), "empty /var exclusion");
            anyhow::ensure!(
                Path::new(path)
                    .components()
                    .all(|component| matches!(component, Component::Normal(_))),
                "invalid /var exclusion {path:?}; expected a relative path"
            );
            anyhow::ensure!(
                Path::new(path).components().count() <= 2,
                "unsupported nested /var exclusion {path:?}; use at most one child path"
            );
            Ok(path.to_string())
        })
        .collect()
}

const AUDIT_SCHEMA_VERSION: u32 = 3;
const AUDIT_DEFAULT_RELATIVE_PATH: &str = "var/lib/bootc/install-merge-etc";
const XATTR_INITIAL_BUFFER_SIZE: usize = 256;
const XATTR_MAX_BUFFER_SIZE: usize = 64 * 1024;
// Bound retries under concurrent xattr churn while allowing geometric growth
// up to Linux's 64 KiB xattr name-list/value buffer limit.
const XATTR_MAX_READ_RETRIES: usize = 16;
const XATTR_MAX_COLLECTION_ATTEMPTS: usize = 4;
// Account and NSS inputs are intentionally string-parsed. Keep that bounded;
// ordinary host-priority files are streamed and have no such in-memory limit.
const MAX_ACCOUNT_FILE_BYTES: u64 = 16 * 1024 * 1024;
const STAGING_IO_BUFFER_SIZE: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MergeEtcAuditEntry {
    path: String,
    action: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MergeEtcAuditConflict {
    path: String,
    code: &'static str,
}

#[derive(Debug, Clone, Copy)]
enum HostPriorityApplyFailureCode {
    SelinuxLabelConflict,
    PlannedEntryConflict,
}

impl HostPriorityApplyFailureCode {
    fn as_str(self) -> &'static str {
        match self {
            Self::SelinuxLabelConflict => "selinux_label_conflict",
            Self::PlannedEntryConflict => "planned_entry_conflict",
        }
    }
}

/// Safe, typed audit context for an attributable apply-time conflict. This is
/// attached as anyhow context so the original operation error remains in chain.
#[derive(Debug, thiserror::Error)]
#[error("Host-priority /etc apply conflict")]
struct HostPriorityApplyFailure {
    path: PathBuf,
    code: HostPriorityApplyFailureCode,
    #[source]
    source: anyhow::Error,
}

impl HostPriorityApplyFailure {
    fn new(
        path: &Path,
        code: HostPriorityApplyFailureCode,
        source: anyhow::Error,
    ) -> std::result::Result<Self, anyhow::Error> {
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                Component::Normal(part) => components.push(part.to_os_string()),
                _ => return Err(source),
            }
        }
        if components.is_empty() || components.iter().any(|part| part.to_str().is_none()) {
            return Err(source);
        }
        Ok(Self {
            path: components.iter().collect(),
            code,
            source,
        })
    }
}

#[derive(Debug)]
struct HostPriorityCleanupFailure {
    path: PathBuf,
    code: &'static str,
    diagnostic: String,
}

#[derive(Debug, thiserror::Error)]
#[error("Host-priority /etc reconciliation failed; {diagnostic}")]
struct HostPriorityApplyTransactionFailure {
    cleanup_failures: Vec<HostPriorityCleanupFailure>,
    diagnostic: String,
    #[source]
    source: anyhow::Error,
}

fn classify_host_priority_apply_failure(
    error: anyhow::Error,
    path: &Path,
    code: HostPriorityApplyFailureCode,
) -> anyhow::Error {
    match HostPriorityApplyFailure::new(path, code, error) {
        Ok(failure) => anyhow::Error::new(failure),
        Err(error) => error,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupSidecarOrigin {
    RootImage,
    UsrImage,
    Host,
}

#[derive(Debug, thiserror::Error)]
#[error("A pre-existing backup sidecar {sidecar:?} conflicts in {origin:?} /etc")]
struct BackupSidecarCollision {
    sidecar: PathBuf,
    origin: BackupSidecarOrigin,
}

#[derive(Debug, Clone)]
struct PreflightConflictDetail {
    paths: Vec<PathBuf>,
    root: &'static str,
    code: &'static str,
}

/// Typed, safe audit context attached where a preflight conflict is detected.
/// The source remains in the error chain and is still shown on stderr.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
struct PreflightConflictFailure {
    conflicts: Vec<PreflightConflictDetail>,
    #[source]
    source: anyhow::Error,
}

#[derive(Debug, thiserror::Error)]
#[error("{source}")]
struct NsswitchParseFailure {
    #[source]
    source: anyhow::Error,
}

/// Invalid text or deliberately bounded oversize in an image altfiles account
/// database. Filesystem, nofollow/type, and race failures remain untyped.
#[derive(Debug, thiserror::Error)]
#[error("Image altfiles data at /usr/lib/{account_path} {reason}")]
struct AltfilesAccountDataFailure {
    account_path: &'static str,
    reason: &'static str,
}

fn classify_altfiles_account_error(error: anyhow::Error) -> anyhow::Error {
    let account_path = error.chain().find_map(|cause| {
        cause
            .downcast_ref::<AltfilesAccountDataFailure>()
            .map(|failure| failure.account_path)
            .or_else(|| {
                cause
                    .downcast_ref::<AltfilesAccountError>()
                    .map(|failure| failure.file.name())
            })
    });
    match account_path {
        Some(path) => preflight_conflict_error_at(
            error,
            [PathBuf::from(path)],
            "/usr/lib",
            "altfiles_account_conflict",
        ),
        None => error,
    }
}

fn preflight_conflict_error(
    source: anyhow::Error,
    paths: impl IntoIterator<Item = PathBuf>,
    code: &'static str,
) -> anyhow::Error {
    let conflicts = vec![PreflightConflictDetail {
        paths: paths.into_iter().collect(),
        root: "/etc",
        code,
    }];
    anyhow::Error::new(PreflightConflictFailure { conflicts, source })
}

fn preflight_conflict_error_at(
    source: anyhow::Error,
    paths: impl IntoIterator<Item = PathBuf>,
    root: &'static str,
    code: &'static str,
) -> anyhow::Error {
    let conflicts = vec![PreflightConflictDetail {
        paths: paths.into_iter().collect(),
        root,
        code,
    }];
    anyhow::Error::new(PreflightConflictFailure { conflicts, source })
}

#[derive(Debug, Clone, Serialize)]
struct MergeEtcAuditCounts {
    added_host_only_paths: usize,
    host_wins_replacements: usize,
    account_file_merges: usize,
    backups: usize,
}

#[derive(Debug, Clone, Serialize)]
struct MergeEtcAuditActions {
    counts: MergeEtcAuditCounts,
    added_host_only_paths: Vec<MergeEtcAuditEntry>,
    host_wins_replacements: Vec<MergeEtcAuditEntry>,
    account_file_merges: Vec<MergeEtcAuditEntry>,
    backups: Vec<MergeEtcAuditEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct MergeEtcAuditReport {
    schema_version: u32,
    outcome: &'static str,
    code: &'static str,
    phase: &'static str,
    timestamp: String,
    source_digest: String,
    report_path: String,
    scope: &'static str,
    reconciliation_state: &'static str,
    plan: MergeEtcAuditActions,
    completed: MergeEtcAuditActions,
    conflicts: Vec<MergeEtcAuditConflict>,
    reconciliation_failures: Vec<MergeEtcAuditConflict>,
}

impl MergeEtcAuditActions {
    fn empty() -> Self {
        Self {
            counts: MergeEtcAuditCounts {
                added_host_only_paths: 0,
                host_wins_replacements: 0,
                account_file_merges: 0,
                backups: 0,
            },
            added_host_only_paths: Vec::new(),
            host_wins_replacements: Vec::new(),
            account_file_merges: Vec::new(),
            backups: Vec::new(),
        }
    }

    fn refresh_counts(&mut self) {
        self.counts = MergeEtcAuditCounts {
            added_host_only_paths: self.added_host_only_paths.len(),
            host_wins_replacements: self.host_wins_replacements.len(),
            account_file_merges: self.account_file_merges.len(),
            backups: self.backups.len(),
        };
    }
}

/// Keeps report publication state across the install and post-install migration.
pub(crate) struct MergeEtcAuditState {
    report: MergeEtcAuditReport,
    relative_path: PathBuf,
    explicit_path: bool,
    target_root: Option<CapStdDir>,
    deployment_root: Option<CapStdDir>,
    stateroot_root: Option<CapStdDir>,
    active: bool,
    published: bool,
}

impl MergeEtcAuditState {
    pub(crate) fn new(path: Option<&Path>, source_digest: &str) -> Result<Self> {
        let explicit_path = path.is_some();
        let relative_path = match path {
            Some(path) => validate_audit_path(path)?,
            None => default_audit_path(source_digest)?,
        };
        let timestamp = chrono::Utc::now();
        let relative = relative_path
            .to_str()
            .context("Audit report path must be UTF-8")?
            .to_owned();
        Ok(Self {
            report: MergeEtcAuditReport {
                schema_version: AUDIT_SCHEMA_VERSION,
                outcome: "failed",
                code: "preflight_failed",
                phase: "preflight",
                timestamp: timestamp.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
                source_digest: source_digest.to_owned(),
                report_path: relative,
                scope: "target-root",
                reconciliation_state: "not_started",
                plan: MergeEtcAuditActions::empty(),
                completed: MergeEtcAuditActions::empty(),
                conflicts: Vec::new(),
                reconciliation_failures: Vec::new(),
            },
            relative_path,
            explicit_path,
            target_root: None,
            deployment_root: None,
            stateroot_root: None,
            active: false,
            published: false,
        })
    }

    pub(crate) fn set_target_root(&mut self, root: &CapStdDir) -> Result<()> {
        self.target_root = Some(root.try_clone()?);
        // From this point onward even image mount/open failures have enough
        // information to publish the safe preflight failure report.
        self.active = true;
        Ok(())
    }

    pub(crate) fn set_deployment_root(&mut self, root: &CapStdDir) -> Result<()> {
        self.deployment_root = Some(root.try_clone()?);
        Ok(())
    }

    pub(crate) fn set_stateroot_root(&mut self, root: &CapStdDir) -> Result<()> {
        self.stateroot_root = Some(root.try_clone()?);
        Ok(())
    }

    pub(crate) fn set_preflight(&mut self, preflight: &EtcHostPriorityPreflight) -> Result<()> {
        let mut added = Vec::new();
        let mut replaced = Vec::new();
        let mut accounts = Vec::new();
        let mut backups = Vec::new();
        for directory in &preflight.directories {
            added.push(audit_entry(&directory.path, "added_from_host")?);
        }
        for operation in &preflight.operations {
            let path = &operation.output.path;
            let account = is_account_path(path);
            if account {
                accounts.push(audit_entry(
                    path,
                    if operation.displaced.is_some() {
                        "merged_account_file"
                    } else {
                        "created_account_file_from_host"
                    },
                )?);
            } else if operation.displaced.is_some() {
                replaced.push(audit_entry(path, "host_entry_replaced_image_entry")?);
            } else {
                added.push(audit_entry(path, "added_from_host")?);
            }
            if operation.backup.is_some() {
                backups.push(audit_entry(path, "preserved_displaced_image_entry")?);
            }
        }
        sort_audit_entries(&mut added);
        sort_audit_entries(&mut replaced);
        sort_audit_entries(&mut accounts);
        sort_audit_entries(&mut backups);
        self.report.plan.added_host_only_paths = added;
        self.report.plan.host_wins_replacements = replaced;
        self.report.plan.account_file_merges = accounts;
        self.report.plan.backups = backups;
        self.report.plan.refresh_counts();
        self.active = true;
        Ok(())
    }

    pub(crate) fn fail(&mut self, phase: &'static str, conflicts: Vec<MergeEtcAuditConflict>) {
        let conflicts = conflicts
            .into_iter()
            .filter(|conflict| safe_audit_conflict_path(&conflict.path).is_some())
            .collect::<Vec<_>>();
        let preflight_conflict = phase == "preflight" && !conflicts.is_empty();
        self.report.outcome = if preflight_conflict {
            "conflict"
        } else {
            "failed"
        };
        self.report.code = if preflight_conflict {
            "preflight_conflict"
        } else {
            match phase {
                "preflight" => "preflight_failed",
                "install" => "install_failed",
                "apply" => "apply_failed",
                "post_install" => "post_install_failed",
                _ => "operation_failed",
            }
        };
        self.report.phase = phase;
        self.report.conflicts = conflicts;
        self.report.conflicts.sort_by(|a, b| a.path.cmp(&b.path));
        self.active = true;
    }

    pub(crate) fn fail_selinux_label(&mut self, path: &Path) -> Result<()> {
        let Some(path) = path.to_str() else {
            self.fail("preflight", Vec::new());
            return Ok(());
        };
        self.fail(
            "preflight",
            vec![MergeEtcAuditConflict {
                path: format!("/etc/{path}"),
                code: "selinux_label_conflict",
            }],
        );
        Ok(())
    }

    fn has_conflicts(&self) -> bool {
        !self.report.conflicts.is_empty()
    }

    pub(crate) fn success(&mut self) {
        self.reconciliation_committed();
        self.report.outcome = "success";
        self.report.code = "success";
        self.report.phase = "complete";
        self.active = true;
    }

    pub(crate) fn reconciliation_committed(&mut self) {
        self.report.completed = self.report.plan.clone();
        self.report.reconciliation_state = "committed";
    }

    pub(crate) fn phase(&mut self, phase: &'static str) {
        self.report.phase = phase;
    }

    pub(crate) fn finish_failed(&mut self, prefer_deployment: bool) -> Result<()> {
        if self.active && !self.published {
            if self.report.conflicts.is_empty() {
                self.fail(self.report.phase, Vec::new());
            }
            if let Err(error) = self.publish(prefer_deployment) {
                if self.explicit_path {
                    return Err(error.context("Publishing user-specified --merge-etc audit report"));
                }
                tracing::warn!(
                    "Failed to publish default --merge-etc audit report; consult the primary operation error for deployment state: {error:#}"
                );
            }
            println!("{}", self.summary());
        }
        Ok(())
    }

    pub(crate) fn publish_success(&mut self) -> Result<()> {
        if let Err(error) = self.publish(true) {
            if self.explicit_path {
                return Err(error.context(
                    "Publishing successful --merge-etc audit report; deployment may already be applied",
                ));
            }
            tracing::warn!(
                "Deployment may already be applied, but the default --merge-etc audit report could not be published: {error:#}"
            );
        }
        Ok(())
    }

    pub(crate) fn finish_failed_preserving_error(
        &mut self,
        primary: anyhow::Error,
        prefer_deployment: bool,
    ) -> anyhow::Error {
        match self.finish_failed(prefer_deployment) {
            Ok(()) => primary,
            Err(audit_error) => primary.context(format!(
                "Additionally failed to publish the --merge-etc audit report: {audit_error:#}"
            )),
        }
    }

    pub(crate) fn publish(&mut self, prefer_deployment: bool) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        // Defend the serialization boundary against unsafe path-specific
        // conflict details.
        self.report
            .conflicts
            .retain(|entry| safe_audit_conflict_path(&entry.path).is_some());
        self.report
            .reconciliation_failures
            .retain(|entry| safe_audit_conflict_path(&entry.path).is_some());
        let deployment_report = if prefer_deployment {
            if self.relative_path.components().next() == Some(Component::Normal(OsStr::new("var")))
            {
                self.stateroot_root
                    .as_ref()
                    .map(|root| (root, "stateroot-var"))
            } else {
                None
            }
            .or_else(|| {
                self.deployment_root
                    .as_ref()
                    .map(|root| (root, "deployment-root"))
            })
        } else {
            None
        };
        let (root, scope) = match deployment_report {
            Some((root, scope)) => (root, scope),
            None => (
                self.target_root
                    .as_ref()
                    .context("No target root is available for audit report publication")?,
                if prefer_deployment && self.report.phase != "preflight" {
                    "target-root-fallback"
                } else {
                    "target-root"
                },
            ),
        };
        let path = self.relative_path.as_path();
        self.report.scope = scope;
        let bytes = serde_json::to_vec_pretty(&self.report)?;
        publish_noclobber(root, path, &bytes)?;
        self.published = true;
        Ok(())
    }

    pub(crate) fn summary(&self) -> String {
        format!(
            "--merge-etc {}: planned {} host-only paths, {} host-wins replacements, {} account files, {} backups; completed {} host-only paths, {} host-wins replacements, {} account files, {} backups; {} conflicts ({}, scope: {})",
            self.report.outcome,
            self.report.plan.counts.added_host_only_paths,
            self.report.plan.counts.host_wins_replacements,
            self.report.plan.counts.account_file_merges,
            self.report.plan.counts.backups,
            self.report.completed.counts.added_host_only_paths,
            self.report.completed.counts.host_wins_replacements,
            self.report.completed.counts.account_file_merges,
            self.report.completed.counts.backups,
            self.report.conflicts.len(),
            self.report.report_path,
            self.report.scope,
        )
    }
}

/// Record only typed, safe apply-time conflict context. Existing conflicts are
/// left intact so a later boundary cannot replace an earlier, more specific
/// audit result.
pub(crate) fn record_apply_failure(audit: &mut MergeEtcAuditState, error: &anyhow::Error) {
    if let Some(transaction) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<HostPriorityApplyTransactionFailure>())
    {
        audit.report.reconciliation_state = if transaction.cleanup_failures.is_empty() {
            "rolled_back"
        } else {
            "rollback_incomplete"
        };
        audit.report.reconciliation_failures = transaction
            .cleanup_failures
            .iter()
            .filter_map(|failure| {
                Some(MergeEtcAuditConflict {
                    path: format!("/etc/{}", failure.path.to_str()?),
                    code: failure.code,
                })
            })
            .collect();
        audit
            .report
            .reconciliation_failures
            .sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.code.cmp(b.code)));
        audit
            .report
            .reconciliation_failures
            .dedup_by(|a, b| a.path == b.path && a.code == b.code);
    }
    if audit.has_conflicts() {
        return;
    }
    let Some(failure) = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<HostPriorityApplyFailure>())
    else {
        return;
    };
    let Some(path) = failure.path.to_str() else {
        return;
    };
    audit.fail(
        "apply",
        vec![MergeEtcAuditConflict {
            path: format!("/etc/{path}"),
            code: failure.code.as_str(),
        }],
    );
}

fn default_audit_path(source_digest: &str) -> Result<PathBuf> {
    validate_source_digest(source_digest)?;
    let timestamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.fZ");
    validate_audit_path(&Path::new(AUDIT_DEFAULT_RELATIVE_PATH).join(format!(
        "{timestamp}-{source_digest}-{}.json",
        uuid::Uuid::new_v4()
    )))
}

fn validate_source_digest(source_digest: &str) -> Result<()> {
    let (algorithm, encoded) = source_digest
        .split_once(':')
        .context("Source image digest must use algorithm:encoded form")?;
    anyhow::ensure!(
        algorithm == "sha256",
        "Unsupported source image digest algorithm"
    );
    anyhow::ensure!(
        encoded.len() == 64 && encoded.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Invalid sha256 source image digest"
    );
    Ok(())
}

fn validate_audit_path(path: &Path) -> Result<PathBuf> {
    path.to_str().context("Audit report path must be UTF-8")?;
    anyhow::ensure!(
        !path.as_os_str().as_bytes().ends_with(b"/")
            && !path.as_os_str().as_bytes().ends_with(b"/."),
        "Audit report path must name a file"
    );
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                anyhow::ensure!(
                    !path_component_contains_control(part.as_bytes()),
                    "Audit report path cannot contain control characters"
                );
                components.push(part.to_os_string());
            }
            _ => anyhow::bail!(
                "Audit report path must be relative to /var and cannot contain traversal"
            ),
        }
    }
    anyhow::ensure!(
        components.len() >= 2 && components[0] == OsStr::new("var"),
        "Audit report path must name a file beneath var/"
    );
    Ok(components.iter().collect())
}

fn audit_entry(path: &Path, action: &'static str) -> Result<MergeEtcAuditEntry> {
    let path = path
        .to_str()
        .context("Audit report cannot represent a non-UTF-8 /etc path")?;
    anyhow::ensure!(
        !path.chars().any(char::is_control),
        "Audit report cannot represent control characters in an /etc path"
    );
    Ok(MergeEtcAuditEntry {
        path: format!("/etc/{path}"),
        action,
    })
}

fn path_component_contains_control(component: &[u8]) -> bool {
    if component.iter().any(|byte| byte.is_ascii_control()) {
        return true;
    }
    std::str::from_utf8(component).is_ok_and(|valid| valid.chars().any(char::is_control))
}

fn safe_audit_conflict_path(path: &str) -> Option<()> {
    if matches!(path, "/usr/lib/passwd" | "/usr/lib/group") {
        return Some(());
    }
    let relative = if let Some(relative) = path.strip_prefix("/etc/") {
        relative
    } else {
        return None;
    };
    for component in relative.split('/') {
        if component.is_empty()
            || component == "."
            || component == ".."
            || component.chars().any(char::is_control)
        {
            return None;
        }
    }
    Some(())
}

fn sort_audit_entries(entries: &mut [MergeEtcAuditEntry]) {
    entries.sort_by(|a, b| a.path.cmp(&b.path));
}

/// Return safe, path-specific conflict details from typed preflight causes.
/// General failures deliberately return no raw error text.
pub(crate) fn audit_preflight_conflicts(error: &anyhow::Error) -> Vec<MergeEtcAuditConflict> {
    let mut conflicts = BTreeSet::new();
    for cause in error.chain() {
        if let Some(failure) = cause.downcast_ref::<PreflightConflictFailure>() {
            for conflict in &failure.conflicts {
                for path in &conflict.paths {
                    let Some(path) = path.to_str() else {
                        continue;
                    };
                    let path = format!("{}/{path}", conflict.root);
                    if safe_audit_conflict_path(&path).is_some() {
                        conflicts.insert((path, conflict.code));
                    }
                }
            }
        }
    }

    conflicts
        .into_iter()
        .map(|(path, code)| MergeEtcAuditConflict { path, code })
        .collect()
}

fn is_account_path(path: &Path) -> bool {
    ["passwd", "group", "shadow", "gshadow"]
        .iter()
        .any(|name| path == Path::new(name))
}

fn audit_report_matches(existing: &mut impl Read, expected: &[u8]) -> std::io::Result<bool> {
    const BUFFER_SIZE: usize = 8 * 1024;

    let mut buffer = [0; BUFFER_SIZE];
    for expected_chunk in expected.chunks(BUFFER_SIZE) {
        let mut filled = 0;
        while filled < expected_chunk.len() {
            match existing.read(&mut buffer[filled..expected_chunk.len()]) {
                Ok(0) => return Ok(false),
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if &buffer[..expected_chunk.len()] != expected_chunk {
            return Ok(false);
        }
    }

    let mut extra = [0; 1];
    loop {
        match existing.read(&mut extra) {
            Ok(0) => return Ok(true),
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

fn publish_noclobber(root: &CapStdDir, path: &Path, bytes: &[u8]) -> Result<()> {
    publish_noclobber_with_sync(root, path, bytes, |directory| {
        // Capability directory handles may be O_PATH handles, which fsync
        // rejects. Reopen the directory relative to its stable descriptor.
        let readable = openat(
            directory,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        fsync(readable)?;
        Ok(())
    })
}

fn publish_noclobber_with_sync(
    root: &CapStdDir,
    path: &Path,
    bytes: &[u8],
    mut sync_directory: impl FnMut(&OwnedFd) -> Result<()>,
) -> Result<()> {
    anyhow::ensure!(
        !path.as_os_str().is_empty(),
        "Audit report path must name a file"
    );
    let mut dir = root.as_fd().try_clone_to_owned()?;
    let components = path.components().collect::<Vec<_>>();
    anyhow::ensure!(!components.is_empty(), "Audit report path must name a file");
    for component in &components[..components.len() - 1] {
        let Component::Normal(name) = component else {
            anyhow::bail!("Invalid audit report path");
        };
        match mkdirat(&dir, *name, Mode::from_raw_mode(0o755)) {
            Ok(()) | Err(rustix::io::Errno::EXIST) => {
                sync_directory(&dir).context("Synchronizing audit report parent directory")?
            }
            Err(error) => return Err(error.into()),
        }
        dir = openat(
            &dir,
            *name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
    }
    let Component::Normal(name) = components.last().context("Audit report path is empty")? else {
        anyhow::bail!("Invalid audit report filename");
    };
    let temp_name = std::ffi::OsString::from(format!(".bootc-audit-{}.tmp", uuid::Uuid::new_v4()));
    let temp_fd = openat(
        &dir,
        &temp_name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )?;
    let mut temp = std::fs::File::from(temp_fd);
    let publish = (|| -> Result<()> {
        temp.write_all(bytes)?;
        temp.sync_all()?;
        drop(temp);
        match renameat_with(&dir, &temp_name, &dir, *name, RenameFlags::NOREPLACE) {
            Ok(()) => Ok(()),
            Err(rustix::io::Errno::EXIST) => {
                let existing_fd = openat(
                    &dir,
                    *name,
                    OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                    Mode::empty(),
                )?;
                let mut existing = std::fs::File::from(existing_fd);
                anyhow::ensure!(
                    existing.metadata()?.is_file(),
                    "Audit report path already exists and is not a regular file"
                );
                anyhow::ensure!(
                    audit_report_matches(&mut existing, bytes)?,
                    "Audit report path already exists with different content"
                );
                unlinkat(&dir, &temp_name, AtFlags::empty())?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    })();
    if publish.is_err() {
        let _ = unlinkat(&dir, &temp_name, AtFlags::empty());
    }
    publish?;
    sync_directory(&dir).context("Synchronizing audit report directory")?;
    Ok(())
}

// ── Top-level entry points ────────────────────────────────────────────────────

// ── Internal helpers ──────────────────────────────────────────────────────────

/// A leaf or directory copied into preflight staging. `data` is always an
/// immutable snapshot; applying a plan never reopens the host's `/etc`.
#[derive(Debug, Clone)]
struct HostPriorityEntry {
    path: PathBuf,
    kind: HostPriorityEntryKind,
    mode: u32,
    uid: u32,
    gid: u32,
    xattrs: std::collections::BTreeMap<OsString, Vec<u8>>,
}

#[derive(Debug, Clone)]
enum HostPriorityEntryKind {
    Directory,
    // Regular-file digests cover file contents. Symlink digests cover the raw
    // link-target bytes, never the contents the link might resolve to.
    Regular {
        staged_path: PathBuf,
        sha256: String,
    },
    Symlink {
        target: OsString,
        sha256: String,
    },
}

#[derive(Debug)]
struct HostPriorityOperation {
    output: HostPriorityEntry,
    displaced: Option<HostPriorityEntry>,
    backup: Option<HostPriorityEntry>,
}

/// A completely staged host-priority `/etc` reconciliation. It is constructed
/// before any boot cleanup and contains no references to the live host tree.
pub(crate) struct EtcHostPriorityPreflight {
    operations: Vec<HostPriorityOperation>,
    directories: Vec<HostPriorityEntry>,
    labels: Vec<(PathBuf, u32)>,
    staged_etc: CapStdDir,
    _staging: tempfile::TempDir,
    staging_identity: (u64, u64),
}

impl EtcHostPriorityPreflight {
    pub(crate) fn labels(&self) -> &[(PathBuf, u32)] {
        &self.labels
    }

    pub(crate) fn staging_identity(&self) -> (u64, u64) {
        self.staging_identity
    }
}

/// Production entrypoint: the mounted image root supplies the NSS altfiles
/// databases, while `/etc` selection follows the same layered host-priority
/// rules used for deployment staging.
pub(crate) fn preflight_etc_host_priority_layered_with_image_root(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    image_root: &CapStdDir,
    root_ssh_authorized_keys_configured: bool,
    staging_parent: &Path,
    staging_parent_fd: &CapStdDir,
) -> Result<EtcHostPriorityPreflight> {
    preflight_etc_host_priority_impl(
        root_etc,
        usr_etc,
        host_etc,
        Some(image_root),
        root_ssh_authorized_keys_configured,
        staging_parent,
        staging_parent_fd,
        None,
        || Ok(()),
    )
}

fn preflight_etc_host_priority_impl(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    image_root: Option<&CapStdDir>,
    root_ssh_authorized_keys_configured: bool,
    staging_parent: &Path,
    staging_parent_fd: &CapStdDir,
    staging_available_override: Option<(u64, u64)>,
    after_staging: impl FnOnce() -> Result<()>,
) -> Result<EtcHostPriorityPreflight> {
    let (image_tree, host_tree) = traverse_preflight_trees(
        root_etc,
        usr_etc,
        host_etc,
        "Traversing image and host /etc trees for host-priority reconciliation",
    )?;
    let image_tree_fingerprint = etc_merge::host_priority_tree_fingerprint(image_tree.tree())?;
    let host_tree_fingerprint = etc_merge::host_priority_tree_fingerprint(&host_tree)?;
    let plan = etc_merge::plan_host_priority_reconciliation_layered(&image_tree, &host_tree)
        .context("Planning layered host-priority /etc reconciliation")?;

    if !plan.unmergable_paths().is_empty() {
        let diagnostic = plan
            .unmergable_paths()
            .iter()
            .map(|conflict| format!("{:?}: {}", conflict.path, conflict.reason))
            .collect::<Vec<_>>()
            .join("; ");
        let details = plan
            .unmergable_paths()
            .iter()
            .map(|conflict| PreflightConflictDetail {
                paths: vec![conflict.path.clone()],
                root: "/etc",
                code: if is_account_path(&conflict.path) {
                    "account_conflict"
                } else {
                    "structural_conflict"
                },
            })
            .collect();
        return Err(anyhow::Error::new(PreflightConflictFailure {
            conflicts: details,
            source: anyhow::anyhow!(
                "Host-priority /etc reconciliation has structural conflicts: {diagnostic}"
            ),
        }));
    }

    // These files are generated after deployment and must remain fatal even
    // when host-priority reconciliation would otherwise preserve the host.
    for (path, reason) in [
        (
            Path::new("fstab"),
            "is generated or replaced during installation",
        ),
        (
            Path::new("tmpfiles.d/bootc-root-ssh.conf"),
            "is generated during installation when root SSH keys are configured",
        ),
    ] {
        if path == Path::new("tmpfiles.d/bootc-root-ssh.conf")
            && !root_ssh_authorized_keys_configured
        {
            continue;
        }
        if generated_path_conflict(root_etc, path)?
            || generated_path_conflict(usr_etc, path)?
            || generated_path_conflict(host_etc, path)?
        {
            return Err(preflight_conflict_error(
                anyhow::anyhow!("/etc/{} {reason}", path.display()),
                [path.to_path_buf()],
                "generated_path_conflict",
            ));
        }
    }

    let altfiles = if let Some(image_root) = image_root {
        let (passwd, group) =
            effective_nsswitch_altfiles(root_etc, usr_etc, host_etc, &image_tree, &host_tree)?;
        if passwd || group {
            let image_passwd = if passwd {
                read_optional_nofollow_utf8(
                    image_root,
                    Path::new("usr/lib/passwd"),
                    "image /usr/lib/passwd",
                    "passwd",
                )
                .map_err(classify_altfiles_account_error)?
                .unwrap_or_default()
            } else {
                String::new()
            };
            let image_group = if group {
                read_optional_nofollow_utf8(
                    image_root,
                    Path::new("usr/lib/group"),
                    "image /usr/lib/group",
                    "group",
                )
                .map_err(classify_altfiles_account_error)?
                .unwrap_or_default()
            } else {
                String::new()
            };
            Some((image_passwd, image_group))
        } else {
            None
        }
    } else {
        None
    };

    let estimate = estimate_staging_space(&plan, root_etc, usr_etc, host_etc)?;
    ensure_staging_space(staging_parent_fd, estimate, staging_available_override)?;

    // Stage on the physical target root, never in TMPDIR and never inside the
    // old /var, /boot, or OSTree data. This also makes the preflight data
    // available to the apply phase even when installer scratch space is small.
    let staging = tempfile::Builder::new()
        .prefix(".bootc-etc-stage-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(staging_parent)
        .context("Creating host-priority /etc staging directory on target filesystem")?;
    let staged_etc = CapStdDir::open_ambient_dir(staging.path(), ambient_authority())
        .context("Opening host-priority /etc staging directory")?;
    let staging_metadata = staged_etc.dir_metadata()?;
    anyhow::ensure!(
        staging_metadata.dev() == staging_parent_fd.dir_metadata()?.dev(),
        "Host-priority staging directory is not on the physical target filesystem"
    );
    let mut next_stage_id = 0usize;
    let mut operations = Vec::new();
    let mut directories = Vec::new();
    let mut labels = Vec::new();
    let mut backup_names = BTreeSet::new();
    let mut verified_source_backups = BTreeSet::new();

    // Same-path ordinary leaves are replaced with the complete host entry.
    for replacement in plan.replacements() {
        let path = replacement.path();
        let output_fingerprint = etc_merge::host_priority_entry_snapshot(&host_tree, path)
            .context("Host-priority plan lost a host replacement entry")?;
        let image_fingerprint = etc_merge::host_priority_entry_snapshot(image_tree.tree(), path)
            .context("Host-priority plan lost a displaced image entry")?;
        let output = snapshot_host_priority_entry(
            host_etc,
            path,
            &staged_etc,
            &mut next_stage_id,
            &output_fingerprint,
        )
        .with_context(|| format!("Staging host replacement for /etc/{path:?}"))?;
        let image_source = image_layer_dir(image_tree.layer(path), root_etc, usr_etc)?;
        let displaced = snapshot_host_priority_entry(
            image_source,
            path,
            &staged_etc,
            &mut next_stage_id,
            &image_fingerprint,
        )
        .with_context(|| format!("Staging displaced image /etc/{path:?}"))?;
        let backup = make_host_priority_backup(&displaced)?;
        let backup_path = backup.path.clone();
        if check_host_priority_backup_collision(
            root_etc,
            usr_etc,
            host_etc,
            &backup,
            &staged_etc,
            &mut backup_names,
        )? {
            verified_source_backups.insert(backup_path.clone());
        }
        if let ReplacementBackup::Known {
            path: planned,
            sha256,
        } = replacement.backup()
        {
            anyhow::ensure!(
                planned == &backup_path,
                "Planner backup path differs from staged backup for {path:?}"
            );
            let actual = entry_sha256(&displaced)?;
            anyhow::ensure!(
                sha256 == &actual,
                "Image leaf digest changed while staging /etc/{path:?}"
            );
        }
        labels.push((path.to_path_buf(), output.mode));
        labels.push((backup_path, backup.mode));
        operations.push(HostPriorityOperation {
            output,
            displaced: Some(displaced),
            backup: Some(backup),
        });
    }

    // Account files are reconciled together so name/ID/reference errors are
    // detected before any boot changes. Metadata follows the host file when it
    // exists, otherwise the image file remains authoritative.
    let image_account_fingerprints = plan
        .account_paths()
        .iter()
        .map(|path| {
            (
                path.clone(),
                etc_merge::host_priority_entry_snapshot(image_tree.tree(), path),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let host_account_fingerprints = plan
        .account_paths()
        .iter()
        .map(|path| {
            (
                path.clone(),
                etc_merge::host_priority_entry_snapshot(&host_tree, path),
            )
        })
        .collect::<std::collections::BTreeMap<_, _>>();
    let image_accounts =
        read_layered_account_files(root_etc, usr_etc, &image_tree, &image_account_fingerprints)?;
    let host_accounts = read_account_files(host_etc, &host_account_fingerprints)?;
    let merged_accounts = match altfiles {
        Some((passwd, group)) => {
            reconcile_account_files_with_altfiles(&image_accounts, &host_accounts, &passwd, &group)
        }
        None => reconcile_account_files(&image_accounts, &host_accounts),
    }
    .map_err(|error| {
        let altfiles_path = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<AltfilesAccountError>())
            .map(|failure| PathBuf::from(failure.file.name()));
        let account_path = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<AccountFileError>())
            .map(|account_error| PathBuf::from(account_error.file.name()));
        let error = error.context("Reconciling host and image account files");
        match altfiles_path {
            Some(path) => {
                preflight_conflict_error_at(error, [path], "/usr/lib", "altfiles_account_conflict")
            }
            None => match account_path {
                Some(path) => preflight_conflict_error(error, [path], "account_conflict"),
                None => error,
            },
        }
    })?;
    for path in plan.account_paths() {
        let name = path.to_str().context("Non-UTF-8 account path")?;
        let merged = match name {
            "passwd" => Some(merged_accounts.passwd.as_bytes()),
            "group" => Some(merged_accounts.group.as_bytes()),
            "shadow" => merged_accounts.shadow.as_deref().map(str::as_bytes),
            "gshadow" => merged_accounts.gshadow.as_deref().map(str::as_bytes),
            _ => anyhow::bail!("Unexpected account path {path:?}"),
        };
        let Some(bytes) = merged else { continue };
        let image_fingerprint = etc_merge::host_priority_entry_snapshot(image_tree.tree(), path);
        let host_fingerprint = etc_merge::host_priority_entry_snapshot(&host_tree, path);
        let image_source = image_layer_dir(image_tree.layer(path), root_etc, usr_etc)?;
        let image_entry = snapshot_optional_host_priority_entry(
            image_source,
            path,
            &staged_etc,
            &mut next_stage_id,
            image_fingerprint.as_ref(),
        )?;
        let host_entry = snapshot_optional_host_priority_entry(
            host_etc,
            path,
            &staged_etc,
            &mut next_stage_id,
            host_fingerprint.as_ref(),
        )?;
        let metadata_source = host_entry.as_ref().or(image_entry.as_ref());
        let Some(metadata_source) = metadata_source else {
            // The account helper's required passwd/group strings can be empty;
            // do not synthesize absent files when neither source had one.
            continue;
        };
        let merged_entry = stage_account_output(
            path,
            bytes,
            metadata_source,
            &staged_etc,
            &mut next_stage_id,
        )?;
        let needs_change = match image_entry.as_ref() {
            Some(original) => {
                !entry_payload_eq(original, &merged_entry, &staged_etc)?
                    || !entry_metadata_eq_all(original, &merged_entry)
            }
            None => true,
        };
        if !needs_change {
            continue;
        }

        let displaced = image_entry;
        let backup = if let Some(displaced) = displaced.as_ref() {
            let backup = make_host_priority_backup(displaced)?;
            if check_host_priority_backup_collision(
                root_etc,
                usr_etc,
                host_etc,
                &backup,
                &staged_etc,
                &mut backup_names,
            )? {
                verified_source_backups.insert(backup.path.clone());
            }
            labels.push((backup.path.clone(), backup.mode));
            Some(backup)
        } else {
            None
        };
        labels.push((path.clone(), merged_entry.mode));
        operations.push(HostPriorityOperation {
            output: merged_entry,
            displaced,
            backup,
        });
    }

    // Added paths include every member of a new host-only subtree. A verified
    // pre-existing backup sidecar is already represented by its replacement or
    // account operation and must not also become a generic host-only addition.
    for path in plan.added_paths() {
        if verified_source_backups.contains(path) {
            continue;
        }
        let fingerprint = etc_merge::host_priority_entry_snapshot(&host_tree, path)
            .context("Host-priority plan lost a host-only entry")?;
        let host_entry = snapshot_host_priority_entry(
            host_etc,
            path,
            &staged_etc,
            &mut next_stage_id,
            &fingerprint,
        )
        .with_context(|| format!("Staging host-only /etc path {path:?}"))?;
        if matches!(host_entry.kind, HostPriorityEntryKind::Directory) {
            labels.push((path.clone(), host_entry.mode));
            directories.push(host_entry);
        } else {
            labels.push((path.clone(), host_entry.mode));
            operations.push(HostPriorityOperation {
                output: host_entry,
                displaced: None,
                backup: None,
            });
        }
    }

    // No destination or backup may alias another planned output. This catches
    // names that the generic tree planner cannot know are backup artifacts.
    check_backup_output_aliases(&operations, &directories)?;

    // Keep this check after every source path has been staged. Per-entry checks
    // protect planned paths, while the tree fingerprints also detect additions
    // and removals that were not part of the plan.
    after_staging()?;
    let (current_image_tree, current_host_tree) = traverse_preflight_trees(
        root_etc,
        usr_etc,
        host_etc,
        "Re-traversing image and host /etc after host-priority staging",
    )?;
    anyhow::ensure!(
        etc_merge::host_priority_tree_fingerprint(current_image_tree.tree())?
            == image_tree_fingerprint,
        "Image /etc tree changed during host-priority preflight"
    );
    anyhow::ensure!(
        etc_merge::host_priority_tree_fingerprint(&current_host_tree)? == host_tree_fingerprint,
        "Host /etc tree changed during host-priority preflight"
    );

    println!(
        "  Host-priority /etc plan: {} additions, {} replacements, {} account files",
        plan.added_paths().len(),
        plan.replacements().len(),
        plan.account_paths().len()
    );
    Ok(EtcHostPriorityPreflight {
        operations,
        directories,
        labels,
        staged_etc,
        _staging: staging,
        staging_identity: (staging_metadata.dev(), staging_metadata.ino()),
    })
}

#[derive(Debug, Clone, Copy, Default)]
struct StagingSpaceEstimate {
    bytes: u64,
    inodes: u64,
    account_input_bytes: u64,
    account_outputs: u64,
}

fn estimate_staging_space(
    plan: &etc_merge::LayeredHostPriorityReconciliationPlan,
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
) -> Result<StagingSpaceEstimate> {
    let mut estimate = StagingSpaceEstimate::default();
    for replacement in plan.replacements() {
        let path = replacement.path();
        let image_source = image_layer_dir(plan.image_layer(path), root_etc, usr_etc)?;
        add_staging_source(image_source, path, false, &mut estimate)?;
        add_staging_source(host_etc, path, false, &mut estimate)?;
    }
    for path in plan.added_paths() {
        add_staging_source(host_etc, path, false, &mut estimate)?;
    }
    for path in plan.account_paths() {
        let image_source = image_layer_dir(plan.image_layer(path), root_etc, usr_etc)?;
        let image_present = add_staging_source(image_source, path, true, &mut estimate)?;
        let host_present = add_staging_source(host_etc, path, true, &mut estimate)?;
        if image_present || host_present {
            // Account output combines bounded inputs; reserve a deliberately
            // loose upper bound for serialization and newline normalization.
            estimate.account_outputs += 1;
        }
    }
    Ok(estimate)
}

fn add_staging_source(
    root: &CapStdDir,
    path: &Path,
    account: bool,
    estimate: &mut StagingSpaceEstimate,
) -> Result<bool> {
    let (parent, name) = match open_parent_nofollow(root, path) {
        Ok(parent) => parent,
        Err(error) if is_not_found(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    let Some(metadata) = parent.symlink_metadata_optional(&name)? else {
        return Ok(false);
    };
    if metadata.is_file() {
        if account {
            anyhow::ensure!(
                metadata.len() <= MAX_ACCOUNT_FILE_BYTES,
                "Account file /etc/{path:?} exceeds the {MAX_ACCOUNT_FILE_BYTES}-byte in-memory parsing limit"
            );
            estimate.account_input_bytes =
                estimate.account_input_bytes.saturating_add(metadata.len());
        }
        estimate.bytes = estimate.bytes.saturating_add(metadata.len());
        estimate.inodes = estimate.inodes.saturating_add(1);
    } else if metadata.is_symlink() {
        estimate.inodes = estimate.inodes.saturating_add(1);
    } else {
        anyhow::ensure!(
            metadata.is_dir(),
            "Unsupported /etc entry at {path:?} while estimating staging space"
        );
    }
    Ok(true)
}

fn ensure_staging_space(
    parent: &CapStdDir,
    estimate: StagingSpaceEstimate,
    available_override: Option<(u64, u64)>,
) -> Result<()> {
    let (available_bytes, available_inodes) = match available_override {
        Some(available) => available,
        None => {
            let stats = rustix::fs::fstatvfs(parent.as_fd())?;
            (
                stats.f_bavail.saturating_mul(stats.f_frsize),
                stats.f_favail,
            )
        }
    };
    // This is a conservative diagnostic, not a reservation: concurrent users
    // can consume space afterward, so writes still handle ENOSPC normally.
    let byte_headroom = (estimate.bytes / 10).max(1024 * 1024);
    let estimated_account_output = estimate
        .account_input_bytes
        .saturating_mul(2)
        .saturating_add(64 * 1024);
    let required_bytes = estimate
        .bytes
        .saturating_add(estimated_account_output)
        .saturating_add(byte_headroom);
    let inode_headroom = (estimate.inodes / 10).max(16);
    let required_inodes = estimate
        .inodes
        .saturating_add(estimate.account_outputs)
        .saturating_add(inode_headroom);
    anyhow::ensure!(
        available_bytes >= required_bytes && available_inodes >= required_inodes,
        "Insufficient space for host-priority /etc staging on the target filesystem (estimated requirement: {required_bytes} bytes and {required_inodes} inodes including safety headroom; available: {available_bytes} bytes and {available_inodes} inodes). This is an estimate, not a reservation; writes can still fail with ENOSPC"
    );
    Ok(())
}

fn read_account_files(
    root: &CapStdDir,
    expected: &std::collections::BTreeMap<PathBuf, Option<etc_merge::HostPriorityEntrySnapshot>>,
) -> Result<AccountFiles> {
    let read = |name: &str| -> Result<Option<String>> {
        let path = Path::new(name);
        let Some(metadata) = root.symlink_metadata_optional(path)? else {
            anyhow::ensure!(
                expected.get(path).is_none() || expected.get(path).is_some_and(Option::is_none),
                "/etc/{name} disappeared after host-priority traversal"
            );
            return Ok(None);
        };
        anyhow::ensure!(metadata.is_file(), "/etc/{name} is not a regular file");
        let bytes = read_regular_bytes(root, path)?;
        let fingerprint = expected
            .get(path)
            .and_then(Option::as_ref)
            .with_context(|| format!("/etc/{name} appeared after host-priority traversal"))?;
        let sha256 = hex::encode(openssl::sha::sha256(&bytes));
        anyhow::ensure!(
            fingerprint.content_sha256.as_deref() == Some(sha256.as_str()),
            "/etc/{name} data changed after host-priority traversal"
        );
        Ok(Some(
            String::from_utf8(bytes).with_context(|| format!("/etc/{name} is not UTF-8"))?,
        ))
    };
    let passwd = read("passwd")?.unwrap_or_default();
    let group = read("group")?.unwrap_or_default();
    let shadow = read("shadow")?;
    let gshadow = read("gshadow")?;
    Ok(AccountFiles {
        passwd,
        group,
        shadow,
        gshadow,
    })
}

fn read_layered_account_files(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    image: &etc_merge::LayeredHostPriorityTree,
    expected: &std::collections::BTreeMap<PathBuf, Option<etc_merge::HostPriorityEntrySnapshot>>,
) -> Result<AccountFiles> {
    let read = |name: &str| -> Result<Option<String>> {
        let path = Path::new(name);
        let Some(layer) = image.layer(path) else {
            anyhow::ensure!(
                expected.get(path).is_none() || expected.get(path).is_some_and(Option::is_none),
                "/etc/{name} disappeared after host-priority traversal"
            );
            return Ok(None);
        };
        let root = match layer {
            etc_merge::ImageEtcLayer::RootEtc => root_etc,
            etc_merge::ImageEtcLayer::UsrEtc => usr_etc,
        };
        let metadata = root
            .symlink_metadata_optional(path)?
            .with_context(|| format!("Image /etc/{name} disappeared after traversal"))?;
        anyhow::ensure!(metadata.is_file(), "/etc/{name} is not a regular file");
        let bytes = read_regular_bytes(root, path)?;
        let fingerprint = expected
            .get(path)
            .and_then(Option::as_ref)
            .with_context(|| format!("Image /etc/{name} appeared after traversal"))?;
        let sha256 = hex::encode(openssl::sha::sha256(&bytes));
        anyhow::ensure!(
            fingerprint.content_sha256.as_deref() == Some(sha256.as_str()),
            "Image /etc/{name} data changed after host-priority traversal"
        );
        Ok(Some(String::from_utf8(bytes).with_context(|| {
            format!("Image /etc/{name} is not UTF-8")
        })?))
    };
    let passwd = read("passwd")?.unwrap_or_default();
    let group = read("group")?.unwrap_or_default();
    let shadow = read("shadow")?;
    let gshadow = read("gshadow")?;
    Ok(AccountFiles {
        passwd,
        group,
        shadow,
        gshadow,
    })
}

fn traverse_preflight_trees(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    context: &'static str,
) -> Result<(
    etc_merge::LayeredHostPriorityTree,
    composefs_ctl::composefs::generic_tree::FileSystem<etc_merge::CustomMetadata>,
)> {
    etc_merge::traverse_etc_host_priority_layered(root_etc, usr_etc, host_etc).map_err(|error| {
        let unsupported_path = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<etc_merge::UnsupportedInodeType>())
            .map(|unsupported| unsupported.path.clone());
        let error = error.context(context);
        match unsupported_path {
            Some(path) => preflight_conflict_error(error, [path], "unsupported_inode_type"),
            None => error,
        }
    })
}

fn effective_nsswitch_altfiles(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    image: &etc_merge::LayeredHostPriorityTree,
    host_tree: &composefs_ctl::composefs::generic_tree::FileSystem<etc_merge::CustomMetadata>,
) -> Result<(bool, bool)> {
    let path = Path::new("nsswitch.conf");
    if etc_merge::host_priority_entry_snapshot(host_tree, path).is_none()
        && image.layer(path).is_none()
    {
        return Ok((false, false));
    }
    let config = read_nsswitch_config(
        root_etc,
        usr_etc,
        host_etc,
        image,
        host_tree,
        "effective /etc/nsswitch.conf",
    )
    .map_err(|error| {
        let parse_failure = error
            .chain()
            .any(|cause| cause.downcast_ref::<NsswitchParseFailure>().is_some());
        if parse_failure {
            preflight_conflict_error(error, [path.to_path_buf()], "nsswitch_parse_error")
        } else {
            error
        }
    })?;
    parse_nsswitch_altfiles(&config).map_err(|source| {
        let source = anyhow::Error::new(NsswitchParseFailure { source });
        preflight_conflict_error(source, [path.to_path_buf()], "nsswitch_parse_error")
    })
}

fn read_nsswitch_config(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    image: &etc_merge::LayeredHostPriorityTree,
    host_tree: &composefs_ctl::composefs::generic_tree::FileSystem<etc_merge::CustomMetadata>,
    description: &str,
) -> Result<String> {
    const MAX_SYMLINKS: usize = 40;

    enum PendingComponent {
        Path(OsString),
        FinishSymlink(PathBuf),
    }

    let mut pending =
        std::collections::VecDeque::from([PendingComponent::Path(OsString::from("nsswitch.conf"))]);
    let mut resolved = Vec::<OsString>::new();
    let mut active_symlinks = BTreeSet::new();
    let mut symlink_count = 0usize;

    while let Some(next) = pending.pop_front() {
        let component = match next {
            PendingComponent::Path(component) => component,
            PendingComponent::FinishSymlink(path) => {
                active_symlinks.remove(&path);
                continue;
            }
        };
        if component == OsStr::new(".") {
            continue;
        }
        if component == OsStr::new("..") {
            anyhow::ensure!(
                resolved.pop().is_some(),
                "{description} symlink escapes the selected /etc capability"
            );
            continue;
        }
        anyhow::ensure!(
            !component.is_empty() && !component.as_bytes().contains(&b'/'),
            "{description} has an invalid path component"
        );
        resolved.push(component);
        let path = resolved.iter().collect::<PathBuf>();

        // Resolve every component against the immutable traversal snapshots,
        // preferring the host tree exactly as reconciliation does. In
        // particular, never let open_parent_nofollow implicitly follow a
        // symlink in an ancestor directory.
        let (source, expected, parent, name, metadata) = select_nsswitch_entry(
            root_etc,
            usr_etc,
            host_etc,
            image,
            host_tree,
            &path,
            description,
        )?;
        if metadata.is_symlink() {
            symlink_count += 1;
            anyhow::ensure!(
                symlink_count <= MAX_SYMLINKS,
                "{description} has an excessively deep symlink chain"
            );
            anyhow::ensure!(
                active_symlinks.insert(path.clone()),
                "{description} contains a symlink cycle at /etc/{path:?}"
            );
            let target =
                OsString::from_vec(rustix::fs::readlinkat(&parent, &name, vec![])?.into_bytes());
            anyhow::ensure!(
                expected.symlink_target.as_ref() == Some(&target),
                "Symlink /etc/{path:?} changed after traversal"
            );
            let (base, target_components) =
                normalize_nsswitch_symlink_target(&target, &resolved, description)?;
            resolved = base;
            pending.push_front(PendingComponent::FinishSymlink(path));
            for part in target_components.into_iter().rev() {
                pending.push_front(PendingComponent::Path(part));
            }
            continue;
        }

        let is_final = !pending
            .iter()
            .any(|component| matches!(component, PendingComponent::Path(_)));
        if is_final {
            anyhow::ensure!(metadata.is_file(), "{description} is not a regular file");
            anyhow::ensure!(
                expected.symlink_target.is_none(),
                "Entry /etc/{path:?} changed type after traversal"
            );
            let expected_digest = expected
                .content_sha256
                .as_deref()
                .context("Final nsswitch.conf target has no content fingerprint")?;
            let bytes = read_regular_bytes(&source, &path)?;
            let digest = hex::encode(openssl::sha::sha256(&bytes));
            anyhow::ensure!(
                expected_digest == digest,
                "{description} target /etc/{path:?} changed after traversal"
            );
            return String::from_utf8(bytes)
                .map_err(|source| {
                    anyhow::Error::new(NsswitchParseFailure {
                        source: source.into(),
                    })
                })
                .with_context(|| format!("{description} is not UTF-8"));
        }

        anyhow::ensure!(
            metadata.is_dir(),
            "{description} has a non-directory parent at /etc/{path:?}"
        );
        anyhow::ensure!(
            expected.content_sha256.is_none() && expected.symlink_target.is_none(),
            "Entry /etc/{path:?} changed type after traversal"
        );
    }

    anyhow::bail!("{description} symlink target does not resolve to a regular file")
}

/// Normalize target components without touching the filesystem. Absolute links
/// are accepted only within `/etc`; relative links start in the containing dir.
fn normalize_nsswitch_symlink_target(
    target: &OsStr,
    resolved: &[OsString],
    description: &str,
) -> Result<(Vec<OsString>, Vec<OsString>)> {
    let target_bytes = target.as_bytes();
    anyhow::ensure!(
        !target_bytes.is_empty(),
        "{description} has an empty symlink target"
    );

    let absolute = target_bytes.first() == Some(&b'/');
    let target_bytes = if absolute {
        target_bytes
            .strip_prefix(b"/etc/")
            .with_context(|| format!("{description} has an unsupported absolute symlink target"))?
    } else {
        target_bytes
    };
    anyhow::ensure!(
        !target_bytes.is_empty(),
        "{description} has an empty or invalid symlink target"
    );

    let mut components = Vec::new();
    for part in target_bytes.split(|byte| *byte == b'/') {
        anyhow::ensure!(
            !part.is_empty(),
            "{description} has an invalid empty symlink path component"
        );
        components.push(OsString::from_vec(part.to_vec()));
    }

    let mut base = resolved.to_vec();
    if absolute {
        base.clear();
    } else {
        // A relative symlink is interpreted from its containing directory.
        base.pop();
    }
    Ok((base, components))
}

/// Select and inspect one path component using the immutable traversal
/// snapshots. Host entries win at each hop, just as they do during planning.
fn select_nsswitch_entry(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    image: &etc_merge::LayeredHostPriorityTree,
    host_tree: &composefs_ctl::composefs::generic_tree::FileSystem<etc_merge::CustomMetadata>,
    path: &Path,
    description: &str,
) -> Result<(
    CapStdDir,
    etc_merge::HostPriorityEntrySnapshot,
    CapStdDir,
    OsString,
    cap_std_ext::cap_std::fs::Metadata,
)> {
    let host_expected = etc_merge::host_priority_entry_snapshot(host_tree, path);
    let (source, expected) = if let Some(expected) = host_expected {
        (host_etc, expected)
    } else if let Some(layer) = image.layer(path) {
        let expected = etc_merge::host_priority_entry_snapshot(image.tree(), path)
            .with_context(|| format!("Image /etc/{path:?} disappeared after traversal"))?;
        (image_layer_dir(Some(layer), root_etc, usr_etc)?, expected)
    } else {
        anyhow::bail!("{description} symlink target /etc/{path:?} is dangling");
    };
    let (parent, name) = open_parent_nofollow(source, path)
        .with_context(|| format!("Opening selected /etc/{path:?} without following parents"))?;
    let metadata = parent
        .symlink_metadata_optional(&name)?
        .with_context(|| format!("Selected /etc/{path:?} disappeared after traversal"))?;
    Ok((source.try_clone()?, expected, parent, name, metadata))
}

fn parse_nsswitch_altfiles(config: &str) -> Result<(bool, bool)> {
    let mut passwd = None;
    let mut group = None;
    for (index, raw) in config.lines().enumerate() {
        let line = raw.split_once('#').map_or(raw, |(before, _)| before).trim();
        if line.is_empty() {
            continue;
        }
        let Some((database, sources)) = line.split_once(':') else {
            let first = line.split_ascii_whitespace().next().unwrap_or_default();
            if matches!(first, "passwd" | "group") {
                anyhow::bail!("Malformed nsswitch.conf database line {}", index + 1);
            }
            continue;
        };
        let database = database.trim();
        let relevant = match database {
            "passwd" => Some(&mut passwd),
            "group" => Some(&mut group),
            _ => {
                let first = database.split_ascii_whitespace().next().unwrap_or_default();
                anyhow::ensure!(
                    !matches!(first, "passwd" | "group"),
                    "Malformed nsswitch.conf database line {}",
                    index + 1
                );
                continue;
            }
        };
        anyhow::ensure!(
            !sources.contains(':'),
            "Malformed nsswitch.conf database line {}",
            index + 1
        );
        let uses_altfiles = parse_nsswitch_sources(sources)
            .with_context(|| format!("Malformed nsswitch.conf database line {}", index + 1))?;
        let slot = relevant.expect("relevant NSS database");
        anyhow::ensure!(
            slot.replace(uses_altfiles).is_none(),
            "Duplicate nsswitch.conf database line {}",
            index + 1
        );
    }
    Ok((passwd.unwrap_or(false), group.unwrap_or(false)))
}

fn parse_nsswitch_sources(sources: &str) -> Result<bool> {
    let mut source_count = 0usize;
    let mut uses_altfiles = false;
    let mut token = String::new();
    let mut in_action = false;
    let mut action = String::new();

    let finish_source = |token: &mut String, source_count: &mut usize, uses_altfiles: &mut bool| {
        if !token.is_empty() {
            *source_count += 1;
            *uses_altfiles |= token == "altfiles";
            token.clear();
        }
    };

    for character in sources.chars() {
        if in_action {
            match character {
                '[' => anyhow::bail!("nested NSS action clause"),
                ']' => {
                    validate_nss_action(&action)?;
                    in_action = false;
                }
                value if value.is_whitespace() => action.push(' '),
                value => action.push(value),
            }
            continue;
        }
        match character {
            '[' => {
                finish_source(&mut token, &mut source_count, &mut uses_altfiles);
                in_action = true;
                action.clear();
            }
            ']' | ':' => anyhow::bail!("unexpected delimiter in NSS source list"),
            value if value.is_whitespace() => {
                finish_source(&mut token, &mut source_count, &mut uses_altfiles)
            }
            value => token.push(value),
        }
    }
    anyhow::ensure!(!in_action, "unterminated NSS action clause");
    finish_source(&mut token, &mut source_count, &mut uses_altfiles);
    anyhow::ensure!(source_count > 0, "empty NSS source list");
    Ok(uses_altfiles)
}

fn validate_nss_action(action: &str) -> Result<()> {
    let directives = action.split_ascii_whitespace().collect::<Vec<_>>();
    anyhow::ensure!(!directives.is_empty(), "empty NSS action clause");
    for directive in directives {
        let Some((status, action)) = directive.split_once('=') else {
            anyhow::bail!("malformed NSS action directive");
        };
        let status = status.strip_prefix('!').unwrap_or(status);
        anyhow::ensure!(
            ["SUCCESS", "NOTFOUND", "UNAVAIL", "TRYAGAIN"]
                .iter()
                .any(|valid| status.eq_ignore_ascii_case(valid)),
            "unknown NSS action status"
        );
        anyhow::ensure!(
            ["return", "continue", "merge"]
                .iter()
                .any(|valid| action.eq_ignore_ascii_case(valid)),
            "unknown NSS action"
        );
    }
    Ok(())
}

fn read_optional_nofollow_utf8(
    root: &CapStdDir,
    path: &Path,
    description: &str,
    account_path: &'static str,
) -> Result<Option<String>> {
    if !path_exists_nofollow(root, path)? {
        return Ok(None);
    }
    let (parent, name) = open_parent_nofollow(root, path)?;
    let fd = openat(
        parent.as_filelike_view::<std::fs::File>().as_fd(),
        &name,
        OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY,
        Mode::empty(),
    )?;
    let mut file = std::fs::File::from(fd);
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "{description} is not a regular file"
    );
    let metadata = file.metadata()?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_ACCOUNT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    let after_read = file.metadata()?;
    anyhow::ensure!(
        metadata.dev() == after_read.dev()
            && metadata.ino() == after_read.ino()
            && metadata.len() == after_read.len()
            && metadata.mtime() == after_read.mtime()
            && metadata.mtime_nsec() == after_read.mtime_nsec(),
        "{description} changed while being read"
    );
    let current_path_metadata = parent.symlink_metadata_optional(&name)?;
    anyhow::ensure!(
        current_path_metadata
            .as_ref()
            .is_some_and(|current| current.is_file()
                && current.dev() == metadata.dev()
                && current.ino() == metadata.ino()),
        "{description} changed while being read"
    );
    if metadata.len() > MAX_ACCOUNT_FILE_BYTES || bytes.len() as u64 > MAX_ACCOUNT_FILE_BYTES {
        return Err(AltfilesAccountDataFailure {
            account_path,
            reason: "exceeds the in-memory parsing limit",
        }
        .into());
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        AltfilesAccountDataFailure {
            account_path,
            reason: "is not UTF-8",
        }
        .into()
    })
}

fn image_layer_dir<'a>(
    layer: Option<etc_merge::ImageEtcLayer>,
    root_etc: &'a CapStdDir,
    usr_etc: &'a CapStdDir,
) -> Result<&'a CapStdDir> {
    match layer.unwrap_or(etc_merge::ImageEtcLayer::RootEtc) {
        etc_merge::ImageEtcLayer::RootEtc => Ok(root_etc),
        etc_merge::ImageEtcLayer::UsrEtc => Ok(usr_etc),
    }
}

fn snapshot_optional_host_priority_entry(
    root: &CapStdDir,
    path: &Path,
    stage: &CapStdDir,
    next_id: &mut usize,
    expected: Option<&etc_merge::HostPriorityEntrySnapshot>,
) -> Result<Option<HostPriorityEntry>> {
    if expected.is_none() {
        anyhow::ensure!(
            !path_exists_nofollow(root, path)?,
            "Entry /etc/{path:?} appeared after host-priority traversal"
        );
        return Ok(None);
    }
    Ok(Some(snapshot_host_priority_entry(
        root,
        path,
        stage,
        next_id,
        expected.expect("checked above"),
    )?))
}

fn snapshot_host_priority_entry(
    root: &CapStdDir,
    path: &Path,
    stage: &CapStdDir,
    next_id: &mut usize,
    expected: &etc_merge::HostPriorityEntrySnapshot,
) -> Result<HostPriorityEntry> {
    let (parent, name) = open_parent_nofollow(root, path)?;
    let initial_metadata = parent.symlink_metadata(&name)?;
    let (mode, uid, gid, dev, ino, kind, xattrs) = if initial_metadata.is_dir() {
        let fd = openat(
            parent.as_filelike_view::<std::fs::File>().as_fd(),
            &name,
            OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        let file = std::fs::File::from(fd);
        let metadata = file.metadata()?;
        let xattrs = read_fd_xattrs(&file)?;
        anyhow::ensure!(
            file.metadata()?.mode() == metadata.mode() && read_fd_xattrs(&file)? == xattrs,
            "Directory /etc/{path:?} metadata or xattrs changed while staging"
        );
        (
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.dev(),
            metadata.ino(),
            HostPriorityEntryKind::Directory,
            xattrs,
        )
    } else if initial_metadata.is_file() {
        let fd = openat(
            parent.as_filelike_view::<std::fs::File>().as_fd(),
            &name,
            OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY,
            Mode::empty(),
        )?;
        let mut file = std::fs::File::from(fd);
        let metadata = file.metadata()?;
        let xattrs = read_fd_xattrs(&file)?;
        if is_account_path(path) {
            anyhow::ensure!(
                metadata.len() <= MAX_ACCOUNT_FILE_BYTES,
                "Account file /etc/{path:?} exceeds the {MAX_ACCOUNT_FILE_BYTES}-byte in-memory parsing limit"
            );
        }
        let staged_path = PathBuf::from(format!("data-{next_id}"));
        *next_id += 1;
        let mut staged = create_staged_regular(stage, &staged_path)?;
        let sha256 = if is_account_path(path) {
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(MAX_ACCOUNT_FILE_BYTES + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(
                bytes.len() as u64 <= MAX_ACCOUNT_FILE_BYTES,
                "Account file /etc/{path:?} exceeds the {MAX_ACCOUNT_FILE_BYTES}-byte in-memory parsing limit"
            );
            let digest = hex::encode(openssl::sha::sha256(&bytes));
            staged.write_all(&bytes)?;
            digest
        } else {
            copy_and_hash(&mut file, &mut staged)?
        };
        staged.flush()?;
        let after_read = file.metadata()?;
        anyhow::ensure!(
            metadata.mode() == after_read.mode()
                && metadata.uid() == after_read.uid()
                && metadata.gid() == after_read.gid()
                && metadata.len() == after_read.len()
                && metadata.mtime() == after_read.mtime()
                && metadata.mtime_nsec() == after_read.mtime_nsec()
                && read_fd_xattrs(&file)? == xattrs,
            "Entry /etc/{path:?} metadata or xattrs changed while staging"
        );
        let current_metadata = parent.symlink_metadata(&name)?;
        anyhow::ensure!(
            same_inode(
                metadata.dev(),
                metadata.ino(),
                current_metadata.dev(),
                current_metadata.ino(),
            ),
            "Entry /etc/{path:?} changed while staging"
        );
        (
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.dev(),
            metadata.ino(),
            HostPriorityEntryKind::Regular {
                staged_path,
                sha256,
            },
            xattrs,
        )
    } else if initial_metadata.is_symlink() {
        let target =
            OsString::from_vec(rustix::fs::readlinkat(&parent, &name, vec![])?.into_bytes());
        let xattrs = read_nofollow_xattrs(&parent, &name)?;
        let metadata = parent.symlink_metadata(&name)?;
        anyhow::ensure!(
            same_inode(
                initial_metadata.dev(),
                initial_metadata.ino(),
                metadata.dev(),
                metadata.ino(),
            ),
            "Symlink /etc/{path:?} changed while staging"
        );
        let sha256 = hex::encode(openssl::sha::sha256(target.as_os_str().as_encoded_bytes()));
        (
            metadata.mode(),
            metadata.uid(),
            metadata.gid(),
            metadata.dev(),
            metadata.ino(),
            HostPriorityEntryKind::Symlink { target, sha256 },
            xattrs,
        )
    } else {
        anyhow::bail!("Unsupported /etc entry at {path:?}")
    };
    let final_metadata = parent.symlink_metadata(&name)?;
    anyhow::ensure!(
        same_inode(dev, ino, final_metadata.dev(), final_metadata.ino()),
        "Entry /etc/{path:?} changed while staging"
    );
    anyhow::ensure!(
        mode == expected.mode
            && uid == expected.uid
            && gid == expected.gid
            && xattrs == expected.xattrs,
        "Metadata or xattrs for /etc/{path:?} changed after host-priority traversal"
    );
    match &kind {
        HostPriorityEntryKind::Directory => anyhow::ensure!(
            expected.content_sha256.is_none()
                && expected.verity.is_none()
                && expected.symlink_target.is_none(),
            "Entry type for /etc/{path:?} changed after host-priority traversal"
        ),
        HostPriorityEntryKind::Regular { sha256, .. } => anyhow::ensure!(
            expected.content_sha256.as_deref() == Some(sha256.as_str())
                && expected.symlink_target.is_none(),
            "Data for /etc/{path:?} changed after host-priority traversal"
        ),
        HostPriorityEntryKind::Symlink { target, .. } => anyhow::ensure!(
            expected.content_sha256.is_none()
                && expected.verity.is_none()
                && expected.symlink_target.as_ref() == Some(target),
            "Symlink /etc/{path:?} changed after host-priority traversal"
        ),
    }
    Ok(HostPriorityEntry {
        path: path.to_path_buf(),
        kind,
        mode,
        uid,
        gid,
        xattrs,
    })
}

fn same_inode(left_dev: u64, left_ino: u64, right_dev: u64, right_ino: u64) -> bool {
    left_dev == right_dev && left_ino == right_ino
}

fn read_fd_xattrs(fd: impl AsFd) -> Result<std::collections::BTreeMap<OsString, Vec<u8>>> {
    let fd = fd.as_fd();
    read_fd_xattrs_with(
        |buffer| rustix::fs::flistxattr(fd, buffer),
        |name, buffer| rustix::fs::fgetxattr(fd, name, buffer),
    )
}

fn read_fd_xattrs_with(
    mut list: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    mut get: impl FnMut(&OsStr, &mut [u8]) -> rustix::io::Result<usize>,
) -> Result<std::collections::BTreeMap<OsString, Vec<u8>>> {
    for _ in 0..XATTR_MAX_COLLECTION_ATTEMPTS {
        let names = match read_xattr_name_list(&mut list) {
            Ok(names) => names,
            Err(error) if is_xattr_missing(&error) => continue,
            Err(error) => return Err(xattr_collection_error(error)),
        };
        let mut result = std::collections::BTreeMap::new();
        let mut retry_collection = false;
        for name in names
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
        {
            let name = OsStr::from_bytes(name);
            match read_xattr_buffer(|buffer| get(name, buffer), "Xattr value") {
                Ok(value) => {
                    result.insert(name.to_os_string(), value);
                }
                Err(error) if is_xattr_missing(&error) => {
                    retry_collection = true;
                    break;
                }
                Err(error) => return Err(xattr_collection_error(error)),
            }
        }
        if !retry_collection {
            return Ok(result);
        }
    }
    anyhow::bail!("Xattrs changed repeatedly during collection")
}

fn read_xattr_name_list(
    list: &mut impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
) -> Result<Vec<u8>> {
    read_xattr_buffer(list, "Xattr name list")
}

fn read_xattr_buffer(
    mut read: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    description: &str,
) -> Result<Vec<u8>> {
    anyhow::ensure!(
        XATTR_INITIAL_BUFFER_SIZE <= XATTR_MAX_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    let mut buffer = vec![0; XATTR_INITIAL_BUFFER_SIZE];
    let mut retries = 0;
    loop {
        match read(&mut buffer) {
            Ok(size) => {
                anyhow::ensure!(size <= buffer.len(), "{description} changed during read");
                buffer.truncate(size);
                return Ok(buffer);
            }
            Err(rustix::io::Errno::RANGE) => {
                retries += 1;
                anyhow::ensure!(
                    retries <= XATTR_MAX_READ_RETRIES,
                    "{description} changed repeatedly"
                );
                let mut empty = [];
                let queried_size = match read(&mut empty) {
                    Ok(size) => size,
                    Err(rustix::io::Errno::RANGE) => buffer.len(),
                    Err(error) => return Err(error.into()),
                };
                let next_size = next_xattr_buffer_size(buffer.len(), queried_size, description)?;
                buffer.resize(next_size, 0);
            }
            Err(error) => return Err(error.into()),
        }
    }
}

fn next_xattr_buffer_size(
    current_size: usize,
    queried_size: usize,
    description: &str,
) -> Result<usize> {
    anyhow::ensure!(
        queried_size <= XATTR_MAX_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    let geometric_size = current_size
        .checked_mul(2)
        .with_context(|| format!("{description} buffer size overflow"))?;
    let next_size = queried_size.max(geometric_size);
    anyhow::ensure!(
        next_size <= XATTR_MAX_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    anyhow::ensure!(next_size > current_size, "{description} is too large");
    Ok(next_size)
}

fn is_xattr_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NODATA)
}

fn xattr_collection_error(error: anyhow::Error) -> anyhow::Error {
    if error.chain().any(|cause| {
        cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::OPNOTSUPP)
    }) {
        error.context(
            "Filesystem does not support xattrs; xattrs are required for /etc reconciliation",
        )
    } else {
        error
    }
}

fn check_host_priority_backup_collision(
    root_etc: &CapStdDir,
    usr_etc: &CapStdDir,
    host_etc: &CapStdDir,
    expected: &HostPriorityEntry,
    staged: &CapStdDir,
    names: &mut BTreeSet<PathBuf>,
) -> Result<bool> {
    let path = &expected.path;
    if !names.insert(path.to_path_buf()) {
        return Err(preflight_conflict_error(
            anyhow::anyhow!("Multiple displaced /etc entries map to backup path {path:?}"),
            [path.to_path_buf()],
            "backup_collision",
        ));
    }
    let mut existed = false;
    for (origin, tree) in [
        (BackupSidecarOrigin::RootImage, root_etc),
        (BackupSidecarOrigin::UsrImage, usr_etc),
        (BackupSidecarOrigin::Host, host_etc),
    ] {
        if path_exists_nofollow(tree, path)? {
            existed = true;
            if !optional_entry_matches(tree, expected, staged)? {
                return Err(preflight_conflict_error(
                    BackupSidecarCollision {
                        sidecar: path.to_path_buf(),
                        origin,
                    }
                    .into(),
                    [path.to_path_buf()],
                    "backup_collision",
                ));
            }
        }
    }
    Ok(existed)
}

fn check_backup_output_aliases(
    operations: &[HostPriorityOperation],
    directories: &[HostPriorityEntry],
) -> Result<()> {
    let output_paths = operations
        .iter()
        .map(|operation| operation.output.path.clone())
        .chain(directories.iter().map(|entry| entry.path.clone()))
        .collect::<BTreeSet<_>>();
    for operation in operations {
        if let Some(backup) = &operation.backup
            && output_paths.contains(&backup.path)
        {
            return Err(preflight_conflict_error(
                anyhow::anyhow!(
                    "Backup path {:?} collides with a planned /etc output",
                    backup.path
                ),
                [backup.path.clone()],
                "backup_collision",
            ));
        }
    }
    Ok(())
}

fn stage_account_output(
    path: &Path,
    bytes: &[u8],
    metadata_source: &HostPriorityEntry,
    stage: &CapStdDir,
    next_id: &mut usize,
) -> Result<HostPriorityEntry> {
    let staged_path = PathBuf::from(format!("data-{}", *next_id));
    *next_id += 1;
    let mut staged = create_staged_regular(stage, &staged_path)?;
    std::io::Write::write_all(&mut staged, bytes)?;
    std::io::Write::flush(&mut staged)?;
    Ok(HostPriorityEntry {
        path: path.to_path_buf(),
        kind: HostPriorityEntryKind::Regular {
            staged_path,
            sha256: hex::encode(openssl::sha::sha256(bytes)),
        },
        mode: metadata_source.mode,
        uid: metadata_source.uid,
        gid: metadata_source.gid,
        xattrs: metadata_source.xattrs.clone(),
    })
}

fn make_host_priority_backup(original: &HostPriorityEntry) -> Result<HostPriorityEntry> {
    let sha256 = entry_sha256(original)?;
    let mut filename = original
        .path
        .file_name()
        .context("Displaced /etc path has no filename")?
        .to_os_string();
    filename.push(format!(".bootc_{sha256}"));
    let path = original
        .path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(""))
        .join(filename);
    // Regular-file sidecars retain only owner read/write permission bits
    // (0o600); group/world permissions and setuid, setgid, and sticky bits are
    // stripped. Regular-file digests cover content; symlink digests cover the
    // raw link target.
    let mode = match &original.kind {
        HostPriorityEntryKind::Regular { .. } => {
            (original.mode & !0o7777) | (original.mode & 0o600)
        }
        _ => original.mode,
    };
    Ok(HostPriorityEntry {
        path,
        kind: match &original.kind {
            HostPriorityEntryKind::Directory => {
                anyhow::bail!("Cannot back up a directory at {:?}", original.path)
            }
            HostPriorityEntryKind::Regular { staged_path, .. } => HostPriorityEntryKind::Regular {
                staged_path: staged_path.clone(),
                sha256,
            },
            HostPriorityEntryKind::Symlink { target, .. } => HostPriorityEntryKind::Symlink {
                target: target.clone(),
                sha256,
            },
        },
        mode,
        uid: original.uid,
        gid: original.gid,
        xattrs: original.xattrs.clone(),
    })
}

fn entry_sha256(entry: &HostPriorityEntry) -> Result<String> {
    match &entry.kind {
        HostPriorityEntryKind::Regular { sha256, .. }
        | HostPriorityEntryKind::Symlink { sha256, .. } => Ok(sha256.clone()),
        HostPriorityEntryKind::Directory => anyhow::bail!("Directory has no content digest"),
    }
}

fn read_regular_bytes(root: &CapStdDir, path: &Path) -> Result<Vec<u8>> {
    let (parent, name) = open_parent_nofollow(root, path)?;
    let fd = openat(
        parent.as_filelike_view::<std::fs::File>().as_fd(),
        name,
        OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::RDONLY,
        Mode::empty(),
    )?;
    let file = std::fs::File::from(fd);
    let metadata = file.metadata()?;
    anyhow::ensure!(metadata.is_file(), "Expected a regular file at {path:?}");
    anyhow::ensure!(
        metadata.len() <= MAX_ACCOUNT_FILE_BYTES,
        "Account file /etc/{path:?} exceeds the {MAX_ACCOUNT_FILE_BYTES}-byte in-memory parsing limit"
    );
    let mut bytes = Vec::new();
    file.take(MAX_ACCOUNT_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(
        bytes.len() as u64 <= MAX_ACCOUNT_FILE_BYTES,
        "Account file /etc/{path:?} exceeds the {MAX_ACCOUNT_FILE_BYTES}-byte in-memory parsing limit"
    );
    Ok(bytes)
}

fn open_parent_nofollow(root: &CapStdDir, path: &Path) -> Result<(CapStdDir, OsString)> {
    let name = path
        .file_name()
        .context("Reconciliation path has no final component")?
        .to_os_string();
    let mut parent = root.try_clone()?;
    if let Some(parent_path) = path.parent() {
        for component in parent_path.components() {
            let std::path::Component::Normal(component) = component else {
                anyhow::bail!("Non-canonical reconciliation path {path:?}");
            };
            parent = open_child_dir_nofollow(&parent, component)
                .with_context(|| format!("Opening /etc parent in {path:?}"))?;
        }
    }
    Ok((parent, name))
}

fn path_exists_nofollow(root: &CapStdDir, path: &Path) -> Result<bool> {
    let (parent, name) = match open_parent_nofollow(root, path) {
        Ok(parent) => parent,
        Err(error) if is_not_found(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(parent.symlink_metadata_optional(name)?.is_some())
}

/// Treat an inaccessible generated path as a conflict when an ancestor cannot
/// be traversed without following a symlink or through a non-directory. Other
/// errors remain errors during preflight, and are not exposed in audit output.
fn generated_path_conflict(root: &CapStdDir, path: &Path) -> Result<bool> {
    match path_exists_nofollow(root, path) {
        Ok(exists) => Ok(exists),
        Err(error) if is_inaccessible_ancestor(&error) => Ok(true),
        Err(error) => Err(error),
    }
}

fn is_inaccessible_ancestor(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            io.kind() == std::io::ErrorKind::NotADirectory || io.raw_os_error() == Some(libc::ELOOP)
        }) || cause
            .downcast_ref::<rustix::io::Errno>()
            .is_some_and(|errno| {
                *errno == rustix::io::Errno::LOOP || *errno == rustix::io::Errno::NOTDIR
            })
    })
}

fn read_nofollow_xattrs(
    parent: &CapStdDir,
    name: &OsStr,
) -> Result<std::collections::BTreeMap<OsString, Vec<u8>>> {
    let path = proc_fd_path(parent, name);
    read_fd_xattrs_with(
        |buffer| llistxattr(&path, buffer),
        |attr_name, buffer| lgetxattr(&path, attr_name, buffer),
    )
}

fn create_staged_regular(stage: &CapStdDir, path: &Path) -> Result<std::fs::File> {
    let fd = openat(
        stage.as_fd(),
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::from_raw_mode(0o600),
    )?;
    Ok(std::fs::File::from(fd))
}

fn copy_and_hash(reader: &mut impl Read, writer: &mut impl Write) -> Result<String> {
    let mut hasher = openssl::sha::Sha256::new();
    let mut buffer = [0; STAGING_IO_BUFFER_SIZE];
    loop {
        let size = reader.read(&mut buffer)?;
        if size == 0 {
            break;
        }
        hasher.update(&buffer[..size]);
        writer.write_all(&buffer[..size])?;
    }
    Ok(hex::encode(hasher.finish()))
}

fn fsync_directory(directory: &CapStdDir) -> Result<()> {
    // Sync the containing directory after namespace changes. This does not
    // make the multi-path transaction crash-atomic; regular file data and
    // metadata are synced separately, while symlink metadata has no fd to sync.
    // Capability directory handles may be O_PATH handles, which are not
    // accepted by fsync(2), so reopen the same directory as a readable fd.
    let fd = openat(
        directory.as_fd(),
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    fsync(fd)?;
    Ok(())
}

fn proc_fd_path(parent: &CapStdDir, name: &OsStr) -> PathBuf {
    Path::new(&format!(
        "/proc/self/fd/{}",
        parent
            .as_filelike_view::<std::fs::File>()
            .as_fd()
            .as_raw_fd()
    ))
    .join(name)
}

fn entry_payload_eq(
    left: &HostPriorityEntry,
    right: &HostPriorityEntry,
    staged: &CapStdDir,
) -> Result<bool> {
    Ok(match (&left.kind, &right.kind) {
        (
            HostPriorityEntryKind::Regular { staged_path: a, .. },
            HostPriorityEntryKind::Regular { staged_path: b, .. },
        ) => {
            let mut left = staged.open(a)?;
            let mut right = staged.open(b)?;
            readers_equal(&mut left, &mut right)?
        }
        (
            HostPriorityEntryKind::Symlink { target: a, .. },
            HostPriorityEntryKind::Symlink { target: b, .. },
        ) => a == b,
        (HostPriorityEntryKind::Directory, HostPriorityEntryKind::Directory) => true,
        _ => false,
    })
}

fn readers_equal(left: &mut impl Read, right: &mut impl Read) -> Result<bool> {
    fn fill(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
        let mut filled = 0;
        while filled < buffer.len() {
            let size = reader.read(&mut buffer[filled..])?;
            if size == 0 {
                break;
            }
            filled += size;
        }
        Ok(filled)
    }

    let mut left_buffer = [0; STAGING_IO_BUFFER_SIZE];
    let mut right_buffer = [0; STAGING_IO_BUFFER_SIZE];
    loop {
        let left_size = fill(left, &mut left_buffer)?;
        let right_size = fill(right, &mut right_buffer)?;
        if left_size != right_size || left_buffer[..left_size] != right_buffer[..right_size] {
            return Ok(false);
        }
        if left_size == 0 {
            return Ok(true);
        }
    }
}

fn entry_metadata_eq_all(left: &HostPriorityEntry, right: &HostPriorityEntry) -> bool {
    left.mode == right.mode
        && left.uid == right.uid
        && left.gid == right.gid
        && left.xattrs == right.xattrs
}

/// Apply a staged host-priority reconciliation. Each leaf is published by
/// same-directory rename; if any write, metadata operation, or SELinux label
/// fails, only paths changed by this reconciliation are rolled back.
pub(crate) fn merge_etc_host_priority(
    preflight: &EtcHostPriorityPreflight,
    deployment: &CapStdDir,
    deploy_etc: &CapStdDir,
    selinux_enabled: bool,
) -> Result<()> {
    let mut label_ops = LsmHostPriorityLabelOps::new(deployment);
    merge_etc_host_priority_with_label_ops(preflight, deploy_etc, selinux_enabled, &mut label_ops)
}

/// Label operations are isolated from transaction orchestration so tests can
/// exercise the exact production decision and rollback paths without relying
/// on the host's SELinux policy or labels.
trait HostPriorityLabelOps {
    fn prepare(&mut self) -> Result<()>;
    fn require_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Vec<u8>>;
    fn relabel(&mut self, root: &CapStdDir, path: &Path) -> Result<()>;
    fn read_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Option<Vec<u8>>>;
    fn restore_label(&mut self, root: &CapStdDir, path: &Path, label: Option<&[u8]>) -> Result<()>;
}

/// The policy is loaded lazily at the same point the apply transaction has
/// published outputs and preserved labels, matching production's prior timing.
struct LsmHostPriorityLabelOps<'a> {
    deployment: &'a CapStdDir,
    policy: Option<ostree_ext::ostree::SePolicy>,
}

impl<'a> LsmHostPriorityLabelOps<'a> {
    fn new(deployment: &'a CapStdDir) -> Self {
        Self {
            deployment,
            policy: None,
        }
    }

    fn policy(&mut self) -> Result<&ostree_ext::ostree::SePolicy> {
        if self.policy.is_none() {
            self.policy = Some(
                crate::lsm::new_sepolicy_at(self.deployment)?.ok_or_else(|| {
                    anyhow::anyhow!(
                        "SELinux is enabled, but the new deployment has no SELinux policy"
                    )
                })?,
            );
        }
        Ok(self.policy.as_ref().expect("policy initialized"))
    }
}

impl HostPriorityLabelOps for LsmHostPriorityLabelOps<'_> {
    fn prepare(&mut self) -> Result<()> {
        self.policy().map(|_| ())
    }

    fn require_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Vec<u8>> {
        let relpath = camino::Utf8Path::from_path(path)
            .ok_or_else(|| anyhow::anyhow!("Non-UTF-8 planned /etc path: {path:?}"))?;
        let (parent, name) = open_parent_nofollow(root, path)?;
        let metadata = parent
            .symlink_metadata(&name)
            .with_context(|| format!("Reading reconciled /etc path {path:?}"))?;
        let policy_path = camino::Utf8Path::new("/etc").join(relpath);
        Ok(
            crate::lsm::require_label(self.policy()?, &policy_path, metadata.mode())?
                .as_bytes()
                .to_vec(),
        )
    }

    fn relabel(&mut self, root: &CapStdDir, path: &Path) -> Result<()> {
        let relpath = camino::Utf8Path::from_path(path)
            .ok_or_else(|| anyhow::anyhow!("Non-UTF-8 planned /etc path: {path:?}"))?;
        let (parent, name) = open_parent_nofollow(root, path)?;
        let metadata = parent
            .symlink_metadata(&name)
            .with_context(|| format!("Reading reconciled /etc path {path:?}"))?;
        let policy_path = camino::Utf8Path::new("/etc").join(relpath);
        let label = crate::lsm::require_label(self.policy()?, &policy_path, metadata.mode())?;
        // SELinux labeling has no fd-based operation for symlinks. Keep the
        // path-based lsetxattr nofollow operation anchored to the already-opened
        // and validated parent, so replacing an ancestor cannot redirect it.
        lsetxattr(
            proc_fd_path(&parent, &name),
            "security.selinux",
            label.as_bytes(),
            XattrFlags::empty(),
        )?;
        Ok(())
    }

    fn read_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Option<Vec<u8>>> {
        let (parent, name) = open_parent_nofollow(root, path)?;
        Ok(read_nofollow_xattrs(&parent, &name)?.remove(OsStr::new("security.selinux")))
    }

    fn restore_label(&mut self, root: &CapStdDir, path: &Path, label: Option<&[u8]>) -> Result<()> {
        let (parent, name) = open_parent_nofollow(root, path)?;
        let path = proc_fd_path(&parent, &name);
        match label {
            Some(label) => lsetxattr(&path, "security.selinux", label, XattrFlags::empty())?,
            None => match lremovexattr(&path, "security.selinux") {
                Ok(()) | Err(rustix::io::Errno::NODATA) => {}
                Err(error) => return Err(error.into()),
            },
        }
        Ok(())
    }
}

fn merge_etc_host_priority_with_label_ops(
    preflight: &EtcHostPriorityPreflight,
    deploy_etc: &CapStdDir,
    selinux_enabled: bool,
    label_ops: &mut dyn HostPriorityLabelOps,
) -> Result<()> {
    // Transaction journal: `applied` records published winner content and the
    // displaced leaves retained under undo names; `created_backups` records new
    // digest sidecars. `CreatedNow` directories are owned by this attempt,
    // `Resumable` directories match a prior interrupted attempt, and `Shared`
    // directories remain untouched. `touched_labels` are relabeled, while
    // `preserved_labels` hold target-owned labels that must survive rollback.
    // Rollback restores contents and removes attempt-owned paths first, then
    // restores preserved labels against the restored entries.
    let mut created_directories = Vec::<HostPriorityEntry>::new();
    let mut resumable_directories = Vec::<HostPriorityEntry>::new();
    let mut applied = Vec::<AppliedHostPriorityPath>::new();
    let mut created_backups = Vec::<HostPriorityEntry>::new();
    let mut preserved_labels = Vec::<(HostPriorityEntry, Option<Vec<u8>>)>::new();
    let mut touched_labels = BTreeSet::new();
    let result = (|| {
        // Publish planned directories only after their metadata is normalized,
        // so a crash cannot leave an ambiguous temporary-permission directory.
        for directory in &preflight.directories {
            match ensure_host_priority_directory(deploy_etc, directory, &mut created_directories)? {
                HostPriorityDirectoryState::CreatedNow => {
                    touched_labels.insert(directory.path.clone());
                }
                HostPriorityDirectoryState::Resumable => {
                    resumable_directories.push(directory.clone());
                    touched_labels.insert(directory.path.clone());
                }
                HostPriorityDirectoryState::Shared => {}
            }
        }

        for operation in &preflight.operations {
            apply_host_priority_operation(
                &preflight.staged_etc,
                deploy_etc,
                operation,
                &mut applied,
                &mut created_backups,
            )?;
            if let Some(backup) = &operation.backup {
                // A reusable sidecar's SELinux label belongs to the target
                // policy, not to the displaced image leaf. Reconcile it even
                // when the winner was already published by an earlier attempt.
                touched_labels.insert(backup.path.clone());
            }
            // Outputs are always reconciled against the target policy, including
            // entries already published by an interrupted earlier attempt.
            touched_labels.insert(operation.output.path.clone());
        }

        if selinux_enabled && !preflight.labels.is_empty() {
            // Relabeling a verified pre-existing output or reusable backup can
            // mutate its target-owned label. Save those labels so a later failure
            // can restore them after content rollback.
            let mut preserved_paths = BTreeSet::new();
            for operation in &preflight.operations {
                let output_was_created = applied.iter().any(|applied_path| match applied_path {
                    AppliedHostPriorityPath::Added(output)
                    | AppliedHostPriorityPath::Replaced { output, .. } => {
                        output.path == operation.output.path
                    }
                });
                let mut entries = Vec::new();
                if !output_was_created {
                    entries.push(&operation.output);
                }
                if let Some(backup) = &operation.backup {
                    let backup_was_created = created_backups
                        .iter()
                        .any(|created| created.path == backup.path);
                    if !backup_was_created {
                        entries.push(backup);
                    }
                }
                for entry in entries {
                    if !touched_labels.contains(&entry.path)
                        || !preserved_paths.insert(entry.path.clone())
                    {
                        continue;
                    }
                    let label = label_ops
                        .read_label(deploy_etc, &entry.path)
                        .map_err(|error| {
                            classify_host_priority_apply_failure(
                                error,
                                &entry.path,
                                HostPriorityApplyFailureCode::SelinuxLabelConflict,
                            )
                        })?;
                    preserved_labels.push((entry.clone(), label));
                }
            }

            // A published directory with matching planned metadata can be a
            // previous attempt's work. Its existing SELinux label must be
            // restored if relabeling fails.
            for directory in &resumable_directories {
                if !touched_labels.contains(&directory.path)
                    || !preserved_paths.insert(directory.path.clone())
                {
                    continue;
                }
                if !optional_entry_matches(deploy_etc, directory, &preflight.staged_etc)? {
                    let error = anyhow::anyhow!(
                        "Resumable directory {:?} changed before SELinux relabeling",
                        directory.path
                    );
                    return Err(classify_host_priority_apply_failure(
                        error,
                        &directory.path,
                        HostPriorityApplyFailureCode::PlannedEntryConflict,
                    ));
                }
                let label = label_ops
                    .read_label(deploy_etc, &directory.path)
                    .map_err(|error| {
                        classify_host_priority_apply_failure(
                            error,
                            &directory.path,
                            HostPriorityApplyFailureCode::SelinuxLabelConflict,
                        )
                    })?;
                preserved_labels.push((directory.clone(), label));
            }

            label_ops.prepare()?;
            for (path, _) in &preflight.labels {
                let expected = label_ops.require_label(deploy_etc, path).map_err(|error| {
                    classify_host_priority_apply_failure(
                        error,
                        path,
                        HostPriorityApplyFailureCode::SelinuxLabelConflict,
                    )
                })?;
                if touched_labels.contains(path) {
                    label_ops
                        .relabel(deploy_etc, path)
                        .with_context(|| {
                            format!("SELinux labeling of reconciled /etc path {path:?}")
                        })
                        .map_err(|error| {
                            classify_host_priority_apply_failure(
                                error,
                                path,
                                HostPriorityApplyFailureCode::SelinuxLabelConflict,
                            )
                        })?;
                } else {
                    let label = label_ops.read_label(deploy_etc, path).map_err(|error| {
                        classify_host_priority_apply_failure(
                            error,
                            path,
                            HostPriorityApplyFailureCode::SelinuxLabelConflict,
                        )
                    })?;
                    if !selinux_label_matches(label.as_deref(), &expected) {
                        let error = anyhow::anyhow!(
                            "Existing reconciled /etc path {path:?} does not have its verified target SELinux label"
                        );
                        return Err(classify_host_priority_apply_failure(
                            error,
                            path,
                            HostPriorityApplyFailureCode::SelinuxLabelConflict,
                        ));
                    }
                }
            }
        }
        Ok(())
    })();

    if let Err(error) = result {
        let mut cleanup_failures = rollback_host_priority_paths(
            deploy_etc,
            &preflight.staged_etc,
            &applied,
            &created_backups,
            &created_directories,
        );
        cleanup_failures.extend(restore_host_priority_labels(
            label_ops,
            deploy_etc,
            &preflight.staged_etc,
            &preserved_labels,
        ));
        let diagnostic = if cleanup_failures.is_empty() {
            "all changes were rolled back".to_owned()
        } else {
            format!(
                "rollback/label restoration incomplete: {}",
                cleanup_failures
                    .iter()
                    .map(|failure| format!("{:?}: {}", failure.path, failure.diagnostic))
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        };
        return Err(anyhow::Error::new(HostPriorityApplyTransactionFailure {
            cleanup_failures,
            diagnostic,
            source: error,
        }));
    }

    // The undo names are retained until every operation and label has
    // succeeded, then removed. Once committed, a stale undo entry is safer than
    // reporting failure after some originals have already been discarded.
    for applied_path in &applied {
        if let AppliedHostPriorityPath::Replaced {
            output,
            displaced,
            undo_name,
        } = applied_path
        {
            let cleanup = (|| -> Result<()> {
                let (parent, _) = open_parent_nofollow(deploy_etc, &output.path)?;
                let undo_name = undo_name
                    .file_name()
                    .context("Rollback path has no filename")?;
                anyhow::ensure!(
                    entry_matches_in_parent(&parent, undo_name, displaced, &preflight.staged_etc)?,
                    "Undo entry for {:?} changed before commit cleanup",
                    output.path
                );
                parent.remove_file(undo_name)?;
                Ok(())
            })();
            if let Err(error) = cleanup {
                tracing::warn!(
                    "Unable to remove committed /etc undo entry for {:?}: {error:#}",
                    output.path
                );
            }
        }
    }
    println!("  /etc host-priority reconciliation complete.");
    Ok(())
}

fn selinux_label_matches(actual: Option<&[u8]>, expected: &[u8]) -> bool {
    actual.is_some_and(|actual| {
        // The kernel may expose the security context with its terminating NUL,
        // while ostree's policy API returns the same context without it.
        actual == expected || actual.strip_suffix(&[0]) == Some(expected)
    })
}

fn restore_host_priority_labels(
    label_ops: &mut dyn HostPriorityLabelOps,
    destination: &CapStdDir,
    staged: &CapStdDir,
    labels: &[(HostPriorityEntry, Option<Vec<u8>>)],
) -> Vec<HostPriorityCleanupFailure> {
    let mut failures = Vec::new();
    for (entry, original_label) in labels.iter().rev() {
        let result = (|| -> Result<()> {
            let (parent, name) = open_parent_nofollow(destination, &entry.path)?;
            anyhow::ensure!(
                entry_matches_in_parent(&parent, &name, entry, staged)?,
                "Pre-existing path {:?} changed before label restoration",
                entry.path
            );
            let current_label = label_ops.read_label(destination, &entry.path)?;
            if current_label.as_deref() == original_label.as_deref() {
                return Ok(());
            }
            label_ops.restore_label(destination, &entry.path, original_label.as_deref())
        })();
        if let Err(error) = result {
            failures.push(HostPriorityCleanupFailure {
                path: entry.path.clone(),
                code: "label_restoration_failed",
                diagnostic: format!("SELinux label restoration failed: {error:#}"),
            });
        }
    }
    failures
}

#[derive(Debug)]
enum AppliedHostPriorityPath {
    Added(HostPriorityEntry),
    Replaced {
        output: HostPriorityEntry,
        displaced: HostPriorityEntry,
        undo_name: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostPriorityDirectoryState {
    CreatedNow,
    Resumable,
    Shared,
}

static NEXT_HOST_PRIORITY_TEMP_ID: AtomicU64 = AtomicU64::new(0);

fn apply_host_priority_operation(
    staged: &CapStdDir,
    destination: &CapStdDir,
    operation: &HostPriorityOperation,
    applied: &mut Vec<AppliedHostPriorityPath>,
    created_backups: &mut Vec<HostPriorityEntry>,
) -> Result<()> {
    let output = &operation.output;
    let current = optional_entry_matches(destination, output, staged)?;
    if current {
        if let Some(backup) = &operation.backup {
            if !optional_entry_matches(destination, backup, staged)? {
                let error = anyhow::anyhow!(
                    "Completed output {:?} has no identical verified backup {:?}",
                    output.path,
                    backup.path
                );
                return Err(classify_host_priority_apply_failure(
                    error,
                    &backup.path,
                    HostPriorityApplyFailureCode::PlannedEntryConflict,
                ));
            }
        }
        return Ok(());
    }

    let original_matches = match &operation.displaced {
        Some(original) => optional_entry_matches(destination, original, staged)?,
        None => false,
    };
    match (&operation.displaced, original_matches) {
        (None, _) => {}
        (Some(_), true) => {}
        (Some(_), false) => {
            let error = anyhow::anyhow!(
                "Existing /etc path {:?} is neither the planned image leaf nor the host winner",
                output.path
            );
            return Err(classify_host_priority_apply_failure(
                error,
                &output.path,
                HostPriorityApplyFailureCode::PlannedEntryConflict,
            ));
        }
    }

    if let Some(backup) = &operation.backup {
        if !optional_entry_matches(destination, backup, staged)? {
            ensure_entry_absent(destination, &backup.path)?;
            publish_new_entry(staged, destination, backup, created_backups)?;
        }
    }

    let (parent, name) = open_parent_nofollow(destination, &output.path)?;
    let temp_name = unique_host_priority_name(&name, "stage")?;
    create_temporary_entry(staged, &parent, &temp_name, output)?;

    if let Some(original) = &operation.displaced {
        match entry_matches_in_parent(&parent, &name, original, staged) {
            Ok(true) => {}
            Ok(false) => {
                let _ = remove_entry(&parent, &temp_name, output);
                let error =
                    anyhow::anyhow!("Image leaf {:?} changed before replacement", output.path);
                return Err(classify_host_priority_apply_failure(
                    error,
                    &output.path,
                    HostPriorityApplyFailureCode::PlannedEntryConflict,
                ));
            }
            Err(error) => {
                let _ = remove_entry(&parent, &temp_name, output);
                return Err(error).context("Verifying displaced image leaf before replacement");
            }
        }
        let undo_name = output
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(""))
            .join(&temp_name);
        exchange_host_priority_entry_journaled(
            &parent,
            &temp_name,
            &name,
            output,
            original,
            staged,
            |parent, temp_name, name| {
                renameat_with(parent, temp_name, parent, name, RenameFlags::EXCHANGE)?;
                Ok(())
            },
            |_, _| Ok(()),
            |exchanged| {
                if exchanged {
                    applied.push(AppliedHostPriorityPath::Replaced {
                        output: output.clone(),
                        displaced: original.clone(),
                        undo_name: undo_name.clone(),
                    });
                } else {
                    let removed = applied.pop();
                    debug_assert!(matches!(
                        removed,
                        Some(AppliedHostPriorityPath::Replaced { ref output, .. })
                            if output.path == operation.output.path
                    ));
                }
            },
        )?;
    } else {
        if let Err(error) =
            renameat_with(&parent, &temp_name, &parent, &name, RenameFlags::NOREPLACE)
        {
            let _ = remove_entry(&parent, &temp_name, output);
            return Err(error).with_context(|| {
                format!("Publishing host-priority /etc addition {:?}", output.path)
            });
        }
        applied.push(AppliedHostPriorityPath::Added(output.clone()));
        fsync_directory(&parent).context("Synchronizing published host-priority /etc addition")?;
    }
    Ok(())
}

#[cfg(test)]
fn exchange_host_priority_entry(
    parent: &CapStdDir,
    temp_name: &OsStr,
    name: &OsStr,
    output: &HostPriorityEntry,
    displaced: &HostPriorityEntry,
    staged: &CapStdDir,
    after_exchange: impl FnOnce(&CapStdDir, &OsStr) -> Result<()>,
) -> Result<()> {
    exchange_host_priority_entry_with(
        parent,
        temp_name,
        name,
        output,
        displaced,
        staged,
        |parent, temp_name, name| {
            renameat_with(parent, temp_name, parent, name, RenameFlags::EXCHANGE)?;
            Ok(())
        },
        after_exchange,
    )
}

#[cfg(test)]
fn exchange_host_priority_entry_with(
    parent: &CapStdDir,
    temp_name: &OsStr,
    name: &OsStr,
    output: &HostPriorityEntry,
    displaced: &HostPriorityEntry,
    staged: &CapStdDir,
    exchange: impl FnMut(&CapStdDir, &OsStr, &OsStr) -> Result<()>,
    after_exchange: impl FnOnce(&CapStdDir, &OsStr) -> Result<()>,
) -> Result<()> {
    exchange_host_priority_entry_journaled(
        parent,
        temp_name,
        name,
        output,
        displaced,
        staged,
        exchange,
        after_exchange,
        |_| {},
    )
}

fn exchange_host_priority_entry_journaled(
    parent: &CapStdDir,
    temp_name: &OsStr,
    name: &OsStr,
    output: &HostPriorityEntry,
    displaced: &HostPriorityEntry,
    staged: &CapStdDir,
    exchange: impl FnMut(&CapStdDir, &OsStr, &OsStr) -> Result<()>,
    after_exchange: impl FnOnce(&CapStdDir, &OsStr) -> Result<()>,
    update_journal: impl FnMut(bool),
) -> Result<()> {
    exchange_host_priority_entry_journaled_with_sync(
        parent,
        temp_name,
        name,
        output,
        displaced,
        staged,
        exchange,
        after_exchange,
        update_journal,
        fsync_directory,
    )
}

fn exchange_host_priority_entry_journaled_with_sync(
    parent: &CapStdDir,
    temp_name: &OsStr,
    name: &OsStr,
    output: &HostPriorityEntry,
    displaced: &HostPriorityEntry,
    staged: &CapStdDir,
    exchange: impl FnMut(&CapStdDir, &OsStr, &OsStr) -> Result<()>,
    after_exchange: impl FnOnce(&CapStdDir, &OsStr) -> Result<()>,
    update_journal: impl FnMut(bool),
    sync_directory: impl FnMut(&CapStdDir) -> Result<()>,
) -> Result<()> {
    exchange_host_priority_entry_journaled_with_sync_and_cleanup(
        parent,
        temp_name,
        name,
        output,
        displaced,
        staged,
        exchange,
        after_exchange,
        update_journal,
        sync_directory,
        remove_entry,
    )
}

fn exchange_host_priority_entry_journaled_with_sync_and_cleanup(
    parent: &CapStdDir,
    temp_name: &OsStr,
    name: &OsStr,
    output: &HostPriorityEntry,
    displaced: &HostPriorityEntry,
    staged: &CapStdDir,
    mut exchange: impl FnMut(&CapStdDir, &OsStr, &OsStr) -> Result<()>,
    after_exchange: impl FnOnce(&CapStdDir, &OsStr) -> Result<()>,
    mut update_journal: impl FnMut(bool),
    mut sync_directory: impl FnMut(&CapStdDir) -> Result<()>,
    cleanup_after_sync_failure: impl FnOnce(&CapStdDir, &OsStr, &HostPriorityEntry) -> Result<()>,
) -> Result<()> {
    if let Err(error) = exchange(parent, temp_name, name) {
        return match remove_entry(parent, temp_name, output) {
            Ok(()) => Err(error).context("Atomically publishing host-priority /etc replacement"),
            Err(cleanup_error) => Err(error).context(format!(
                "Atomically publishing host-priority /etc replacement; additionally failed to remove staged entry: {cleanup_error:#}"
            )),
        };
    }
    // Record the namespace mutation before any verification or sync can fail;
    // the caller's transaction rollback owns this replacement from here on.
    update_journal(true);

    let verification = after_exchange(parent, temp_name).and_then(|()| {
        sync_directory(parent).context("Synchronizing host-priority /etc replacement")?;
        anyhow::ensure!(
            entry_matches_in_parent(parent, temp_name, displaced, staged)?,
            "Displaced image leaf at {:?} does not match the planned entry after exchange",
            displaced.path
        );
        Ok(())
    });
    if let Err(error) = verification {
        if let Err(rollback_error) = exchange(parent, temp_name, name) {
            return Err(error.context(format!(
                "Additionally failed to exchange back host-priority /etc replacement: {rollback_error}"
            )));
        }
        // The namespace is restored once exchange-back succeeds. Remove the
        // journal entry then, even if the following durability sync fails.
        update_journal(false);
        if let Err(sync_error) = sync_directory(parent) {
            return match cleanup_after_sync_failure(parent, temp_name, output) {
                Ok(()) => Err(sync_error).context(format!(
                    "Synchronizing host-priority /etc exchange-back after failed replacement verification: {error:#}"
                )),
                Err(cleanup_error) => Err(sync_error).context(format!(
                    "Synchronizing host-priority /etc exchange-back after failed replacement verification: {error:#}; additionally failed to clean staged replacement: {cleanup_error:#}"
                )),
            };
        }
        if let Err(cleanup_error) = remove_entry(parent, temp_name, output) {
            return Err(error.context(format!(
                "Additionally failed to clean staged replacement after exchange rollback: {cleanup_error:#}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

fn ensure_host_priority_directory(
    root: &CapStdDir,
    entry: &HostPriorityEntry,
    created_directories: &mut Vec<HostPriorityEntry>,
) -> Result<HostPriorityDirectoryState> {
    let (parent, name) = open_parent_nofollow(root, &entry.path)?;
    match parent.symlink_metadata(&name) {
        Ok(_) => return classify_existing_host_priority_directory(&parent, &name, entry),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let temp_name = unique_host_priority_name(&name, "directory")?;
    parent
        .create_dir(&temp_name)
        .with_context(|| format!("Creating temporary /etc directory for {:?}", entry.path))?;

    if let Err(error) = set_entry_metadata_in_parent(&parent, &temp_name, entry) {
        return match parent.remove_dir(&temp_name) {
            Ok(()) => Err(error),
            Err(cleanup_error) => Err(error.context(format!(
                "Additionally failed to remove temporary directory {temp_name:?}: {cleanup_error}"
            ))),
        };
    }

    match renameat_with(&parent, &temp_name, &parent, &name, RenameFlags::NOREPLACE) {
        Ok(()) => {
            // Track immediately after rename so the caller can roll back even
            // if the required parent fsync fails.
            created_directories.push(entry.clone());
            fsync_directory(&parent)
                .context("Synchronizing published host-priority /etc directory")?;
            Ok(HostPriorityDirectoryState::CreatedNow)
        }
        Err(error) => {
            let cleanup = parent.remove_dir(&temp_name);
            if error == rustix::io::Errno::EXIST {
                cleanup.with_context(|| {
                    format!("Removing unpublished temporary directory {temp_name:?}")
                })?;
                classify_existing_host_priority_directory(&parent, &name, entry)
            } else if let Err(cleanup_error) = cleanup {
                Err(anyhow::anyhow!(error).context(format!(
                    "Additionally failed to remove temporary directory {temp_name:?}: {cleanup_error}"
                )))
            } else {
                Err(error).with_context(|| {
                    format!(
                        "Publishing /etc directory {:?} without replacement",
                        entry.path
                    )
                })
            }
        }
    }
}

fn classify_existing_host_priority_directory(
    parent: &CapStdDir,
    name: &OsStr,
    entry: &HostPriorityEntry,
) -> Result<HostPriorityDirectoryState> {
    let initial = parent
        .symlink_metadata(name)
        .with_context(|| format!("Inspecting destination directory {:?}", entry.path))?;
    anyhow::ensure!(
        initial.is_dir(),
        "Destination path {:?} is not a real directory",
        entry.path
    );
    let fd = openat(
        parent.as_filelike_view::<std::fs::File>().as_fd(),
        name,
        OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::DIRECTORY,
        Mode::empty(),
    )?;
    let directory = std::fs::File::from(fd);
    let metadata = directory.metadata()?;
    let xattrs = read_fd_xattrs(&directory)?;
    let after_metadata = directory.metadata()?;
    let after_xattrs = read_fd_xattrs(&directory)?;
    let final_metadata = parent.symlink_metadata(name)?;
    anyhow::ensure!(
        metadata.mode() == after_metadata.mode()
            && metadata.uid() == after_metadata.uid()
            && metadata.gid() == after_metadata.gid()
            && metadata.dev() == after_metadata.dev()
            && metadata.ino() == after_metadata.ino()
            && xattrs == after_xattrs
            && same_inode(
                metadata.dev(),
                metadata.ino(),
                final_metadata.dev(),
                final_metadata.ino(),
            ),
        "Destination directory {:?} changed while inspecting",
        entry.path
    );

    if metadata.mode() == entry.mode
        && metadata.uid() == entry.uid
        && metadata.gid() == entry.gid
        && xattrs_equal_ignoring_selinux(&xattrs, &entry.xattrs)
    {
        Ok(HostPriorityDirectoryState::Resumable)
    } else {
        Ok(HostPriorityDirectoryState::Shared)
    }
}

fn publish_new_entry(
    staged: &CapStdDir,
    destination: &CapStdDir,
    entry: &HostPriorityEntry,
    created_backups: &mut Vec<HostPriorityEntry>,
) -> Result<()> {
    let (parent, name) = open_parent_nofollow(destination, &entry.path)?;
    let temp_name = unique_host_priority_name(&name, "backup")?;
    create_temporary_entry(staged, &parent, &temp_name, entry)?;
    match renameat_with(&parent, &temp_name, &parent, &name, RenameFlags::NOREPLACE) {
        Ok(()) => {
            // Track immediately after rename so the caller can roll back even
            // if the required parent fsync fails.
            created_backups.push(entry.clone());
            fsync_directory(&parent)
                .context("Synchronizing published host-priority /etc backup")?;
            Ok(())
        }
        Err(error) => {
            let _ = remove_entry(&parent, &temp_name, entry);
            Err(error)
                .with_context(|| format!("Publishing backup {:?} without replacement", entry.path))
        }
    }
}

fn create_temporary_entry(
    staged: &CapStdDir,
    parent: &CapStdDir,
    temp_name: &OsStr,
    entry: &HostPriorityEntry,
) -> Result<()> {
    create_temporary_entry_with_sync(staged, parent, temp_name, entry, |file| {
        file.sync_all()?;
        Ok(())
    })
}

fn create_temporary_entry_with_sync(
    staged: &CapStdDir,
    parent: &CapStdDir,
    temp_name: &OsStr,
    entry: &HostPriorityEntry,
    mut sync_file: impl FnMut(&std::fs::File) -> Result<()>,
) -> Result<()> {
    let result = (|| {
        let mut regular_file = None;
        match &entry.kind {
            HostPriorityEntryKind::Directory => {
                anyhow::bail!("Cannot publish a directory as a leaf")
            }
            HostPriorityEntryKind::Regular { staged_path, .. } => {
                let mut source = staged.open(staged_path)?;
                let fd = openat(
                    parent.as_fd(),
                    temp_name,
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::CLOEXEC
                        | OFlags::NOFOLLOW,
                    Mode::from_raw_mode(0o600),
                )?;
                let mut target = std::fs::File::from(fd);
                std::io::copy(&mut source, &mut target)?;
                sync_file(&target)?;
                regular_file = Some(target);
            }
            HostPriorityEntryKind::Symlink { target, .. } => {
                symlinkat(target, parent, temp_name)?;
            }
        }
        set_entry_metadata_in_parent(parent, temp_name, entry).and_then(|()| {
            anyhow::ensure!(
                entry_matches_in_parent(parent, temp_name, entry, staged)?,
                "Temporary /etc entry {:?} does not match its staged metadata or content",
                entry.path
            );
            if let Some(file) = regular_file.as_ref() {
                // Sync normalized regular-file metadata before publication.
                // Symlink metadata has no equivalent file descriptor to sync,
                // so this does not make symlink metadata durable.
                sync_file(file).context("Synchronizing temporary /etc entry metadata")?;
            }
            Ok(())
        })
    })();
    if let Err(error) = result {
        let _ = remove_entry(parent, temp_name, entry);
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
fn set_entry_metadata(root: &CapStdDir, entry: &HostPriorityEntry) -> Result<()> {
    let (parent, name) = open_parent_nofollow(root, &entry.path)?;
    set_entry_metadata_in_parent(&parent, &name, entry)
}

fn set_entry_metadata_in_parent(
    parent: &CapStdDir,
    name: &OsStr,
    entry: &HostPriorityEntry,
) -> Result<()> {
    chownat(
        parent,
        name,
        Some(Uid::from_raw(entry.uid)),
        Some(Gid::from_raw(entry.gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    let xattr_path = proc_fd_path(parent, name);
    if !matches!(&entry.kind, HostPriorityEntryKind::Symlink { .. }) {
        parent.set_permissions(name, Permissions::from_mode(entry.mode))?;
    }
    let actual_xattrs = read_nofollow_xattrs(parent, name)?;
    for attr in actual_xattrs
        .keys()
        .filter(|attr| attr.as_bytes() != b"security.selinux" && !entry.xattrs.contains_key(*attr))
    {
        lremovexattr(&xattr_path, attr).with_context(|| {
            format!("Removing inherited xattr {attr:?} on /etc/{:?}", entry.path)
        })?;
    }
    for (attr, value) in &entry.xattrs {
        if attr.as_bytes() == b"security.selinux" {
            continue;
        }
        lsetxattr(&xattr_path, attr, value, XattrFlags::empty())
            .with_context(|| format!("Setting xattr {attr:?} on /etc/{:?}", entry.path))?;
    }
    anyhow::ensure!(
        xattrs_equal_ignoring_selinux(&read_nofollow_xattrs(parent, name)?, &entry.xattrs),
        "/etc entry {:?} has unexpected non-SELinux xattrs after normalization",
        entry.path
    );
    Ok(())
}

fn optional_entry_matches(
    root: &CapStdDir,
    expected: &HostPriorityEntry,
    staged: &CapStdDir,
) -> Result<bool> {
    let (parent, name) = match open_parent_nofollow(root, &expected.path) {
        Ok(parent) => parent,
        Err(error) if is_not_found(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    entry_matches_in_parent(&parent, &name, expected, staged)
}

fn entry_matches_in_parent(
    parent: &CapStdDir,
    name: &OsStr,
    expected: &HostPriorityEntry,
    staged: &CapStdDir,
) -> Result<bool> {
    let metadata = match parent.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    };
    let kind_matches = match &expected.kind {
        HostPriorityEntryKind::Directory => metadata.is_dir(),
        HostPriorityEntryKind::Regular { .. } => metadata.is_file(),
        HostPriorityEntryKind::Symlink { .. } => metadata.is_symlink(),
    };
    if !kind_matches
        || metadata.mode() != expected.mode
        || metadata.uid() != expected.uid
        || metadata.gid() != expected.gid
        || !xattrs_equal_ignoring_selinux(&read_nofollow_xattrs(parent, name)?, &expected.xattrs)
    {
        return Ok(false);
    }
    match &expected.kind {
        HostPriorityEntryKind::Directory => Ok(true),
        HostPriorityEntryKind::Regular { staged_path, .. } => {
            let fd = openat(
                parent.as_filelike_view::<std::fs::File>().as_fd(),
                name,
                OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY,
                Mode::empty(),
            )?;
            let mut actual = std::fs::File::from(fd);
            let mut expected_file = staged.open(staged_path)?;
            if actual.metadata()?.len() != expected_file.metadata()?.len() {
                return Ok(false);
            }
            readers_equal(&mut actual, &mut expected_file)
        }
        HostPriorityEntryKind::Symlink { target, .. } => Ok(OsString::from_vec(
            rustix::fs::readlinkat(parent, name, vec![])?.into_bytes(),
        ) == *target),
    }
}

fn xattrs_equal_ignoring_selinux(
    actual: &std::collections::BTreeMap<OsString, Vec<u8>>,
    expected: &std::collections::BTreeMap<OsString, Vec<u8>>,
) -> bool {
    actual
        .iter()
        .filter(|(name, _)| name.as_bytes() != b"security.selinux")
        .eq(expected
            .iter()
            .filter(|(name, _)| name.as_bytes() != b"security.selinux"))
}

fn ensure_entry_absent(root: &CapStdDir, path: &Path) -> Result<()> {
    let (parent, name) = open_parent_nofollow(root, path)?;
    if parent.symlink_metadata_optional(name)?.is_some() {
        let error = anyhow::anyhow!("Destination /etc path {path:?} already exists");
        return Err(classify_host_priority_apply_failure(
            error,
            path,
            HostPriorityApplyFailureCode::PlannedEntryConflict,
        ));
    }
    Ok(())
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::NotFound)
    })
}

fn unique_host_priority_name(basename: &OsStr, purpose: &str) -> Result<OsString> {
    for _ in 0..100 {
        let id = NEXT_HOST_PRIORITY_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let name = OsString::from(format!(
            ".bootc-etc-{purpose}.{}.{}.{}",
            std::process::id(),
            Uuid::new_v4(),
            id
        ));
        if &name != basename {
            return Ok(name);
        }
    }
    anyhow::bail!("Unable to allocate a unique /etc staging name")
}

fn remove_entry(parent: &CapStdDir, name: &OsStr, entry: &HostPriorityEntry) -> Result<()> {
    if matches!(&entry.kind, HostPriorityEntryKind::Directory) {
        parent.remove_dir(name)?;
    } else {
        parent.remove_file(name)?;
    }
    Ok(())
}

fn rollback_host_priority_paths(
    destination: &CapStdDir,
    staged: &CapStdDir,
    applied: &[AppliedHostPriorityPath],
    backups: &[HostPriorityEntry],
    directories: &[HostPriorityEntry],
) -> Vec<HostPriorityCleanupFailure> {
    let mut failures = Vec::new();
    for path in applied.iter().rev() {
        let result = (|| -> Result<()> {
            match path {
                AppliedHostPriorityPath::Added(output) => {
                    anyhow::ensure!(
                        optional_entry_matches(destination, output, staged)?,
                        "Added output {:?} changed before rollback",
                        output.path
                    );
                    let (parent, name) = open_parent_nofollow(destination, &output.path)?;
                    parent.remove_file(name)?;
                    fsync_directory(&parent)?;
                }
                AppliedHostPriorityPath::Replaced {
                    output,
                    displaced,
                    undo_name,
                } => {
                    let (parent, name) = open_parent_nofollow(destination, &output.path)?;
                    let undo = undo_name
                        .file_name()
                        .context("Rollback path has no filename")?;
                    anyhow::ensure!(
                        entry_matches_in_parent(&parent, &name, output, staged)?
                            && entry_matches_in_parent(&parent, undo, displaced, staged)?,
                        "Replacement or undo entry for {:?} changed before rollback",
                        output.path
                    );
                    renameat_with(&parent, undo, &parent, &name, RenameFlags::EXCHANGE)?;
                    fsync_directory(&parent)?;
                    parent.remove_file(undo)?;
                    fsync_directory(&parent)?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            let output = match path {
                AppliedHostPriorityPath::Added(output)
                | AppliedHostPriorityPath::Replaced { output, .. } => output,
            };
            failures.push(HostPriorityCleanupFailure {
                path: output.path.clone(),
                code: "rollback_failed",
                diagnostic: format!("content rollback failed: {error:#}"),
            });
        }
    }
    for backup in backups.iter().rev() {
        match open_parent_nofollow(destination, &backup.path) {
            Ok((parent, name)) => match entry_matches_in_parent(&parent, &name, backup, staged) {
                Ok(true) => {
                    if let Err(error) = parent.remove_file(name) {
                        failures.push(HostPriorityCleanupFailure {
                            path: backup.path.clone(),
                            code: "rollback_failed",
                            diagnostic: format!("removing created backup failed: {error:#}"),
                        });
                    } else if let Err(error) = fsync_directory(&parent) {
                        failures.push(HostPriorityCleanupFailure {
                            path: backup.path.clone(),
                            code: "rollback_failed",
                            diagnostic: format!("syncing created backup removal failed: {error:#}"),
                        });
                    }
                }
                Ok(false) => failures.push(HostPriorityCleanupFailure {
                    path: backup.path.clone(),
                    code: "rollback_failed",
                    diagnostic: "created backup changed before rollback".to_owned(),
                }),
                Err(error) => failures.push(HostPriorityCleanupFailure {
                    path: backup.path.clone(),
                    code: "rollback_failed",
                    diagnostic: format!("checking created backup failed: {error:#}"),
                }),
            },
            Err(error) => failures.push(HostPriorityCleanupFailure {
                path: backup.path.clone(),
                code: "rollback_failed",
                diagnostic: format!("opening created backup parent failed: {error:#}"),
            }),
        }
    }
    for directory in directories.iter().rev() {
        match open_parent_nofollow(destination, &directory.path) {
            Ok((parent, name)) => {
                if let Err(error) = parent.remove_dir(name) {
                    failures.push(HostPriorityCleanupFailure {
                        path: directory.path.clone(),
                        code: "rollback_failed",
                        diagnostic: format!("removing created directory failed: {error:#}"),
                    });
                } else if let Err(error) = fsync_directory(&parent) {
                    failures.push(HostPriorityCleanupFailure {
                        path: directory.path.clone(),
                        code: "rollback_failed",
                        diagnostic: format!("syncing created directory removal failed: {error:#}"),
                    });
                }
            }
            Err(error) => failures.push(HostPriorityCleanupFailure {
                path: directory.path.clone(),
                code: "rollback_failed",
                diagnostic: format!("opening created directory parent failed: {error:#}"),
            }),
        }
    }
    failures
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod preserve_var_tests {
    use super::*;
    use cap_std_ext::dirext::CapStdExtDirExt;
    use std::{
        fs,
        os::unix::{
            ffi::{OsStrExt, OsStringExt},
            fs::{MetadataExt as StdMetadataExt, PermissionsExt, symlink},
        },
        sync::Mutex,
        time::{Duration, SystemTime},
    };

    #[derive(Default)]
    struct FakeLabeler {
        lookups: Mutex<Vec<PathBuf>>,
        applied: Mutex<Vec<PathBuf>>,
        no_match: BTreeSet<PathBuf>,
        fail_lookup: bool,
        fail_apply: bool,
        different_labels: bool,
    }

    impl StagedLabeler for FakeLabeler {
        fn lookup(&self, logical_path: &Path, _mode: u32) -> Result<Option<Vec<u8>>> {
            self.lookups.lock().unwrap().push(logical_path.to_owned());
            anyhow::ensure!(
                logical_path.starts_with(VAR_LOGICAL_ROOT),
                "policy lookup used non-logical path {logical_path:?}"
            );
            anyhow::ensure!(!self.fail_lookup, "injected SELinux policy lookup failure");
            if self.no_match.contains(logical_path) {
                return Ok(None);
            }
            let label = if self.different_labels && logical_path == Path::new("/var/alias-b") {
                b"different-label".to_vec()
            } else {
                b"test-label".to_vec()
            };
            Ok(Some(label))
        }

        fn apply(
            &self,
            logical_path: &Path,
            _target: StagedLabelTarget<'_>,
            _label: &[u8],
        ) -> Result<()> {
            self.applied.lock().unwrap().push(logical_path.to_owned());
            anyhow::ensure!(
                !self.fail_apply,
                "injected SELinux label application failure"
            );
            Ok(())
        }
    }

    fn cap_dir(path: &Path) -> CapStdDir {
        CapStdDir::open_ambient_dir(path, ambient_authority()).unwrap()
    }

    fn cap_dir_path(path: &Path) -> CapStdDir {
        use rustix::fs::{Mode, OFlags, openat};

        let directory = cap_dir(path);
        let fd = openat(
            directory.as_filelike_view::<std::fs::File>().as_fd(),
            ".",
            OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::PATH,
            Mode::empty(),
        )
        .unwrap();
        CapStdDir::from_std_file(std::fs::File::from(fd))
    }

    #[test]
    fn relabels_only_staged_entries_with_logical_paths_for_both_copy_strategies() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir_all(src_path.join("state"))?;
        fs::write(src_path.join("state/existing"), b"source collision")?;
        fs::write(src_path.join("state/new"), b"new source state")?;
        let non_utf8_name = std::ffi::OsString::from_vec(vec![b'n', 0xff]);
        fs::write(src_path.join(&non_utf8_name), b"non-UTF8 name")?;
        symlink("state", src_path.join("link-to-state"))?;
        let source = cap_dir(&src_path);

        for (strategy, reflink) in [("copy", false), ("reflink", true)] {
            let dst_path = temp.path().join(format!("dst-{strategy}"));
            fs::create_dir_all(dst_path.join("state"))?;
            fs::write(dst_path.join("state/existing"), b"seeded winner")?;
            let destination = cap_dir(&dst_path);
            let labeler = FakeLabeler::default();
            if reflink {
                preserve_var_reflink_mounts_labeled(
                    &source,
                    &destination,
                    &[],
                    &BTreeSet::new(),
                    Some(&labeler),
                )?;
            } else {
                preserve_var_copy_mounts_labeled(
                    &source,
                    &destination,
                    &[],
                    &BTreeSet::new(),
                    Some(&labeler),
                )?;
            }

            assert_eq!(fs::read(dst_path.join("state/existing"))?, b"seeded winner");
            let lookups = labeler.lookups.lock().unwrap();
            assert!(
                lookups
                    .iter()
                    .all(|path| path.starts_with(VAR_LOGICAL_ROOT))
            );
            assert!(lookups.iter().all(|path| {
                !path
                    .as_os_str()
                    .as_bytes()
                    .windows(b".bootc-preserve-var.".len())
                    .any(|window| window == b".bootc-preserve-var.")
            }));
            assert!(lookups.contains(&PathBuf::from("/var/state/new")));
            assert!(!lookups.contains(&PathBuf::from("/var/state/existing")));
            assert!(!lookups.contains(&PathBuf::from("/var/state")));
            assert!(lookups.contains(&PathBuf::from("/var/link-to-state")));
            assert!(!lookups.contains(&PathBuf::from("/var/link-to-state/new")));
            assert!(
                lookups
                    .iter()
                    .any(|path| path.as_os_str().as_bytes().ends_with(&[b'n', 0xff]))
            );
        }
        Ok(())
    }

    #[test]
    fn unmatched_mount_placeholders_are_allowed_without_walking_into_them() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("lib/nfs/rpc_pipefs"))?;
        fs::write(
            src_path.join("lib/nfs/rpc_pipefs/mounted-only"),
            b"not copied",
        )?;
        fs::create_dir_all(src_path.join("tree"))?;
        fs::write(src_path.join("tree/file-bound"), b"")?;
        fs::write(src_path.join("tree/sibling"), b"copied")?;
        fs::create_dir(&dst_path)?;
        let source = cap_dir(&src_path);
        let destination = cap_dir(&dst_path);
        let labeler = FakeLabeler {
            no_match: BTreeSet::from([
                PathBuf::from("/var/lib/nfs/rpc_pipefs"),
                PathBuf::from("/var/tree/file-bound"),
            ]),
            ..FakeLabeler::default()
        };
        let mountpoints = BTreeSet::from([
            PathBuf::from("lib/nfs/rpc_pipefs"),
            PathBuf::from("tree/file-bound"),
        ]);

        preserve_var_copy_mounts_labeled(&source, &destination, &[], &mountpoints, Some(&labeler))?;

        assert_eq!(
            fs::read_dir(dst_path.join("lib/nfs/rpc_pipefs"))?.count(),
            0
        );
        assert_eq!(fs::read(dst_path.join("tree/file-bound"))?, b"");
        let lookups = labeler.lookups.lock().unwrap();
        assert!(lookups.contains(&PathBuf::from("/var/lib/nfs/rpc_pipefs")));
        assert!(lookups.contains(&PathBuf::from("/var/tree")));
        assert!(lookups.contains(&PathBuf::from("/var/tree/sibling")));
        assert!(lookups.contains(&PathBuf::from("/var/tree/file-bound")));
        assert!(!lookups.contains(&PathBuf::from("/var/lib/nfs/rpc_pipefs/mounted-only")));
        let applied = labeler.applied.lock().unwrap();
        assert!(!applied.contains(&PathBuf::from("/var/lib/nfs/rpc_pipefs")));
        assert!(!applied.contains(&PathBuf::from("/var/tree/file-bound")));

        let matched_dst_path = temp.path().join("dst-matched");
        fs::create_dir(&matched_dst_path)?;
        let matched_labeler = FakeLabeler::default();
        preserve_var_copy_mounts_labeled(
            &source,
            &cap_dir(&matched_dst_path),
            &[],
            &mountpoints,
            Some(&matched_labeler),
        )?;
        let applied = matched_labeler.applied.lock().unwrap();
        assert!(applied.contains(&PathBuf::from("/var/lib/nfs/rpc_pipefs")));
        assert!(applied.contains(&PathBuf::from("/var/tree/file-bound")));
        assert!(!applied.contains(&PathBuf::from("/var/lib/nfs/rpc_pipefs/mounted-only")));
        Ok(())
    }

    #[test]
    fn unmatched_nonempty_mountpoint_directory_fails_before_publish() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination_path = temp.path().join("destination");
        fs::create_dir(&destination_path)?;
        let destination = cap_dir(&destination_path);
        let labeler = FakeLabeler {
            no_match: BTreeSet::from([PathBuf::from("/var/lib/nfs/rpc_pipefs")]),
            ..FakeLabeler::default()
        };
        let mountpoints = BTreeSet::from([PathBuf::from("lib/nfs/rpc_pipefs")]);

        let error = with_staging_dir(&destination, |_, staging| {
            staging.create_dir_all("lib/nfs/rpc_pipefs")?;
            staging.write("lib/nfs/rpc_pipefs/unexpected-child", b"not empty")?;

            let names = [OsStr::new("lib")];
            relabel_staged_names(&labeler, staging, &names, Path::new(""), &mountpoints)?;
            for name in names {
                publish_staged_entry(staging, &destination, name, Path::new(name))?;
            }
            Ok(())
        })
        .unwrap_err();

        assert!(
            format!("{error:#}")
                .contains("No SELinux policy label for \"/var/lib/nfs/rpc_pipefs\"")
        );
        assert_eq!(fs::read_dir(&destination_path)?.count(), 0);
        Ok(())
    }

    #[test]
    fn unmatched_label_for_ordinary_files_fails_before_publish() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for (name, contents) in [
            ("ordinary-empty", b"".as_slice()),
            ("ordinary-data", b"data"),
        ] {
            let src_path = temp.path().join(format!("src-{name}"));
            let dst_path = temp.path().join(format!("dst-{name}"));
            fs::create_dir(&src_path)?;
            fs::create_dir(&dst_path)?;
            fs::write(src_path.join(name), contents)?;
            let labeler = FakeLabeler {
                no_match: BTreeSet::from([PathBuf::from(format!("/var/{name}"))]),
                ..FakeLabeler::default()
            };

            let error = preserve_var_copy_mounts_labeled(
                &cap_dir(&src_path),
                &cap_dir(&dst_path),
                &[],
                &BTreeSet::new(),
                Some(&labeler),
            )
            .unwrap_err();

            assert!(
                format!("{error:#}")
                    .contains(&format!("No SELinux policy label for \"/var/{name}\""))
            );
            assert_eq!(fs::read_dir(dst_path)?.count(), 0);
        }
        Ok(())
    }

    #[test]
    fn label_failure_cleans_stage_and_does_not_publish_for_both_strategies() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir(&src_path)?;
        fs::write(src_path.join("new-entry"), b"state")?;
        let source = cap_dir(&src_path);

        for (failure, fail_lookup, fail_apply) in [("lookup", true, false), ("apply", false, true)]
        {
            for (strategy, reflink) in [("copy", false), ("reflink", true)] {
                let dst_path = temp.path().join(format!("dst-{failure}-{strategy}"));
                fs::create_dir(&dst_path)?;
                let destination = cap_dir(&dst_path);
                let labeler = FakeLabeler {
                    fail_lookup,
                    fail_apply,
                    ..FakeLabeler::default()
                };
                let error = if reflink {
                    preserve_var_reflink_mounts_labeled(
                        &source,
                        &destination,
                        &[],
                        &BTreeSet::new(),
                        Some(&labeler),
                    )
                } else {
                    preserve_var_copy_mounts_labeled(
                        &source,
                        &destination,
                        &[],
                        &BTreeSet::new(),
                        Some(&labeler),
                    )
                }
                .unwrap_err();
                let expected_error = if fail_lookup {
                    "SELinux policy lookup failure"
                } else {
                    "SELinux label application failure"
                };
                assert!(format!("{error:#}").contains(expected_error));
                assert_eq!(fs::read_dir(&dst_path)?.count(), 0);
            }
        }
        Ok(())
    }

    #[test]
    fn hardlinked_paths_require_matching_labels_before_publication() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir(&src_path)?;
        fs::write(src_path.join("alias-a"), b"shared state")?;
        fs::hard_link(src_path.join("alias-a"), src_path.join("alias-b"))?;
        let source = cap_dir(&src_path);

        let mismatch_path = temp.path().join("dst-mismatch");
        fs::create_dir(&mismatch_path)?;
        let mismatch_destination = cap_dir(&mismatch_path);
        let mismatch_labeler = FakeLabeler {
            different_labels: true,
            ..FakeLabeler::default()
        };
        let error = preserve_var_copy_mounts_labeled(
            &source,
            &mismatch_destination,
            &[],
            &BTreeSet::new(),
            Some(&mismatch_labeler),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("resolve to different SELinux labels"));
        assert!(mismatch_labeler.applied.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(&mismatch_path)?.count(), 0);

        let missing_path = temp.path().join("dst-missing-label");
        fs::create_dir(&missing_path)?;
        let missing_destination = cap_dir(&missing_path);
        let missing_labeler = FakeLabeler {
            no_match: BTreeSet::from([PathBuf::from("/var/alias-b")]),
            ..FakeLabeler::default()
        };
        let error = preserve_var_copy_mounts_labeled(
            &source,
            &missing_destination,
            &[],
            &BTreeSet::new(),
            Some(&missing_labeler),
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("No SELinux policy label for \"/var/alias-b\""));
        assert!(missing_labeler.applied.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(&missing_path)?.count(), 0);

        let matching_path = temp.path().join("dst-matching");
        fs::create_dir(&matching_path)?;
        let matching_destination = cap_dir(&matching_path);
        let matching_labeler = FakeLabeler::default();
        preserve_var_copy_mounts_labeled(
            &source,
            &matching_destination,
            &[],
            &BTreeSet::new(),
            Some(&matching_labeler),
        )?;
        let alias_a = fs::metadata(matching_path.join("alias-a"))?;
        let alias_b = fs::metadata(matching_path.join("alias-b"))?;
        assert_eq!(alias_a.ino(), alias_b.ino());
        let applied = matching_labeler.applied.lock().unwrap();
        assert!(applied.contains(&PathBuf::from("/var/alias-a")));
        assert!(applied.contains(&PathBuf::from("/var/alias-b")));
        Ok(())
    }

    #[test]
    fn exclusions_are_relative_and_normalized() {
        assert_eq!(
            validate_exclusions(&["lib/rpm/".into()]).unwrap(),
            ["lib/rpm"]
        );
        assert!(validate_exclusions(&["../etc".into()]).is_err());
        assert!(validate_exclusions(&["/etc".into()]).is_err());
        assert!(validate_exclusions(&["lib/containers/storage".into()]).is_err());
    }

    #[test]
    fn migration_plan_preflights_source_and_combines_exclusions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("var");
        fs::create_dir(&src_var)?;
        fs::write(src_var.join("sentinel"), b"source remains untouched")?;

        let plan = VarMigrationPlan::prepare(&src_var, &["lib/rpm".to_string()])?;
        assert_eq!(plan.src_var, fs::canonicalize(&src_var)?);
        assert_eq!(
            plan.exclusions,
            ["tmp", "cache", "log/journal", "lib/containers", "lib/rpm"]
        );
        assert_eq!(
            fs::read(src_var.join("sentinel"))?,
            b"source remains untouched"
        );

        let error = VarMigrationPlan::prepare(&temp.path().join("missing"), &[]).unwrap_err();
        assert!(
            format!("{error:#}").contains("Canonicalizing source /var"),
            "{error:#}"
        );
        Ok(())
    }

    #[test]
    fn preflight_checks_only_reachable_mountpoint_types() -> Result<()> {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir()?;
        let src_var = temp.path().join("var");
        fs::create_dir_all(src_var.join("directory"))?;
        fs::write(src_var.join("file"), b"")?;
        symlink("file", src_var.join("symlink"))?;
        let mounts = BTreeSet::from([
            PathBuf::from("directory"),
            PathBuf::from("file"),
            PathBuf::from("symlink"),
            PathBuf::from("tmp/excluded"),
            PathBuf::from("directory/nested"),
        ]);

        let error = validate_mountpoint_types(&src_var, &["tmp".to_string()], &mounts).unwrap_err();
        assert!(format!("{error:#}").contains("/var/symlink"));
        validate_mountpoint_types(
            &src_var,
            &["tmp".to_string(), "symlink".to_string()],
            &mounts,
        )?;
        Ok(())
    }

    #[test]
    fn deployment_var_is_stateroot_var() {
        let deploy = Path::new("/sysroot/ostree/deploy/default/deploy/checksum.0");
        assert_eq!(
            deployment_var_path(deploy).unwrap(),
            Path::new("/sysroot/ostree/deploy/default/var")
        );
    }

    #[test]
    fn directory_metadata_restoration_accepts_path_capability() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir(&src_path)?;
        fs::create_dir(&dst_path)?;
        fs::set_permissions(&src_path, fs::Permissions::from_mode(0o751))?;

        let source = cap_dir(&src_path);
        let has_user_xattr = source
            .setxattr(".", "user.bootc_path_fd", b"metadata")
            .is_ok();
        let destination = cap_dir_path(&dst_path);
        let snapshot = snapshot_directory_metadata(&source)?;
        restore_directory_metadata(&destination, &snapshot)?;
        assert_eq!(
            fs::metadata(&dst_path)?.permissions().mode() & 0o7777,
            snapshot.metadata.mode() & 0o7777
        );
        if has_user_xattr {
            assert_eq!(
                destination.getxattr(".", "user.bootc_path_fd")?,
                Some(b"metadata".to_vec())
            );
        }

        restore_directory_timestamps(&destination, &snapshot.metadata)?;
        let restored = fs::metadata(&dst_path)?;
        assert_eq!(restored.atime(), snapshot.metadata.atime());
        assert_eq!(restored.atime_nsec(), snapshot.metadata.atime_nsec());
        assert_eq!(restored.mtime(), snapshot.metadata.mtime());
        assert_eq!(restored.mtime_nsec(), snapshot.metadata.mtime_nsec());
        Ok(())
    }

    #[test]
    fn both_copy_strategies_leave_nested_mountpoints_empty() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("lib/bound"))?;
        fs::create_dir_all(src_path.join("lib/sibling"))?;
        fs::write(src_path.join("lib/file-bound"), b"do not migrate")?;
        fs::write(
            src_path.join("lib/bound/mounted-sentinel"),
            b"do not migrate",
        )?;
        fs::write(src_path.join("lib/sibling/sentinel"), b"migrate")?;
        fs::create_dir(&dst_path)?;
        let mounts = BTreeSet::from([PathBuf::from("lib/bound"), PathBuf::from("lib/file-bound")]);
        let src = cap_dir(&src_path);
        let dst = cap_dir(&dst_path);

        preserve_var_copy_mounts(&src, &dst, &[], &mounts)?;
        assert!(dst_path.join("lib/bound").is_dir());
        assert_eq!(fs::read_dir(dst_path.join("lib/bound"))?.count(), 0);
        assert_eq!(fs::read(dst_path.join("lib/file-bound"))?, b"");
        assert_eq!(fs::read(dst_path.join("lib/sibling/sentinel"))?, b"migrate");

        let excluded_dst_path = temp.path().join("excluded-dst");
        fs::create_dir(&excluded_dst_path)?;
        preserve_var_copy_mounts(
            &src,
            &cap_dir(&excluded_dst_path),
            &["lib/bound".into()],
            &mounts,
        )?;
        assert!(!excluded_dst_path.join("lib/bound").exists());

        let reflink_dst = temp.path().join("reflink-dst");
        fs::create_dir(&reflink_dst)?;
        let reflink_dst = cap_dir(&reflink_dst);
        if supports_reflink(&src, &reflink_dst)? {
            preserve_var_reflink_mounts(&src, &reflink_dst, &[], &mounts)?;
            assert!(reflink_dst.symlink_metadata("lib/bound")?.is_dir());
            assert_eq!(
                fs::read_dir(temp.path().join("reflink-dst/lib/bound"))?.count(),
                0
            );
            assert_eq!(
                fs::read(temp.path().join("reflink-dst/lib/file-bound"))?,
                b""
            );
            assert_eq!(
                fs::read(temp.path().join("reflink-dst/lib/sibling/sentinel"))?,
                b"migrate"
            );
        }
        Ok(())
    }

    #[test]
    fn split_directories_and_mountpoint_placeholders_keep_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("lib/bound"))?;
        fs::create_dir(&dst_path)?;
        fs::set_permissions(src_path.join("lib"), fs::Permissions::from_mode(0o751))?;
        fs::set_permissions(
            src_path.join("lib/bound"),
            fs::Permissions::from_mode(0o711),
        )?;
        // Old atimes make traversal update them on relatime filesystems; the
        // copy must use the metadata captured before reading child entries.
        let expected_atime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_001);
        let expected_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_002);
        for path in [src_path.join("lib"), src_path.join("lib/bound")] {
            fs::File::open(path)?.set_times(
                fs::FileTimes::new()
                    .set_accessed(expected_atime)
                    .set_modified(expected_mtime),
            )?;
        }

        let src = cap_dir(&src_path);
        let dst = cap_dir(&dst_path);
        let xattrs_supported = src
            .setxattr("lib", "user.bootc_migrate_test", b"parent")
            .is_ok()
            && src
                .setxattr("lib/bound", "user.bootc_migrate_test", b"placeholder")
                .is_ok();
        preserve_var_copy_mounts(
            &src,
            &dst,
            &[],
            &BTreeSet::from([PathBuf::from("lib/bound")]),
        )?;

        for (source, destination, expected_mode, expected_xattr) in [
            ("lib", "lib", 0o751, b"parent".as_slice()),
            ("lib/bound", "lib/bound", 0o711, b"placeholder".as_slice()),
        ] {
            let source_metadata = fs::metadata(src_path.join(source))?;
            let destination_metadata = fs::metadata(dst_path.join(destination))?;
            assert_eq!(destination_metadata.mode() & 0o7777, expected_mode);
            assert_eq!(destination_metadata.uid(), source_metadata.uid());
            assert_eq!(destination_metadata.gid(), source_metadata.gid());
            assert_eq!(
                destination_metadata.atime(),
                expected_atime
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs() as i64
            );
            assert_eq!(
                destination_metadata.mtime(),
                expected_mtime
                    .duration_since(SystemTime::UNIX_EPOCH)?
                    .as_secs() as i64
            );
            assert_eq!(destination_metadata.atime_nsec(), 0);
            assert_eq!(destination_metadata.mtime_nsec(), 0);
            if xattrs_supported {
                assert_eq!(
                    dst.getxattr(destination, "user.bootc_migrate_test")?,
                    Some(expected_xattr.to_vec())
                );
            }
        }
        Ok(())
    }

    #[test]
    fn split_directory_xattrs_match_source_exactly_when_supported() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir(&src_path)?;
        fs::create_dir(&dst_path)?;
        let source = cap_dir(&src_path);
        let destination = cap_dir(&dst_path);
        if source
            .setxattr(".", "user.bootc_expected", b"source")
            .is_err()
            || destination
                .setxattr(".", "user.bootc_inherited", b"extra")
                .is_err()
        {
            return Ok(());
        }

        let snapshot = snapshot_directory_metadata(&source)?;
        restore_directory_metadata(&destination, &snapshot)?;

        assert_eq!(
            destination.getxattr(".", "user.bootc_expected")?,
            Some(b"source".to_vec())
        );
        assert_eq!(destination.getxattr(".", "user.bootc_inherited")?, None);
        Ok(())
    }

    #[test]
    fn apply_xattrs_exact_preserves_destination_selinux_when_source_lacks_it() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("destination");
        fs::write(&path, b"")?;
        let destination = cap_dir(temp.path());
        if destination
            .setxattr("destination", SELINUX_XATTR, b"test-label")
            .is_err()
        {
            // Some test filesystems or unprivileged environments cannot set
            // security.selinux; exercise the behavior where supported.
            return Ok(());
        }

        let file = fs::File::open(&path)?;
        apply_xattrs_exact(&file, &[])?;
        assert_eq!(
            destination.getxattr("destination", SELINUX_XATTR)?,
            Some(b"test-label".to_vec())
        );
        Ok(())
    }

    #[test]
    fn target_policy_placeholder_xattrs_do_not_copy_source_selinux() -> Result<()> {
        let source_xattrs: Vec<(std::ffi::OsString, Vec<u8>)> = vec![
            (SELINUX_XATTR.into(), b"source-label".to_vec()),
            ("user.bootc_placeholder".into(), b"source".to_vec()),
        ];
        let filtered = source_xattrs
            .iter()
            .filter(|(name, _)| should_copy_placeholder_xattr(name, true))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(filtered.len(), 1);
        assert_eq!(
            filtered[0].0,
            std::ffi::OsString::from("user.bootc_placeholder")
        );
        assert_eq!(
            source_xattrs
                .iter()
                .filter(|(name, _)| should_copy_placeholder_xattr(name, false))
                .count(),
            source_xattrs.len()
        );

        let temp = tempfile::tempdir()?;
        let path = temp.path().join("placeholder");
        fs::write(&path, b"")?;
        let parent = cap_dir(temp.path());
        if parent
            .setxattr("placeholder", SELINUX_XATTR, b"inherited-label")
            .is_ok()
        {
            let file = fs::File::open(&path)?;
            apply_xattrs_exact(&file, &filtered)?;
            assert_eq!(
                parent.getxattr("placeholder", SELINUX_XATTR)?,
                Some(b"inherited-label".to_vec())
            );
        }
        Ok(())
    }

    #[test]
    fn filtered_copy_does_not_change_existing_destination_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("tree/excluded"))?;
        fs::write(src_path.join("tree/sentinel"), b"source")?;
        fs::write(src_path.join("tree/new-child"), b"new child")?;
        fs::write(src_path.join("root-new-child"), b"new root child")?;
        fs::create_dir_all(dst_path.join("tree"))?;
        fs::write(dst_path.join("tree/sentinel"), b"destination")?;
        fs::set_permissions(src_path.join("tree"), fs::Permissions::from_mode(0o751))?;
        fs::set_permissions(&dst_path, fs::Permissions::from_mode(0o710))?;
        fs::set_permissions(dst_path.join("tree"), fs::Permissions::from_mode(0o700))?;
        let expected_atime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_101);
        let expected_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_102);
        let expected_root_atime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_104);
        let expected_root_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_103);
        fs::File::open(dst_path.join("tree"))?.set_times(
            fs::FileTimes::new()
                .set_accessed(expected_atime)
                .set_modified(expected_mtime),
        )?;
        fs::File::open(&dst_path)?.set_times(
            fs::FileTimes::new()
                .set_accessed(expected_root_atime)
                .set_modified(expected_root_mtime),
        )?;
        let destination = cap_dir(&dst_path);
        let xattrs_supported = destination
            .setxattr("tree", "user.bootc_migrate_test", b"existing")
            .is_ok();
        let expected_owner = fs::metadata(dst_path.join("tree"))?;

        preserve_var_copy_mounts(
            &cap_dir(&src_path),
            &destination,
            &["tree/excluded".into()],
            &BTreeSet::new(),
        )?;

        let destination_metadata = fs::metadata(dst_path.join("tree"))?;
        assert_eq!(destination_metadata.mode() & 0o7777, 0o700);
        assert_eq!(destination_metadata.uid(), expected_owner.uid());
        assert_eq!(destination_metadata.gid(), expected_owner.gid());
        assert_eq!(
            destination_metadata.atime(),
            expected_atime
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs() as i64
        );
        assert_eq!(
            destination_metadata.mtime(),
            expected_mtime
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs() as i64
        );
        assert_eq!(fs::read(dst_path.join("tree/sentinel"))?, b"destination");
        assert_eq!(fs::read(dst_path.join("tree/new-child"))?, b"new child");
        assert_eq!(
            fs::read(dst_path.join("root-new-child"))?,
            b"new root child"
        );
        assert_eq!(fs::read_dir(dst_path.join("tree"))?.count(), 2);
        assert_eq!(destination_metadata.modified()?, expected_mtime);

        let root_metadata = fs::metadata(&dst_path)?;
        assert_eq!(root_metadata.mode() & 0o7777, 0o710);
        assert_eq!(
            root_metadata.atime(),
            expected_root_atime
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_secs() as i64
        );
        assert_eq!(root_metadata.modified()?, expected_root_mtime);
        if xattrs_supported {
            assert_eq!(
                destination.getxattr("tree", "user.bootc_migrate_test")?,
                Some(b"existing".to_vec())
            );
        }
        Ok(())
    }

    #[test]
    fn staged_directory_collision_merges_missing_children_without_clobbering() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let destination_path = temp.path().join("destination");
        fs::create_dir(&destination_path)?;
        let destination = cap_dir(&destination_path);
        with_staging_dir(&destination, |_, staging| {
            staging.create_dir("tree")?;
            staging.write("tree/existing", b"staged collision")?;
            staging.write("tree/missing", b"new child")?;

            // Simulate a concurrent creator winning after staging completed.
            fs::create_dir(destination_path.join("tree"))?;
            fs::write(destination_path.join("tree/existing"), b"destination")?;
            fs::set_permissions(
                destination_path.join("tree"),
                fs::Permissions::from_mode(0o700),
            )?;
            let destination_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_301);
            fs::File::open(destination_path.join("tree"))?
                .set_times(fs::FileTimes::new().set_modified(destination_mtime))?;
            let expected_owner = fs::metadata(destination_path.join("tree"))?;

            assert!(!publish_staged_entry(
                staging,
                &destination,
                OsStr::new("tree"),
                Path::new("tree")
            )?);
            assert_eq!(
                fs::read(destination_path.join("tree/existing"))?,
                b"destination"
            );
            assert_eq!(
                fs::read(destination_path.join("tree/missing"))?,
                b"new child"
            );

            let metadata = fs::metadata(destination_path.join("tree"))?;
            assert_eq!(metadata.mode() & 0o7777, 0o700);
            assert_eq!(metadata.uid(), expected_owner.uid());
            assert_eq!(metadata.gid(), expected_owner.gid());
            assert_eq!(metadata.modified()?, destination_mtime);
            Ok(())
        })?;
        Ok(())
    }

    #[test]
    fn unfiltered_directory_collisions_preserve_destination_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir_all(src_path.join("state"))?;
        fs::write(src_path.join("state/existing"), b"source")?;
        fs::write(src_path.join("state/new"), b"new")?;
        fs::write(src_path.join("collision-file"), b"source collision")?;
        fs::create_dir(src_path.join("directory-vs-file"))?;
        fs::write(src_path.join("directory-vs-file/new"), b"must not replace")?;
        fs::set_permissions(src_path.join("state"), fs::Permissions::from_mode(0o751))?;
        let source_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_201);
        fs::File::open(src_path.join("state"))?
            .set_times(fs::FileTimes::new().set_modified(source_mtime))?;

        let src = cap_dir(&src_path);
        for (strategy, reflink) in [("copy", false), ("reflink", true)] {
            let dst_path = temp.path().join(format!("dst-{strategy}"));
            fs::create_dir_all(dst_path.join("state"))?;
            fs::write(dst_path.join("state/existing"), b"destination")?;
            fs::write(dst_path.join("collision-file"), b"keep collision")?;
            fs::write(dst_path.join("directory-vs-file"), b"keep file")?;
            fs::set_permissions(dst_path.join("state"), fs::Permissions::from_mode(0o700))?;
            let destination_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_600_000_202);
            fs::File::open(dst_path.join("state"))?
                .set_times(fs::FileTimes::new().set_modified(destination_mtime))?;
            let dst = cap_dir(&dst_path);
            if reflink && !supports_reflink(&src, &dst)? {
                continue;
            }

            if reflink {
                preserve_var_reflink(&src, &dst, &[])?;
            } else {
                preserve_var_copy(&src, &dst, &[])?;
            }

            let destination_metadata = fs::metadata(dst_path.join("state"))?;
            assert_eq!(destination_metadata.mode() & 0o7777, 0o700);
            assert_eq!(destination_metadata.modified()?, destination_mtime);
            assert_eq!(fs::read(dst_path.join("state/existing"))?, b"destination");
            assert_eq!(fs::read(dst_path.join("state/new"))?, b"new");
            assert_eq!(
                fs::read(dst_path.join("collision-file"))?,
                b"keep collision"
            );
            assert_eq!(fs::read(dst_path.join("directory-vs-file"))?, b"keep file");
            assert!(!dst_path.join("directory-vs-file/new").exists());
        }
        Ok(())
    }

    #[test]
    fn failed_copy_batch_is_cleaned_and_can_be_retried() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir(&src_path)?;
        fs::write(src_path.join("first"), b"linked data")?;
        fs::hard_link(src_path.join("first"), src_path.join("second"))?;
        let src = cap_dir(&src_path);

        let failing_cp = temp.path().join("cp-fails-after-copy");
        fs::write(
            &failing_cp,
            b"#!/bin/sh\nreflink=no\nwhile [ \"$1\" != -- ]; do\n  [ \"$1\" = --reflink=auto ] && reflink=yes\n  shift\ndone\nshift\nsource=$1\nshift\nwhile [ \"$#\" -gt 1 ]; do shift; done\ndestination=$1\nif [ \"$reflink\" = yes ]; then\n  /bin/cp --reflink=auto -a -- \"$source\" \"$destination\"\nelse\n  /bin/cp -a -- \"$source\" \"$destination\"\nfi\nexit 1\n",
        )?;
        fs::set_permissions(&failing_cp, fs::Permissions::from_mode(0o755))?;

        for (strategy, reflink) in [("copy", false), ("reflink", true)] {
            let dst_path = temp.path().join(format!("dst-{strategy}"));
            fs::create_dir(&dst_path)?;
            let dst = cap_dir(&dst_path);
            if reflink && !supports_reflink(&src, &dst)? {
                continue;
            }

            let error = copy_var_filtered(
                &src,
                &dst,
                Path::new(""),
                &[],
                &BTreeSet::new(),
                reflink,
                false,
                None,
                false,
                failing_cp.as_os_str(),
            );
            assert!(error.is_err());
            assert_eq!(fs::read_dir(&dst_path)?.count(), 0);

            if reflink {
                preserve_var_reflink(&src, &dst, &[])?;
            } else {
                preserve_var_copy(&src, &dst, &[])?;
            }
            let first = fs::metadata(dst_path.join("first"))?;
            let second = fs::metadata(dst_path.join("second"))?;
            assert_eq!(first.ino(), second.ino());
            assert_eq!(fs::read(dst_path.join("first"))?, b"linked data");
        }
        Ok(())
    }

    #[test]
    fn reflink_copy_uses_auto_fallback_for_individual_files() {
        assert_eq!(CP_REFLINK_OPTIONS, ["--reflink=auto", "-a"]);
    }

    #[test]
    fn mountpoint_placeholders_reuse_seeded_destinations_and_check_type() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        fs::create_dir_all(src_path.join("directory-mount"))?;
        fs::write(src_path.join("file-mount"), b"mounted data")?;
        let src = cap_dir(&src_path);

        for (strategy, reflink) in [("copy", false), ("reflink", true)] {
            let dst_path = temp.path().join(format!("dst-{strategy}"));
            fs::create_dir(&dst_path)?;
            let dst = cap_dir(&dst_path);
            if reflink && !supports_reflink(&src, &dst)? {
                continue;
            }

            fs::create_dir(dst_path.join("directory-mount"))?;
            fs::write(dst_path.join("file-mount"), b"")?;
            let mounts = BTreeSet::from([
                PathBuf::from("directory-mount"),
                PathBuf::from("file-mount"),
            ]);
            if reflink {
                preserve_var_reflink_mounts(&src, &dst, &[], &mounts)?;
                preserve_var_reflink_mounts(&src, &dst, &[], &mounts)?;
            } else {
                preserve_var_copy_mounts(&src, &dst, &[], &mounts)?;
                preserve_var_copy_mounts(&src, &dst, &[], &mounts)?;
            }
            assert_eq!(fs::read_dir(dst_path.join("directory-mount"))?.count(), 0);
            assert_eq!(fs::metadata(dst_path.join("file-mount"))?.len(), 0);

            // Image-seeded content at a destination that will be hidden by
            // the mount is safe to retain when its type matches.
            fs::write(dst_path.join("directory-mount/sentinel"), b"keep")?;
            fs::write(dst_path.join("file-mount"), b"keep file")?;
            if reflink {
                preserve_var_reflink_mounts(&src, &dst, &[], &mounts)?;
            } else {
                preserve_var_copy_mounts(&src, &dst, &[], &mounts)?;
            }
            assert_eq!(
                fs::read(dst_path.join("directory-mount/sentinel"))?,
                b"keep"
            );
            assert_eq!(fs::read(dst_path.join("file-mount"))?, b"keep file");

            let wrong_type = temp.path().join(format!("wrong-type-{strategy}"));
            fs::create_dir(&wrong_type)?;
            fs::write(wrong_type.join("directory-mount"), b"keep wrong type")?;
            fs::create_dir(wrong_type.join("file-mount"))?;
            fs::write(wrong_type.join("file-mount/sentinel"), b"keep wrong type")?;
            let wrong_dst = cap_dir(&wrong_type);
            let error = if reflink {
                preserve_var_reflink_mounts(&src, &wrong_dst, &[], &mounts)
            } else {
                preserve_var_copy_mounts(&src, &wrong_dst, &[], &mounts)
            };
            assert!(error.is_err());
            assert_eq!(
                fs::read(wrong_type.join("directory-mount"))?,
                b"keep wrong type"
            );
            assert_eq!(
                fs::read(wrong_type.join("file-mount/sentinel"))?,
                b"keep wrong type"
            );
        }
        Ok(())
    }

    #[test]
    fn mountpoint_placeholders_fail_without_reusing_existing_destinations() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("directory-mount"))?;
        fs::write(src_path.join("file-mount"), b"source")?;
        fs::create_dir_all(dst_path.join("directory-mount"))?;
        fs::write(dst_path.join("directory-mount/sentinel"), b"keep")?;
        fs::create_dir(dst_path.join("file-mount"))?;
        fs::write(dst_path.join("file-mount/sentinel"), b"also keep")?;

        let src = cap_dir(&src_path);
        let dst = cap_dir(&dst_path);
        assert!(
            create_mountpoint_placeholder(&src, &dst, OsStr::new("directory-mount"), false)
                .is_err()
        );
        assert!(
            create_mountpoint_placeholder(&src, &dst, OsStr::new("file-mount"), false).is_err()
        );
        assert_eq!(
            fs::read(dst_path.join("directory-mount/sentinel"))?,
            b"keep"
        );
        assert_eq!(
            fs::read(dst_path.join("file-mount/sentinel"))?,
            b"also keep"
        );
        Ok(())
    }

    #[test]
    fn destination_directory_symlinks_are_rejected_without_following() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("target");
        fs::create_dir(&target)?;
        fs::write(target.join("sentinel"), b"unchanged")?;

        let var_link = temp.path().join("var-link");
        symlink(&target, &var_link)?;
        assert!(open_or_create_var_dir(&var_link).is_err());

        let parent_path = temp.path().join("parent");
        fs::create_dir(&parent_path)?;
        symlink(&target, parent_path.join("child-link"))?;
        let parent = cap_dir(&parent_path);
        assert!(open_or_create_child_dir(&parent, OsStr::new("child-link")).is_err());

        let src_path = temp.path().join("src");
        fs::create_dir(&src_path)?;
        fs::create_dir(src_path.join("mount"))?;
        symlink(&target, parent_path.join("mount"))?;
        assert!(
            create_mountpoint_placeholder(&cap_dir(&src_path), &parent, OsStr::new("mount"), false)
                .is_err()
        );

        assert_eq!(fs::read(target.join("sentinel"))?, b"unchanged");
        assert_eq!(fs::read_dir(target)?.count(), 1);
        Ok(())
    }

    #[test]
    fn plain_copy_skips_multiple_children_under_parent() -> Result<()> {
        let exclusions = ["tmp".into(), "log/journal".into(), "log/private".into()];

        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("tmp"))?;
        fs::create_dir_all(src_path.join("log/journal"))?;
        fs::create_dir_all(src_path.join("log/private"))?;
        fs::create_dir_all(src_path.join("log/keep"))?;
        fs::write(src_path.join("tmp/ignored"), b"tmp")?;
        fs::write(src_path.join("log/journal/ignored"), b"journal")?;
        fs::write(src_path.join("log/private/ignored"), b"private")?;
        fs::write(src_path.join("log/keep/preserved"), b"keep")?;
        fs::hard_link(
            src_path.join("log/keep/preserved"),
            src_path.join("log/keep/preserved-hardlink"),
        )?;
        fs::create_dir(&dst_path)?;

        preserve_var_copy(&cap_dir(&src_path), &cap_dir(&dst_path), &exclusions)?;

        assert!(!dst_path.join("tmp").exists());
        assert!(!dst_path.join("log/journal").exists());
        assert!(!dst_path.join("log/private").exists());
        assert_eq!(fs::read(dst_path.join("log/keep/preserved"))?, b"keep");
        assert_eq!(
            fs::metadata(dst_path.join("log/keep/preserved"))?.ino(),
            fs::metadata(dst_path.join("log/keep/preserved-hardlink"))?.ino()
        );
        Ok(())
    }

    #[test]
    fn reflink_strategy_skips_multiple_children_under_parent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("log/journal"))?;
        fs::create_dir_all(src_path.join("log/private"))?;
        fs::create_dir_all(src_path.join("log/keep"))?;
        fs::write(src_path.join("log/journal/ignored"), b"journal")?;
        fs::write(src_path.join("log/private/ignored"), b"private")?;
        fs::write(src_path.join("log/keep/preserved"), b"keep")?;
        fs::create_dir(&dst_path)?;
        let src = cap_dir(&src_path);
        let dst = cap_dir(&dst_path);
        let supports_reflink = supports_reflink(&src, &dst)?;
        if !supports_reflink {
            fs::remove_file(src_path.join("log/keep/preserved"))?;
            fs::remove_dir(src_path.join("log/keep"))?;
        }

        // Exercise Strategy C's exclusion routing on every filesystem and, if
        // available, its reflink copy of a retained sibling.
        preserve_var_reflink(&src, &dst, &["log/journal".into(), "log/private".into()])?;

        assert!(!dst_path.join("log/journal").exists());
        assert!(!dst_path.join("log/private").exists());
        assert_eq!(
            dst_path.join("log/keep/preserved").exists(),
            supports_reflink
        );
        Ok(())
    }

    #[test]
    fn copy_preserves_symlink_without_traversing_target() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        let outside = temp.path().join("outside");
        fs::create_dir(&src_path)?;
        fs::create_dir(&dst_path)?;
        fs::create_dir(&outside)?;
        fs::write(outside.join("sentinel"), b"outside")?;
        symlink(&outside, src_path.join("escape"))?;

        preserve_var_copy(
            &cap_dir(&src_path),
            &cap_dir(&dst_path),
            &["escape/sentinel".into()],
        )?;

        let copied = fs::symlink_metadata(dst_path.join("escape"))?;
        assert!(copied.file_type().is_symlink());
        assert_eq!(fs::read_link(dst_path.join("escape"))?, outside);
        // The target remains outside the destination tree; it was not copied.
        assert!(!dst_path.join("sentinel").exists());
        Ok(())
    }

    #[test]
    fn copy_preserves_archive_metadata_and_hardlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        let src_state = src_path.join("state");
        fs::create_dir_all(&src_state)?;
        fs::create_dir(&dst_path)?;
        fs::write(src_state.join("one"), b"contents")?;
        fs::hard_link(src_state.join("one"), src_state.join("two"))?;
        fs::set_permissions(&src_state, fs::Permissions::from_mode(0o751))?;
        fs::set_permissions(src_state.join("one"), fs::Permissions::from_mode(0o640))?;
        let src_cap = cap_dir(&src_path);
        let dst_cap = cap_dir(&dst_path);
        let xattr_supported = src_cap
            .setxattr("state/one", "user.bootc_migrate_test", b"xattr")
            .is_ok();
        let expected_mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        fs::File::open(&src_state)?.set_times(fs::FileTimes::new().set_modified(expected_mtime))?;

        preserve_var_copy(&src_cap, &dst_cap, &[])?;

        let copied_dir = fs::metadata(dst_path.join("state"))?;
        let copied_one = fs::metadata(dst_path.join("state/one"))?;
        let copied_two = fs::metadata(dst_path.join("state/two"))?;
        assert_eq!(copied_dir.permissions().mode() & 0o7777, 0o751);
        assert_eq!(copied_one.permissions().mode() & 0o7777, 0o640);
        assert_eq!(copied_dir.modified()?, expected_mtime);
        assert_eq!(copied_one.ino(), copied_two.ino());
        assert_eq!(copied_one.nlink(), 2);
        assert_eq!(copied_one.uid(), fs::metadata(src_state.join("one"))?.uid());
        assert_eq!(copied_one.gid(), fs::metadata(src_state.join("one"))?.gid());
        if xattr_supported {
            assert_eq!(
                dst_cap.getxattr("state/one", "user.bootc_migrate_test")?,
                Some(b"xattr".to_vec())
            );
        }
        Ok(())
    }

    #[test]
    fn copy_keeps_existing_collisions_untouched() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let src_path = temp.path().join("src");
        let dst_path = temp.path().join("dst");
        fs::create_dir_all(src_path.join("state"))?;
        fs::create_dir_all(dst_path.join("state"))?;
        fs::write(src_path.join("state/existing"), b"source")?;
        fs::write(src_path.join("state/new"), b"new")?;
        fs::write(dst_path.join("state/existing"), b"destination")?;

        preserve_var_copy(&cap_dir(&src_path), &cap_dir(&dst_path), &[])?;

        assert_eq!(fs::read(dst_path.join("state/existing"))?, b"destination");
        assert_eq!(fs::read(dst_path.join("state/new"))?, b"new");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cap_std_ext::dirext::CapStdExtDirExt;
    use std::{
        collections::BTreeMap,
        fs,
        os::unix::{
            ffi::OsStrExt,
            fs::{MetadataExt as StdMetadataExt, PermissionsExt, symlink},
        },
        time::Duration,
    };

    fn cap_dir(path: &Path) -> CapStdDir {
        CapStdDir::open_ambient_dir(path, ambient_authority()).unwrap()
    }

    fn preflight_etc_host_priority(
        image_etc: &CapStdDir,
        host_etc: &CapStdDir,
        root_ssh_authorized_keys_configured: bool,
    ) -> Result<EtcHostPriorityPreflight> {
        let parent = std::env::temp_dir();
        let parent_fd = cap_dir(&parent);
        preflight_etc_host_priority_impl(
            image_etc,
            image_etc,
            host_etc,
            None,
            root_ssh_authorized_keys_configured,
            &parent,
            &parent_fd,
            None,
            || Ok(()),
        )
    }

    fn preflight_etc_host_priority_layered(
        root_etc: &CapStdDir,
        usr_etc: &CapStdDir,
        host_etc: &CapStdDir,
        root_ssh_authorized_keys_configured: bool,
    ) -> Result<EtcHostPriorityPreflight> {
        let parent = std::env::temp_dir();
        let parent_fd = cap_dir(&parent);
        preflight_etc_host_priority_impl(
            root_etc,
            usr_etc,
            host_etc,
            None,
            root_ssh_authorized_keys_configured,
            &parent,
            &parent_fd,
            None,
            || Ok(()),
        )
    }

    fn preflight_etc_host_priority_with_staging_hook(
        image_etc: &CapStdDir,
        host_etc: &CapStdDir,
        root_ssh_authorized_keys_configured: bool,
        after_staging: impl FnOnce() -> Result<()>,
    ) -> Result<EtcHostPriorityPreflight> {
        let parent = std::env::temp_dir();
        let parent_fd = cap_dir(&parent);
        preflight_etc_host_priority_impl(
            image_etc,
            image_etc,
            host_etc,
            None,
            root_ssh_authorized_keys_configured,
            &parent,
            &parent_fd,
            None,
            after_staging,
        )
    }

    #[test]
    fn staging_space_failure_is_preflight_only_and_leaves_no_temporary_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let target_root = temp.path().join("target-root");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir(&target_root)?;
        fs::write(host_path.join("host-only.conf"), b"host")?;
        let after_staging_called = std::cell::Cell::new(false);
        let result = preflight_etc_host_priority_impl(
            &cap_dir(&image_path),
            &cap_dir(&image_path),
            &cap_dir(&host_path),
            None,
            false,
            &target_root,
            &cap_dir(&target_root),
            Some((0, 0)),
            || {
                after_staging_called.set(true);
                Ok(())
            },
        );
        let error = match result {
            Ok(_) => anyhow::bail!("preflight unexpectedly accepted insufficient staging space"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("This is an estimate, not a reservation"));
        assert!(
            !after_staging_called.get(),
            "space check must precede staging"
        );
        assert_eq!(fs::read_dir(&target_root)?.count(), 0, "no temp residue");
        Ok(())
    }

    #[test]
    fn staging_directory_is_removed_when_later_preflight_fails() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let target_root = temp.path().join("target-root");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir(&target_root)?;
        fs::write(host_path.join("host-only"), b"staged data")?;
        let result = preflight_etc_host_priority_impl(
            &cap_dir(&image_path),
            &cap_dir(&image_path),
            &cap_dir(&host_path),
            None,
            false,
            &target_root,
            &cap_dir(&target_root),
            None,
            || anyhow::bail!("injected failure after staging"),
        );
        let error = match result {
            Ok(_) => anyhow::bail!("injected post-staging failure was ignored"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("injected failure after staging"));
        assert_eq!(fs::read_dir(&target_root)?.count(), 0, "no temp residue");
        Ok(())
    }

    #[test]
    fn staging_is_on_requested_parent_private_and_all_regular_files_start_0600() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let target_root = temp.path().join("target-root");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir(&target_root)?;
        fs::write(image_path.join("replacement"), b"image content")?;
        fs::write(host_path.join("replacement"), b"host replacement")?;
        fs::write(host_path.join("host-only"), b"host addition")?;
        fs::write(
            image_path.join("passwd"),
            b"root:x:0:0:root:/root:/bin/sh\n",
        )?;
        fs::write(image_path.join("group"), b"root:x:0:\n")?;
        fs::write(
            host_path.join("passwd"),
            b"root:x:0:0:root:/root:/bin/sh\nhostuser:x:1000:1000::/home/hostuser:/bin/sh\n",
        )?;
        fs::write(
            host_path.join("group"),
            b"root:x:0:\nhostgroup:x:2000:hostuser\n",
        )?;
        for path in [
            image_path.join("replacement"),
            host_path.join("replacement"),
        ] {
            fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
        }
        fs::set_permissions(
            host_path.join("host-only"),
            fs::Permissions::from_mode(0o666),
        )?;
        fs::set_permissions(image_path.join("passwd"), fs::Permissions::from_mode(0o644))?;
        fs::set_permissions(host_path.join("passwd"), fs::Permissions::from_mode(0o640))?;

        let preflight = preflight_etc_host_priority_impl(
            &cap_dir(&image_path),
            &cap_dir(&image_path),
            &cap_dir(&host_path),
            None,
            false,
            &target_root,
            &cap_dir(&target_root),
            None,
            || Ok(()),
        )?;
        let staging_path = preflight._staging.path().to_path_buf();
        let metadata = fs::metadata(&staging_path)?;
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        assert_eq!(staging_path.parent(), Some(target_root.as_path()));
        assert!(
            staging_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".bootc-etc-stage-")
        );
        assert_eq!(
            preflight.staging_identity(),
            (metadata.dev(), metadata.ino())
        );
        for entry in fs::read_dir(&staging_path)? {
            let metadata = entry?.metadata()?;
            if metadata.is_file() {
                assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            }
        }
        assert!(preflight.operations.iter().any(|operation| {
            operation.backup.is_some()
                && matches!(operation.output.kind, HostPriorityEntryKind::Regular { .. })
        }));
        drop(preflight);
        assert!(
            !staging_path.exists(),
            "TempDir owner removes staging on drop"
        );
        Ok(())
    }

    fn report_skip(reason: &str) {
        eprintln!("SKIP: {reason}");
    }

    fn require_user_xattrs(
        result: std::result::Result<(), rustix::io::Errno>,
        test: &str,
    ) -> Result<bool> {
        match result {
            Ok(()) => Ok(true),
            Err(error)
                if matches!(
                    error,
                    rustix::io::Errno::OPNOTSUPP
                        | rustix::io::Errno::NOSYS
                        | rustix::io::Errno::PERM
                        | rustix::io::Errno::ACCESS
                ) =>
            {
                report_skip(&format!("{test} requires user xattrs: {error}"));
                Ok(false)
            }
            Err(error) => Err(error.into()),
        }
    }

    type FakeInodeIdentity = (u64, u64);

    #[derive(Default)]
    struct FakeHostPriorityLabelOps {
        labels: BTreeMap<FakeInodeIdentity, Vec<u8>>,
        fail_prepare: bool,
        fail_after_relabel: Option<PathBuf>,
        fail_restore_label: Option<PathBuf>,
        relabeled: Vec<PathBuf>,
        verified: Vec<PathBuf>,
        restored: Vec<(PathBuf, Vec<u8>)>,
    }

    impl FakeHostPriorityLabelOps {
        fn inode_identity(root: &CapStdDir, path: &Path) -> Result<FakeInodeIdentity> {
            let metadata = root.symlink_metadata(path)?;
            Ok((metadata.dev(), metadata.ino()))
        }

        fn expected_label(root: &CapStdDir, path: &Path) -> Result<Vec<u8>> {
            let mode = root.symlink_metadata(path)?.mode();
            Ok(format!("fake-policy:{}:{mode:o}", path.display()).into_bytes())
        }

        fn set_label(&mut self, root: &CapStdDir, path: &Path, label: &[u8]) -> Result<()> {
            self.labels
                .insert(Self::inode_identity(root, path)?, label.to_vec());
            Ok(())
        }

        fn label(&self, root: &CapStdDir, path: &Path) -> Result<Option<&Vec<u8>>> {
            Ok(self.labels.get(&Self::inode_identity(root, path)?))
        }
    }

    impl HostPriorityLabelOps for FakeHostPriorityLabelOps {
        fn prepare(&mut self) -> Result<()> {
            if self.fail_prepare {
                anyhow::bail!("injected global policy preparation failure with private detail");
            }
            Ok(())
        }

        fn require_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Vec<u8>> {
            Self::expected_label(root, path)
        }

        fn relabel(&mut self, root: &CapStdDir, path: &Path) -> Result<()> {
            let expected = Self::expected_label(root, path)?;
            self.labels
                .insert(Self::inode_identity(root, path)?, expected);
            self.relabeled.push(path.to_path_buf());
            if self.fail_after_relabel.as_deref() == Some(path) {
                anyhow::bail!("injected SELinux relabel failure at {path:?}");
            }
            Ok(())
        }

        fn read_label(&mut self, root: &CapStdDir, path: &Path) -> Result<Option<Vec<u8>>> {
            self.verified.push(path.to_path_buf());
            Ok(self.labels.get(&Self::inode_identity(root, path)?).cloned())
        }

        fn restore_label(
            &mut self,
            root: &CapStdDir,
            path: &Path,
            label: Option<&[u8]>,
        ) -> Result<()> {
            if self.fail_restore_label.as_deref() == Some(path) {
                anyhow::bail!("injected label restoration failure with private detail");
            }
            let metadata = root.symlink_metadata(path)?;
            let inode = Self::inode_identity(root, path)?;
            let contents = if metadata.is_file() {
                let mut file = root.open(path)?;
                let mut contents = Vec::new();
                file.read_to_end(&mut contents)?;
                contents
            } else {
                Vec::new()
            };
            self.restored.push((path.to_path_buf(), contents));
            match label {
                Some(label) => {
                    self.labels.insert(inode, label.to_vec());
                }
                None => {
                    self.labels.remove(&inode);
                }
            }
            Ok(())
        }
    }

    #[test]
    fn host_priority_temp_names_differ_across_calls() -> Result<()> {
        let first = unique_host_priority_name(OsStr::new("settings"), "backup")?;
        let second = unique_host_priority_name(OsStr::new("settings"), "backup")?;

        assert_ne!(first, second);
        Ok(())
    }

    #[test]
    fn layered_account_files_fall_back_per_file_and_prefer_usr_etc() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root-etc");
        let usr_path = temp.path().join("usr-etc");
        let host_path = temp.path().join("host-etc");
        fs::create_dir(&root_path)?;
        fs::create_dir(&usr_path)?;
        fs::create_dir(&host_path)?;
        fs::write(
            root_path.join("passwd"),
            b"root-fallback:x:10:10::/:/bin/sh\n",
        )?;
        fs::write(usr_path.join("passwd"), b"usr-winner:x:20:20::/:/bin/sh\n")?;
        fs::write(root_path.join("group"), b"root-group:x:30:\n")?;
        fs::write(root_path.join("shadow"), b"root-shadow:!:1::::::\n")?;
        fs::write(usr_path.join("gshadow"), b"usr-gshadow:!::\n")?;

        let root = cap_dir(&root_path);
        let usr = cap_dir(&usr_path);
        let host = cap_dir(&host_path);
        let (image, host_tree) = etc_merge::traverse_etc_host_priority_layered(&root, &usr, &host)?;
        let plan = etc_merge::plan_host_priority_reconciliation_layered(&image, &host_tree)?;
        let expected = plan
            .account_paths()
            .iter()
            .map(|path| {
                (
                    path.clone(),
                    etc_merge::host_priority_entry_snapshot(image.tree(), path),
                )
            })
            .collect();
        let accounts = read_layered_account_files(&root, &usr, &image, &expected)?;

        assert_eq!(accounts.passwd, "usr-winner:x:20:20::/:/bin/sh\n");
        assert_eq!(accounts.group, "root-group:x:30:\n");
        assert_eq!(accounts.shadow.as_deref(), Some("root-shadow:!:1::::::\n"));
        assert_eq!(accounts.gshadow.as_deref(), Some("usr-gshadow:!::\n"));
        assert_eq!(
            image.layer(Path::new("passwd")),
            Some(etc_merge::ImageEtcLayer::UsrEtc)
        );
        assert_eq!(
            image.layer(Path::new("group")),
            Some(etc_merge::ImageEtcLayer::RootEtc)
        );
        Ok(())
    }

    fn preflight_layered_with_altfiles(
        root_path: &Path,
        usr_path: &Path,
        host_path: &Path,
        image_root_path: &Path,
    ) -> Result<EtcHostPriorityPreflight> {
        let staging_parent = std::env::temp_dir();
        let staging_parent_fd = cap_dir(&staging_parent);
        preflight_etc_host_priority_impl(
            &cap_dir(root_path),
            &cap_dir(usr_path),
            &cap_dir(host_path),
            Some(&cap_dir(image_root_path)),
            false,
            &staging_parent,
            &staging_parent_fd,
            None,
            || Ok(()),
        )
    }

    fn prepare_altfiles_test_roots(temp: &Path) -> Result<(PathBuf, PathBuf, PathBuf, PathBuf)> {
        let root = temp.join("root-etc");
        let usr = temp.join("usr-etc");
        let host = temp.join("host-etc");
        let image_root = temp.join("image-root");
        for path in [&root, &usr, &host, &image_root] {
            fs::create_dir_all(path)?;
        }
        fs::create_dir_all(image_root.join("usr/lib"))?;
        fs::write(
            root.join("passwd"),
            b"image-user:x:61000:61000::/:/bin/sh\n",
        )?;
        fs::write(
            image_root.join("usr/lib/passwd"),
            b"alt-user:x:61000:61000::/:/bin/sh\n",
        )?;
        Ok((root, usr, host, image_root))
    }

    fn parse_effective_nsswitch(root: &Path, usr: &Path, host: &Path) -> Result<(bool, bool)> {
        let root_dir = cap_dir(root);
        let usr_dir = cap_dir(usr);
        let host_dir = cap_dir(host);
        let (image, host_tree) =
            etc_merge::traverse_etc_host_priority_layered(&root_dir, &usr_dir, &host_dir)?;
        effective_nsswitch_altfiles(&root_dir, &usr_dir, &host_dir, &image, &host_tree)
    }

    #[test]
    fn effective_layered_nsswitch_prefers_usr_etc_over_root_etc() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(root.join("nsswitch.conf"), b"passwd: files altfiles\n")?;
        fs::write(
            usr.join("nsswitch.conf"),
            b"passwd: files # altfiles not active\n",
        )?;

        preflight_layered_with_altfiles(&root, &usr, &host, &image_root)?;

        fs::write(
            usr.join("nsswitch.conf"),
            b"passwd: files [SUCCESS=return] altfiles\n",
        )?;
        let error = preflight_layered_with_altfiles(&root, &usr, &host, &image_root)
            .err()
            .expect("effective /usr/etc nsswitch.conf enables the colliding altfiles DB");
        assert!(format!("{error:#}").contains("altfiles"));
        Ok(())
    }

    #[test]
    fn host_nsswitch_override_controls_altfiles_validation() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(usr.join("nsswitch.conf"), b"passwd: files altfiles\n")?;
        fs::write(
            host.join("nsswitch.conf"),
            b"passwd: files # altfiles comment\n",
        )?;

        preflight_layered_with_altfiles(&root, &usr, &host, &image_root)?;

        fs::write(host.join("nsswitch.conf"), b"passwd: files altfiles\n")?;
        let error = preflight_layered_with_altfiles(&root, &usr, &host, &image_root)
            .err()
            .expect("host nsswitch.conf must activate validation over the image config");
        assert!(format!("{error:#}").contains("altfiles"));
        Ok(())
    }

    #[test]
    fn host_nsswitch_absolute_symlink_uses_host_terminal_content() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(usr.join("nsswitch.conf"), b"passwd: files altfiles\n")?;
        fs::create_dir(host.join("authselect"))?;
        symlink("/etc/authselect/nsswitch.conf", host.join("nsswitch.conf"))?;
        fs::write(
            host.join("authselect/nsswitch.conf"),
            b"passwd: files altfiles\ngroup: files\n",
        )?;

        assert_eq!(parse_effective_nsswitch(&root, &usr, &host)?, (true, false));

        // The host symlink takes precedence over the active image setting, and
        // parsing follows the terminal file's current content.
        fs::write(
            host.join("authselect/nsswitch.conf"),
            b"passwd: files\ngroup: files altfiles\n",
        )?;
        assert_eq!(parse_effective_nsswitch(&root, &usr, &host)?, (false, true));
        Ok(())
    }

    #[test]
    fn nsswitch_relative_symlink_chain_resolves_from_each_containing_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::create_dir_all(host.join("authselect"))?;
        symlink("authselect/current.conf", host.join("nsswitch.conf"))?;
        symlink("../nsswitch.real", host.join("authselect/current.conf"))?;
        fs::write(
            host.join("nsswitch.real"),
            b"passwd: files\ngroup: files altfiles\n",
        )?;

        assert_eq!(parse_effective_nsswitch(&root, &usr, &host)?, (false, true));
        Ok(())
    }

    #[test]
    fn nsswitch_image_symlink_uses_usr_etc_target_provenance() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        symlink("/etc/nsswitch.target", usr.join("nsswitch.conf"))?;
        fs::write(root.join("nsswitch.target"), b"passwd: files altfiles\n")?;

        // With no /usr/etc target, the root /etc layer is the fallback.
        assert_eq!(parse_effective_nsswitch(&root, &usr, &host)?, (true, false));

        // Once present, /usr/etc supplies the effective target even though
        // the symlink itself and its root-layer counterpart remain unchanged.
        fs::write(usr.join("nsswitch.target"), b"passwd: files\n")?;
        assert_eq!(
            parse_effective_nsswitch(&root, &usr, &host)?,
            (false, false)
        );
        Ok(())
    }

    #[test]
    fn nsswitch_resolver_rejects_terminal_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::create_dir(host.join("nsswitch.conf"))?;

        let root_dir = cap_dir(&root);
        let usr_dir = cap_dir(&usr);
        let host_dir = cap_dir(&host);
        let (image, host_tree) =
            etc_merge::traverse_etc_host_priority_layered(&root_dir, &usr_dir, &host_dir)?;
        let error = read_nsswitch_config(
            &root_dir,
            &usr_dir,
            &host_dir,
            &image,
            &host_tree,
            "test nsswitch.conf",
        )
        .expect_err("a terminal directory must not be accepted as nsswitch.conf");

        assert!(format!("{error:#}").contains("not a regular file"));
        Ok(())
    }

    #[test]
    fn nsswitch_resolver_rejects_symlink_target_changed_after_traversal() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        symlink("nsswitch.before", host.join("nsswitch.conf"))?;
        fs::write(host.join("nsswitch.before"), b"passwd: files\n")?;
        fs::write(host.join("nsswitch.after"), b"passwd: files\n")?;

        let root_dir = cap_dir(&root);
        let usr_dir = cap_dir(&usr);
        let host_dir = cap_dir(&host);
        let (image, host_tree) =
            etc_merge::traverse_etc_host_priority_layered(&root_dir, &usr_dir, &host_dir)?;

        fs::remove_file(host.join("nsswitch.conf"))?;
        symlink("nsswitch.after", host.join("nsswitch.conf"))?;
        let error = read_nsswitch_config(
            &root_dir,
            &usr_dir,
            &host_dir,
            &image,
            &host_tree,
            "test nsswitch.conf",
        )
        .expect_err("a symlink target changed after traversal must be rejected");

        assert!(format!("{error:#}").contains("changed after traversal"));
        Ok(())
    }

    #[test]
    fn nsswitch_resolver_rejects_terminal_content_changed_after_traversal() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(host.join("nsswitch.conf"), b"passwd: files\n")?;

        let root_dir = cap_dir(&root);
        let usr_dir = cap_dir(&usr);
        let host_dir = cap_dir(&host);
        let (image, host_tree) =
            etc_merge::traverse_etc_host_priority_layered(&root_dir, &usr_dir, &host_dir)?;

        fs::write(host.join("nsswitch.conf"), b"passwd: files altfiles\n")?;
        let error = read_nsswitch_config(
            &root_dir,
            &usr_dir,
            &host_dir,
            &image,
            &host_tree,
            "test nsswitch.conf",
        )
        .expect_err("terminal bytes changed after traversal must be rejected");

        assert!(format!("{error:#}").contains("changed after traversal"));
        Ok(())
    }

    #[test]
    fn nsswitch_symlink_resolver_rejects_unsafe_or_unresolvable_targets() -> Result<()> {
        for (name, links, expected_error) in [
            (
                "unsupported absolute prefix",
                vec![("nsswitch.conf", "/usr/etc/nsswitch.conf")],
                "unsupported absolute",
            ),
            (
                "invalid empty path component",
                vec![("nsswitch.conf", "/etc//nsswitch.conf")],
                "invalid empty",
            ),
            (
                "root escape",
                vec![("nsswitch.conf", "../../outside")],
                "escapes",
            ),
            (
                "dangling target",
                vec![("nsswitch.conf", "missing.conf")],
                "dangling",
            ),
            (
                "symlink cycle",
                vec![
                    ("nsswitch.conf", "first"),
                    ("first", "second"),
                    ("second", "first"),
                ],
                "cycle",
            ),
            (
                "escaping symlink parent",
                vec![
                    ("nsswitch.conf", "authselect/nsswitch.conf"),
                    ("authselect", "/var/outside"),
                ],
                "unsupported absolute",
            ),
        ] {
            let temp = tempfile::tempdir()?;
            let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
            for (link, target) in links {
                let link = host.join(link);
                if let Some(parent) = link.parent() {
                    fs::create_dir_all(parent)?;
                }
                symlink(target, link)?;
            }
            let error = parse_effective_nsswitch(&root, &usr, &host)
                .expect_err(&format!("must reject {name}"));
            assert!(
                format!("{error:#}").contains(expected_error),
                "rejection for {name} should mention {expected_error:?}: {error:#}"
            );
        }

        let temp = tempfile::tempdir()?;
        let (root, usr, host, _image_root) = prepare_altfiles_test_roots(temp.path())?;
        symlink("link-0", host.join("nsswitch.conf"))?;
        for index in 0..41 {
            symlink(
                format!("link-{}", index + 1),
                host.join(format!("link-{index}")),
            )?;
        }
        fs::write(host.join("link-41"), b"passwd: files\n")?;
        let error = parse_effective_nsswitch(&root, &usr, &host).unwrap_err();
        assert!(format!("{error:#}").contains("excessively deep"));
        Ok(())
    }

    #[test]
    fn altfiles_collision_fails_preflight_without_applying_anything() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(usr.join("nsswitch.conf"), b"passwd: altfiles\n")?;
        fs::write(host.join("passwd"), b"host-user:x:62000:62000::/:/bin/sh\n")?;
        fs::write(
            image_root.join("usr/lib/passwd"),
            b"alt-user:x:62000:62000::/:/bin/sh\n",
        )?;
        let deploy = temp.path().join("deployment-etc");
        fs::create_dir(&deploy)?;
        fs::write(deploy.join("passwd"), b"deployed-before-preflight\n")?;

        let error = preflight_layered_with_altfiles(&root, &usr, &host, &image_root)
            .err()
            .expect("altfiles UID collision must reject preflight");
        assert!(format!("{error:#}").contains("altfiles"));
        assert_eq!(
            fs::read(deploy.join("passwd"))?,
            b"deployed-before-preflight\n"
        );
        assert_eq!(
            fs::read(host.join("passwd"))?,
            b"host-user:x:62000:62000::/:/bin/sh\n"
        );
        assert!(!deploy.join("passwd.bootc_ignored").exists());
        Ok(())
    }

    #[test]
    fn altfiles_records_are_validated_but_never_staged() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
        fs::write(
            root.join("passwd"),
            b"image-user:x:61001:61000::/:/bin/sh\n",
        )?;
        fs::write(usr.join("nsswitch.conf"), b"passwd: altfiles\n")?;
        let altfiles_marker = b"altfiles-only-marker";
        fs::write(
            image_root.join("usr/lib/passwd"),
            b"altfiles-only-marker:x:62000:62000::/:/bin/sh\n",
        )?;

        let preflight = preflight_layered_with_altfiles(&root, &usr, &host, &image_root)?;
        for operation in &preflight.operations {
            for entry in [
                Some(&operation.output),
                operation.displaced.as_ref(),
                operation.backup.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if let HostPriorityEntryKind::Regular { staged_path, .. } = &entry.kind {
                    let mut staged = preflight.staged_etc.open(staged_path)?;
                    let mut contents = Vec::new();
                    std::io::Read::read_to_end(&mut staged, &mut contents)?;
                    assert!(
                        !contents
                            .windows(altfiles_marker.len())
                            .any(|window| window == altfiles_marker),
                        "altfiles contents must never be staged as /etc output"
                    );
                }
            }
        }
        Ok(())
    }

    #[test]
    fn inactive_altfiles_database_is_not_read() -> Result<()> {
        for (active, inactive, active_data) in [
            (
                "passwd",
                "group",
                b"alt-user:x:62000:62000::/:/bin/sh\n".as_slice(),
            ),
            ("group", "passwd", b"alt-group:x:62000:\n".as_slice()),
        ] {
            let temp = tempfile::tempdir()?;
            let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
            fs::write(
                usr.join("nsswitch.conf"),
                format!("{active}: files altfiles\n").as_bytes(),
            )?;
            fs::write(image_root.join(format!("usr/lib/{active}")), active_data)?;
            // The inactive database is malformed UTF-8. Preflight must not
            // open or validate it when its NSS source does not include altfiles.
            fs::write(image_root.join(format!("usr/lib/{inactive}")), [0xff])?;

            preflight_layered_with_altfiles(&root, &usr, &host, &image_root)
                .with_context(|| format!("inactive {inactive} altfiles data must be ignored"))?;
        }
        Ok(())
    }

    #[test]
    fn active_altfiles_invalid_data_reports_its_source_path() -> Result<()> {
        for active in ["passwd", "group"] {
            for (description, contents) in [
                ("invalid UTF-8", vec![0xff]),
                (
                    "oversized data",
                    vec![b'x'; MAX_ACCOUNT_FILE_BYTES as usize + 1],
                ),
            ] {
                let temp = tempfile::tempdir()?;
                let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
                fs::write(
                    usr.join("nsswitch.conf"),
                    format!("{active}: files altfiles\n").as_bytes(),
                )?;
                fs::write(image_root.join(format!("usr/lib/{active}")), contents)?;

                let error = preflight_layered_with_altfiles(&root, &usr, &host, &image_root)
                    .err()
                    .unwrap_or_else(|| panic!("active {active} {description} must fail"));
                let conflicts = audit_preflight_conflicts(&error);
                assert_eq!(conflicts.len(), 1, "{active} {description}: {error:#}");
                assert_eq!(conflicts[0].path, format!("/usr/lib/{active}"));
                assert_eq!(conflicts[0].code, "altfiles_account_conflict");
            }
        }
        Ok(())
    }

    #[test]
    fn nsswitch_parser_matches_source_tokens_and_rejects_unreliable_lines() {
        let valid = [
            (
                "# passwd: altfiles\npasswd: files [SUCCESS=return] altfiles # enabled\ngroup: files notaltfiles\n",
                (true, false),
            ),
            ("passwd: files [!UNAVAIL=return] altfiles\n", (true, false)),
            (
                "passwd: files [success=RETURN notfound=Continue] altfiles\n",
                (true, false),
            ),
            ("group: files [!tRyAgAiN=MeRgE] altfiles\n", (false, true)),
            ("passwd: files notaltfiles\ngroup: files\n", (false, false)),
        ];
        for (config, expected) in valid {
            assert_eq!(
                parse_nsswitch_altfiles(config).unwrap(),
                expected,
                "{config:?}"
            );
        }

        for malformed in [
            "passwd files\n",
            "passwd:\n",
            "passwd: files [SUCCESS=return\n",
            "passwd: files ]\n",
            "passwd: files [[SUCCESS=return]]\n",
            "passwd: files [UNKNOWN=return]\n",
            "passwd: files [SUCCESS=unknown]\n",
            "passwd: files [!!UNAVAIL=return]\n",
            "passwd: files [!UNKNOWN=return]\n",
            "passwd: files [!SUCCESS=]\n",
            "passwd: files [=return]\n",
            "passwd: files [SUCCESS=return,,NOTFOUND=continue]\n",
            "passwd: files []\n",
            "passwd: files\npasswd: altfiles\n",
            "group: files : altfiles\n",
        ] {
            assert!(
                parse_nsswitch_altfiles(malformed).is_err(),
                "malformed relevant nsswitch line must fail: {malformed:?}"
            );
        }
    }

    #[test]
    fn image_altfiles_reads_are_optional_regular_utf8_and_nofollow() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("image-root");
        fs::create_dir_all(root_path.join("usr/lib"))?;
        let root = cap_dir(&root_path);
        let absent = read_optional_nofollow_utf8(
            &root,
            Path::new("usr/lib/passwd"),
            "image /usr/lib/passwd",
            "passwd",
        )?;
        assert_eq!(absent, None);

        fs::write(root_path.join("usr/lib/passwd"), b"valid utf8\n")?;
        assert_eq!(
            read_optional_nofollow_utf8(
                &root,
                Path::new("usr/lib/passwd"),
                "image /usr/lib/passwd",
                "passwd",
            )?,
            Some("valid utf8\n".to_owned())
        );

        fs::remove_file(root_path.join("usr/lib/passwd"))?;
        symlink("/etc/passwd", root_path.join("usr/lib/passwd"))?;
        let error = read_optional_nofollow_utf8(
            &root,
            Path::new("usr/lib/passwd"),
            "image /usr/lib/passwd",
            "passwd",
        )
        .expect_err("altfiles symlinks are rejected");
        assert!(audit_preflight_conflicts(&classify_altfiles_account_error(error)).is_empty());

        fs::remove_file(root_path.join("usr/lib/passwd"))?;
        fs::create_dir(root_path.join("usr/lib/passwd"))?;
        let error = read_optional_nofollow_utf8(
            &root,
            Path::new("usr/lib/passwd"),
            "image /usr/lib/passwd",
            "passwd",
        )
        .expect_err("altfiles directories are rejected");
        assert!(audit_preflight_conflicts(&classify_altfiles_account_error(error)).is_empty());

        fs::remove_dir(root_path.join("usr/lib/passwd"))?;
        fs::write(root_path.join("usr/lib/passwd"), [0xff])?;
        assert!(
            read_optional_nofollow_utf8(
                &root,
                Path::new("usr/lib/passwd"),
                "image /usr/lib/passwd",
                "passwd",
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn layered_preflight_detects_generated_conflicts_in_either_image_root() -> Result<()> {
        for (path, root_ssh, root_path_conflict) in [
            (Path::new("fstab"), false, true),
            (Path::new("fstab"), false, false),
            (Path::new("tmpfiles.d/bootc-root-ssh.conf"), true, true),
            (Path::new("tmpfiles.d/bootc-root-ssh.conf"), true, false),
        ] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root-etc");
            let usr_path = temp.path().join("usr-etc");
            let host_path = temp.path().join("host-etc");
            fs::create_dir(&root_path)?;
            fs::create_dir(&usr_path)?;
            fs::create_dir(&host_path)?;
            let generated = (if root_path_conflict {
                &root_path
            } else {
                &usr_path
            })
            .join(path);
            fs::create_dir_all(generated.parent().unwrap())?;
            fs::write(&generated, b"generated path")?;
            let error = preflight_etc_host_priority_layered(
                &cap_dir(&root_path),
                &cap_dir(&usr_path),
                &cap_dir(&host_path),
                root_ssh,
            )
            .err()
            .expect("a generated path in either image layer must conflict");
            assert!(format!("{error:#}").contains(&path.display().to_string()));
        }
        Ok(())
    }

    #[test]
    fn layered_preflight_supports_root_etc_only_images() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_etc = temp.path().join("root-etc");
        let host_etc = temp.path().join("host-etc");
        let image_root = temp.path().join("image-root");
        for path in [&root_etc, &host_etc, &image_root] {
            fs::create_dir(path)?;
        }
        fs::write(root_etc.join("image.conf"), b"immutable baseline")?;
        fs::write(host_etc.join("host.conf"), b"host-only")?;

        let preflight =
            preflight_layered_with_altfiles(&root_etc, &root_etc, &host_etc, &image_root)?;

        assert!(
            preflight
                .operations
                .iter()
                .any(|operation| { operation.output.path == Path::new("host.conf") })
        );
        assert!(
            !preflight
                .operations
                .iter()
                .any(|operation| operation.output.path == Path::new("image.conf"))
        );
        Ok(())
    }

    #[test]
    fn layered_backup_collisions_are_typed_safe_audit_conflicts() -> Result<()> {
        for collision_source in ["root image", "/usr image", "host"] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root-etc");
            let usr_path = temp.path().join("usr-etc");
            let host_path = temp.path().join("host-etc");
            fs::create_dir(&root_path)?;
            fs::create_dir(&usr_path)?;
            fs::create_dir(&host_path)?;
            fs::write(root_path.join("settings"), b"image-content-secret")?;
            fs::write(host_path.join("settings"), b"host-content-secret")?;
            let backup_name = format!(
                "settings.bootc_{}",
                hex::encode(openssl::sha::sha256(b"image-content-secret"))
            );
            let collision_path = match collision_source {
                "root image" => root_path.join(&backup_name),
                "/usr image" => usr_path.join(&backup_name),
                "host" => host_path.join(&backup_name),
                _ => unreachable!(),
            };
            fs::write(&collision_path, b"sidecar-content-secret")?;
            fs::set_permissions(collision_path, fs::Permissions::from_mode(0o640))?;

            let root = cap_dir(&root_path);
            let usr = cap_dir(&usr_path);
            let host = cap_dir(&host_path);
            let error = preflight_etc_host_priority_layered(&root, &usr, &host, false)
                .err()
                .expect("a non-identical pre-existing backup must be rejected");
            let error = error.context("Preflighting layered host-priority /etc");
            let typed_error = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<BackupSidecarCollision>())
                .expect("backup collision should retain its typed cause");
            assert_eq!(typed_error.sidecar.as_path(), Path::new(&backup_name));
            assert!(matches!(
                (collision_source, typed_error.origin),
                ("root image", BackupSidecarOrigin::RootImage)
                    | ("/usr image", BackupSidecarOrigin::UsrImage)
                    | ("host", BackupSidecarOrigin::Host)
            ));
            let conflicts = audit_preflight_conflicts(&error);
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].path, format!("/etc/{backup_name}"));
            assert_eq!(conflicts[0].code, "backup_collision");

            let mut report = MergeEtcAuditState::new(
                Some(Path::new("var/reports/conflict.json")),
                "sha256:source-digest",
            )?;
            report.fail("preflight", conflicts);
            let json = serde_json::to_value(&report.report)?;
            assert_eq!(json["outcome"], "conflict");
            assert_eq!(json["code"], "preflight_conflict");
            assert_eq!(
                json["conflicts"],
                serde_json::json!([{
                    "path": format!("/etc/{backup_name}"),
                    "code": "backup_collision"
                }])
            );
            let serialized = json.to_string();
            for forbidden in [
                "image-content-secret",
                "host-content-secret",
                "sidecar-content-secret",
                "mode",
                "uid",
                "gid",
                "xattrs",
            ] {
                assert!(!serialized.contains(forbidden));
            }
        }
        Ok(())
    }

    #[test]
    fn duplicate_backup_and_backup_output_aliases_are_typed_conflicts() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root-etc");
        let usr_path = temp.path().join("usr-etc");
        let host_path = temp.path().join("host-etc");
        let staged_path = temp.path().join("staged");
        for path in [&root_path, &usr_path, &host_path, &staged_path] {
            fs::create_dir(path)?;
        }
        let root = cap_dir(&root_path);
        let usr = cap_dir(&usr_path);
        let host = cap_dir(&host_path);
        let staged = cap_dir(&staged_path);
        let backup_path = PathBuf::from("settings.bootc_digest");
        let expected = HostPriorityEntry {
            path: backup_path.clone(),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("data-0"),
                sha256: "digest".to_owned(),
            },
            mode: 0o600,
            uid: 0,
            gid: 0,
            xattrs: BTreeMap::new(),
        };

        let mut names = BTreeSet::from([backup_path.clone()]);
        let duplicate_error = check_host_priority_backup_collision(
            &root, &usr, &host, &expected, &staged, &mut names,
        )
        .expect_err("duplicate sidecar name must fail before querying source trees");
        let duplicate_conflicts = audit_preflight_conflicts(&duplicate_error);
        assert_eq!(duplicate_conflicts.len(), 1);
        assert_eq!(duplicate_conflicts[0].path, "/etc/settings.bootc_digest");
        assert_eq!(duplicate_conflicts[0].code, "backup_collision");

        let aliased_entry = HostPriorityEntry {
            path: backup_path.clone(),
            ..expected
        };
        let operations = [HostPriorityOperation {
            output: aliased_entry.clone(),
            displaced: None,
            backup: Some(aliased_entry),
        }];
        let alias_error = check_backup_output_aliases(&operations, &[])
            .expect_err("backup must not alias a planned output");
        let alias_conflicts = audit_preflight_conflicts(&alias_error);
        assert_eq!(alias_conflicts.len(), 1);
        assert_eq!(alias_conflicts[0].path, "/etc/settings.bootc_digest");
        assert_eq!(alias_conflicts[0].code, "backup_collision");
        Ok(())
    }

    #[test]
    fn layered_root_group_backup_matches_new_deployment_destination() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root-etc");
        let usr_path = temp.path().join("usr-etc");
        let host_path = temp.path().join("host-etc");
        let deploy_path = temp.path().join("deployment");
        fs::create_dir(&root_path)?;
        fs::create_dir(&usr_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir_all(deploy_path.join("etc"))?;

        let image_passwd = b"root:x:0:0:root:/root:/bin/sh\n";
        let image_group = b"root:x:0:\n";
        fs::write(root_path.join("passwd"), image_passwd)?;
        fs::write(root_path.join("group"), image_group)?;
        fs::write(
            host_path.join("passwd"),
            b"root:x:0:0:root:/root:/bin/sh\nhostuser:x:1000:1000::/home/hostuser:/bin/sh\n",
        )?;
        fs::write(
            host_path.join("group"),
            b"root:x:0:\nhostgroup:x:2000:hostuser\n",
        )?;
        fs::write(deploy_path.join("etc/passwd"), image_passwd)?;
        fs::write(deploy_path.join("etc/group"), image_group)?;

        let root = cap_dir(&root_path);
        let usr = cap_dir(&usr_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority_layered(&root, &usr, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        let deploy_etc = deployment.open_dir("etc")?;
        merge_etc_host_priority(&preflight, &deployment, &deploy_etc, false)?;

        assert_eq!(
            fs::read(deploy_path.join("etc/group"))?,
            b"root:x:0:\nhostgroup:x:2000:hostuser\n"
        );
        let group_hash = hex::encode(openssl::sha::sha256(image_group));
        assert_eq!(
            fs::read(deploy_path.join(format!("etc/group.bootc_{group_hash}")))?,
            image_group
        );
        Ok(())
    }

    fn toggle_owner_write(path: &Path) -> Result<()> {
        let mode = fs::metadata(path)?.permissions().mode();
        fs::set_permissions(path, fs::Permissions::from_mode(mode ^ 0o200))?;
        Ok(())
    }

    #[test]
    fn host_priority_replaces_with_host_and_preserves_image_backup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path.join("shared"))?;
        }
        fs::set_permissions(image_path.join("shared"), fs::Permissions::from_mode(0o755))?;
        fs::set_permissions(host_path.join("shared"), fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(
            deploy_path.join("shared"),
            fs::Permissions::from_mode(0o755),
        )?;
        fs::write(image_path.join("shared/settings"), b"image value")?;
        fs::write(host_path.join("shared/settings"), b"host value")?;
        fs::write(deploy_path.join("shared/settings"), b"image value")?;
        fs::write(image_path.join("image-only"), b"keep")?;
        fs::write(deploy_path.join("image-only"), b"keep")?;
        fs::write(host_path.join("shared/host-only"), b"add")?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let digest = hex::encode(openssl::sha::sha256(b"image value"));
        assert_eq!(
            fs::read(deploy_path.join("shared/settings"))?,
            b"host value"
        );
        assert_eq!(
            fs::read(deploy_path.join(format!("shared/settings.bootc_{digest}")))?,
            b"image value"
        );
        assert_eq!(fs::read(deploy_path.join("shared/host-only"))?, b"add");
        assert_eq!(fs::read(deploy_path.join("image-only"))?, b"keep");
        assert_eq!(
            fs::metadata(deploy_path.join("shared"))?
                .permissions()
                .mode()
                & 0o777,
            0o755,
            "shared directory metadata must remain image-owned"
        );
        Ok(())
    }

    #[test]
    fn host_priority_merges_children_into_existing_host_only_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir_all(host_path.join("tree"))?;
        fs::write(host_path.join("tree/planned"), b"from host")?;
        fs::create_dir(deploy_path.join("tree"))?;
        fs::write(deploy_path.join("tree/unrelated"), b"destination data")?;
        fs::set_permissions(deploy_path.join("tree"), fs::Permissions::from_mode(0o711))?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        assert_eq!(fs::read(deploy_path.join("tree/planned"))?, b"from host");
        assert_eq!(
            fs::read(deploy_path.join("tree/unrelated"))?,
            b"destination data"
        );
        assert_eq!(
            fs::metadata(deploy_path.join("tree"))?.permissions().mode() & 0o7777,
            0o711,
            "existing destination directory metadata must be preserved"
        );
        Ok(())
    }

    #[test]
    fn host_priority_rejects_nested_directory_collision() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir_all(host_path.join("tree/nested"))?;
        fs::write(host_path.join("tree/nested/planned"), b"from host")?;
        fs::create_dir(deploy_path.join("tree"))?;
        fs::write(deploy_path.join("tree/nested"), b"destination file")?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let error =
            merge_etc_host_priority(&preflight, &deployment, &deployment, false).unwrap_err();
        assert!(format!("{error:#}").contains("not a real directory"));
        assert_eq!(
            fs::read(deploy_path.join("tree/nested"))?,
            b"destination file"
        );
        assert!(!deploy_path.join("tree/nested/planned").exists());
        Ok(())
    }

    #[test]
    fn host_priority_rejects_symlink_and_non_directory_parents() -> Result<()> {
        for symlink_parent in [true, false] {
            let temp = tempfile::tempdir()?;
            let image_path = temp.path().join("image");
            let host_path = temp.path().join("host");
            let deploy_path = temp.path().join("deploy");
            let target_path = temp.path().join("target");
            for path in [&image_path, &host_path, &deploy_path, &target_path] {
                fs::create_dir(path)?;
            }
            fs::create_dir_all(host_path.join("tree"))?;
            fs::write(host_path.join("tree/planned"), b"from host")?;
            if symlink_parent {
                symlink(&target_path, deploy_path.join("tree"))?;
            } else {
                fs::write(deploy_path.join("tree"), b"parent file")?;
            }

            let preflight =
                preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
            let deployment = cap_dir(&deploy_path);
            assert!(merge_etc_host_priority(&preflight, &deployment, &deployment, false).is_err());
            if symlink_parent {
                assert_eq!(fs::read_link(deploy_path.join("tree"))?, target_path);
                assert!(fs::read_dir(&target_path)?.next().is_none());
            } else {
                assert_eq!(fs::read(deploy_path.join("tree"))?, b"parent file");
            }
        }
        Ok(())
    }

    #[test]
    fn host_priority_rollback_preserves_existing_directory_and_data() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir_all(host_path.join("tree"))?;
        fs::write(host_path.join("tree/a-new"), b"added before conflict")?;
        fs::write(host_path.join("tree/z-conflict"), b"host winner")?;
        fs::create_dir(deploy_path.join("tree"))?;
        fs::write(deploy_path.join("tree/unrelated"), b"keep this data")?;
        fs::write(
            deploy_path.join("tree/z-conflict"),
            b"unexpected destination",
        )?;
        fs::set_permissions(deploy_path.join("tree"), fs::Permissions::from_mode(0o711))?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        assert!(merge_etc_host_priority(&preflight, &deployment, &deployment, false).is_err());

        assert!(!deploy_path.join("tree/a-new").exists());
        assert_eq!(
            fs::read(deploy_path.join("tree/unrelated"))?,
            b"keep this data"
        );
        assert_eq!(
            fs::read(deploy_path.join("tree/z-conflict"))?,
            b"unexpected destination"
        );
        assert_eq!(
            fs::metadata(deploy_path.join("tree"))?.permissions().mode() & 0o7777,
            0o711,
            "rollback must not chmod an existing directory"
        );
        Ok(())
    }

    #[test]
    fn host_priority_backs_up_symlinks_and_metadata_only_replacements() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        for root in [&image_path, &host_path, &deploy_path] {
            symlink("image-target", root.join("link"))?;
        }
        fs::remove_file(host_path.join("link"))?;
        symlink("host-target", host_path.join("link"))?;
        fs::write(image_path.join("mode"), b"same bytes")?;
        fs::write(host_path.join("mode"), b"same bytes")?;
        fs::write(deploy_path.join("mode"), b"same bytes")?;
        fs::set_permissions(host_path.join("mode"), fs::Permissions::from_mode(0o600))?;
        fs::set_permissions(deploy_path.join("mode"), fs::Permissions::from_mode(0o644))?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let link_hash = hex::encode(openssl::sha::sha256(b"image-target"));
        assert_eq!(
            fs::read_link(deploy_path.join(format!("link.bootc_{link_hash}")))?,
            Path::new("image-target")
        );
        let mode_hash = hex::encode(openssl::sha::sha256(b"same bytes"));
        let backup = deploy_path.join(format!("mode.bootc_{mode_hash}"));
        assert_eq!(fs::read(&backup)?, b"same bytes");
        assert_eq!(fs::metadata(backup)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(deploy_path.join("mode"))?.permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::read_link(deploy_path.join("link"))?,
            Path::new("host-target")
        );
        Ok(())
    }

    #[test]
    fn host_priority_stages_and_applies_absolute_host_only_symlinks() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        let target = b"/usr/bin/../usr/bin/mandb";
        symlink(OsStr::from_bytes(target), host_path.join("apropos"))?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        assert_eq!(
            fs::read_link(deploy_path.join("apropos"))?
                .as_os_str()
                .as_bytes(),
            target
        );
        Ok(())
    }

    #[test]
    fn host_priority_replaces_absolute_symlink_and_backs_up_exact_target() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        let image_target = b"/image/../usr/bin/mandb";
        let host_target = b"/host/../usr/bin/mandb";
        symlink(OsStr::from_bytes(image_target), image_path.join("apropos"))?;
        symlink(OsStr::from_bytes(host_target), host_path.join("apropos"))?;
        symlink(OsStr::from_bytes(image_target), deploy_path.join("apropos"))?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let backup_hash = hex::encode(openssl::sha::sha256(image_target));
        assert_eq!(
            fs::read_link(deploy_path.join(format!("apropos.bootc_{backup_hash}")))?
                .as_os_str()
                .as_bytes(),
            image_target
        );
        assert_eq!(
            fs::read_link(deploy_path.join("apropos"))?
                .as_os_str()
                .as_bytes(),
            host_target
        );
        Ok(())
    }

    #[test]
    fn host_priority_preserves_owner_and_non_selinux_xattrs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        fs::write(deploy_path.join("settings"), b"image")?;
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                image_path.join("settings"),
                "user.bootc-test",
                b"image-xattr",
                XattrFlags::empty(),
            ),
            "owner and xattr preservation test",
        )? {
            return Ok(());
        }
        rustix::fs::lsetxattr(
            deploy_path.join("settings"),
            "user.bootc-test",
            b"image-xattr",
            XattrFlags::empty(),
        )?;
        rustix::fs::lsetxattr(
            host_path.join("settings"),
            "user.bootc-test",
            b"host-xattr",
            XattrFlags::empty(),
        )?;

        let image_metadata = fs::metadata(image_path.join("settings"))?;
        let host_metadata = fs::metadata(host_path.join("settings"))?;
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let hash = hex::encode(openssl::sha::sha256(b"image"));
        for (path, expected_uid, expected_gid, expected_xattr) in [
            (
                deploy_path.join("settings"),
                host_metadata.uid(),
                host_metadata.gid(),
                b"host-xattr".as_slice(),
            ),
            (
                deploy_path.join(format!("settings.bootc_{hash}")),
                image_metadata.uid(),
                image_metadata.gid(),
                b"image-xattr".as_slice(),
            ),
        ] {
            let metadata = fs::metadata(&path)?;
            assert_eq!(metadata.uid(), expected_uid);
            assert_eq!(metadata.gid(), expected_gid);
            let mut value = [0; 64];
            let size = rustix::fs::lgetxattr(&path, "user.bootc-test", &mut value)?;
            assert_eq!(&value[..size], expected_xattr);
        }
        Ok(())
    }

    #[test]
    fn host_priority_regular_temp_entry_syncs_after_metadata() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let staged_path = temp.path().join("staged");
        let destination_path = temp.path().join("destination");
        fs::create_dir(&staged_path)?;
        fs::create_dir(&destination_path)?;
        fs::write(staged_path.join("data"), b"staged contents")?;
        fs::set_permissions(staged_path.join("data"), fs::Permissions::from_mode(0o640))?;
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                staged_path.join("data"),
                "user.bootc-sync-test",
                b"metadata is durable",
                XattrFlags::empty(),
            ),
            "regular temp entry sync test",
        )? {
            return Ok(());
        }

        let metadata = fs::metadata(staged_path.join("data"))?;
        let entry = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("data"),
                sha256: hex::encode(openssl::sha::sha256(b"staged contents")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::from([(
                OsString::from("user.bootc-sync-test"),
                b"metadata is durable".to_vec(),
            )]),
        };
        let staged = cap_dir(&staged_path);
        let destination = cap_dir(&destination_path);
        let (parent, name) = open_parent_nofollow(&destination, &entry.path)?;
        let mut syncs = 0;
        create_temporary_entry_with_sync(
            &staged,
            &parent,
            OsStr::new("temporary"),
            &entry,
            |file| {
                syncs += 1;
                if syncs == 2 {
                    assert_eq!(file.metadata()?.mode(), entry.mode);
                    let mut value = [0; 64];
                    let size = lgetxattr(
                        proc_fd_path(&parent, OsStr::new("temporary")),
                        "user.bootc-sync-test",
                        &mut value,
                    )?;
                    assert_eq!(&value[..size], b"metadata is durable");
                }
                Ok(())
            },
        )?;

        assert_eq!(syncs, 2, "regular file contents and metadata both sync");
        assert!(entry_matches_in_parent(
            &parent,
            OsStr::new("temporary"),
            &entry,
            &staged
        )?);
        assert_eq!(name, OsString::from("settings"));
        Ok(())
    }

    #[test]
    fn host_priority_symlink_temp_entry_does_not_sync_file_data() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let staged_path = temp.path().join("staged");
        let destination_path = temp.path().join("destination");
        fs::create_dir(&staged_path)?;
        fs::create_dir(&destination_path)?;
        let source_link = staged_path.join("link");
        symlink("target", &source_link)?;
        let metadata = fs::symlink_metadata(source_link)?;
        let entry = HostPriorityEntry {
            path: PathBuf::from("link"),
            kind: HostPriorityEntryKind::Symlink {
                target: OsString::from("target"),
                sha256: hex::encode(openssl::sha::sha256(b"target")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let staged = cap_dir(&staged_path);
        let destination = cap_dir(&destination_path);
        let (parent, _) = open_parent_nofollow(&destination, &entry.path)?;

        create_temporary_entry_with_sync(
            &staged,
            &parent,
            OsStr::new("temporary"),
            &entry,
            |_| anyhow::bail!("symlink unexpectedly requested a file sync"),
        )?;

        assert_eq!(
            fs::read_link(destination_path.join("temporary"))?,
            Path::new("target")
        );
        Ok(())
    }

    #[test]
    fn host_priority_entry_match_streams_large_regular_files() -> Result<()> {
        use std::os::unix::fs::FileExt;

        const LARGE_FILE_SIZE: u64 = 16 * 1024 * 1024;
        let temp = tempfile::tempdir()?;
        let staged_path = temp.path().join("staged");
        let destination_path = temp.path().join("destination");
        fs::create_dir(&staged_path)?;
        fs::create_dir(&destination_path)?;
        let staged_file = fs::File::create(staged_path.join("payload"))?;
        staged_file.set_len(LARGE_FILE_SIZE)?;
        let destination_file = fs::File::create(destination_path.join("large"))?;
        destination_file.set_len(LARGE_FILE_SIZE)?;
        let metadata = destination_file.metadata()?;
        let entry = HostPriorityEntry {
            path: PathBuf::from("large"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("payload"),
                sha256: String::new(),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let staged = cap_dir(&staged_path);
        let destination = cap_dir(&destination_path);
        let (parent, name) = open_parent_nofollow(&destination, &entry.path)?;

        assert!(entry_matches_in_parent(&parent, &name, &entry, &staged)?);
        destination_file.write_at(b"x", LARGE_FILE_SIZE - 1)?;
        assert!(!entry_matches_in_parent(&parent, &name, &entry, &staged)?);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn nofollow_xattrs_retry_large_name_lists_and_values() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir(&root_path)?;
        fs::write(root_path.join("target"), b"target")?;
        symlink("target", root_path.join("link"))?;
        let first_name = format!("user.{}", "a".repeat(150));
        let second_name = format!("user.{}", "b".repeat(150));
        let first_value = vec![0x31; 2048];
        let second_value = vec![0x32; 3072];
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                root_path.join("target"),
                first_name.as_str(),
                &first_value,
                XattrFlags::empty(),
            ),
            "large xattr retry test",
        )? {
            return Ok(());
        }
        rustix::fs::lsetxattr(
            root_path.join("target"),
            second_name.as_str(),
            &second_value,
            XattrFlags::empty(),
        )?;

        let root = cap_dir(&root_path);
        let xattrs = read_nofollow_xattrs(&root, OsStr::new("target"))?;
        assert!(xattrs.len() >= 2);
        assert_eq!(xattrs.get(OsStr::new(&first_name)), Some(&first_value));
        assert_eq!(xattrs.get(OsStr::new(&second_name)), Some(&second_value));

        // The symlink has no xattrs of its own. A following lookup would expose
        // the target's large user attributes instead.
        let link_xattrs = read_nofollow_xattrs(&root, OsStr::new("link"))?;
        assert!(!link_xattrs.contains_key(OsStr::new(&first_name)));
        assert!(!link_xattrs.contains_key(OsStr::new(&second_name)));
        Ok(())
    }

    #[test]
    fn host_priority_temp_entry_removes_unexpected_xattrs() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let staged_path = temp.path().join("staged");
        let destination_path = temp.path().join("destination");
        fs::create_dir(&staged_path)?;
        fs::create_dir(&destination_path)?;
        fs::write(staged_path.join("data"), b"staged contents")?;
        fs::write(destination_path.join("settings"), b"staged contents")?;
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                destination_path.join("settings"),
                "user.inherited-test",
                b"inherited",
                XattrFlags::empty(),
            ),
            "unexpected xattr cleanup test",
        )? {
            return Ok(());
        }
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                destination_path.join("settings"),
                "user.expected-test",
                b"expected",
                XattrFlags::empty(),
            ),
            "unexpected xattr cleanup test",
        )? {
            return Ok(());
        }
        let metadata = fs::metadata(destination_path.join("settings"))?;
        let expected_xattrs = std::collections::BTreeMap::from([(
            OsString::from("user.expected-test"),
            b"expected".to_vec(),
        )]);
        let entry = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("data"),
                sha256: hex::encode(openssl::sha::sha256(b"staged contents")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: expected_xattrs.clone(),
        };

        let staged = cap_dir(&staged_path);
        let destination = cap_dir(&destination_path);
        let (parent, name) = open_parent_nofollow(&destination, &entry.path)?;
        set_entry_metadata_in_parent(&parent, &name, &entry)?;

        let actual_xattrs = read_nofollow_xattrs(&parent, &name)?;
        assert_eq!(
            actual_xattrs
                .into_iter()
                .filter(|(name, _)| name.as_bytes() != b"security.selinux")
                .collect::<std::collections::BTreeMap<_, _>>(),
            expected_xattrs
        );
        assert!(entry_matches_in_parent(&parent, &name, &entry, &staged)?);
        Ok(())
    }

    #[test]
    fn host_priority_merges_account_files_and_backs_up_changed_file() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        let image_passwd =
            b"alice:image:1000:1000:Alice:/home/alice:/bin/sh\nimage-only:x:1001:1001::/:/bin/sh\n";
        let host_passwd =
            b"alice:host:1000:1000:Host:/home/alice:/bin/bash\nhost-only:x:1002:1002::/:/bin/sh\n";
        fs::write(image_path.join("passwd"), image_passwd)?;
        fs::write(host_path.join("passwd"), host_passwd)?;
        fs::write(deploy_path.join("passwd"), image_passwd)?;
        let passwd_backup = format!(
            "passwd.bootc_{}",
            hex::encode(openssl::sha::sha256(image_passwd))
        );
        fs::write(host_path.join(&passwd_backup), image_passwd)?;
        fs::set_permissions(
            host_path.join(&passwd_backup),
            fs::Permissions::from_mode(0o600),
        )?;
        fs::write(image_path.join("group"), b"staff:x:1000:\n")?;
        fs::write(
            host_path.join("group"),
            b"staff:!:1000:alice\noperators:x:1002:\n",
        )?;
        fs::write(deploy_path.join("group"), b"staff:x:1000:\n")?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        assert!(
            !preflight
                .operations
                .iter()
                .any(|operation| operation.output.path == Path::new(&passwd_backup))
        );
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let passwd = fs::read_to_string(deploy_path.join("passwd"))?;
        assert!(passwd.contains("alice:host:1000:1000:Host:/home/alice:/bin/bash"));
        assert!(passwd.contains("image-only:x:1001:1001"));
        assert!(passwd.contains("host-only:x:1002:1002"));
        assert_eq!(fs::read(deploy_path.join(passwd_backup))?, image_passwd);
        let group = fs::read_to_string(deploy_path.join("group"))?;
        assert!(group.contains("staff:!:1000:alice"));
        assert!(group.contains("operators:x:1002:"));
        Ok(())
    }

    #[test]
    fn host_priority_stages_shadow_files_privately_and_keeps_backups_private() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        for (root, password) in [(&image_path, "image"), (&host_path, "host")] {
            fs::write(root.join("passwd"), b"alice:x:1000:1000::/:/bin/sh\n")?;
            fs::write(root.join("group"), b"staff:x:1000:\n")?;
            fs::write(
                root.join("shadow"),
                format!("alice:{password}:19000:0:99999:7:::\n"),
            )?;
            fs::write(root.join("gshadow"), format!("staff:{password}::\n"))?;
            for name in ["shadow", "gshadow"] {
                fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o644))?;
            }
        }
        fs::write(
            deploy_path.join("passwd"),
            b"alice:x:1000:1000::/:/bin/sh\n",
        )?;
        fs::write(deploy_path.join("group"), b"staff:x:1000:\n")?;
        fs::write(
            deploy_path.join("shadow"),
            b"alice:image:19000:0:99999:7:::\n",
        )?;
        fs::write(deploy_path.join("gshadow"), b"staff:image::\n")?;
        for name in ["shadow", "gshadow"] {
            fs::set_permissions(deploy_path.join(name), fs::Permissions::from_mode(0o644))?;
        }

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        for operation in &preflight.operations {
            if ![Path::new("shadow"), Path::new("gshadow")]
                .contains(&operation.output.path.as_path())
            {
                continue;
            }
            let entries = [Some(&operation.output), operation.displaced.as_ref()]
                .into_iter()
                .flatten();
            for entry in entries {
                let HostPriorityEntryKind::Regular { staged_path, .. } = &entry.kind else {
                    anyhow::bail!("account secret should be staged as a regular file")
                };
                assert_eq!(
                    preflight.staged_etc.symlink_metadata(staged_path)?.mode() & 0o777,
                    0o600,
                    "staged /etc/{:?} must be private at creation",
                    entry.path
                );
            }
            let backup = operation
                .backup
                .as_ref()
                .expect("changed secret has backup");
            assert_eq!(backup.mode & 0o777, 0o600);
        }

        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;
        for operation in &preflight.operations {
            if let Some(backup) = &operation.backup
                && [Path::new("shadow"), Path::new("gshadow")]
                    .contains(&operation.output.path.as_path())
            {
                assert_eq!(
                    fs::metadata(deploy_path.join(&backup.path))?
                        .permissions()
                        .mode()
                        & 0o777,
                    0o600,
                    "published backup for {:?} must be private",
                    operation.output.path
                );
            }
        }
        Ok(())
    }

    #[test]
    fn host_priority_rejects_backup_collisions_in_source_trees() -> Result<()> {
        for collision_in_image in [true, false] {
            let temp = tempfile::tempdir()?;
            let image_path = temp.path().join("image");
            let host_path = temp.path().join("host");
            fs::create_dir(&image_path)?;
            fs::create_dir(&host_path)?;
            fs::write(image_path.join("settings"), b"image")?;
            fs::write(host_path.join("settings"), b"host")?;
            let digest = hex::encode(openssl::sha::sha256(b"image"));
            let colliding_root = if collision_in_image {
                &image_path
            } else {
                &host_path
            };
            fs::write(
                colliding_root.join(format!("settings.bootc_{digest}")),
                if collision_in_image {
                    &b"collision"[..]
                } else {
                    &b"image"[..]
                },
            )?;
            let image = cap_dir(&image_path);
            let host = cap_dir(&host_path);
            let error = preflight_etc_host_priority(&image, &host, false)
                .err()
                .unwrap();
            let sidecar_error = error
                .chain()
                .find_map(|cause| cause.downcast_ref::<BackupSidecarCollision>())
                .expect("backup collision should retain its typed cause");
            assert_eq!(
                sidecar_error.sidecar.as_path(),
                Path::new(&format!("settings.bootc_{digest}"))
            );
            assert_eq!(
                sidecar_error.origin,
                if collision_in_image {
                    BackupSidecarOrigin::RootImage
                } else {
                    BackupSidecarOrigin::Host
                }
            );
        }
        Ok(())
    }

    #[test]
    fn host_priority_accepts_verified_host_backup_and_is_retry_safe() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        let digest = hex::encode(openssl::sha::sha256(b"image"));
        let backup_name = format!("settings.bootc_{digest}");
        fs::write(host_path.join(&backup_name), b"image")?;
        fs::set_permissions(
            host_path.join(&backup_name),
            fs::Permissions::from_mode(0o600),
        )?;
        fs::write(deploy_path.join("settings"), b"image")?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        assert!(
            !preflight
                .operations
                .iter()
                .any(|operation| operation.output.path == Path::new(&backup_name))
        );
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        assert_eq!(fs::read(deploy_path.join("settings"))?, b"host");
        assert_eq!(fs::read(deploy_path.join(&backup_name))?, b"image");
        Ok(())
    }

    #[test]
    fn host_priority_retry_relabels_preexisting_output() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        fs::write(deploy_path.join("settings"), b"host")?;
        let digest = hex::encode(openssl::sha::sha256(b"image"));
        let backup_path = deploy_path.join(format!("settings.bootc_{digest}"));
        fs::write(&backup_path, b"image")?;
        fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let mut labels = FakeHostPriorityLabelOps::default();
        labels.set_label(&deployment, Path::new("settings"), b"stale")?;
        let backup_name = PathBuf::from(backup_path.file_name().unwrap());
        labels.set_label(&deployment, &backup_name, b"stale")?;
        merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)?;

        assert!(labels.relabeled.contains(&PathBuf::from("settings")));
        assert!(
            labels
                .relabeled
                .contains(&PathBuf::from(backup_path.file_name().unwrap()))
        );
        assert_eq!(fs::read(deploy_path.join("settings"))?, b"host");
        assert_eq!(fs::read(&backup_path)?, b"image");
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum LabelRollbackCase {
        NewOutput,
        PreexistingOutput,
        ReusableBackup,
        ResumableDirectory,
    }

    fn assert_host_priority_label_rollback(case: LabelRollbackCase) -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }

        let failure_path = match case {
            LabelRollbackCase::NewOutput
            | LabelRollbackCase::PreexistingOutput
            | LabelRollbackCase::ReusableBackup => {
                fs::write(image_path.join("settings"), b"image")?;
                fs::write(host_path.join("settings"), b"host")?;
                let output_contents = if matches!(
                    case,
                    LabelRollbackCase::PreexistingOutput | LabelRollbackCase::ReusableBackup
                ) {
                    &b"host"[..]
                } else {
                    &b"image"[..]
                };
                fs::write(deploy_path.join("settings"), output_contents)?;
                let digest = hex::encode(openssl::sha::sha256(b"image"));
                let backup_name = format!("settings.bootc_{digest}");
                let backup_path = deploy_path.join(&backup_name);
                if matches!(
                    case,
                    LabelRollbackCase::PreexistingOutput | LabelRollbackCase::ReusableBackup
                ) {
                    fs::write(&backup_path, b"image")?;
                    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))?;
                }
                match case {
                    LabelRollbackCase::NewOutput => PathBuf::from("settings"),
                    LabelRollbackCase::PreexistingOutput => PathBuf::from("settings"),
                    LabelRollbackCase::ReusableBackup => PathBuf::from(backup_name),
                    LabelRollbackCase::ResumableDirectory => unreachable!(),
                }
            }
            LabelRollbackCase::ResumableDirectory => {
                fs::create_dir(host_path.join("tree"))?;
                fs::write(host_path.join("tree/new"), b"host data")?;
                PathBuf::from("tree")
            }
        };

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        if matches!(case, LabelRollbackCase::ResumableDirectory) {
            let directory = preflight
                .directories
                .iter()
                .find(|entry| entry.path == Path::new("tree"))
                .context("preflight did not include host-only directory")?;
            fs::create_dir(deploy_path.join("tree"))?;
            set_entry_metadata(&cap_dir(&deploy_path), directory)?;
        }

        let deployment = cap_dir(&deploy_path);
        let original_label = b"target-owned-original".to_vec();
        let mut labels = FakeHostPriorityLabelOps {
            fail_after_relabel: Some(failure_path.clone()),
            ..Default::default()
        };
        labels.set_label(&deployment, &failure_path, &original_label)?;
        if matches!(case, LabelRollbackCase::ReusableBackup) {
            labels.set_label(&deployment, Path::new("settings"), b"output-original")?;
        }
        let error =
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)
                .expect_err("injected label failure must roll back the transaction");
        assert!(format!("{error:#}").contains("injected SELinux relabel failure"));

        match case {
            LabelRollbackCase::NewOutput => {
                assert_eq!(fs::read(deploy_path.join("settings"))?, b"image");
                let digest = hex::encode(openssl::sha::sha256(b"image"));
                assert!(
                    !deploy_path
                        .join(format!("settings.bootc_{digest}"))
                        .exists()
                );
                assert!(labels.restored.is_empty());
            }
            LabelRollbackCase::PreexistingOutput => {
                assert_eq!(fs::read(deploy_path.join("settings"))?, b"host");
                let digest = hex::encode(openssl::sha::sha256(b"image"));
                assert_eq!(
                    fs::read(deploy_path.join(format!("settings.bootc_{digest}")))?,
                    b"image"
                );
                assert_eq!(
                    labels.label(&deployment, &failure_path)?,
                    Some(&original_label)
                );
                assert_eq!(
                    labels.restored,
                    vec![(failure_path.clone(), b"host".to_vec())],
                    "the pre-existing output label is restored after rollback"
                );
            }
            LabelRollbackCase::ReusableBackup => {
                let backup = deploy_path.join(&failure_path);
                assert_eq!(fs::read(deploy_path.join("settings"))?, b"host");
                assert_eq!(fs::read(&backup)?, b"image");
                assert_eq!(
                    labels.label(&deployment, &failure_path)?,
                    Some(&original_label)
                );
                assert_eq!(
                    labels.label(&deployment, Path::new("settings"))?,
                    Some(&b"output-original".to_vec())
                );
                assert_eq!(
                    labels.restored,
                    vec![
                        (failure_path.clone(), b"image".to_vec()),
                        (PathBuf::from("settings"), b"host".to_vec()),
                    ],
                    "the backup then output labels are restored in reverse journal order"
                );
            }
            LabelRollbackCase::ResumableDirectory => {
                assert!(deploy_path.join("tree").is_dir());
                assert!(!deploy_path.join("tree/new").exists());
                assert_eq!(
                    labels.label(&deployment, &failure_path)?,
                    Some(&original_label)
                );
                assert_eq!(labels.restored, vec![(failure_path, Vec::new())]);
            }
        }
        Ok(())
    }

    #[test]
    fn host_priority_label_rollback_removes_new_output() -> Result<()> {
        assert_host_priority_label_rollback(LabelRollbackCase::NewOutput)
    }

    #[test]
    fn host_priority_label_rollback_restores_preexisting_output() -> Result<()> {
        assert_host_priority_label_rollback(LabelRollbackCase::PreexistingOutput)
    }

    #[test]
    fn host_priority_label_rollback_restores_reusable_backup() -> Result<()> {
        assert_host_priority_label_rollback(LabelRollbackCase::ReusableBackup)
    }

    #[test]
    fn host_priority_label_rollback_restores_resumable_directory() -> Result<()> {
        assert_host_priority_label_rollback(LabelRollbackCase::ResumableDirectory)
    }

    #[test]
    fn host_priority_apply_label_failure_is_published_with_safe_conflict() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"private image file data")?;
        fs::write(host_path.join("settings"), b"private host file data")?;
        fs::write(deploy_path.join("settings"), b"private image file data")?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let mut labels = FakeHostPriorityLabelOps {
            fail_after_relabel: Some(PathBuf::from("settings")),
            ..Default::default()
        };
        labels.set_label(&deployment, Path::new("settings"), b"private-label-value")?;
        let target_path = temp.path().join("target");
        fs::create_dir_all(target_path.join("var/reports"))?;
        let mut audit = MergeEtcAuditState::new(
            Some(Path::new("var/reports/apply-failure.json")),
            "sha256:source-digest",
        )?;
        audit.set_target_root(&cap_dir(&target_path))?;
        audit.set_preflight(&preflight)?;
        audit.phase("apply");

        let operation_error =
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)
                .expect_err("injected label failure must roll back and be returned");
        assert_eq!(
            fs::read(deploy_path.join("settings"))?,
            b"private image file data"
        );
        assert!(
            operation_error
                .chain()
                .any(|cause| cause.downcast_ref::<HostPriorityApplyFailure>().is_some()),
            "typed marker missing from operation error: {operation_error:?}"
        );
        let mut audit_state = Some(audit);
        let error = crate::install::finish_install_to_filesystem_result::<()>(
            Err(operation_error.context("Post-install host-priority /etc reconciliation")),
            &mut audit_state,
        )
        .unwrap_err()
        .context("Installing to filesystem");
        let message = format!("{error:#}");
        assert!(message.contains("injected SELinux relabel failure"));
        assert!(message.contains("SELinux labeling of reconciled /etc path"));
        assert!(message.contains("Post-install host-priority /etc reconciliation"));
        assert!(message.contains("Installing to filesystem"));

        let report_path = target_path.join("var/reports/apply-failure.json");
        let json: serde_json::Value = serde_json::from_slice(&fs::read(report_path)?)?;
        assert_eq!(json["phase"], "apply");
        assert_eq!(json["code"], "apply_failed");
        assert_eq!(json["reconciliation_state"], "rolled_back");
        assert_eq!(json["plan"]["counts"]["host_wins_replacements"], 1);
        assert_eq!(json["completed"]["counts"]["host_wins_replacements"], 0);
        assert!(
            json["completed"]["host_wins_replacements"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            json["reconciliation_failures"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            json["conflicts"],
            serde_json::json!([{
                "path": "/etc/settings",
                "code": "selinux_label_conflict"
            }])
        );
        let report_text = serde_json::to_string(&json)?;
        assert!(!report_text.contains("private-label-value"));
        assert!(!report_text.contains("private image file data"));
        assert!(!report_text.contains("private host file data"));

        // The production install failure boundary retains the typed marker
        // across both install contexts while publishing only safe details.
        let marker = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<HostPriorityApplyFailure>())
            .expect("apply error should retain typed safe context");
        assert_eq!(marker.path, Path::new("settings"));
        assert_eq!(marker.code.as_str(), "selinux_label_conflict");
        Ok(())
    }

    #[test]
    fn host_priority_prepare_failure_stays_generic_in_apply_audit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        fs::write(deploy_path.join("settings"), b"image")?;
        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let mut labels = FakeHostPriorityLabelOps {
            fail_prepare: true,
            ..Default::default()
        };
        let target_path = temp.path().join("target");
        fs::create_dir_all(target_path.join("var/reports"))?;
        let mut audit = MergeEtcAuditState::new(
            Some(Path::new("var/reports/prepare-failure.json")),
            "sha256:source-digest",
        )?;
        audit.set_target_root(&cap_dir(&target_path))?;
        audit.phase("apply");

        let operation_error =
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)
                .expect_err("injected policy preparation failure must fail apply");
        let mut audit_state = Some(audit);
        let error = crate::install::finish_install_to_filesystem_result::<()>(
            Err(operation_error.context("Post-install host-priority /etc reconciliation")),
            &mut audit_state,
        )
        .unwrap_err()
        .context("Installing to filesystem");
        assert!(format!("{error:#}").contains("injected global policy preparation failure"));
        assert_eq!(fs::read(deploy_path.join("settings"))?, b"image");

        let json: serde_json::Value = serde_json::from_slice(&fs::read(
            target_path.join("var/reports/prepare-failure.json"),
        )?)?;
        assert_eq!(json["phase"], "apply");
        assert_eq!(json["code"], "apply_failed");
        assert_eq!(json["reconciliation_state"], "rolled_back");
        assert_eq!(json["conflicts"], serde_json::json!([]));
        assert!(!serde_json::to_string(&json)?.contains("private detail"));
        Ok(())
    }

    #[test]
    fn host_priority_resumable_directory_apply_retry_succeeds() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir(host_path.join("tree"))?;
        fs::write(host_path.join("tree/new"), b"host data")?;
        fs::set_permissions(host_path.join("tree"), fs::Permissions::from_mode(0o751))?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let directory = preflight
            .directories
            .iter()
            .find(|entry| entry.path == Path::new("tree"))
            .context("preflight did not include host-only directory")?;
        fs::create_dir(deploy_path.join("tree"))?;
        set_entry_metadata(&cap_dir(&deploy_path), directory)?;

        let deployment = cap_dir(&deploy_path);
        let mut labels = FakeHostPriorityLabelOps::default();
        for _ in 0..2 {
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)?;
        }

        assert!(optional_entry_matches(
            &deployment,
            directory,
            &preflight.staged_etc
        )?);
        assert_eq!(fs::read(deploy_path.join("tree/new"))?, b"host data");
        let expected_label =
            FakeHostPriorityLabelOps::expected_label(&deployment, &directory.path)?;
        assert_eq!(
            labels.label(&deployment, &directory.path)?,
            Some(&expected_label),
            "the resumable directory has its target-policy label after apply and retry"
        );
        assert_eq!(
            labels
                .relabeled
                .iter()
                .filter(|path| *path == &directory.path)
                .count(),
            2,
            "the resumable directory is reconciled on both attempts"
        );
        Ok(())
    }

    #[test]
    fn host_priority_untouched_label_is_verified() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir(host_path.join("tree"))?;
        fs::write(host_path.join("tree/new"), b"host data")?;
        fs::create_dir(deploy_path.join("tree"))?;
        fs::set_permissions(deploy_path.join("tree"), fs::Permissions::from_mode(0o700))?;

        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let mut labels = FakeHostPriorityLabelOps::default();
        labels.set_label(&deployment, Path::new("tree"), b"wrong")?;
        let error =
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)
                .expect_err("shared directory with a non-policy label must fail verification");

        assert!(format!("{error:#}").contains("does not have its verified target SELinux label"));
        assert!(labels.verified.contains(&PathBuf::from("tree")));
        assert!(!labels.relabeled.contains(&PathBuf::from("tree")));
        assert!(!deploy_path.join("tree/new").exists());
        assert!(deploy_path.join("tree").is_dir());
        Ok(())
    }

    #[test]
    fn host_priority_lsm_adapter_loads_real_policy_when_available() -> Result<()> {
        // Environment-dependent integration coverage only; the deterministic
        // label state-machine and rollback tests use FakeHostPriorityLabelOps.
        let deployment = cap_dir(Path::new("/"));
        if !crate::lsm::selinux_enabled() {
            report_skip("SELinux kernel support is unavailable in this test environment");
            return Ok(());
        }
        if crate::lsm::new_sepolicy_at(&deployment)?.is_none() {
            report_skip("source deployment has no SELinux policy");
            return Ok(());
        }
        let mut label_ops = LsmHostPriorityLabelOps::new(&deployment);
        label_ops.prepare()?;

        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("hostname"), b"test-host\n")?;
        let etc = cap_dir(temp.path());
        let path = Path::new("hostname");
        let original = label_ops.read_label(&etc, path)?;
        let expected = label_ops.require_label(&etc, path)?;
        label_ops.relabel(&etc, path)?;
        assert!(selinux_label_matches(
            label_ops.read_label(&etc, path)?.as_deref(),
            &expected
        ));
        label_ops.restore_label(&etc, path, original.as_deref())?;
        assert_eq!(label_ops.read_label(&etc, path)?, original);
        Ok(())
    }

    #[test]
    fn host_priority_snapshot_rejects_change_since_traversal() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let stage_path = temp.path().join("stage");
        for path in [&image_path, &host_path, &stage_path] {
            fs::create_dir(path)?;
        }
        fs::write(host_path.join("settings"), b"planned bytes")?;
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let (_, host_tree) = etc_merge::traverse_etc_host_priority(&image, &host)?;
        let fingerprint =
            etc_merge::host_priority_entry_snapshot(&host_tree, Path::new("settings")).unwrap();
        fs::write(host_path.join("settings"), b"changed during preflight")?;
        let mut next_id = 0;

        let error = snapshot_host_priority_entry(
            &host,
            Path::new("settings"),
            &cap_dir(&stage_path),
            &mut next_id,
            &fingerprint,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("changed after host-priority traversal"));
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum PreflightMutation {
        Add,
        RootMetadata,
        NestedDirectoryMetadata,
        Xattr,
        Remove,
    }

    fn assert_preflight_mutation_rejected(mutation: PreflightMutation) -> Result<bool> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        match mutation {
            PreflightMutation::Add => {}
            PreflightMutation::RootMetadata | PreflightMutation::Xattr => {
                fs::write(host_path.join("settings"), b"host settings")?;
            }
            PreflightMutation::NestedDirectoryMetadata | PreflightMutation::Remove => {
                fs::create_dir_all(host_path.join("new/nested"))?;
                fs::write(host_path.join("new/nested/late.conf"), b"staged entry")?;
            }
        }

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        if matches!(mutation, PreflightMutation::Xattr)
            && let Err(error) = host.setxattr("settings", "user.bootc_preflight_test", b"before")
        {
            if error.kind() == std::io::ErrorKind::Unsupported {
                return Ok(false);
            }
            return Err(error.into());
        }

        let hook = || -> Result<()> {
            match mutation {
                PreflightMutation::Add => {
                    fs::create_dir_all(host_path.join("new/nested"))?;
                    fs::write(
                        host_path.join("new/nested/late.conf"),
                        b"added during staging",
                    )?;
                }
                PreflightMutation::RootMetadata => toggle_owner_write(&host_path)?,
                PreflightMutation::NestedDirectoryMetadata => {
                    toggle_owner_write(&host_path.join("new/nested"))?
                }
                PreflightMutation::Xattr => {
                    host.setxattr("settings", "user.bootc_preflight_test", b"after")?
                }
                PreflightMutation::Remove => {
                    fs::remove_file(host_path.join("new/nested/late.conf"))?
                }
            }
            Ok(())
        };
        let error = preflight_etc_host_priority_with_staging_hook(&image, &host, false, hook)
            .err()
            .expect("each mutation must invalidate the host preflight snapshot");
        let error = format!("{error:#}");
        assert!(
            error.contains("Host /etc tree changed during host-priority preflight"),
            "{error}"
        );
        Ok(true)
    }

    #[test]
    fn host_priority_preflight_rejects_tree_mutations_after_staging() -> Result<()> {
        for mutation in [
            PreflightMutation::Add,
            PreflightMutation::RootMetadata,
            PreflightMutation::NestedDirectoryMetadata,
            PreflightMutation::Xattr,
            PreflightMutation::Remove,
        ] {
            if !assert_preflight_mutation_rejected(mutation)? {
                eprintln!("SKIP: user xattrs are unsupported on the test filesystem");
            }
        }
        Ok(())
    }

    #[test]
    fn host_priority_preflight_accepts_mtime_only_change_after_staging() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        let settings_path = host_path.join("settings");
        fs::write(&settings_path, b"host settings")?;

        let host = cap_dir(&host_path);
        let file = fs::File::open(&settings_path)?;
        let xattrs_before = read_fd_xattrs(&file)?;
        let metadata_before = fs::metadata(&settings_path)?;
        let contents_before = fs::read(&settings_path)?;
        let modified_after_staging = metadata_before.modified()? + Duration::from_secs(60);

        let _preflight = preflight_etc_host_priority_with_staging_hook(
            &cap_dir(&image_path),
            &host,
            false,
            || {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&settings_path)?
                    .set_times(fs::FileTimes::new().set_modified(modified_after_staging))?;
                Ok(())
            },
        )?;

        let metadata_after = fs::metadata(&settings_path)?;
        assert_eq!(metadata_after.modified()?, modified_after_staging);
        assert_eq!(fs::read(&settings_path)?, contents_before);
        assert_eq!(metadata_after.mode(), metadata_before.mode());
        assert_eq!(metadata_after.uid(), metadata_before.uid());
        assert_eq!(metadata_after.gid(), metadata_before.gid());
        assert_eq!(
            read_fd_xattrs(&fs::File::open(&settings_path)?)?,
            xattrs_before
        );
        Ok(())
    }

    #[test]
    fn host_priority_exchange_mismatch_exchanges_back_and_cleans_temp() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        fs::write(parent_path.join("settings"), b"image")?;
        let temp_name = unique_host_priority_name(OsStr::new("settings"), "stage")?;
        fs::write(parent_path.join(&temp_name), b"host")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let mode = fs::metadata(parent_path.join("settings"))?.mode();
        let uid = fs::metadata(parent_path.join("settings"))?.uid();
        let gid = fs::metadata(parent_path.join("settings"))?.gid();
        let xattrs = BTreeMap::new();
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode,
            uid,
            gid,
            xattrs: xattrs.clone(),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode,
            uid,
            gid,
            xattrs,
        };

        let error = exchange_host_priority_entry(
            &parent,
            &temp_name,
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |parent, temp_name| {
                let mut changed =
                    parent.open_with(temp_name, OpenOptions::new().write(true).truncate(true))?;
                std::io::Write::write_all(&mut changed, b"raced")?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("does not match the planned entry"));
        assert!(format!("{error:#}").contains("settings"));
        assert_eq!(fs::read(parent_path.join("settings"))?, b"raced");
        assert!(!parent_path.join(&temp_name).exists());
        Ok(())
    }

    #[test]
    fn host_priority_exchange_failure_cleans_temp_without_masking_rename_error() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        fs::write(parent_path.join("settings"), b"image")?;
        let temp_name = unique_host_priority_name(OsStr::new("settings"), "stage")?;
        fs::write(parent_path.join(&temp_name), b"host")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };

        let error = exchange_host_priority_entry_with(
            &parent,
            &temp_name,
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |_, _, _| Err(rustix::io::Errno::PERM.into()),
            |_, _| Ok(()),
        )
        .unwrap_err();

        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::PERM),
            "cleanup context must retain the original rename errno"
        );
        assert_eq!(fs::read(parent_path.join("settings"))?, b"image");
        let remaining = fs::read_dir(&parent_path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(remaining, [OsString::from("settings")]);
        assert!(!parent_path.join(&temp_name).exists());
        Ok(())
    }

    #[test]
    fn failed_exchange_back_keeps_replacement_journaled_for_outer_rollback() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        fs::write(parent_path.join("settings"), b"image")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        let temp_name = unique_host_priority_name(OsStr::new("settings"), "stage")?;
        fs::write(parent_path.join(&temp_name), b"host")?;
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let undo_name = PathBuf::from(&temp_name);
        let mut applied = Vec::new();
        let mut exchanges = 0;
        let error = exchange_host_priority_entry_journaled(
            &parent,
            &temp_name,
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |parent, temporary, name| {
                exchanges += 1;
                if exchanges == 2 {
                    anyhow::bail!("injected exchange-back failure");
                }
                renameat_with(parent, temporary, parent, name, RenameFlags::EXCHANGE)?;
                Ok(())
            },
            |_, _| anyhow::bail!("injected verification failure"),
            |exchanged| {
                if exchanged {
                    applied.push(AppliedHostPriorityPath::Replaced {
                        output: output.clone(),
                        displaced: displaced.clone(),
                        undo_name: undo_name.clone(),
                    });
                } else {
                    applied.pop();
                }
            },
        )
        .expect_err("verification and immediate exchange-back both fail");
        assert!(format!("{error:#}").contains("injected exchange-back failure"));
        assert_eq!(applied.len(), 1, "partial replacement remains journaled");
        assert_eq!(fs::read(parent_path.join("settings"))?, b"host");

        assert!(rollback_host_priority_paths(&parent, &stage, &applied, &[], &[]).is_empty());
        assert_eq!(fs::read(parent_path.join("settings"))?, b"image");
        assert!(!parent_path.join(&temp_name).exists());
        Ok(())
    }

    #[test]
    fn exchange_back_sync_failure_cleans_staged_winner() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        fs::write(parent_path.join("settings"), b"image")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        let temp_name = unique_host_priority_name(OsStr::new("settings"), "stage")?;
        fs::write(parent_path.join(&temp_name), b"host")?;
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let mut exchanges = 0;
        let mut applied = Vec::new();

        let error = exchange_host_priority_entry_journaled_with_sync(
            &parent,
            &temp_name,
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |parent, temporary, name| {
                exchanges += 1;
                renameat_with(parent, temporary, parent, name, RenameFlags::EXCHANGE)?;
                Ok(())
            },
            |_, _| anyhow::bail!("injected verification failure"),
            |exchanged| {
                if exchanged {
                    applied.push(AppliedHostPriorityPath::Replaced {
                        output: output.clone(),
                        displaced: displaced.clone(),
                        undo_name: PathBuf::from(&temp_name),
                    });
                } else {
                    applied.pop();
                }
            },
            |_| Err(rustix::io::Errno::IO.into()),
        )
        .expect_err("exchange-back sync fails");

        assert_eq!(exchanges, 2, "exchange-back succeeded");
        assert_eq!(
            applied.len(),
            0,
            "restored replacement is no longer journaled"
        );
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::IO),
            "exchange-back sync error must remain primary"
        );
        assert!(format!("{error:#}").contains("injected verification failure"));
        assert_eq!(fs::read(parent_path.join("settings"))?, b"image");
        let remaining = fs::read_dir(&parent_path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(remaining, [OsString::from("settings")]);
        assert!(
            remaining
                .iter()
                .all(|name| !name.to_string_lossy().starts_with(".bootc-etc-stage."))
        );
        Ok(())
    }

    #[test]
    fn exchange_back_sync_and_staged_cleanup_failures_preserve_sync_error() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        fs::write(parent_path.join("settings"), b"image")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        let temp_name = unique_host_priority_name(OsStr::new("settings"), "stage")?;
        fs::write(parent_path.join(&temp_name), b"host")?;
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };
        let mut exchanges = 0;
        let mut applied = Vec::new();
        let mut journal_updates = Vec::new();
        let mut sync_attempts = 0;
        let mut cleanup_attempts = 0;

        let error = exchange_host_priority_entry_journaled_with_sync_and_cleanup(
            &parent,
            &temp_name,
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |parent, temporary, name| {
                exchanges += 1;
                renameat_with(parent, temporary, parent, name, RenameFlags::EXCHANGE)?;
                Ok(())
            },
            |_, _| anyhow::bail!("injected verification failure"),
            |exchanged| {
                journal_updates.push(exchanged);
                if exchanged {
                    applied.push(AppliedHostPriorityPath::Replaced {
                        output: output.clone(),
                        displaced: displaced.clone(),
                        undo_name: PathBuf::from(&temp_name),
                    });
                } else {
                    applied.pop();
                }
            },
            |_| {
                sync_attempts += 1;
                Err(rustix::io::Errno::IO.into())
            },
            |_, name, _| {
                cleanup_attempts += 1;
                assert_eq!(name, temp_name);
                anyhow::bail!("injected staged-entry cleanup failure")
            },
        )
        .expect_err("exchange-back sync and staged cleanup both fail");

        assert_eq!(exchanges, 2, "exchange-back succeeded");
        assert_eq!(sync_attempts, 1, "exchange-back parent sync failed");
        assert_eq!(cleanup_attempts, 1, "staged cleanup was attempted");
        assert_eq!(journal_updates, [true, false]);
        assert!(
            applied.is_empty(),
            "restored replacement is no longer journaled"
        );
        assert_eq!(
            error.downcast_ref::<rustix::io::Errno>(),
            Some(&rustix::io::Errno::IO),
            "exchange-back sync error must remain primary"
        );
        let error_chain = format!("{error:#}");
        assert!(error_chain.contains("injected verification failure"));
        assert!(error_chain.contains("injected staged-entry cleanup failure"));
        assert_eq!(fs::read(parent_path.join("settings"))?, b"image");
        assert_eq!(fs::read(parent_path.join(&temp_name))?, b"host");
        let remaining = fs::read_dir(&parent_path)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        assert_eq!(
            remaining.len(),
            2,
            "staged entry remains after cleanup failure"
        );
        assert!(remaining.contains(&OsString::from("settings")));
        assert!(remaining.contains(&temp_name));
        Ok(())
    }

    #[test]
    fn fd_xattr_collection_retries_disappearing_attributes_and_growing_buffers() -> Result<()> {
        let mut list_calls = 0;
        let mut get_calls = 0;
        let xattrs = read_fd_xattrs_with(
            |buffer| {
                list_calls += 1;
                if list_calls == 1 {
                    buffer[..7].copy_from_slice(b"user.x\0");
                    return Ok(7);
                }
                Ok(0)
            },
            |_, _| {
                get_calls += 1;
                Err(rustix::io::Errno::NODATA)
            },
        )?;
        assert!(xattrs.is_empty());
        assert_eq!(list_calls, 2);
        assert_eq!(get_calls, 1);

        let value = vec![b'x'; 600];
        let xattrs = read_fd_xattrs_with(
            |buffer| {
                if buffer.is_empty() {
                    return Ok(300);
                }
                if buffer.len() < 300 {
                    return Err(rustix::io::Errno::RANGE);
                }
                buffer[..7].copy_from_slice(b"user.x\0");
                Ok(7)
            },
            |name, buffer| {
                assert_eq!(name, "user.x");
                if buffer.is_empty() {
                    return Ok(value.len());
                }
                if buffer.len() < value.len() {
                    return Err(rustix::io::Errno::RANGE);
                }
                buffer[..value.len()].copy_from_slice(&value);
                Ok(value.len())
            },
        )?;
        assert_eq!(xattrs.get(OsStr::new("user.x")), Some(&value));
        Ok(())
    }

    #[test]
    fn fd_xattr_collection_explains_unsupported_filesystem_support() {
        for fail_get in [false, true] {
            let error = read_fd_xattrs_with(
                |buffer| {
                    if fail_get {
                        buffer[..7].copy_from_slice(b"user.x\0");
                        Ok(7)
                    } else {
                        Err(rustix::io::Errno::OPNOTSUPP)
                    }
                },
                |_, _| Err(rustix::io::Errno::OPNOTSUPP),
            )
            .expect_err("unsupported xattrs must fail collection");

            let chain = format!("{error:#}");
            assert!(chain.contains("xattrs are required for /etc reconciliation"));
            assert!(error.chain().any(|cause| {
                cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::OPNOTSUPP)
            }));
        }
    }

    #[test]
    fn fd_xattr_buffer_obeys_linux_limit() -> Result<()> {
        let at_limit = vec![b'x'; XATTR_MAX_BUFFER_SIZE];
        let value = read_xattr_buffer(
            |buffer| {
                if buffer.is_empty() {
                    return Ok(at_limit.len());
                }
                if buffer.len() < at_limit.len() {
                    return Err(rustix::io::Errno::RANGE);
                }
                buffer[..at_limit.len()].copy_from_slice(&at_limit);
                Ok(at_limit.len())
            },
            "test xattr",
        )?;
        assert_eq!(value, at_limit);

        for (query_size, should_succeed) in [
            (XATTR_MAX_BUFFER_SIZE + 1, false),
            (XATTR_MAX_BUFFER_SIZE, false),
        ] {
            let result = read_xattr_buffer(
                |buffer| {
                    if buffer.is_empty() {
                        return Ok(query_size);
                    }
                    Err(rustix::io::Errno::RANGE)
                },
                "test xattr",
            );
            assert_eq!(result.is_ok(), should_succeed);
        }

        let error = read_xattr_buffer(
            |buffer| {
                if buffer.is_empty() {
                    return Err(rustix::io::Errno::RANGE);
                }
                Err(rustix::io::Errno::RANGE)
            },
            "test xattr",
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("64 KiB limit"));
        Ok(())
    }

    #[test]
    fn fd_xattr_buffer_growth_checks_bounds_and_overflow() -> Result<()> {
        let cases = [
            (256, 300, Some(512)),
            (32 * 1024, 40 * 1024, Some(XATTR_MAX_BUFFER_SIZE)),
            (256, XATTR_MAX_BUFFER_SIZE + 1, None),
            (XATTR_MAX_BUFFER_SIZE, XATTR_MAX_BUFFER_SIZE, None),
            (usize::MAX / 2 + 1, 1, None),
        ];

        for (current_size, queried_size, expected) in cases {
            let result = next_xattr_buffer_size(current_size, queried_size, "Xattr value");
            match expected {
                Some(size) => assert_eq!(result?, size),
                None => assert!(result.is_err()),
            }
        }
        Ok(())
    }

    #[test]
    fn host_priority_exchange_ignores_displaced_selinux_label() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        fs::write(parent_path.join("settings"), b"image")?;
        fs::write(parent_path.join("temporary"), b"host")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            // The planned source label may differ from the path-specific label
            // assigned to the displaced entry in this deployment.
            xattrs: BTreeMap::from([(
                OsString::from("security.selinux"),
                b"expected-label".to_vec(),
            )]),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };

        exchange_host_priority_entry(
            &parent,
            OsStr::new("temporary"),
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |_, _| Ok(()),
        )?;

        assert_eq!(fs::read(parent_path.join("settings"))?, b"host");
        assert_eq!(fs::read(parent_path.join("temporary"))?, b"image");
        Ok(())
    }

    #[test]
    fn host_priority_exchange_non_selinux_xattr_mismatch_exchanges_back() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let parent_path = temp.path().join("parent");
        let stage_path = temp.path().join("stage");
        fs::create_dir(&parent_path)?;
        fs::create_dir(&stage_path)?;
        let parent = cap_dir(&parent_path);
        let stage = cap_dir(&stage_path);
        fs::write(parent_path.join("settings"), b"image")?;
        fs::write(parent_path.join("temporary"), b"host")?;
        fs::write(stage_path.join("image"), b"image")?;
        fs::write(stage_path.join("host"), b"host")?;
        if !require_user_xattrs(
            rustix::fs::lsetxattr(
                parent_path.join("settings"),
                "user.bootc-exchange-test",
                b"expected",
                XattrFlags::empty(),
            ),
            "exchange xattr mismatch test",
        )? {
            return Ok(());
        }
        let metadata = fs::metadata(parent_path.join("settings"))?;
        let displaced = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("image"),
                sha256: hex::encode(openssl::sha::sha256(b"image")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::from([(
                OsString::from("user.bootc-exchange-test"),
                b"expected".to_vec(),
            )]),
        };
        let output = HostPriorityEntry {
            path: PathBuf::from("settings"),
            kind: HostPriorityEntryKind::Regular {
                staged_path: PathBuf::from("host"),
                sha256: hex::encode(openssl::sha::sha256(b"host")),
            },
            mode: metadata.mode(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            xattrs: BTreeMap::new(),
        };

        let error = exchange_host_priority_entry(
            &parent,
            OsStr::new("temporary"),
            OsStr::new("settings"),
            &output,
            &displaced,
            &stage,
            |parent, temp_name| {
                rustix::fs::lsetxattr(
                    proc_fd_path(parent, temp_name),
                    "user.bootc-exchange-test",
                    b"different",
                    XattrFlags::empty(),
                )?;
                Ok(())
            },
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("does not match the planned entry"));
        assert!(format!("{error:#}").contains("settings"));
        assert_eq!(fs::read(parent_path.join("settings"))?, b"image");
        assert!(!parent_path.join("temporary").exists());
        Ok(())
    }

    #[test]
    fn host_priority_conflicts_fail_in_preflight_without_mutating_boot() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let boot_path = temp.path().join("boot");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir(&boot_path)?;
        fs::write(boot_path.join("loader.conf"), b"untouched")?;
        fs::write(image_path.join("passwd"), b"user:x:1000:1000::/:/bin/sh\n")?;
        fs::write(host_path.join("passwd"), b"user:x:2000:2000::/:/bin/sh\n")?;
        fs::write(image_path.join("group"), b"users:x:1000:\n")?;
        fs::write(host_path.join("group"), b"users:x:2000:\n")?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let error = preflight_etc_host_priority(&image, &host, false)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("conflicting passwd identity"));
        assert_eq!(fs::read(boot_path.join("loader.conf"))?, b"untouched");
        Ok(())
    }

    #[test]
    fn host_priority_preflight_keeps_generated_paths_and_structural_conflicts_fatal() -> Result<()>
    {
        for (path, root_ssh) in [
            (Path::new("fstab"), false),
            (Path::new("tmpfiles.d/bootc-root-ssh.conf"), true),
        ] {
            let temp = tempfile::tempdir()?;
            let image_path = temp.path().join("image");
            let host_path = temp.path().join("host");
            fs::create_dir(&image_path)?;
            fs::create_dir(&host_path)?;
            let generated = host_path.join(path);
            fs::create_dir_all(generated.parent().unwrap())?;
            fs::write(&generated, b"preserve generated-path conflict")?;
            let image = cap_dir(&image_path);
            let host = cap_dir(&host_path);
            let error = preflight_etc_host_priority(&image, &host, root_ssh)
                .err()
                .unwrap();
            assert!(format!("{error:#}").contains(&path.display().to_string()));
            if path == Path::new("fstab") {
                let conflicts = audit_preflight_conflicts(&error);
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].path, "/etc/fstab");
                assert_eq!(conflicts[0].code, "generated_path_conflict");
            }
        }

        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::write(image_path.join("collision"), b"image file")?;
        fs::create_dir(host_path.join("collision"))?;
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let error = preflight_etc_host_priority(&image, &host, false)
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("collision"));
        Ok(())
    }

    #[test]
    fn host_priority_apply_uses_staged_snapshot_and_is_retry_safe() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"planned host")?;
        fs::write(deploy_path.join("settings"), b"image")?;
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        fs::write(host_path.join("settings"), b"changed after preflight")?;
        let deployment = cap_dir(&deploy_path);

        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;
        assert_eq!(fs::read(deploy_path.join("settings"))?, b"planned host");
        Ok(())
    }

    #[test]
    fn host_priority_never_overwrites_a_nonidentical_destination_backup() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        fs::write(deploy_path.join("settings"), b"image")?;
        let digest = hex::encode(openssl::sha::sha256(b"image"));
        let backup = deploy_path.join(format!("settings.bootc_{digest}"));
        fs::write(&backup, b"not the displaced image")?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        let deployment = cap_dir(&deploy_path);
        let error =
            merge_etc_host_priority(&preflight, &deployment, &deployment, false).unwrap_err();
        assert!(format!("{error:#}").contains("already exists"));
        assert_eq!(fs::read(deploy_path.join("settings"))?, b"image");
        assert_eq!(fs::read(backup)?, b"not the displaced image");
        Ok(())
    }

    #[test]
    fn host_priority_apply_rolls_back_prior_changes_on_late_collision() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        for name in ["a", "b"] {
            fs::write(image_path.join(name), format!("image-{name}"))?;
            fs::write(host_path.join(name), format!("host-{name}"))?;
            fs::write(deploy_path.join(name), format!("image-{name}"))?;
        }
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let preflight = preflight_etc_host_priority(&image, &host, false)?;
        fs::write(deploy_path.join("b"), b"unexpected deploy data")?;
        let deployment = cap_dir(&deploy_path);
        let error =
            merge_etc_host_priority(&preflight, &deployment, &deployment, false).unwrap_err();
        assert!(
            format!("{error:#}").contains("neither the planned image leaf nor the host winner")
        );
        let apply_conflict = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<HostPriorityApplyFailure>())
            .expect("changed planned destination should retain typed conflict context");
        assert_eq!(apply_conflict.path, Path::new("b"));
        assert_eq!(apply_conflict.code.as_str(), "planned_entry_conflict");
        assert_eq!(fs::read(deploy_path.join("a"))?, b"image-a");
        assert_eq!(fs::read(deploy_path.join("b"))?, b"unexpected deploy data");
        assert_eq!(
            fs::read_dir(&deploy_path)?
                .filter_map(std::result::Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains(".bootc_"))
                .count(),
            0,
            "transaction-created backups are rolled back"
        );
        Ok(())
    }

    #[test]
    fn audit_report_path_rejects_traversal() -> Result<()> {
        for path in [
            "../report.json",
            "var/../../outside",
            "/var/reports/audit.json",
            "/etc/bootc-report.json",
            "etc/bootc-report.json",
            "var",
            "var/reports/",
            "var/reports/.",
        ] {
            assert!(validate_audit_path(Path::new(path)).is_err(), "{path}");
        }
        assert!(MergeEtcAuditState::new(Some(Path::new("var")), "sha256:source-digest").is_err());
        assert_eq!(
            validate_audit_path(Path::new("var/reports/audit.json")).unwrap(),
            Path::new("var/reports/audit.json")
        );
        assert_eq!(
            validate_audit_path(Path::new("var/./reports/audit.json")).unwrap(),
            Path::new("var/reports/audit.json")
        );
        let non_utf8_path =
            PathBuf::from(OsString::from_vec(b"var/reports/bad-\xff.json".to_vec()));
        assert!(validate_audit_path(&non_utf8_path).is_err());
        let digest = format!("sha256:{}", "0123456789abcdef".repeat(4));
        let generated = default_audit_path(&digest)?;
        assert!(generated.starts_with("var/lib/bootc/install-merge-etc"));
        assert!(generated.to_string_lossy().contains(&digest));
        assert!(default_audit_path("sha256:../../outside").is_err());
        assert!(default_audit_path("sha256:0123456789abcdef").is_err());
        assert!(
            default_audit_path(
                "sha512:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn audit_report_path_rejects_control_characters_before_summary() {
        for path in [
            "var/reports/audit\n.json",
            "var/reports/\u{001b}[31maudit.json",
            "var/reports/\u{0085}audit.json",
        ] {
            assert!(
                MergeEtcAuditState::new(Some(Path::new(path)), "sha256:source-digest").is_err(),
                "{path:?}"
            );
        }
    }

    #[test]
    fn audit_report_publishes_under_physical_stateroot_var_and_contains_no_secrets() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("target");
        let deployment = temp.path().join("deployment");
        let stateroot = temp.path().join("stateroot");
        let deployment_var_stub = temp.path().join("deployment-var-stub");
        let image_etc = temp.path().join("image-etc");
        let host_etc = temp.path().join("host-etc");
        fs::create_dir(&target)?;
        fs::create_dir(&deployment)?;
        fs::create_dir(&stateroot)?;
        fs::create_dir_all(stateroot.join("var"))?;
        fs::create_dir(&deployment_var_stub)?;
        symlink(&deployment_var_stub, deployment.join("var"))?;
        fs::create_dir(&image_etc)?;
        fs::create_dir(&host_etc)?;
        fs::write(image_etc.join("settings.conf"), b"image-content-secret")?;
        fs::write(host_etc.join("settings.conf"), b"host-content-secret")?;
        fs::write(host_etc.join("host-only.conf"), b"host-only-secret")?;
        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_etc), &cap_dir(&host_etc), false)?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/merge.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target))?;
        report.set_stateroot_root(&cap_dir(&stateroot))?;
        report.set_deployment_root(&cap_dir(&deployment))?;
        report.set_preflight(&preflight)?;
        report.success();
        report.publish(true)?;

        let written = stateroot.join("var/reports/merge.json");
        let bytes = fs::read(&written)?;
        let json: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["schema_version"], AUDIT_SCHEMA_VERSION);
        assert_eq!(json["outcome"], "success");
        assert_eq!(json["code"], "success");
        assert_eq!(json["scope"], "stateroot-var");
        assert_eq!(json["report_path"], "var/reports/merge.json");
        assert_eq!(json["reconciliation_state"], "committed");
        assert_eq!(json["plan"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(json["completed"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(json["completed"]["counts"]["host_wins_replacements"], 1);
        assert_eq!(json["completed"]["counts"]["backups"], 1);
        assert_eq!(
            json["completed"]["added_host_only_paths"][0]["path"],
            "/etc/host-only.conf"
        );
        assert_eq!(
            json["completed"]["backups"][0]["path"],
            "/etc/settings.conf"
        );
        let text = String::from_utf8(bytes)?;
        for forbidden in [
            "image-content-secret",
            "host-content-secret",
            "host-only-secret",
        ] {
            assert!(!text.contains(forbidden));
        }
        assert!(!target.join("var/reports/merge.json").exists());
        assert!(!deployment_var_stub.join("reports/merge.json").exists());
        Ok(())
    }

    #[test]
    fn audit_conflicts_include_safe_actionable_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let target_path = temp.path().join("target");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir(&target_path)?;
        fs::write(
            image_path.join("passwd"),
            b"private-user:x:1000:1000::/:/bin/sh\n",
        )?;
        fs::write(
            host_path.join("passwd"),
            b"private-user:x:2000:2000::/:/bin/sh\n",
        )?;
        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let error = preflight_etc_host_priority(&image, &host, false)
            .err()
            .expect("account identity conflict should fail preflight");
        let conflicts = audit_preflight_conflicts(&error);
        assert!(
            conflicts
                .iter()
                .any(|entry| { entry.path == "/etc/passwd" && entry.code == "account_conflict" })
        );
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/conflict.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.fail("preflight", conflicts);
        report.publish(false)?;
        let report_path = target_path.join("var/reports/conflict.json");
        let json_bytes = fs::read(report_path)?;
        let json: serde_json::Value = serde_json::from_slice(&json_bytes)?;
        assert_eq!(json["outcome"], "conflict");
        assert_eq!(json["code"], "preflight_conflict");
        assert_eq!(json["phase"], "preflight");
        assert_eq!(json["scope"], "target-root");
        let json = String::from_utf8(json_bytes)?;
        assert!(json.contains("/etc/passwd"));
        assert!(!json.contains("private-user"));
        assert!(!json.contains("/bin/sh"));
        Ok(())
    }

    #[test]
    fn audit_gshadow_failure_is_not_misclassified_as_shadow() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::write(host_path.join("gshadow"), b"orphaned:!::\n")?;

        let image = cap_dir(&image_path);
        let host = cap_dir(&host_path);
        let error = preflight_etc_host_priority(&image, &host, false)
            .err()
            .expect("gshadow references without a group must fail");
        let conflicts = audit_preflight_conflicts(&error);

        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, "/etc/gshadow");
        assert_eq!(conflicts[0].code, "account_conflict");
        Ok(())
    }

    #[test]
    fn audit_general_preflight_failure_uses_safe_code() -> Result<()> {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut report = MergeEtcAuditState::new(None, &digest)?;
        report.fail("preflight", Vec::new());
        let json = serde_json::to_value(&report.report)?;
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["phase"], "preflight");
        assert_eq!(json["code"], "preflight_failed");
        assert!(json["conflicts"].as_array().unwrap().is_empty());
        Ok(())
    }

    #[test]
    fn audit_generic_preflight_errors_remain_preflight_failures() -> Result<()> {
        let error = anyhow::anyhow!("generic preflight failure with private detail");
        let conflicts = audit_preflight_conflicts(&error);
        assert!(conflicts.is_empty());

        let digest = format!("sha256:{}", "a".repeat(64));
        let mut report = MergeEtcAuditState::new(None, &digest)?;
        report.fail("preflight", conflicts);
        let json = serde_json::to_value(&report.report)?;
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["code"], "preflight_failed");
        assert!(json["conflicts"].as_array().unwrap().is_empty());
        assert!(!json.to_string().contains("private detail"));
        Ok(())
    }

    #[test]
    fn audit_unsupported_host_and_image_inodes_uses_typed_paths() -> Result<()> {
        for source in ["host", "root image /etc", "image /usr/etc"] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root-etc");
            let usr_path = temp.path().join("usr-etc");
            let host_path = temp.path().join("host-etc");
            for path in [&root_path, &usr_path, &host_path] {
                fs::create_dir(path)?;
            }
            let unsupported = match source {
                "host" => &host_path,
                "root image /etc" => &root_path,
                "image /usr/etc" => &usr_path,
                _ => unreachable!(),
            };
            mkfifoat(
                cap_dir(unsupported).as_fd(),
                "unsupported-fifo",
                Mode::from_raw_mode(0o600),
            )?;
            let root = cap_dir(&root_path);
            let usr = cap_dir(&usr_path);
            let host = cap_dir(&host_path);
            let error = match preflight_etc_host_priority_layered(&root, &usr, &host, false) {
                Ok(_) => anyhow::bail!("unsupported inode type unexpectedly passed preflight"),
                Err(error) => error,
            };
            let conflicts = audit_preflight_conflicts(&error);
            assert_eq!(conflicts.len(), 1, "source: {source}");
            assert_eq!(
                conflicts[0].path, "/etc/unsupported-fifo",
                "source: {source}"
            );
            assert_eq!(
                conflicts[0].code, "unsupported_inode_type",
                "source: {source}"
            );
        }

        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root-etc");
        let usr_path = temp.path().join("usr-etc");
        let host_path = temp.path().join("host-etc");
        for path in [&root_path, &usr_path, &host_path] {
            fs::create_dir(path)?;
        }
        let root = cap_dir(&root_path);
        let non_utf8 = OsStr::from_bytes(b"unsafe-\xff-fifo");
        mkfifoat(root.as_fd(), non_utf8, Mode::from_raw_mode(0o600))?;
        let usr = cap_dir(&usr_path);
        let host = cap_dir(&host_path);
        let error = match preflight_etc_host_priority_layered(&root, &usr, &host, false) {
            Ok(_) => anyhow::bail!("non-UTF-8 unsupported inode unexpectedly passed preflight"),
            Err(error) => error,
        };
        let conflicts = audit_preflight_conflicts(&error);
        assert!(
            conflicts.is_empty(),
            "non-UTF-8 conflict paths must be omitted"
        );
        Ok(())
    }

    #[test]
    fn audit_conflict_paths_are_root_aware_and_safe() {
        assert!(safe_audit_conflict_path("/etc/ordinary/100%/café").is_some());
        assert!(safe_audit_conflict_path("/etc/../private").is_none());
        assert!(safe_audit_conflict_path("/etc/name\nwith-control").is_none());
        assert!(safe_audit_conflict_path("/usr/lib/passwd").is_some());
        assert!(safe_audit_conflict_path("/usr/lib/shadow").is_none());
    }

    #[test]
    fn audit_action_construction_rejects_non_utf8_paths() {
        let path = PathBuf::from(OsStr::from_bytes(b"nested/name%\xff"));
        let error =
            audit_entry(&path, "added_from_host").expect_err("audit actions require UTF-8 paths");
        assert!(
            format!("{error:#}").contains("Audit report cannot represent a non-UTF-8 /etc path")
        );
    }

    #[test]
    fn audit_structural_conflicts_carries_all_planner_paths() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root-etc");
        let usr_path = temp.path().join("usr-etc");
        let host_path = temp.path().join("host-etc");
        for path in [&root_path, &usr_path, &host_path] {
            fs::create_dir(path)?;
        }
        for name in ["first", "second"] {
            fs::write(root_path.join(name), b"image file")?;
            fs::create_dir(host_path.join(name))?;
        }
        let root = cap_dir(&root_path);
        let usr = cap_dir(&usr_path);
        let host = cap_dir(&host_path);
        let error = match preflight_etc_host_priority_layered(&root, &usr, &host, false) {
            Ok(_) => anyhow::bail!("file/directory conflicts unexpectedly passed preflight"),
            Err(error) => error,
        };
        let conflicts = audit_preflight_conflicts(&error);
        assert_eq!(
            conflicts
                .iter()
                .map(|conflict| (conflict.path.as_str(), conflict.code))
                .collect::<Vec<_>>(),
            vec![
                ("/etc/first", "structural_conflict"),
                ("/etc/second", "structural_conflict"),
            ]
        );
        Ok(())
    }

    #[test]
    fn audit_nsswitch_parse_error_is_typed_but_io_failure_is_generic() -> Result<()> {
        for malformed in [true, false] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root-etc");
            let usr_path = temp.path().join("usr-etc");
            let host_path = temp.path().join("host-etc");
            let image_root_path = temp.path().join("image-root");
            let staging_path = temp.path().join("staging");
            for path in [
                &root_path,
                &usr_path,
                &host_path,
                &image_root_path,
                &staging_path,
            ] {
                fs::create_dir(path)?;
            }
            if malformed {
                fs::write(usr_path.join("nsswitch.conf"), b"passwd files\n")?;
            } else {
                fs::create_dir(usr_path.join("nsswitch.conf"))?;
            }
            let root = cap_dir(&root_path);
            let usr = cap_dir(&usr_path);
            let host = cap_dir(&host_path);
            let image_root = cap_dir(&image_root_path);
            let staging = cap_dir(&staging_path);
            let result = preflight_etc_host_priority_impl(
                &root,
                &usr,
                &host,
                Some(&image_root),
                false,
                &staging_path,
                &staging,
                None,
                || Ok(()),
            );
            let error = match result {
                Ok(_) => anyhow::bail!("invalid nsswitch config unexpectedly passed preflight"),
                Err(error) => error,
            };
            let conflicts = audit_preflight_conflicts(&error);
            if malformed {
                assert_eq!(conflicts.len(), 1);
                assert_eq!(conflicts[0].path, "/etc/nsswitch.conf");
                assert_eq!(conflicts[0].code, "nsswitch_parse_error");
            } else {
                assert!(
                    conflicts.is_empty(),
                    "I/O/shape failures are not parse conflicts"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn altfiles_malformed_and_invalid_data_report_source_conflicts() -> Result<()> {
        for (account, nsswitch, contents, oversize) in [
            (
                "passwd",
                b"passwd: altfiles\n".as_slice(),
                b"malformed-record\n".as_slice(),
                false,
            ),
            (
                "passwd",
                b"passwd: altfiles\n".as_slice(),
                b"\xff\n".as_slice(),
                false,
            ),
            (
                "group",
                b"group: altfiles\n".as_slice(),
                b"".as_slice(),
                true,
            ),
        ] {
            let temp = tempfile::tempdir()?;
            let (root, usr, host, image_root) = prepare_altfiles_test_roots(temp.path())?;
            fs::write(usr.join("nsswitch.conf"), nsswitch)?;
            let altfiles_path = image_root.join("usr/lib").join(account);
            if oversize {
                fs::write(&altfiles_path, contents)?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(&altfiles_path)?
                    .set_len(MAX_ACCOUNT_FILE_BYTES + 1)?;
            } else {
                fs::write(&altfiles_path, contents)?;
            }

            let error = match preflight_layered_with_altfiles(&root, &usr, &host, &image_root) {
                Ok(_) => anyhow::bail!("invalid altfiles database unexpectedly passed preflight"),
                Err(error) => error,
            };
            let conflicts = audit_preflight_conflicts(&error);
            assert_eq!(conflicts.len(), 1, "account: {account}");
            assert_eq!(conflicts[0].path, format!("/usr/lib/{account}"));
            assert_eq!(conflicts[0].code, "altfiles_account_conflict");
        }
        Ok(())
    }

    #[test]
    fn unsafe_and_non_utf8_typed_conflict_paths_are_omitted() -> Result<()> {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut report = MergeEtcAuditState::new(None, &digest)?;
        report.fail(
            "preflight",
            vec![MergeEtcAuditConflict {
                path: "/etc/../private-secret".to_owned(),
                code: "structural_conflict",
            }],
        );
        let json = serde_json::to_value(&report.report)?;
        assert_eq!(json["code"], "preflight_failed");
        assert!(json["conflicts"].as_array().unwrap().is_empty());

        let error = preflight_conflict_error(
            anyhow::anyhow!("private diagnostic"),
            [PathBuf::from(OsString::from_vec(b"non-utf8-\xff".to_vec()))],
            "structural_conflict",
        );
        let conflicts = audit_preflight_conflicts(&error);
        assert!(conflicts.is_empty());
        assert!(!format!("{error:#}").contains("non-utf8"));
        Ok(())
    }

    #[test]
    fn generated_path_inaccessible_ancestors_are_safe_audit_conflicts() -> Result<()> {
        for symlink_ancestor in [false, true] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root-etc");
            let usr_path = temp.path().join("usr-etc");
            let host_path = temp.path().join("host-etc");
            for path in [&root_path, &usr_path, &host_path] {
                fs::create_dir(path)?;
            }
            let blocked = host_path.join("tmpfiles.d");
            if symlink_ancestor {
                let outside = temp.path().join("outside");
                fs::create_dir(&outside)?;
                symlink(&outside, &blocked)?;
            } else {
                fs::write(&blocked, b"not a directory")?;
            }

            let root = cap_dir(&root_path);
            let usr = cap_dir(&usr_path);
            let host = cap_dir(&host_path);
            let error = match preflight_etc_host_priority_layered(&root, &usr, &host, true) {
                Ok(_) => anyhow::bail!(
                    "generated root-SSH drop-in must conflict behind blocked ancestor"
                ),
                Err(error) => error,
            };
            let conflicts = audit_preflight_conflicts(&error);
            assert_eq!(conflicts.len(), 1);
            assert_eq!(conflicts[0].path, "/etc/tmpfiles.d/bootc-root-ssh.conf");
            assert_eq!(conflicts[0].code, "generated_path_conflict");

            let mut report = MergeEtcAuditState::new(None, &format!("sha256:{}", "d".repeat(64)))?;
            report.fail("preflight", conflicts);
            let json = serde_json::to_value(report.report)?;
            assert_eq!(json["outcome"], "conflict");
            assert_eq!(json["code"], "preflight_conflict");
            assert_eq!(json["conflicts"][0]["code"], "generated_path_conflict");
        }
        Ok(())
    }

    #[test]
    fn audit_only_classifies_preflight_conflicts_as_preflight_conflict() -> Result<()> {
        for (phase, expected_outcome, expected_code) in [
            ("preflight", "conflict", "preflight_conflict"),
            ("install", "failed", "install_failed"),
            ("apply", "failed", "apply_failed"),
            ("post_install", "failed", "post_install_failed"),
        ] {
            let conflict = MergeEtcAuditConflict {
                path: "/etc/settings".to_owned(),
                code: "selinux_label_conflict",
            };
            let digest = format!("sha256:{}", "a".repeat(64));
            let mut report = MergeEtcAuditState::new(None, &digest)?;
            report.fail(phase, vec![conflict]);
            let json = serde_json::to_value(&report.report)?;
            assert_eq!(json["outcome"], expected_outcome);
            assert_eq!(json["phase"], phase);
            assert_eq!(json["code"], expected_code);
            assert_eq!(json["conflicts"].as_array().unwrap().len(), 1);
        }
        Ok(())
    }

    #[test]
    fn audit_selinux_label_failure_records_only_safe_path_and_code() -> Result<()> {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut report = MergeEtcAuditState::new(None, &digest)?;
        report.fail_selinux_label(Path::new("systemd/system.conf"))?;
        let json = serde_json::to_value(&report.report)?;
        assert_eq!(json["outcome"], "conflict");
        assert_eq!(json["code"], "preflight_conflict");
        assert_eq!(json["conflicts"][0]["path"], "/etc/systemd/system.conf");
        assert_eq!(json["conflicts"][0]["code"], "selinux_label_conflict");

        let mut non_utf8_report = MergeEtcAuditState::new(None, &digest)?;
        let non_utf8_path = PathBuf::from(OsString::from_vec(b"systemd/bad-\xff.conf".to_vec()));
        non_utf8_report.fail_selinux_label(&non_utf8_path)?;
        assert!(non_utf8_report.report.conflicts.is_empty());
        Ok(())
    }

    #[test]
    fn audit_mount_and_open_failures_publish_initialized_preflight_reports() -> Result<()> {
        let temp = tempfile::tempdir()?;
        for failure in ["mount", "open"] {
            let target_path = temp.path().join(failure);
            fs::create_dir_all(target_path.join("var"))?;
            let encoded_digest = (if failure == "mount" { "b" } else { "c" }).repeat(64);
            let source_digest = format!("sha256:{encoded_digest}");
            let mut report = MergeEtcAuditState::new(None, &source_digest)?;
            report.set_target_root(&cap_dir(&target_path))?;

            // Image mount/open can fail immediately after this point, before a
            // deployment root or stateroot /var handle is available.
            report.finish_failed(true)?;

            let report_path = target_path.join(&report.relative_path);
            let bytes = fs::read(&report_path)?;
            let json: serde_json::Value = serde_json::from_slice(&bytes)?;
            assert_eq!(json["outcome"], "failed");
            assert_eq!(json["code"], "preflight_failed");
            assert_eq!(json["phase"], "preflight");
            assert_eq!(json["scope"], "target-root");
            assert_eq!(json["source_digest"].as_str(), Some(source_digest.as_str()));
            assert!(
                report
                    .relative_path
                    .to_string_lossy()
                    .contains(source_digest.as_str())
            );
            assert!(report.summary().contains("--merge-etc failed"));
            assert!(
                json["plan"]["added_host_only_paths"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(
                json["plan"]["host_wins_replacements"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(
                json["plan"]["account_file_merges"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(json["plan"]["backups"].as_array().unwrap().is_empty());
            assert_eq!(json["reconciliation_state"], "not_started");
            assert_eq!(json["completed"]["counts"]["added_host_only_paths"], 0);
            let text = String::from_utf8(bytes)?;
            assert!(!text.contains("file-content"));
            assert!(!text.contains("per-file-hash"));
        }
        Ok(())
    }

    #[test]
    fn audit_post_install_failure_uses_fallback_and_failed_summary() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target_path = temp.path().join("target");
        fs::create_dir_all(target_path.join("var"))?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/post-install.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.fail("post_install", Vec::new());
        report.finish_failed(true)?;

        let json: serde_json::Value = serde_json::from_slice(&fs::read(
            target_path.join("var/reports/post-install.json"),
        )?)?;
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["code"], "post_install_failed");
        assert_eq!(json["scope"], "target-root-fallback");
        assert!(report.summary().contains("--merge-etc failed"));
        assert!(report.summary().contains("scope: target-root-fallback"));
        Ok(())
    }

    #[test]
    fn audit_install_failure_keeps_plan_out_of_completed_actions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let target_path = temp.path().join("target");
        fs::create_dir(&image_path)?;
        fs::create_dir(&host_path)?;
        fs::create_dir_all(target_path.join("var/reports"))?;
        fs::write(host_path.join("host-only.conf"), b"host")?;
        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/install-failure.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.set_preflight(&preflight)?;
        report.fail("install", Vec::new());
        report.finish_failed(false)?;

        let json: serde_json::Value = serde_json::from_slice(&fs::read(
            target_path.join("var/reports/install-failure.json"),
        )?)?;
        assert_eq!(json["phase"], "install");
        assert_eq!(json["reconciliation_state"], "not_started");
        assert_eq!(json["plan"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(json["completed"]["counts"]["added_host_only_paths"], 0);
        assert!(
            json["completed"]["added_host_only_paths"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(report.summary().contains("planned 1 host-only paths"));
        assert!(report.summary().contains("completed 0 host-only paths"));
        Ok(())
    }

    #[test]
    fn audit_post_install_failure_retains_committed_actions() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deployment");
        let target_path = temp.path().join("target");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir_all(target_path.join("var/reports"))?;
        fs::write(host_path.join("host-only.conf"), b"host")?;
        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        merge_etc_host_priority(&preflight, &deployment, &deployment, false)?;

        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/post-install.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.set_preflight(&preflight)?;
        report.reconciliation_committed();
        report.fail("post_install", Vec::new());
        report.finish_failed(true)?;

        let json: serde_json::Value = serde_json::from_slice(&fs::read(
            target_path.join("var/reports/post-install.json"),
        )?)?;
        assert_eq!(json["phase"], "post_install");
        assert_eq!(json["reconciliation_state"], "committed");
        assert_eq!(json["plan"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(json["completed"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(
            json["completed"]["added_host_only_paths"][0]["path"],
            "/etc/host-only.conf"
        );
        Ok(())
    }

    #[test]
    fn audit_incomplete_label_rollback_records_only_safe_path_and_code() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_path = temp.path().join("image");
        let host_path = temp.path().join("host");
        let deploy_path = temp.path().join("deploy");
        let target_path = temp.path().join("target");
        for path in [&image_path, &host_path, &deploy_path] {
            fs::create_dir(path)?;
        }
        fs::create_dir_all(target_path.join("var/reports"))?;
        fs::write(image_path.join("settings"), b"image")?;
        fs::write(host_path.join("settings"), b"host")?;
        // A resumable host winner requires label preservation before relabeling.
        fs::write(deploy_path.join("settings"), b"host")?;
        let digest = hex::encode(openssl::sha::sha256(b"image"));
        let backup_path = deploy_path.join(format!("settings.bootc_{digest}"));
        fs::write(&backup_path, b"image")?;
        fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))?;
        let preflight =
            preflight_etc_host_priority(&cap_dir(&image_path), &cap_dir(&host_path), false)?;
        let deployment = cap_dir(&deploy_path);
        let failure_path = PathBuf::from("settings");
        let mut labels = FakeHostPriorityLabelOps {
            fail_after_relabel: Some(failure_path.clone()),
            fail_restore_label: Some(failure_path.clone()),
            ..Default::default()
        };
        labels.set_label(&deployment, &failure_path, b"private-original-label")?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/rollback-incomplete.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.set_preflight(&preflight)?;
        report.phase("apply");

        let error =
            merge_etc_host_priority_with_label_ops(&preflight, &deployment, true, &mut labels)
                .expect_err("injected label and label-restoration failures must fail apply");
        assert!(
            format!("{error:#}").contains("injected label restoration failure"),
            "{error:#}"
        );
        record_apply_failure(&mut report, &error);
        report.finish_failed(false)?;

        let bytes = fs::read(target_path.join("var/reports/rollback-incomplete.json"))?;
        let json: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(json["reconciliation_state"], "rollback_incomplete");
        assert_eq!(json["completed"]["counts"]["host_wins_replacements"], 0);
        assert_eq!(
            json["reconciliation_failures"],
            serde_json::json!([{
                "path": "/etc/settings",
                "code": "label_restoration_failed"
            }])
        );
        let text = String::from_utf8(bytes)?;
        assert!(!text.contains("private detail"));
        assert!(!text.contains("private-original-label"));
        Ok(())
    }

    #[test]
    fn audit_apply_failure_keeps_recorded_selinux_conflict_in_json() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target_path = temp.path().join("target");
        fs::create_dir_all(target_path.join("var/reports"))?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/apply-failure.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.fail(
            "apply",
            vec![MergeEtcAuditConflict {
                path: "/etc/systemd/system.conf".to_owned(),
                code: "selinux_label_conflict",
            }],
        );

        report.finish_failed(true)?;

        let json: serde_json::Value = serde_json::from_slice(&fs::read(
            target_path.join("var/reports/apply-failure.json"),
        )?)?;
        assert_eq!(json["outcome"], "failed");
        assert_eq!(json["code"], "apply_failed");
        assert_eq!(json["phase"], "apply");
        assert_eq!(json["conflicts"].as_array().unwrap().len(), 1);
        assert_eq!(
            json["conflicts"],
            serde_json::json!([{
                "path": "/etc/systemd/system.conf",
                "code": "selinux_label_conflict"
            }])
        );
        Ok(())
    }

    #[test]
    fn audit_publication_failure_does_not_replace_primary_operation_error() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target_path = temp.path().join("target");
        fs::create_dir(&target_path)?;
        fs::write(target_path.join("var"), b"blocks report publication")?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/failed.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.fail("install", Vec::new());

        let error = report.finish_failed_preserving_error(
            anyhow::anyhow!("primary post-install operation failed"),
            true,
        );
        let rendered = format!("{error:#}");
        assert!(rendered.contains("primary post-install operation failed"));
        assert!(rendered.contains("Additionally failed to publish the --merge-etc audit report"));
        assert!(rendered.contains("Not a directory") || rendered.contains("not a directory"));
        Ok(())
    }

    #[test]
    fn failed_default_success_audit_publication_warns_without_failing_deployment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target_path = temp.path().join("target");
        fs::create_dir(&target_path)?;
        fs::write(target_path.join("var"), b"blocks report publication")?;
        let mut report = MergeEtcAuditState::new(None, &format!("sha256:{}", "e".repeat(64)))?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.success();

        report.publish_success()?;
        assert!(!report.published);
        assert_eq!(report.report.outcome, "success");
        assert_eq!(report.report.code, "success");
        Ok(())
    }

    #[test]
    fn failed_explicit_success_report_names_possible_applied_deployment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target_path = temp.path().join("target");
        fs::create_dir(&target_path)?;
        fs::write(target_path.join("var"), b"blocks report publication")?;
        let mut report = MergeEtcAuditState::new(
            Some(Path::new("var/reports/success.json")),
            "sha256:source-digest",
        )?;
        report.set_target_root(&cap_dir(&target_path))?;
        report.success();

        let error = report.publish_success().unwrap_err();
        assert!(format!("{error:#}").contains("deployment may already be applied"));
        Ok(())
    }

    #[test]
    fn audit_publish_existing_content_requires_exact_bytes() -> Result<()> {
        for existing in [b"same".as_slice(), b"same-prefix-longer".as_slice()] {
            assert!(!audit_report_matches(
                &mut std::io::Cursor::new(existing),
                b"same-prefix"
            )?);
        }
        assert!(!audit_report_matches(
            &mut std::io::Cursor::new(b"same-suffix"),
            b"same-prefix"
        )?);
        assert!(audit_report_matches(
            &mut std::io::Cursor::new(b"same-prefix"),
            b"same-prefix"
        )?);

        struct ShortInterruptedReader {
            inner: std::io::Cursor<&'static [u8]>,
            interrupt: bool,
        }

        impl Read for ShortInterruptedReader {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                if self.interrupt {
                    self.interrupt = false;
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                let read_len = buffer.len().min(2);
                self.inner.read(&mut buffer[..read_len])
            }
        }

        let mut short_reader = ShortInterruptedReader {
            inner: std::io::Cursor::new(b"same-prefix"),
            interrupt: true,
        };
        assert!(audit_report_matches(&mut short_reader, b"same-prefix")?);
        Ok(())
    }

    #[test]
    fn audit_publish_is_noclobber_and_rejects_unsafe_parents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir(&root_path)?;
        let root = cap_dir(&root_path);
        publish_noclobber(&root, Path::new("var/report.json"), b"same")?;
        publish_noclobber(&root, Path::new("var/report.json"), b"same")?;
        assert!(publish_noclobber(&root, Path::new("var/report.json"), b"different").is_err());
        assert_eq!(fs::read(root_path.join("var/report.json"))?, b"same");
        assert_eq!(fs::read_dir(root_path.join("var"))?.count(), 1);

        fs::write(root_path.join("not-a-directory"), b"file")?;
        assert!(
            publish_noclobber(
                &root,
                Path::new("not-a-directory/report.json"),
                b"cannot publish"
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn audit_publish_syncs_each_new_directory_parent() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir(&root_path)?;
        let root = cap_dir(&root_path);
        let mut syncs = 0;
        publish_noclobber_with_sync(
            &root,
            Path::new("var/lib/bootc/report.json"),
            b"report",
            |_| {
                syncs += 1;
                Ok(())
            },
        )?;

        // Each mkdir syncs the directory containing the new component. The
        // final call syncs the report's parent after publication.
        assert_eq!(syncs, 4);
        assert_eq!(
            fs::read(root_path.join("var/lib/bootc/report.json"))?,
            b"report"
        );
        Ok(())
    }

    #[test]
    fn audit_publish_syncs_all_existing_and_mixed_directory_parents() -> Result<()> {
        for (case, existing_directories) in [
            ("all-existing", &["var", "var/lib", "var/lib/bootc"][..]),
            ("mixed", &["var"][..]),
        ] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root");
            fs::create_dir(&root_path)?;
            for directory in existing_directories {
                fs::create_dir_all(root_path.join(directory))?;
            }
            let root = cap_dir(&root_path);
            let mut syncs = 0;
            publish_noclobber_with_sync(
                &root,
                Path::new("var/lib/bootc/report.json"),
                b"report",
                |_| {
                    syncs += 1;
                    Ok(())
                },
            )?;

            assert_eq!(syncs, 4, "unexpected sync count for {case} path chain");
            assert_eq!(
                fs::read(root_path.join("var/lib/bootc/report.json"))?,
                b"report"
            );
        }
        Ok(())
    }

    #[test]
    fn audit_publish_propagates_sync_failure_for_existing_directory() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir_all(root_path.join("var"))?;
        let root = cap_dir(&root_path);
        let mut syncs = 0;
        let result =
            publish_noclobber_with_sync(&root, Path::new("var/lib/report.json"), b"report", |_| {
                syncs += 1;
                anyhow::bail!("injected existing-directory sync failure")
            });

        assert!(result.is_err());
        assert_eq!(syncs, 1);
        assert!(!root_path.join("var/lib").exists());
        assert!(!root_path.join("var/lib/report.json").exists());
        Ok(())
    }

    #[test]
    fn audit_publish_propagates_directory_parent_sync_failure() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir(&root_path)?;
        let root = cap_dir(&root_path);
        let mut syncs = 0;
        let result =
            publish_noclobber_with_sync(&root, Path::new("var/lib/report.json"), b"report", |_| {
                syncs += 1;
                anyhow::bail!("injected directory sync failure")
            });

        assert!(result.is_err());
        assert_eq!(syncs, 1);
        assert!(root_path.join("var").is_dir());
        assert!(!root_path.join("var/lib").exists());
        assert!(!root_path.join("var/lib/report.json").exists());
        Ok(())
    }

    #[test]
    fn audit_publish_rejects_sparse_oversized_existing_report() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        fs::create_dir(&root_path)?;
        let existing_path = root_path.join("report.json");
        let mut existing = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&existing_path)?;
        existing.write_all(b"same-prefix")?;
        existing.set_len(1 << 40)?;
        drop(existing);

        let root = cap_dir(&root_path);
        assert!(publish_noclobber(&root, Path::new("report.json"), b"same-prefix").is_err());
        assert_eq!(fs::read_dir(&root_path)?.count(), 1);
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn audit_publish_rejects_non_regular_targets_without_blocking() -> Result<()> {
        for target_kind in ["fifo", "directory", "symlink"] {
            let temp = tempfile::tempdir()?;
            let root_path = temp.path().join("root");
            fs::create_dir(&root_path)?;
            let root = cap_dir(&root_path);
            match target_kind {
                "fifo" => mkfifoat(root.as_fd(), "report.json", Mode::from_raw_mode(0o600))?,
                "directory" => mkdirat(root.as_fd(), "report.json", Mode::from_raw_mode(0o700))?,
                "symlink" => symlinkat("missing-target", root.as_fd(), "report.json")?,
                _ => unreachable!(),
            }

            let root_for_publish = root.try_clone()?;
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result =
                    publish_noclobber(&root_for_publish, Path::new("report.json"), b"report");
                let _ = sender.send(result);
            });
            let result = receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .with_context(|| format!("Publishing over a {target_kind} target blocked"))?;
            assert!(result.is_err(), "{target_kind} target should be rejected");
            assert_eq!(
                fs::read_dir(&root_path)?.count(),
                1,
                "temporary report should be cleaned up for {target_kind} target"
            );
        }
        Ok(())
    }

    #[test]
    #[cfg(unix)]
    fn audit_publish_does_not_follow_symlink_parents() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root_path = temp.path().join("root");
        let outside = temp.path().join("outside");
        fs::create_dir(&root_path)?;
        fs::create_dir(&outside)?;
        std::os::unix::fs::symlink(&outside, root_path.join("link"))?;
        assert!(
            publish_noclobber(
                &cap_dir(&root_path),
                Path::new("link/report.json"),
                b"must not escape"
            )
            .is_err()
        );
        assert!(!outside.join("report.json").exists());
        Ok(())
    }
}
