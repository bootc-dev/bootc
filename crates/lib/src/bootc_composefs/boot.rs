//! Composefs boot setup and configuration.
//!
//! This module handles setting up boot entries for composefs-based deployments,
//! including generating BLS (Boot Loader Specification) entries, copying kernel/initrd
//! files, managing UKI (Unified Kernel Images), and configuring the ESP (EFI System
//! Partition).
//!
//! ## Boot Ordering
//!
//! A critical aspect of this module is boot entry ordering, which must work correctly
//! across both Grub and systemd-boot bootloaders despite their fundamentally different
//! sorting behaviors.
//!
//! ## Critical Context: Grub's Filename Parsing
//!
//! **Grub does NOT read BLS fields** - it parses the filename as an RPM package name!
//! See: <https://github.com/ostreedev/ostree/issues/2961>
//!
//! Grub's `split_package_string()` parsing algorithm:
//! 1. Strip `.conf` suffix
//! 2. Find LAST `-` → extract **release** field
//! 3. Find SECOND-TO-LAST `-` → extract **version** field
//! 4. Remainder → **name** field
//!
//! Example: `kernel-5.14.0-362.fc38.conf`
//! - name: `kernel`
//! - version: `5.14.0`
//! - release: `362.fc38`
//!
//! **Critical:** Grub sorts by (name, version, release) in DESCENDING order.
//!
//! ## Bootloader Differences
//!
//! ### Grub
//! - Ignores BLS sort-key field completely
//! - Parses filename to extract name-version-release
//! - Sorts by (name, version, release) DESCENDING
//! - Any `-` in name/version gets incorrectly split
//!
//! ### Systemd-boot
//! - Reads BLS sort-key field
//! - Sorts by sort-key ASCENDING (A→Z, 0→9)
//! - Filename is mostly irrelevant
//!
//! ## Implementation Strategy
//!
//! **Filenames** (for Grub's RPM-style parsing and descending sort):
//! - Format: `bootc_{os_id}-{version}-{priority}.conf`
//! - Replace `-` with `_` in os_id to prevent mis-parsing
//! - Primary: `bootc_fedora-41.20251125.0-1.conf` → (name=bootc_fedora, version=41.20251125.0, release=1)
//! - Secondary: `bootc_fedora-41.20251124.0-0.conf` → (name=bootc_fedora, version=41.20251124.0, release=0)
//! - Grub sorts: Primary (release=1) > Secondary (release=0) when versions equal
//!
//! **Sort-keys** (for systemd-boot's ascending sort):
//! - Primary: `bootc-{os_id}-0` (lower value, sorts first)
//! - Secondary: `bootc-{os_id}-1` (higher value, sorts second)
//!
//! ## Boot Entry Ordering
//!
//! After an upgrade, both bootloaders show:
//! 1. **Primary**: New/upgraded deployment (default boot target)
//! 2. **Secondary**: Currently booted deployment (rollback option)

use std::cell::Cell;
use std::fs::create_dir_all;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail, ensure};
use bootc_mount::tempmount::TempMount;
use camino::{Utf8Path, Utf8PathBuf};
use cap_std_ext::{
    cap_std::{ambient_authority, fs::Dir},
    dirext::CapStdExtDirExt,
};
use clap::ValueEnum;
use composefs::erofs::format::FormatVersion;
use composefs::fs::read_file;
use composefs::fsverity::{FsVerityHashValue, Sha512HashValue};
use composefs::tree::{FileSystem, ImageError, RegularFile};
use composefs_boot::bootloader::{
    AbootEncoding, AbootEntry, BootEntry as ComposefsBootEntry, EFI_ADDON_DIR_EXT,
    EFI_ADDON_FILE_EXT, EFI_EXT, PEType, UsrLibModulesVmlinuz,
};
use composefs_boot::cmdline::{KARG_COMPOSEFS_DIGEST, KARG_V2};
use composefs_boot::{
    android_boot::{AndroidBootError, AndroidBootImage, Component},
    cmdline::ComposefsCmdline as ComposefsBootCmdline,
    os_release::OsReleaseInfo,
    uki,
};
use composefs_ctl::composefs;
use composefs_ctl::composefs_boot;
use composefs_ctl::composefs_oci;
use fn_error_context::context;
use linux_kernel_cmdline::utf8::{Cmdline, Parameter, ParameterKey};
use ostree_ext::composefs::dumpfile;
use ostree_ext::composefs_boot::BootOps;
use ostree_ext::composefs_boot::bootloader::Type2Entry;
use rustix::{mount::MountFlags, path::Arg};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::bootc_composefs::boot_partition::BootPartition;
use crate::bootc_composefs::repo::BootImage;
use crate::bootc_composefs::state::{get_booted_bls, write_composefs_state};
use crate::bootc_composefs::status::build_composefs_karg;
use crate::bootc_composefs::uki_addon::{UkiAddonType, UkiAddonsList, list_installed_uki_addons};
use crate::bootc_kargs::compute_new_kargs;
use crate::bootloader::BootupdComponents;
use crate::composefs_consts::{
    BLS_ENTRY_FILE_PREFIX, TYPE1_BOOT_DIR_PREFIX, TYPE1_ENT_PATH, TYPE1_ENT_PATH_STAGED,
};
use crate::parsers::bls_config::{BLSConfig, BLSConfigType, EFIKey};
use crate::spec::BootloaderKind;
use crate::store::{ComposefsRepository, Storage};
use crate::task::Task;
use crate::{
    bootc_composefs::status::get_sorted_grub_uki_boot_entries,
    install::{AbootDiskLayout, PostFetchState},
};
use crate::{
    composefs_consts::{STATE_DIR_RELATIVE, UKI_NAME_PREFIX, USER_CFG, USER_CFG_STAGED},
    spec::{Bootloader, Host},
};
use crate::{parsers::grub_menuconfig::MenuEntry, store::BootedComposefs};

use crate::install::{BOOT, RootSetup, State, UkiAddonOpts};

/// Contains the EFP's filesystem UUID. Used by grub
pub(crate) const EFI_UUID_FILE: &str = "efiuuid.cfg";
/// The EFI Linux directory
pub(crate) const EFI_LINUX: &str = "EFI/Linux";

pub(crate) const INITRD: &str = "initrd";
pub(crate) const VMLINUZ: &str = "vmlinuz";

const BOOTC_AUTOENROLL_PATH: &str = "usr/lib/bootc/install/secureboot-keys";

const AUTH_EXT: &str = "auth";

/// We want to be able to control the ordering of UKIs so we put them in a directory that's not the
/// directory specified by the BLS spec. We do this because we want systemd-boot to only look at
/// our config files and not show the actual UKIs in the bootloader menu
/// This is relative to the ESP
pub(crate) const BOOTC_UKI_DIR: &str = "EFI/Linux/bootc";

/// Directory (relative to the ESP) where systemd-stub looks for UKI addons that apply
/// to *every* UKI, as opposed to addons scoped to a single UKI (which live alongside
/// it under [`BOOTC_UKI_DIR`]). Unlike per-UKI addons, these aren't tied to a single
/// deployment, so they're neither namespaced by deployment verity nor cleaned up by GC.
///
/// TODO: This directory is shared, unscoped machine state (any systemd-stub UKI on the
/// ESP will load whatever's here). Addons are now (re)installed on upgrade/switch
/// (installed addons are auto-updated when the new image has a matching filename),
/// but we still blindly overwrite same-named (global) files with no ownership tracking.
/// Before recommending this feature for wider use we should track which global addon
/// files are bootc-owned, and decide/document how this interacts with deployment
/// rollback (a global addon update isn't reverted by rolling back to an older deployment).
pub(crate) const GLOBAL_UKI_ADDONS_DIR: &str = "loader/addons";

/// Where all staged Global UKI Addons are kept
pub(crate) const STAGED_GLOBAL_UKI_ADDONS_DIR: &str = "loader/addons.staged";

#[derive(thiserror::Error, Debug)]
pub(crate) enum UKIDigestMismatch {
    #[error("The UKI has the wrong composefs= parameter (is '{actual}', should be '{expected}')")]
    DigestParameter {
        actual: String,
        expected: String,
        uki_name: Option<String>,
    },
    #[error(
        "The UKI '{uki_name}' embedded composefs= digest ({actual:?}) doesn't match any of \
         {combinations_tried} supported xattr filtering mode/EROFS format version combinations. \
         The image may be corrupt, or was built with an incompatible composefs-rs version."
    )]
    UnsupportedCompatibility {
        actual: Sha512HashValue,
        uki_name: String,
        combinations_tried: usize,
    },
}

impl UKIDigestMismatch {
    fn digest_parameter(actual: String, expected: String, uki_name: Option<String>) -> Self {
        Self::DigestParameter {
            actual,
            expected,
            uki_name,
        }
    }

    fn unsupported_compatibility(
        actual: Sha512HashValue,
        uki_name: String,
        combinations_tried: usize,
    ) -> Self {
        Self::UnsupportedCompatibility {
            actual,
            uki_name,
            combinations_tried,
        }
    }

    fn uki_name(&self) -> Option<&str> {
        match self {
            Self::DigestParameter { uki_name, .. } => uki_name.as_deref(),
            Self::UnsupportedCompatibility { uki_name, .. } => Some(uki_name),
        }
    }
}

pub(crate) fn print_uki_dumpfile_diff(
    mismatch: &UKIDigestMismatch,
    repo: &ComposefsRepository,
    fs: &FileSystem<Sha512HashValue>,
) {
    let dumpfile_name = mismatch
        .uki_name()
        .and_then(|x| x.strip_suffix(EFI_EXT).map(|x| format!("{x}.dump")));

    let Some(dumpfile_name) = &dumpfile_name else {
        return;
    };

    let Some(stored_content) = read_dumpfile_from_fs(fs, dumpfile_name, repo) else {
        tracing::debug!("Dumpfile {dumpfile_name} not found in filesystem");
        return;
    };

    // We don't wanna mutate the original fs in case some other method wants more
    // info from /boot
    let mut bootable_fs = fs.clone();
    if let Err(e) = bootable_fs.transform_for_boot(repo) {
        tracing::debug!("Transforming filesystem for boot failed: {e}");
        return;
    }

    let Ok(tempdir) = tempfile::tempdir() else {
        tracing::debug!("Creating tempdir failed");
        return;
    };
    let path = tempdir.path();
    let Ok(tempdir_cap) = Dir::open_ambient_dir(path, ambient_authority()) else {
        tracing::debug!("Opening tempdir failed");
        return;
    };

    let Ok(mut stored_file) = tempdir_cap.create("stored") else {
        tracing::debug!("Creating 'stored' tmpfile failed");
        return;
    };
    if stored_file.write_all(&stored_content).is_err() {
        tracing::debug!("Writing to tmpfile failed");
        return;
    }

    let Ok(mut current_file) = tempdir_cap.create("current") else {
        tracing::debug!("Creating 'current' tmpfile failed");
        return;
    };
    if let Err(e) = dumpfile::write_dumpfile(&mut current_file, &bootable_fs) {
        tracing::debug!("Writing dumpfile failed: {e}");
        return;
    }

    let mut cmd = std::process::Command::new("diff");
    cmd.arg("--color=auto")
        .arg(format!("{}/stored", path.display()))
        .arg(format!("{}/current", path.display()));

    // Redirect stdout to stderr since this is diagnostic output
    if let Ok(fd) = std::io::stderr().as_fd().try_clone_to_owned() {
        cmd.stdout(fd);
    }

    if let Err(e) = cmd.status() {
        tracing::warn!("diffing dumpfiles failed with Err: {e:?}");
    }
}

/// Print the dumpfile diff when a UKI digest mismatch is about to escape.
pub(crate) fn print_uki_dumpfile_diff_on_mismatch<T>(
    result: Result<T>,
    repo: &ComposefsRepository,
    fs: &FileSystem<Sha512HashValue>,
) -> Result<T> {
    if let Err(error) = &result {
        if let Some(mismatch) = error.downcast_ref::<UKIDigestMismatch>() {
            print_uki_dumpfile_diff(mismatch, repo, fs);
        }
    }
    result
}

fn read_regular_file(
    file: &RegularFile<Sha512HashValue>,
    repo: &ComposefsRepository,
) -> Option<Vec<u8>> {
    match file {
        RegularFile::External(object_id, _) | RegularFile::ExternalNoVerity(object_id, _) => {
            repo.read_object(object_id).ok()
        }
        RegularFile::Inline(data) => Some(data.to_vec()),
        RegularFile::Sparse(_) => None,
    }
}

fn read_dumpfile_from_fs(
    fs: &FileSystem<Sha512HashValue>,
    dumpfile_name: &str,
    repo: &ComposefsRepository,
) -> Option<Vec<u8>> {
    let root = fs.as_dir();
    let dumpfile_os = std::ffi::OsStr::new(dumpfile_name);

    if let Ok(boot_dir) = root.get_directory_ref(BOOT.as_ref()) {
        if let Ok(file) = boot_dir.get_file(dumpfile_os) {
            return read_regular_file(file, repo);
        }
    }

    None
}

pub(crate) enum BootSetupType<'a> {
    /// For initial setup, i.e. install to-disk
    Setup((&'a RootSetup, &'a State, &'a PostFetchState, bool)),
    /// For `bootc upgrade`
    Upgrade(
        (
            &'a Storage,
            &'a BootedComposefs,
            &'a Host,
            Option<&'a UkiAddonOpts>,
        ),
    ),
}

impl BootSetupType<'_> {
    /// The directory holding GRUB's configuration and the BLS entries: `boot`
    /// in the target root at install time. On a booted system, it's
    /// `/sysroot/boot`, or `/boot` if that's a separate boot partition.
    fn grub_boot_path(&self) -> Result<Utf8PathBuf> {
        match self {
            Self::Setup((root_setup, ..)) => Ok(root_setup.physical_root_path.join(BOOT)),
            Self::Upgrade((storage, ..)) => Ok(storage.require_grub_boot_path()?.to_owned()),
        }
    }
}

/// The absolute path GRUB resolves the kernels and initramfses in BLS entries
/// against: the root of the filesystem holding `grub_boot_path`.
fn grub_bls_abs_entries_path(grub_boot_path: &Utf8Path) -> Result<Utf8PathBuf> {
    let (Some(parent), Some(name)) = (grub_boot_path.parent(), grub_boot_path.file_name()) else {
        anyhow::bail!("Invalid boot path {grub_boot_path}");
    };
    let parent = Dir::open_ambient_dir(parent, ambient_authority())
        .with_context(|| format!("Opening {parent}"))?;
    // If "boot" is a partition, we want the paths to be absolute to "/"
    let is_mountpoint = parent
        .is_mountpoint(name)
        .with_context(|| format!("Checking if {grub_boot_path} is a mountpoint"))?;
    // We can be fairly sure that the kernels we target support `statx`
    let root = Utf8Path::new("/");
    Ok(if is_mountpoint == Some(true) {
        root.to_owned()
    } else {
        root.join(BOOT)
    })
}

#[derive(
    ValueEnum, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, Default, JsonSchema,
)]
pub enum BootType {
    #[default]
    Bls,
    Uki,
    Aboot,
}

impl ::std::fmt::Display for BootType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            BootType::Bls => "bls",
            BootType::Uki => "uki",
            BootType::Aboot => "aboot",
        };

        write!(f, "{}", s)
    }
}

impl TryFrom<&str> for BootType {
    type Error = anyhow::Error;

    fn try_from(value: &str) -> std::result::Result<Self, Self::Error> {
        match value {
            "bls" => Ok(Self::Bls),
            "uki" => Ok(Self::Uki),
            "aboot" => Ok(Self::Aboot),
            unrecognized => Err(anyhow::anyhow!(
                "Unrecognized boot option: '{unrecognized}'"
            )),
        }
    }
}

impl From<&ComposefsBootEntry<Sha512HashValue>> for BootType {
    fn from(entry: &ComposefsBootEntry<Sha512HashValue>) -> Self {
        match entry {
            ComposefsBootEntry::Type1(..) => Self::Bls,
            ComposefsBootEntry::Type2(..) => Self::Uki,
            ComposefsBootEntry::UsrLibModulesVmLinuz(..) => Self::Bls,
            ComposefsBootEntry::Aboot(..) => Self::Aboot,
        }
    }
}

/// Returns the beginning of the grub2/user.cfg file
/// where we source a file containing the ESPs filesystem UUID
pub(crate) fn get_efi_uuid_source() -> String {
    format!(
        r#"
if [ -f ${{config_directory}}/{EFI_UUID_FILE} ]; then
        source ${{config_directory}}/{EFI_UUID_FILE}
fi
"#
    )
}

/// Mount flags shared by all ESP mounts: non-executable, no setuid.
const ESP_MOUNT_FLAGS: MountFlags =
    MountFlags::from_bits_retain(MountFlags::NOEXEC.bits() | MountFlags::NOSUID.bits());

/// FAT mount options: owner-only permissions on files (0600) and dirs (0700).
const ESP_MOUNT_DATA: &std::ffi::CStr = c"fmask=0177,dmask=0077";

/// Fresh `mount(2)` of the ESP into a tempdir. Returns EBUSY if the device
/// is already mounted in the current mount namespace; callers should use
/// [`mount_esp_readonly`] or [`mount_esp_writable`] instead of this primitive
/// so that pre-existing mounts are handled.
pub fn mount_esp(device: &str) -> Result<TempMount> {
    TempMount::mount_dev(device, "vfat", ESP_MOUNT_FLAGS, Some(ESP_MOUNT_DATA))
}

/// Get a read-only view of the ESP for the provided device, gracefully
/// handling the case where the ESP is already mounted in the root mount
/// namespace (e.g. via `systemd.mount-extra=UUID=<ESP>:/boot:auto:ro`).
/// If the ESP is already mounted, that mount is cloned privately into a
/// tempdir; otherwise a fresh read-write mount is performed. The returned
/// mount may be rw or ro; callers must not write through it.
pub fn mount_esp_readonly(device: &str) -> Result<TempMount> {
    if let Some(existing) = bootc_mount::find_mount_target_by_source(device)? {
        return TempMount::clone_existing_mount(&existing);
    }
    mount_esp(device)
}

/// Get a read-write view of the ESP for the provided device, gracefully
/// handling the case where the ESP is already mounted (possibly read-only)
/// in the current mount namespace.
///
/// If the ESP's device is already mounted, that mount is unconditionally
/// remounted read-write *in place* first -- the same approach already
/// used for `/sysroot` in `open_dir_remount_rw`, which likewise doesn't
/// bother checking whether it's already writable before remounting.
/// This matters because our own fresh `mount(2)` below would otherwise
/// get `EBUSY` from the kernel's `get_tree_bdev_flags()` if the existing
/// mount's `MS_RDONLY` state doesn't match what we're requesting (e.g.
/// via a `systemd.mount-extra=UUID=...:/boot:auto:ro` cmdline karg
/// written by `bootc install to-filesystem`). Note remounting a private
/// *clone* of the existing mount would not be sufficient here: that only
/// clears the clone's own mount-level read-only flag, not the shared
/// superblock's, so writes through it would still fail with `EROFS`.
/// Remounting the existing mount directly is safe because bootc always
/// runs in its own unshared mount namespace (see
/// `cli::ensure_self_unshared_mount_namespace`).
pub fn mount_esp_writable(device: &str) -> Result<TempMount> {
    if let Some(existing) = bootc_mount::find_mount_target_by_source(device)? {
        rustix::mount::mount_remount(existing.as_str(), ESP_MOUNT_FLAGS, "")
            .with_context(|| format!("Remounting {existing} read-write"))?;
    }
    mount_esp(device)
}

/// Mount the ESP from `device` at the given path and return a guard that
/// synchronously unmounts (and flushes) it on drop.
///
/// Applies the same pre-emptive remount as `mount_esp_writable`; see
/// there for details and caveats.
pub(crate) fn mount_esp_at(
    device: &str,
    path: std::path::PathBuf,
) -> Result<bootc_mount::tempmount::MountGuard> {
    if let Some(existing) = bootc_mount::find_mount_target_by_source(device)? {
        rustix::mount::mount_remount(existing.as_str(), ESP_MOUNT_FLAGS, "")
            .with_context(|| format!("Remounting {existing} read-write"))?;
    }
    bootc_mount::tempmount::MountGuard::mount(
        device,
        path,
        "vfat",
        ESP_MOUNT_FLAGS,
        Some(ESP_MOUNT_DATA),
    )
}

/// Filename release field for primary (new/upgraded) entry.
/// Grub parses this as the "release" field and sorts descending, so "1" > "0".
pub(crate) const FILENAME_PRIORITY_PRIMARY: &str = "1";

/// Filename release field for secondary (currently booted) entry.
pub(crate) const FILENAME_PRIORITY_SECONDARY: &str = "0";

/// Sort-key priority for primary (new/upgraded) entry.
/// Systemd-boot sorts by sort-key in ascending order, so "0" appears before "1".
pub(crate) const SORTKEY_PRIORITY_PRIMARY: &str = "0";

/// Sort-key priority for secondary (currently booted) entry.
pub(crate) const SORTKEY_PRIORITY_SECONDARY: &str = "1";

/// Generate BLS Type 1 entry filename compatible with Grub's RPM-style parsing.
///
/// Format: `bootc_{os_id}-{version}-{priority}.conf`
///
/// Grub parses this as:
/// - name: `bootc_{os_id}` (hyphens in os_id replaced with underscores)
/// - version: `{version}`
/// - release: `{priority}`
///
/// The underscore replacement prevents Grub from mis-parsing os_id values
/// containing hyphens (e.g., "fedora-coreos" → "fedora_coreos").
pub fn type1_entry_conf_file_name(
    os_id: &str,
    version: impl std::fmt::Display,
    priority: &str,
) -> String {
    let os_id_safe = os_id.replace('-', "_");
    format!("{BLS_ENTRY_FILE_PREFIX}{os_id_safe}-{version}-{priority}.conf")
}

/// Generate sort key for the primary (new/upgraded) boot entry.
/// Format: bootc-{id}-0
/// Systemd-boot sorts ascending by sort-key, so "0" comes first.
/// Grub ignores sort-key and uses filename/version ordering.
pub(crate) fn primary_sort_key(os_id: &str) -> String {
    format!("bootc-{os_id}-{SORTKEY_PRIORITY_PRIMARY}")
}

/// Generate sort key for the secondary (currently booted) boot entry.
/// Format: bootc-{id}-1
pub(crate) fn secondary_sort_key(os_id: &str) -> String {
    format!("bootc-{os_id}-{SORTKEY_PRIORITY_SECONDARY}")
}

/// Returns the os_id in a sort key from [`primary_sort_key`] or
/// [`secondary_sort_key`], or `None` if it isn't in their format.
pub(crate) fn os_id_from_sort_key(sort_key: &str) -> Option<&str> {
    let (os_id, _priority) = sort_key.strip_prefix("bootc-")?.rsplit_once('-')?;
    Some(os_id)
}

/// Returns the name of the directory where we store Type1 boot entries
pub(crate) fn get_type1_dir_name(depl_verity: &str) -> String {
    format!("{TYPE1_BOOT_DIR_PREFIX}{depl_verity}")
}

/// Returns the name of a UKI given verity digest
pub(crate) fn get_uki_name(depl_verity: &str) -> String {
    format!("{UKI_NAME_PREFIX}{depl_verity}{EFI_EXT}")
}

/// Returns the name of a UKI Addon directory given verity digest
pub(crate) fn get_uki_addon_dir_name(depl_verity: &str) -> String {
    format!("{UKI_NAME_PREFIX}{depl_verity}{EFI_ADDON_DIR_EXT}")
}

/// Returns the name of a scoped/local UKI Addon directory given name
/// with or without the `.addon.efi` prefix
pub(crate) fn get_scoped_uki_addon_name(name: &str) -> String {
    let name_wo_suffix = name.strip_suffix(EFI_ADDON_FILE_EXT).unwrap_or(name);
    format!("{name_wo_suffix}{EFI_ADDON_FILE_EXT}")
}

/// Returns the name of a global UKI Addon directory given name
/// with or without the `.addon.efi` prefix
pub(crate) fn get_global_uki_addon_name(name: &str) -> String {
    let name_wo_suffix = name.strip_suffix(EFI_ADDON_FILE_EXT).unwrap_or(name);
    format!("{UKI_NAME_PREFIX}{name_wo_suffix}{EFI_ADDON_FILE_EXT}")
}

/// Compute SHA256Sum of vmlinuz + Initrd
///
/// # Arguments
/// * entry - BootEntry containing vmlinuz and Initrd
/// * repo - The composefs repository
#[context("Computing boot digest")]
fn compute_boot_digest(
    entry: &UsrLibModulesVmlinuz<Sha512HashValue>,
    repo: &crate::store::ComposefsRepository,
) -> Result<String> {
    let vmlinuz = read_file(&entry.vmlinuz, &repo).context("Reading vmlinuz")?;

    let Some(initramfs) = &entry.initramfs else {
        anyhow::bail!("initramfs not found");
    };

    let initramfs = read_file(initramfs, &repo).context("Reading intird")?;

    let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())
        .context("Creating hasher")?;

    hasher.update(&vmlinuz).context("hashing vmlinuz")?;
    hasher.update(&initramfs).context("hashing initrd")?;

    let digest: &[u8] = &hasher.finish().context("Finishing digest")?;

    Ok(hex::encode(digest))
}

#[context("Computing boot digest for Type1 entries")]
fn compute_boot_digest_type1(dir: &Dir) -> Result<String> {
    let mut vmlinuz = dir
        .open(VMLINUZ)
        .with_context(|| format!("Opening {VMLINUZ}"))?;

    let mut initrd = dir
        .open(INITRD)
        .with_context(|| format!("Opening {INITRD}"))?;

    let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())
        .context("Creating hasher")?;

    std::io::copy(&mut vmlinuz, &mut hasher)?;
    std::io::copy(&mut initrd, &mut hasher)?;

    let digest: &[u8] = &hasher.finish().context("Finishing digest")?;

    Ok(hex::encode(digest))
}

/// Compute SHA256Sum of .linux + .initrd section of the UKI
///
/// # Arguments
/// * entry - BootEntry containing vmlinuz and Initrd
/// * repo - The composefs repository
#[context("Computing boot digest")]
pub(crate) fn compute_boot_digest_uki<R: Read + Seek>(uki_reader: &mut R) -> Result<String> {
    let vmlinuz = uki::get_section_buffered(uki_reader, ".linux").context(".linux not present")?;
    uki_reader
        .seek(SeekFrom::Start(0))
        .context("Moving seek to 0")?;
    let initramfs =
        uki::get_section_buffered(uki_reader, ".initrd").context(".initrd not present")?;

    let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())
        .context("Creating hasher")?;

    hasher.update(&vmlinuz).context("hashing vmlinuz")?;
    hasher.update(&initramfs).context("hashing initrd")?;

    uki_reader.seek(SeekFrom::Start(0))?;
    match uki::get_section_buffered(uki_reader, ".dtb") {
        Ok(data) => hasher.update(&data).context("hashing dtb")?,
        Err(uki::UkiError::MissingSection(_)) => {}
        Err(error) => return Err(error.into()),
    }

    let digest: &[u8] = &hasher.finish().context("Finishing digest")?;

    Ok(hex::encode(digest))
}

#[context("Computing Android boot digest")]
pub(crate) fn compute_boot_digest_aboot<R: Read + Seek>(
    reader: &mut R,
    metadata: &AndroidBootImage,
) -> Result<String> {
    let mut hasher = openssl::hash::Hasher::new(openssl::hash::MessageDigest::sha256())
        .context("Creating hasher")?;
    for component in [Component::Kernel, Component::Ramdisk] {
        hasher.update(&metadata.component(reader, component)?)?;
    }
    match metadata.component(reader, Component::Dtb) {
        Ok(dtb) => hasher.update(&dtb)?,
        Err(AndroidBootError::MissingComponent("dtb")) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(hex::encode(hasher.finish()?))
}

/// Given the SHA256 sum of current vmlinuz + Initrd combo, find boot entry with the same SHA256Sum
///
/// # Returns
/// Returns the directory name that has the same sha256 digest for vmlinuz + initrd as the one
/// that's passed in
#[context("Checking boot entry duplicates")]
pub(crate) fn find_vmlinuz_initrd_duplicate(
    storage: &Storage,
    digest: &str,
) -> Result<Option<String>> {
    let boot_dir = storage.bls_boot_binaries_dir()?;

    for entry in boot_dir.entries_utf8()? {
        let entry = entry?;
        let dir_name = entry.file_name()?;

        if !entry.file_type()?.is_dir() {
            continue;
        }

        let Some(..) = dir_name.strip_prefix(TYPE1_BOOT_DIR_PREFIX) else {
            continue;
        };

        let entry_digest = compute_boot_digest_type1(&boot_dir.open_dir(&dir_name)?)?;

        if entry_digest == digest {
            return Ok(Some(dir_name));
        }
    }

    Ok(None)
}

#[context("Writing BLS entries to disk")]
fn write_bls_boot_entries_to_disk(
    boot_dir: &Utf8PathBuf,
    deployment_id: &Sha512HashValue,
    entry: &UsrLibModulesVmlinuz<Sha512HashValue>,
    repo: &crate::store::ComposefsRepository,
) -> Result<()> {
    let dir_name = get_type1_dir_name(&deployment_id.to_hex());

    // Write the initrd and vmlinuz at /boot/composefs-<id>/
    let path = boot_dir.join(&dir_name);
    create_dir_all(&path)?;

    let entries_dir = Dir::open_ambient_dir(&path, ambient_authority())
        .with_context(|| format!("Opening {path}"))?;

    entries_dir
        .atomic_write(
            VMLINUZ,
            read_file(&entry.vmlinuz, &repo).context("Reading vmlinuz")?,
        )
        .context("Writing vmlinuz to path")?;

    let Some(initramfs) = &entry.initramfs else {
        anyhow::bail!("initramfs not found");
    };

    entries_dir
        .atomic_write(
            INITRD,
            read_file(initramfs, &repo).context("Reading initrd")?,
        )
        .context("Writing initrd to path")?;

    // Can't call fsync on O_PATH fds, so re-open it as a non O_PATH fd
    let owned_fd = entries_dir
        .reopen_as_ownedfd()
        .context("Reopen as owned fd")?;

    rustix::fs::fsync(owned_fd).context("fsync")?;

    Ok(())
}

/// Parses /usr/lib/os-release and returns (id, title, version)
/// Expects a reference to the root of the filesystem, or the root
/// of a mounted EROFS
pub fn parse_os_release(root: &Dir) -> Result<Option<(String, Option<String>, Option<String>)>> {
    // Every update should have its own /usr/lib/os-release
    let file = root
        .open_optional("usr/lib/os-release")
        .context("Opening usr/lib/os-release")?;

    let Some(mut os_rel_file) = file else {
        return Ok(None);
    };

    let mut file_contents = String::new();
    os_rel_file.read_to_string(&mut file_contents)?;

    let parsed = OsReleaseInfo::parse(&file_contents);

    let os_id = parsed
        .get_value(&["ID"])
        .unwrap_or_else(|| "bootc".to_string());

    Ok(Some((
        os_id,
        parsed.get_pretty_name(),
        parsed.get_version(),
    )))
}

struct BLSEntryPath {
    /// Where to write vmlinuz/initrd
    entries_path: Utf8PathBuf,
    /// The absolute path, with reference to the partition's root, where the vmlinuz/initrd are written to
    abs_entries_path: Utf8PathBuf,
    /// Where to write the .conf files
    config_path: Utf8PathBuf,
}

/// Replace either karg spelling to ensure only the selected EROFS format remains.
fn replace_composefs_karg(cmdline: &mut Cmdline, new_karg: &str) -> Result<()> {
    cmdline.remove(&ParameterKey::from(KARG_V2));
    cmdline.remove(&ParameterKey::from(KARG_COMPOSEFS_DIGEST));
    let parameter = Parameter::parse(new_karg).context("Parsing composefs kernel parameter")?;
    cmdline.add_or_modify(&parameter);
    Ok(())
}

/// Sets up and writes BLS entries and binaries (vmlinuz + Initrd) to disk
///
/// # Returns
/// Returns the SHA256Sum of vmlinuz + Initrd combo. Error if any
#[context("Setting up BLS boot")]
pub(crate) fn setup_composefs_bls_boot(
    setup_type: BootSetupType,
    repo: &crate::store::ComposefsRepository,
    id: &Sha512HashValue,
    format_version: FormatVersion,
    entry: &ComposefsBootEntry<Sha512HashValue>,
    mounted_erofs: &Dir,
) -> Result<String> {
    let id_hex = id.to_hex();

    let (boot_partition, mut cmdline_refs, bootloader) = match setup_type {
        BootSetupType::Setup((root_setup, state, postfetch, allow_missing_fsverity)) => {
            // root_setup.kargs has [root=UUID=<UUID>, "rw"]
            let mut cmdline_options = Cmdline::new();

            cmdline_options.extend(&root_setup.kargs);

            if let Some(user_kargs) = &state.config_opts.karg {
                for karg in user_kargs {
                    cmdline_options.extend(karg);
                }
            }

            let composefs_cmdline =
                build_composefs_karg(id.clone(), format_version, allow_missing_fsverity);
            cmdline_options.extend(&Cmdline::from(&composefs_cmdline));

            // If there's a separate /boot partition, add a systemd.mount-extra
            // karg so systemd mounts it after reboot. This avoids writing to
            // /etc/fstab which conflicts with transient etc (see #1388).
            if let Some(boot) = root_setup.boot_mount_spec() {
                if !boot.source.is_empty() {
                    let mount_extra = format!(
                        "systemd.mount-extra={}:/boot:{}:{}",
                        boot.source,
                        boot.fstype,
                        boot.options.as_deref().unwrap_or("defaults"),
                    );
                    cmdline_options.extend(&Cmdline::from(mount_extra.as_str()));
                    tracing::debug!("Added /boot mount karg: {mount_extra}");
                }
            }

            // Locate ESP partition device by walking up to the root disk(s)
            //
            // NOTE: Not using [`find_booted_from_esp`] as we aren't booted
            // into a bootc system
            let esp_part = root_setup.device_info.find_first_colocated_esp()?;

            (
                BootPartition::for_install(esp_part.path().into(), postfetch.detected_bootloader)?,
                cmdline_options,
                postfetch.detected_bootloader.clone(),
            )
        }

        BootSetupType::Upgrade((storage, booted_cfs, host, _)) => {
            let bootloader = host.require_composefs_booted()?.bootloader.clone();

            let boot_dir = storage.require_boot_dir()?;
            let current_cfg = get_booted_bls(&boot_dir, booted_cfs)?;

            let mut cmdline = match current_cfg.cfg_type {
                BLSConfigType::NonEFI { options, .. } => {
                    let options = options
                        .ok_or_else(|| anyhow::anyhow!("No 'options' found in BLS Config"))?;

                    Cmdline::from(options)
                }

                _ => anyhow::bail!("Found NonEFI config"),
            };

            replace_composefs_karg(
                &mut cmdline,
                &build_composefs_karg(
                    id.clone(),
                    format_version,
                    booted_cfs.cmdline.allow_missing_fsverity,
                ),
            )?;

            (
                storage.require_boot_partition()?.clone(),
                cmdline,
                bootloader,
            )
        }
    };

    let is_upgrade = matches!(setup_type, BootSetupType::Upgrade(..));

    let current_root = if is_upgrade {
        Some(&Dir::open_ambient_dir("/", ambient_authority()).context("Opening root")? as &Dir)
    } else {
        None
    };

    compute_new_kargs(mounted_erofs, current_root, &mut cmdline_refs)?;

    let (entry_paths, _tmpdir_guard) = match bootloader.kind()? {
        BootloaderKind::GRUBClassic => {
            let boot_path = setup_type.grub_boot_path()?;

            // Grub wants the paths to be absolute against the mounted drive that the kernel +
            // initrd live in
            let abs_entries_path = grub_bls_abs_entries_path(&boot_path)?;

            (
                BLSEntryPath {
                    entries_path: boot_path.clone(),
                    config_path: boot_path,
                    abs_entries_path,
                },
                None,
            )
        }

        BootloaderKind::BLSCompatible => {
            let efi_mount = mount_esp_writable(boot_partition.device().as_str())
                .context("Mounting boot partition")?;

            let mounted_efi = Utf8PathBuf::from(efi_mount.dir.path().as_str()?);
            let efi_linux_dir = mounted_efi.join(EFI_LINUX);

            (
                BLSEntryPath {
                    entries_path: efi_linux_dir,
                    config_path: mounted_efi.clone(),
                    abs_entries_path: Utf8PathBuf::from("/").join(EFI_LINUX),
                },
                Some(efi_mount),
            )
        }
    };

    let (bls_config, boot_digest, os_id) = match &entry {
        ComposefsBootEntry::Type1(..) => anyhow::bail!("Found Type1 entries in /boot"),
        ComposefsBootEntry::Type2(..) => anyhow::bail!("Found UKI"),
        ComposefsBootEntry::Aboot(..) => anyhow::bail!("Found aboot payload"),

        ComposefsBootEntry::UsrLibModulesVmLinuz(usr_lib_modules_vmlinuz) => {
            let boot_digest = compute_boot_digest(usr_lib_modules_vmlinuz, &repo)
                .context("Computing boot digest")?;

            let osrel = parse_os_release(mounted_erofs)?;

            let (os_id, title, version, sort_key) = match osrel {
                Some((id_str, title_opt, version_opt)) => (
                    id_str.clone(),
                    title_opt.unwrap_or_else(|| id.to_hex()),
                    version_opt.unwrap_or_else(|| id.to_hex()),
                    primary_sort_key(&id_str),
                ),
                None => {
                    let default_id = "bootc".to_string();
                    (
                        default_id.clone(),
                        id.to_hex(),
                        id.to_hex(),
                        primary_sort_key(&default_id),
                    )
                }
            };

            let mut bls_config = BLSConfig::default();

            let entries_dir = get_type1_dir_name(&id_hex);

            bls_config
                .with_title(title)
                .with_version(version)
                .with_sort_key(sort_key)
                .with_cfg(BLSConfigType::NonEFI {
                    linux: entry_paths
                        .abs_entries_path
                        .join(&entries_dir)
                        .join(VMLINUZ),
                    initrd: vec![entry_paths.abs_entries_path.join(&entries_dir).join(INITRD)],
                    options: Some(cmdline_refs),
                });

            let shared_entry = match setup_type {
                BootSetupType::Setup(_) => None,
                BootSetupType::Upgrade((storage, ..)) => {
                    find_vmlinuz_initrd_duplicate(storage, &boot_digest)?
                }
            };

            match shared_entry {
                Some(shared_entry) => {
                    // Multiple deployments could be using the same kernel + initrd, but there
                    // would be only one available
                    //
                    // Symlinking directories themselves would be better, but vfat does not support
                    // symlinks
                    match bls_config.cfg_type {
                        BLSConfigType::NonEFI {
                            ref mut linux,
                            ref mut initrd,
                            ..
                        } => {
                            *linux = entry_paths
                                .abs_entries_path
                                .join(&shared_entry)
                                .join(VMLINUZ);

                            *initrd = vec![
                                entry_paths
                                    .abs_entries_path
                                    .join(&shared_entry)
                                    .join(INITRD),
                            ];
                        }

                        _ => unreachable!(),
                    };
                }

                None => {
                    write_bls_boot_entries_to_disk(
                        &entry_paths.entries_path,
                        id,
                        usr_lib_modules_vmlinuz,
                        &repo,
                    )?;
                }
            };

            (bls_config, boot_digest, os_id)
        }
    };

    let boot_dir = Dir::open_ambient_dir(&entry_paths.config_path, ambient_authority())
        .with_context(|| format!("Opening {:?}", entry_paths.config_path))?;
    write_type1_entries(&boot_dir, &setup_type, &os_id, &bls_config)?;

    Ok(boot_digest)
}

struct UKIInfo {
    boot_label: String,
    version: Option<String>,
    os_id: Option<String>,
    boot_digest: String,
    composefs_digest: Option<Sha512HashValue>,
}

/// The EROFS format a UKI composefs kernel argument claims for its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UkiCandidateFormat {
    /// `composefs.digest=v1-<hash>-<lg>:<hex>`
    V1,
    /// `composefs.digest=v2-<hash>-<lg>:<hex>`
    V2,
    /// Bare `composefs=<hex>`.  composefs-rs documents this as shorthand for
    /// V2, but bootc has sealed several formats under it: 1.16.0 through
    /// 1.16.2 predate format versioning (the original composefs-rs encoding
    /// that V2 descends from), 1.16.3 sealed V2, and 1.16.4 through 1.16.13
    /// sealed V1 because composefs-rs switched its default while `ukify` kept
    /// emitting only the bare key.  Only the digest itself identifies the image.
    Unspecified,
}

impl UkiCandidateFormat {
    /// Whether an image serialized as `version` satisfies this argument.
    fn accepts(self, version: FormatVersion) -> bool {
        match self {
            Self::V1 => matches!(version, FormatVersion::V0 | FormatVersion::V1),
            Self::V2 => version == FormatVersion::V2,
            Self::Unspecified => true,
        }
    }
}

impl std::fmt::Display for UkiCandidateFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::V1 => "V1",
            Self::V2 => "V2",
            Self::Unspecified => "V1 or V2",
        })
    }
}

/// One composefs digest from a UKI command line.
#[derive(Clone, Debug, PartialEq, Eq)]
struct UkiComposefsCandidate {
    digest: Sha512HashValue,
    insecure: bool,
    format: UkiCandidateFormat,
}

/// Parse every composefs argument emitted by supported bootc UKIs.
fn parse_uki_composefs_candidates(cmdline: &str) -> Result<Vec<UkiComposefsCandidate>> {
    let mut candidates = Vec::with_capacity(2);
    let mut seen_legacy = false;

    for parameter in Cmdline::from(cmdline).iter() {
        let key = parameter.key();
        let legacy = &*key == KARG_V2;
        if !legacy && &*key != KARG_COMPOSEFS_DIGEST {
            continue;
        }

        let value = parameter
            .value()
            .ok_or_else(|| anyhow!("{key}= composefs kernel argument has no value"))?;
        if legacy {
            anyhow::ensure!(
                !seen_legacy,
                "duplicate {KARG_V2}= composefs kernel argument"
            );
            seen_legacy = true;
        }

        // Reuse the composefs-rs parser for the digest and insecure marker,
        // but don't trust the format it infers for the bare legacy key.
        let parsed =
            ComposefsBootCmdline::<Sha512HashValue>::from_cmdline(&format!("{key}={value}"))?;
        let (digest, insecure, format) = match parsed {
            None => continue,
            Some(ComposefsBootCmdline::V1 { digest, insecure }) => {
                (digest, insecure, UkiCandidateFormat::V1)
            }
            Some(ComposefsBootCmdline::V2 { digest, insecure }) if legacy => {
                (digest, insecure, UkiCandidateFormat::Unspecified)
            }
            Some(ComposefsBootCmdline::V2 { digest, insecure }) => {
                (digest, insecure, UkiCandidateFormat::V2)
            }
        };
        candidates.push(UkiComposefsCandidate {
            digest,
            insecure,
            format,
        });
    }
    Ok(candidates)
}

fn uki_candidates_policy(candidates: &[UkiComposefsCandidate]) -> Result<bool> {
    let first = candidates
        .first()
        .ok_or_else(|| anyhow!("No composefs digest in boot artifact cmdline"))?
        .insecure;
    anyhow::ensure!(
        candidates
            .iter()
            .all(|candidate| candidate.insecure == first),
        "Boot artifact composefs candidates have mixed fs-verity policies"
    );
    Ok(first)
}

/// Retain the historical V1 preference for the deployment identity while
/// validating every fallback candidate.  This avoids changing the naming of
/// existing dual-format UKIs when their kernel arguments are reordered.
fn primary_uki_candidate(candidates: &[UkiComposefsCandidate]) -> &UkiComposefsCandidate {
    candidates
        .iter()
        .find(|candidate| candidate.format == UkiCandidateFormat::V1)
        .or_else(|| candidates.first())
        .expect("UKI candidates were checked as non-empty")
}

#[derive(Clone, Debug, Default)]
pub(crate) struct ExpectedBootImageIds {
    v1: Vec<Sha512HashValue>,
    v2: Vec<Sha512HashValue>,
}

impl ExpectedBootImageIds {
    /// The boot images whose format satisfies `candidate`.
    fn ids_for_candidate(
        &self,
        candidate: &UkiComposefsCandidate,
    ) -> impl Iterator<Item = &Sha512HashValue> {
        let (v1, v2): (&[_], &[_]) = match candidate.format {
            UkiCandidateFormat::V1 => (&self.v1, &[]),
            UkiCandidateFormat::V2 => (&[], &self.v2),
            UkiCandidateFormat::Unspecified => (&self.v1, &self.v2),
        };
        v1.iter().chain(v2)
    }

    fn contains(&self, candidate: &UkiComposefsCandidate) -> bool {
        self.ids_for_candidate(candidate)
            .any(|id| id == &candidate.digest)
    }

    fn add(&mut self, version: FormatVersion, digest: Sha512HashValue) {
        let ids = match version {
            FormatVersion::V0 | FormatVersion::V1 => &mut self.v1,
            FormatVersion::V2 => &mut self.v2,
        };
        if !ids.contains(&digest) {
            ids.push(digest);
        }
    }
}

fn validate_uki_candidates(
    candidates: &[UkiComposefsCandidate],
    expected: &ExpectedBootImageIds,
    uki_name: Option<String>,
) -> Result<()> {
    for candidate in candidates {
        if expected.contains(candidate) {
            continue;
        }
        let expected_digests = expected
            .ids_for_candidate(candidate)
            .map(Sha512HashValue::to_hex)
            .collect::<Vec<_>>();
        let expected = if expected_digests.is_empty() {
            format!("a {} boot image", candidate.format)
        } else {
            expected_digests.join(", ")
        };
        return Err(UKIDigestMismatch::digest_parameter(
            candidate.digest.to_hex(),
            expected,
            uki_name,
        )
        .into());
    }
    Ok(())
}

/// Determines the directory (under `mounted_efi`) that a PE binary should be written to.
///
/// - A UKI, or an addon scoped to a single UKI, is namespaced under [`BOOTC_UKI_DIR`] by
///   the deployment's verity digest, so it doesn't collide with other deployments.
/// - A global UKI addon applies to every UKI, so it's written to the shared
///   [`GLOBAL_UKI_ADDONS_DIR`] instead.
fn pe_output_dir(
    pe_type: &PEType,
    mounted_efi: &Path,
    file_path: &Utf8Path,
    uki_id: &Sha512HashValue,
    is_upgrade: bool,
) -> std::path::PathBuf {
    if matches!(pe_type, PEType::GlobalUkiAddon) {
        if is_upgrade {
            return mounted_efi.join(STAGED_GLOBAL_UKI_ADDONS_DIR);
        }

        return mounted_efi.join(GLOBAL_UKI_ADDONS_DIR);
    }

    let efi_linux_path = mounted_efi.join(BOOTC_UKI_DIR);

    match file_path.parent() {
        Some(parent) if parent.as_str().ends_with(EFI_ADDON_DIR_EXT) => {
            let dir_name = get_uki_addon_dir_name(&uki_id.to_hex());
            let renamed_path = parent
                .parent()
                .map(|p| p.join(&dir_name))
                .unwrap_or(dir_name.into());

            efi_linux_path.join(renamed_path)
        }

        Some(parent) => efi_linux_path.join(parent),

        None => efi_linux_path,
    }
}

/// Return a UKI/UKI Addon as a file descriptor from a `Type2Entry` boot entry
fn file_from_type2_entry(
    repo: &crate::store::ComposefsRepository,
    entry: &Type2Entry<Sha512HashValue>,
) -> Result<std::fs::File> {
    match &entry.file {
        RegularFile::Inline(..) => {
            // UKI/Addons would always be large enough to be an external object
            anyhow::bail!("File too small to be UKI/Addon")
        }
        RegularFile::External(id, ..) | RegularFile::ExternalNoVerity(id, ..) => {
            Ok(std::fs::File::from(repo.open_object(id)?))
        }
        RegularFile::Sparse(..) => {
            anyhow::bail!("Sparse file cannot be a UKI/Addon")
        }
    }
}

#[context("Parsing UKI cmdline from {uki_name}")]
/// Makes sure there is no composefs= cmdline in a global UKI Addon
/// Makes sure if we already have a parsed cmdline, we don't find another one
fn parse_uki_cmdline<R: Read + Seek>(
    pe_type: &PEType,
    missing_fsverity_allowed: bool,
    boot_ids: &ExpectedBootImageIds,
    uki_reader: &mut R,
    uki_name: &str,
    uki_info: &mut UKIInfo,
) -> Result<()> {
    // We expect this in the UKI itself and not in addons
    if matches!(pe_type, PEType::Uki) {
        let osrel = uki::get_text_section_buffered(uki_reader, ".osrel")?;

        let parsed_osrel = OsReleaseInfo::parse(&osrel);

        uki_reader.seek(SeekFrom::Start(0))?;
        let boot_digest = compute_boot_digest_uki(uki_reader)?;

        uki_reader.seek(SeekFrom::Start(0))?;

        uki_info.boot_label =
            uki::get_boot_label_buffered(uki_reader).context("Getting UKI boot label")?;
        uki_info.version = parsed_osrel.get_version();
        uki_info.os_id = parsed_osrel.get_value(&["ID"]);
        uki_info.boot_digest = boot_digest;

        uki_reader.seek(SeekFrom::Start(0))?;
    }

    // UKI Addon might not even have a cmdline
    let cmdline = uki::get_cmdline_buffered(uki_reader);

    let cmdline_str = match cmdline {
        Ok(ref cmdline) => cmdline,
        Err(uki::UkiError::MissingSection(..)) => {
            // No .cmdline section here
            // We might find it in another PE binary
            return Ok(());
        }
        Err(e) => {
            return Err(e).context("Getting UKI cmdline");
        }
    };

    tracing::debug!("cmdline found in {pe_type:?}: {cmdline_str}");

    let composefs_candidates = parse_uki_composefs_candidates(&cmdline_str)
        .context("Parsing composefs kernel arguments")?;

    // We could have a cmdline in an Addon, so don't early error out if we don't find it
    // immediately
    if composefs_candidates.is_empty() {
        return Ok(());
    };

    // Make sure there's no composefs= in a global UKI Addon
    if matches!(pe_type, PEType::GlobalUkiAddon) {
        anyhow::bail!("Composefs cmdline {cmdline:?} found in a Global UKI Addon");
    }

    let missing_verity_allowed_cmdline = uki_candidates_policy(&composefs_candidates)?;
    let composefs_digest = primary_uki_candidate(&composefs_candidates).digest.clone();

    // Already found a cmdline, outright refuse another cmdline found in an addon
    // or otherwise, even if they're the same
    if let Some(found_cmdline) = &uki_info.composefs_digest {
        anyhow::bail!("Already had cmdline {found_cmdline:?}, found another {composefs_digest:?}");
    };

    anyhow::ensure!(
        !missing_verity_allowed_cmdline || missing_fsverity_allowed,
        "The UKI requests insecure composefs operation, but this repository requires fs-verity.
        Use --allow-missing-verity only when missing fs-verity is explicitly supported for this install."
    );

    // If the UKI cmdline does not match what the user has passed as cmdline option
    // NOTE: This will only be checked for new installs and now upgrades/switches
    match missing_fsverity_allowed {
        true if !missing_verity_allowed_cmdline => {
            tracing::warn!(
                "--allow-missing-verity passed as option but UKI cmdline does not support it"
            );
        }

        false if missing_verity_allowed_cmdline => {
            tracing::warn!("UKI cmdline has composefs set as insecure");
        }

        _ => { /* no-op */ }
    }

    validate_uki_candidates(&composefs_candidates, boot_ids, Some(uki_name.into()))?;

    uki_info.composefs_digest = Some(composefs_digest);

    Ok(())
}

/// Copies Global UKI Addons from loader/addons to loader/addons.staged in case of
/// an upgrade/switch
#[context("Staging Global UKI Addons")]
fn stage_global_uki_addons(esp_fd: &Dir) -> Result<()> {
    // Remove any previously staged addons
    if esp_fd.exists(STAGED_GLOBAL_UKI_ADDONS_DIR) {
        esp_fd
            .remove_dir_all(STAGED_GLOBAL_UKI_ADDONS_DIR)
            .context("Removing previously staged global addons")?;
    };

    let Some(global_addons_dir) = esp_fd.open_dir_optional(GLOBAL_UKI_ADDONS_DIR)? else {
        // No current Global UKI Addons to copy
        return Ok(());
    };

    esp_fd
        .create_dir_all(STAGED_GLOBAL_UKI_ADDONS_DIR)
        .context("Creating directory for staged Global UKI Addons")?;

    let staged_addons_dir = esp_fd
        .open_dir(STAGED_GLOBAL_UKI_ADDONS_DIR)
        .context("Opening staged Global UKI Addons dir")?;

    // Now copy all addons to the staged directory
    for ent in global_addons_dir
        .entries_utf8()
        .context("Reading entries in Global UKI directory")?
    {
        let entry = ent?;
        let entry_name = entry.file_name().context("Reading file name")?;
        global_addons_dir
            .copy(&entry_name, &staged_addons_dir, &entry_name)
            .with_context(|| format!("Copying addon {entry_name}"))?;
    }

    Ok(())
}

/// Writes a PortableExecutable to ESP along with any PE specific or Global addons
#[context("Writing {} to ESP", entry.file_path.display())]
fn write_pe_to_esp(
    repo: &crate::store::ComposefsRepository,
    entry: &Type2Entry<Sha512HashValue>,
    uki_id: &Sha512HashValue,
    mounted_efi: impl AsRef<Path>,
    is_upgrade: bool,
) -> Result<()> {
    let mut uki_reader = file_from_type2_entry(repo, entry)?;

    let file_path = Utf8Path::from_path(&entry.file_path)
        .ok_or_else(|| anyhow::anyhow!("Path is not valid UTf8"))?;

    let final_pe_path = pe_output_dir(
        &entry.pe_type,
        mounted_efi.as_ref(),
        file_path,
        uki_id,
        is_upgrade,
    );
    create_dir_all(&final_pe_path).with_context(|| format!("Creating {final_pe_path:?}"))?;

    let pe_dir = Dir::open_ambient_dir(&final_pe_path, ambient_authority())
        .with_context(|| format!("Opening {final_pe_path:?}"))?;

    let pe_name = match entry.pe_type {
        PEType::Uki => get_uki_name(&uki_id.to_hex()),
        PEType::UkiAddon | PEType::GlobalUkiAddon => file_path
            .components()
            .last()
            .ok_or_else(|| anyhow::anyhow!("Failed to get UKI Addon file name"))?
            .to_string(),
    };

    // Prefix global Uki Addons for identification
    let pe_name = if matches!(entry.pe_type, PEType::GlobalUkiAddon) {
        get_global_uki_addon_name(&pe_name)
    } else if matches!(entry.pe_type, PEType::UkiAddon) {
        get_scoped_uki_addon_name(&pe_name)
    } else {
        pe_name
    };

    uki_reader.seek(SeekFrom::Start(0))?;
    pe_dir
        .atomic_replace_with(pe_name, |writer| std::io::copy(&mut uki_reader, writer))
        .context("Writing UKI")?;

    rustix::fs::fsync(
        pe_dir
            .reopen_as_ownedfd()
            .context("Reopening as owned fd")?,
    )
    .context("fsync")?;

    Ok(())
}

fn uki_file_name(file_path: &Path) -> Result<String> {
    let file_path = Utf8Path::from_path(file_path)
        .ok_or_else(|| anyhow!("UKI path is not valid UTF-8: {file_path:?}"))?;
    file_path
        .file_name()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("Could not get UKI file name from {file_path}"))
}

/// Inspect primary boot artifacts to discover the image's fs-verity policy
/// before creating the durable repository. Final artifact validation occurs
/// while installing the boot artifact.
pub(crate) fn image_fsverity_policy(
    repo: &crate::store::ComposefsRepository,
    entries: &[ComposefsBootEntry<Sha512HashValue>],
) -> Result<Option<bool>> {
    let mut policy = None;
    for entry in entries {
        let cmdline = match entry {
            ComposefsBootEntry::Type2(entry) if matches!(entry.pe_type, PEType::Uki) => {
                let mut reader = match &entry.file {
                    RegularFile::External(id, ..) | RegularFile::ExternalNoVerity(id, ..) => {
                        std::fs::File::from(repo.open_object(id)?)
                    }
                    RegularFile::Inline(..) | RegularFile::Sparse(..) => {
                        anyhow::bail!("UKI file is not a regular external object")
                    }
                };
                uki::get_cmdline_buffered(&mut reader).context("Getting UKI cmdline")?
            }
            ComposefsBootEntry::Aboot(entry) => {
                let payload = read_aboot_payload(entry, repo)?;
                compute_aboot_boot_digest(entry.encoding, &payload)?.0
            }
            _ => continue,
        };
        let candidates = parse_uki_composefs_candidates(&cmdline)
            .context("Parsing composefs kernel arguments in boot artifact")?;
        let current = uki_candidates_policy(&candidates)?;
        if let Some(previous) = policy {
            anyhow::ensure!(
                previous == current,
                "Primary boot artifacts request conflicting composefs fs-verity policies"
            );
        } else {
            policy = Some(current);
        }
    }
    Ok(policy)
}

/// The composefs digests embedded in the primary boot artifact, used to
/// reconcile the freshly-generated boot image digest before it is mounted.
struct ExpectedComposefsDigest {
    candidates: Vec<UkiComposefsCandidate>,
    uki_name: String,
}

/// Scans `entries` for the primary UKI or aboot payload and
/// extracts the composefs digests embedded in its kernel cmdline.
///
/// Returns `Ok(None)` for a BLS-only boot setup —
/// there's nothing to validate against in that case.
fn find_expected_composefs_digest(
    repo: &crate::store::ComposefsRepository,
    entries: &[ComposefsBootEntry<Sha512HashValue>],
) -> Result<Option<ExpectedComposefsDigest>> {
    for entry in entries {
        let (cmdline, uki_name) = match entry {
            ComposefsBootEntry::Aboot(entry) => {
                let payload = read_aboot_payload(entry, repo)?;
                (
                    compute_aboot_boot_digest(entry.encoding, &payload)?.0,
                    entry.payload.path.display().to_string(),
                )
            }
            ComposefsBootEntry::Type2(entry) if matches!(entry.pe_type, PEType::Uki) => {
                let mut reader = match &entry.file {
                    RegularFile::External(id, ..) | RegularFile::ExternalNoVerity(id, ..) => {
                        std::fs::File::from(repo.open_object(id)?)
                    }
                    RegularFile::Inline(..) | RegularFile::Sparse(..) => {
                        anyhow::bail!("UKI file is not a regular external object")
                    }
                };
                (
                    uki::get_cmdline_buffered(&mut reader).context("Getting UKI cmdline")?,
                    uki_file_name(&entry.file_path)?,
                )
            }
            _ => continue,
        };
        let candidates = parse_uki_composefs_candidates(&cmdline)
            .context("Parsing composefs kernel arguments")?;
        uki_candidates_policy(&candidates)?;
        return Ok(Some(ExpectedComposefsDigest {
            candidates,
            uki_name,
        }));
    }
    Ok(None)
}

/// Validates that the freshly-generated boot image digest `computed_id`
/// matches what's embedded in the UKI (if any), and if not, searches for an
/// [`composefs_oci::XattrFiltering`] mode whose boot image digest does match
/// via [`composefs_oci::find_matching_boot_image`], before giving up.
///
/// This handles images built with older (or newer) composefs-rs tooling
/// that computed their embedded UKI digest using a different default xattr
/// filtering mode or EROFS format than the one bootc's own build used.
#[context("Verifying composefs digest against boot artifact")]
pub(crate) fn ensure_correct_composefs_digest(
    repo: &Arc<crate::store::ComposefsRepository>,
    manifest_digest: &composefs_oci::OciDigest,
    computed_id: Sha512HashValue,
    expected_ids: ExpectedBootImageIds,
    entries: &[ComposefsBootEntry<Sha512HashValue>],
) -> Result<RecoveredBootImage> {
    let Some(expected) = find_expected_composefs_digest(repo, entries)
        .context("Checking boot artifact composefs digest")?
    else {
        // BLS-only setup; nothing to cross-check.
        return Ok(RecoveredBootImage {
            id: computed_id,
            expected_ids,
        });
    };
    reconcile_uki_candidates(&expected, expected_ids, |digest| {
        composefs_oci::find_matching_boot_image(repo, manifest_digest, digest)
    })
}

/// The repository-independent part of [`ensure_correct_composefs_digest`]:
/// every UKI candidate must name a boot image of an acceptable format, found
/// either among `expected_ids` or via `find_matching`.
fn reconcile_uki_candidates(
    expected: &ExpectedComposefsDigest,
    mut expected_ids: ExpectedBootImageIds,
    mut find_matching: impl FnMut(
        &Sha512HashValue,
    ) -> Result<composefs_oci::BootImageMatch<Sha512HashValue>>,
) -> Result<RecoveredBootImage> {
    for candidate in &expected.candidates {
        if expected_ids.contains(candidate) {
            continue;
        }
        // This is expected when e.g. the repository only generated one of the
        // formats in a dual-format UKI, so it isn't worth alarming anyone.
        tracing::debug!(
            "UKI {} names {} boot image {:?}, which is not among the images generated \
             for this pull; searching other xattr filtering modes and EROFS format versions",
            expected.uki_name,
            candidate.format,
            candidate.digest,
        );
        let mismatch = UKIDigestMismatch::unsupported_compatibility(
            candidate.digest.clone(),
            expected.uki_name.clone(),
            0,
        );
        let (version, digest) =
            resolve_boot_image_match(mismatch, candidate, find_matching(&candidate.digest))?;
        expected_ids.add(version, digest);
    }
    let selected = primary_uki_candidate(&expected.candidates);
    anyhow::ensure!(
        expected_ids.contains(selected),
        "Recovered boot image does not match the primary UKI composefs candidate"
    );
    Ok(RecoveredBootImage {
        id: selected.digest.clone(),
        expected_ids,
    })
}

pub(crate) struct RecoveredBootImage {
    pub(crate) id: Sha512HashValue,
    pub(crate) expected_ids: ExpectedBootImageIds,
}

/// Interprets the result of searching for a boot image whose digest matches
/// `expected` (see [`composefs_oci::find_matching_boot_image`]): uses the
/// matching mode's digest if one was found, or fails with an error listing
/// every combination tried if not.
///
/// Factored out from [`ensure_correct_composefs_digest`] purely so this
/// decision logic can be unit tested without a real repo or UKI fixture.
fn resolve_boot_image_match(
    mismatch: UKIDigestMismatch,
    candidate: &UkiComposefsCandidate,
    find_matching_result: Result<composefs_oci::BootImageMatch<Sha512HashValue>>,
) -> Result<(FormatVersion, Sha512HashValue)> {
    match find_matching_result.context(
        "Searching for a boot image xattr filtering mode/format version matching the UKI digest",
    )? {
        composefs_oci::BootImageMatch::Found {
            mode,
            version,
            digest,
        } => {
            tracing::info!(
                "Boot image built with {mode:?} xattr filtering (EROFS {version:?}) matches \
                 the UKI; using it"
            );
            anyhow::ensure!(
                candidate.format.accepts(version),
                "UKI composefs candidate format ({}) does not match recovered EROFS format \
                 ({version:?}) for {:?}",
                candidate.format,
                candidate.digest,
            );
            Ok((version, digest))
        }
        composefs_oci::BootImageMatch::NotFound(tried) => match mismatch {
            UKIDigestMismatch::UnsupportedCompatibility {
                actual, uki_name, ..
            } => Err(UKIDigestMismatch::unsupported_compatibility(actual, uki_name, tried).into()),
            _ => unreachable!("compatibility search always creates an unsupported mismatch"),
        },
    }
}

#[context("Writing Grub menuentry")]
fn write_grub_uki_menuentry(
    setup_type: &BootSetupType,
    boot_label: String,
    id: &Sha512HashValue,
    esp_device: &str,
) -> Result<()> {
    let boot_dir = setup_type.grub_boot_path()?;
    create_dir_all(&boot_dir).context("Failed to create boot dir")?;

    let is_upgrade = matches!(setup_type, BootSetupType::Upgrade(..));

    let efi_uuid_source = get_efi_uuid_source();

    let user_cfg_name = if is_upgrade {
        USER_CFG_STAGED
    } else {
        USER_CFG
    };

    let grub_dir = Dir::open_ambient_dir(boot_dir.join("grub2"), ambient_authority())
        .context("opening boot/grub2")?;

    // Iterate over all available deployments, and generate a menuentry for each
    if is_upgrade {
        let mut str_buf = String::new();
        let boot_dir =
            Dir::open_ambient_dir(boot_dir, ambient_authority()).context("Opening boot dir")?;
        let entries = get_sorted_grub_uki_boot_entries(&boot_dir, &mut str_buf)?;

        grub_dir
            .atomic_replace_with(user_cfg_name, |f| -> std::io::Result<_> {
                f.write_all(efi_uuid_source.as_bytes())?;
                f.write_all(
                    MenuEntry::new(&boot_label, &id.to_hex())
                        .to_string()
                        .as_bytes(),
                )?;

                // Write out only the currently booted entry, which should be the very first one
                // Even if we have booted into the second menuentry "boot entry", the default will be the
                // first one
                f.write_all(entries[0].to_string().as_bytes())?;

                Ok(())
            })
            .with_context(|| format!("Writing to {user_cfg_name}"))?;

        rustix::fs::fsync(grub_dir.reopen_as_ownedfd()?).context("fsync")?;

        return Ok(());
    }

    // Open grub2/efiuuid.cfg and write the EFI partition fs-UUID in there
    // This will be sourced by grub2/user.cfg to be used for `--fs-uuid`
    let esp_uuid = Task::new("blkid for ESP UUID", "blkid")
        .args(["-s", "UUID", "-o", "value", esp_device])
        .read()?;

    grub_dir.atomic_write(
        EFI_UUID_FILE,
        format!("set EFI_PART_UUID=\"{}\"", esp_uuid.trim()).as_bytes(),
    )?;

    // Write to grub2/user.cfg
    grub_dir
        .atomic_replace_with(user_cfg_name, |f| -> std::io::Result<_> {
            f.write_all(efi_uuid_source.as_bytes())?;
            f.write_all(
                MenuEntry::new(&boot_label, &id.to_hex())
                    .to_string()
                    .as_bytes(),
            )?;

            Ok(())
        })
        .with_context(|| format!("Writing to {user_cfg_name}"))?;

    rustix::fs::fsync(grub_dir.reopen_as_ownedfd()?).context("fsync")?;

    Ok(())
}

/// Writes a deployment's Type 1 boot entry. A staged deployment replaces any
/// earlier staged one, whose entry may have another version in its file name,
/// and keeps the booted deployment's entry next to it.
fn write_type1_entries(
    boot_dir: &Dir,
    setup_type: &BootSetupType,
    os_id: &str,
    entry: &BLSConfig,
) -> Result<()> {
    let (entries_path, booted_bls) = match setup_type {
        BootSetupType::Setup(..) => (TYPE1_ENT_PATH, None),

        BootSetupType::Upgrade((_, booted_cfs, ..)) => {
            boot_dir
                .remove_all_optional(TYPE1_ENT_PATH_STAGED)
                .with_context(|| format!("Removing {TYPE1_ENT_PATH_STAGED}"))?;

            let mut booted_bls = get_booted_bls(boot_dir, booted_cfs)?;
            booted_bls.sort_key = Some(secondary_sort_key(os_id));

            (TYPE1_ENT_PATH_STAGED, Some(booted_bls))
        }
    };

    boot_dir
        .create_dir_all(entries_path)
        .with_context(|| format!("Creating {entries_path}"))?;
    let entries_dir = boot_dir.open_dir(entries_path)?;

    entries_dir
        .atomic_write(
            type1_entry_conf_file_name(os_id, &entry.version(), FILENAME_PRIORITY_PRIMARY),
            entry.to_string().as_bytes(),
        )
        .context("Writing conf file")?;

    if let Some(booted_bls) = booted_bls {
        entries_dir.atomic_write(
            type1_entry_conf_file_name(os_id, &booted_bls.version(), FILENAME_PRIORITY_SECONDARY),
            booted_bls.to_string().as_bytes(),
        )?;
    }

    rustix::fs::fsync(entries_dir.reopen_as_ownedfd()?).context("fsync")?;

    Ok(())
}

#[context("Writing systemd UKI config")]
fn write_systemd_uki_config(
    esp_dir: &Dir,
    setup_type: &BootSetupType,
    boot_label: String,
    version: Option<String>,
    os_id: Option<String>,
    id: &Sha512HashValue,
    bootloader: &Bootloader,
) -> Result<()> {
    let os_id = os_id.as_deref().unwrap_or("bootc");

    let mut bls_conf = BLSConfig::default();
    bls_conf
        .with_title(boot_label)
        .with_cfg(BLSConfigType::EFI {
            key: EFIKey::for_bootloader(
                format!("/{BOOTC_UKI_DIR}/{}", get_uki_name(&id.to_hex())).into(),
                bootloader,
            ),
        })
        .with_sort_key(primary_sort_key(os_id))
        .with_version(version.unwrap_or_else(|| id.to_hex()));

    write_type1_entries(esp_dir, setup_type, os_id, &bls_conf)
}

#[context("Setting up UKI boot")]
pub(crate) fn setup_composefs_uki_boot(
    setup_type: BootSetupType,
    repo: &crate::store::ComposefsRepository,
    id: &Sha512HashValue,
    boot_ids: &ExpectedBootImageIds,
    entries: Vec<ComposefsBootEntry<Sha512HashValue>>,
) -> Result<(String, Sha512HashValue)> {
    let (
        boot_partition,
        bootloader,
        missing_fsverity_allowed,
        uki_addons_via_cli,
        installed_uki_addons,
    ) = match setup_type {
        BootSetupType::Setup((root_setup, state, postfetch, allow_missing_fsverity)) => {
            state.require_no_kargs_for_immutable_boot()?;

            // Locate ESP partition device by walking up to the root disk(s)
            //
            // NOTE: Not using [`find_booted_from_esp`] as we aren't booted
            // into a bootc system
            let esp_part = root_setup.device_info.find_first_colocated_esp()?;

            let mut addons: Vec<UkiAddonsList> = vec![];

            let addon_opts = &state.composefs_options.uki_addon_opts;

            for addon in addon_opts.scoped.iter().flatten() {
                addons.push(UkiAddonsList {
                    name: addon.into(),
                    addon_type: UkiAddonType::Scoped {
                        depl_id: id.to_hex(),
                    },
                    staged: false,
                });
            }

            for addon in addon_opts.global.iter().flatten() {
                addons.push(UkiAddonsList {
                    name: addon.into(),
                    addon_type: UkiAddonType::Global,
                    staged: false,
                });
            }

            (
                BootPartition::for_install(esp_part.path().into(), postfetch.detected_bootloader)?,
                postfetch.detected_bootloader.clone(),
                allow_missing_fsverity,
                addons,
                vec![],
            )
        }

        BootSetupType::Upgrade((storage, booted_cfs, host, uki_addon_opts)) => {
            let bootloader = host.require_composefs_booted()?.bootloader.clone();

            // These are the currently installed addons which we will update automatically
            // if we find in the new image
            //
            // Only keep addons referenced by the current deployment
            let installed_addons = list_installed_uki_addons(storage, &host.status.staged)?
                .into_iter()
                .filter(|addon| {
                    !addon.staged
                        && match &addon.addon_type {
                            UkiAddonType::Scoped { depl_id } => {
                                *depl_id == *booted_cfs.cmdline.digest
                            }
                            UkiAddonType::Global => true,
                        }
                })
                .collect::<Vec<_>>();

            let target_depl_id = id.to_hex();

            let mut addons_via_cli: Vec<UkiAddonsList> = vec![];

            if let Some(addons) = &uki_addon_opts {
                for addon in addons.global.iter().flatten() {
                    addons_via_cli.push(UkiAddonsList {
                        name: addon.into(),
                        addon_type: UkiAddonType::Global,
                        staged: false,
                    });
                }

                for addon in addons.scoped.iter().flatten() {
                    addons_via_cli.push(UkiAddonsList {
                        name: addon.into(),
                        addon_type: UkiAddonType::Scoped {
                            depl_id: target_depl_id.clone(),
                        },
                        staged: false,
                    });
                }
            }

            (
                storage.require_boot_partition()?.clone(),
                bootloader,
                booted_cfs.cmdline.allow_missing_fsverity,
                addons_via_cli,
                installed_addons,
            )
        }
    };

    // An addon requested explicitly on the CLI must exist in the image; bail
    // immediately if one is missing, before we touch the ESP. Addons carried
    // forward on upgrade/switch may be absent from the new image, which is fine.
    for addon in &uki_addons_via_cli {
        let is_global = matches!(addon.addon_type, UkiAddonType::Global);

        let found = entries.iter().any(|entry| {
            let ComposefsBootEntry::Type2(entry) = entry else {
                return false;
            };

            if matches!(entry.pe_type, PEType::Uki) {
                return false;
            }

            let entry_is_global = matches!(entry.pe_type, PEType::GlobalUkiAddon);

            entry_is_global == is_global
                && entry
                    .file_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(EFI_ADDON_FILE_EXT))
                    == Some(addon.name.as_str())
        });

        if !found {
            let kind = if is_global { "global" } else { "scoped" };
            anyhow::bail!(
                "Requested {kind} UKI addon '{}' was not found in the image",
                addon.name
            );
        }
    }

    let boot_mount =
        mount_esp_writable(boot_partition.device().as_str()).context("Mounting boot partition")?;

    let mut uki_info = UKIInfo {
        boot_label: "".into(),
        version: None,
        os_id: None,
        boot_digest: "".into(),
        composefs_digest: None,
    };

    let mut entries_to_write: Vec<Type2Entry<Sha512HashValue>> = vec![];

    for entry in entries {
        match entry {
            ComposefsBootEntry::Type1(..) => tracing::debug!("Skipping Type1 Entry"),
            ComposefsBootEntry::UsrLibModulesVmLinuz(..) => {
                tracing::debug!("Skipping vmlinuz in /usr/lib/modules")
            }
            ComposefsBootEntry::Aboot(..) => anyhow::bail!("Found aboot payload"),

            ComposefsBootEntry::Type2(entry) => {
                // If --uki-addon is not passed, we don't install any addon (whether
                // it's scoped to this UKI or a global one)
                if matches!(entry.pe_type, PEType::UkiAddon | PEType::GlobalUkiAddon) {
                    let addon_name = entry
                        .file_path
                        .components()
                        .last()
                        .ok_or_else(|| anyhow::anyhow!("Could not get UKI addon name"))?;

                    let addon_name = addon_name.as_str()?;

                    let addon_name =
                        addon_name.strip_suffix(EFI_ADDON_FILE_EXT).ok_or_else(|| {
                            anyhow::anyhow!("UKI addon doesn't end with {EFI_ADDON_FILE_EXT}")
                        })?;

                    match entry.pe_type {
                        PEType::Uki => unreachable!("Outer match should've only caught UKI Addons"),
                        PEType::UkiAddon => {
                            let found = uki_addons_via_cli.iter().chain(&installed_uki_addons).any(
                                |addon| {
                                    matches!(addon.addon_type, UkiAddonType::Scoped { .. })
                                        && addon.name == addon_name
                                },
                            );

                            if !found {
                                tracing::info!("Not installing found UKI Addon: {addon_name}");
                                continue;
                            }
                        }
                        PEType::GlobalUkiAddon => {
                            let found = uki_addons_via_cli.iter().chain(&installed_uki_addons).any(
                                |addon| {
                                    matches!(addon.addon_type, UkiAddonType::Global)
                                        && addon.name == addon_name
                                },
                            );

                            if !found {
                                tracing::info!(
                                    "Not installing found global UKI Addon: {addon_name}"
                                );
                                continue;
                            }
                        }
                    }
                }

                let utf8_file_path = Utf8Path::from_path(&entry.file_path)
                    .ok_or_else(|| anyhow::anyhow!("Path is not valid UTf8"))?;

                let mut uki_reader = file_from_type2_entry(repo, &entry)?;

                parse_uki_cmdline(
                    &entry.pe_type,
                    missing_fsverity_allowed,
                    boot_ids,
                    &mut uki_reader,
                    utf8_file_path
                        .file_name()
                        .context("Filename not found for PE binary")?,
                    &mut uki_info,
                )?;

                entries_to_write.push(entry);
            }
        };
    }

    let Some(deploy_id) = uki_info.composefs_digest else {
        anyhow::bail!("No composefs cmdline found in UKI or UKI Addons");
    };

    if uki_info.boot_label.is_empty() {
        anyhow::bail!("Failed to get boot label from UKI");
    }

    let UKIInfo {
        boot_label,
        version,
        os_id,
        boot_digest,
        ..
    } = uki_info;

    let is_upgrade = matches!(setup_type, BootSetupType::Upgrade(..));

    // Create a `ESP/loader/addons.staged` if we have Global UKI Addons to update
    if is_upgrade {
        stage_global_uki_addons(&boot_mount.fd)?;
    }

    for entry in entries_to_write {
        write_pe_to_esp(repo, &entry, &deploy_id, boot_mount.dir.path(), is_upgrade)?;
    }

    match bootloader.kind()? {
        BootloaderKind::GRUBClassic => write_grub_uki_menuentry(
            &setup_type,
            boot_label,
            &deploy_id,
            boot_partition.device().as_str(),
        )?,

        BootloaderKind::BLSCompatible => write_systemd_uki_config(
            &boot_mount.fd,
            &setup_type,
            boot_label,
            version,
            os_id,
            &deploy_id,
            &bootloader,
        )?,
    };

    Ok((boot_digest, deploy_id))
}

/// A composefs image attached to a temporary directory with the ESP and a
/// tmpfs mounted inside it, ready for bootloader installation.
///
/// The composefs image (a detached `fsmount(2)` fd with no VFS path) is
/// attached to a tmpdir via `move_mount(2)`, giving us a real filesystem path
/// that `mount(2)` and bootctl can use.  The ESP is mounted at
/// `<tmpdir>/boot`.  A tmpfs is also mounted at
/// `<tmpdir>/tmp` to provide a writable scratch area for tools invoked with
/// `--root`.
///
/// Drop order matters: the tmpfs guard is declared before `composefs` so it
/// is unmounted (and flushed) before the composefs root is detached.
pub(crate) struct MountedImageRoot {
    // The ESP's device path. The ESP is intentionally *not* mounted here for
    // our whole lifetime; it's mounted on demand via `with_esp()` instead.
    // That's because `install_via_bootupd` runs bootupd's install tooling
    // inside a `ChrootCmd`, which unshares the mount namespace and
    // recursively self-binds the chroot directory (our `root_path()`) onto
    // itself. If the ESP were already mounted at `<root_path>/boot` when
    // that happens, the self-bind would duplicate it into an
    // orphaned/shadowed mountinfo entry that's still visible to naive
    // `findmnt`-based scans (like bootupd's), causing it to pick the wrong
    // filesystem UUID.
    esp_device: Utf8PathBuf,
    // Tracks whether the ESP is currently mounted, i.e. whether we're
    // inside a call to `with_esp()`. Guards `open_esp_dir()` against
    // returning the wrong thing: without this, calling it while the ESP
    // isn't mounted would silently open the empty `esp_subdir` directory
    // that already exists directly in the composefs image, rather than
    // failing.
    esp_mounted: Cell<bool>,
    // Unmounted before `composefs` on drop.
    _tmp: bootc_mount::tempmount::MountGuard,
    composefs: TempMount,
    pub(crate) esp_subdir: &'static str,
}

impl MountedImageRoot {
    /// Find the ESP on `device`, attach the composefs image to a tmpdir, and
    /// mount the ESP and a scratch tmpfs inside it.
    // TODO: install to all ESPs on multi-device setups
    #[context("Preparing image root for bootloader installation")]
    pub(crate) fn new(
        composefs_mnt_fd: std::os::fd::OwnedFd,
        device: &bootc_blockdev::Device,
    ) -> Result<Self> {
        let roots = device.find_all_roots()?;
        let mut esp_part = None;
        for root in &roots {
            if let Some(esp) = root.find_partition_of_esp_optional()? {
                esp_part = Some(esp);
                break;
            }
        }
        let esp_part = esp_part.ok_or_else(|| anyhow!("ESP partition not found"))?;

        // Attach the detached composefs fsmount fd to a real tmpdir path so
        // that mount(2) and bootctl --root can work with it.
        let composefs = TempMount::mount_fd(composefs_mnt_fd)
            .context("Attaching composefs image to temporary directory")?;

        // The ESP goes on /boot even when there's an XBOOTLDR partition,
        // where BLS would mount it on /efi: that would need an /efi
        // directory in the image, and only the bootloader is installed
        // through this mount, with the ESP's path passed explicitly. bootc
        // writes the boot entries itself (see `BootPartition`).
        let esp_subdir = "boot";

        // Mount a tmpfs over /tmp so that tools invoked with --root have a
        // writable scratch area without touching the read-only EROFS root.
        let tmp_path = composefs.dir.path().join("tmp");
        let tmp = bootc_mount::tempmount::MountGuard::mount(
            "tmpfs",
            tmp_path,
            "tmpfs",
            MountFlags::NOEXEC | MountFlags::NOSUID | MountFlags::NODEV,
            None::<&std::ffi::CStr>,
        )
        .context("Mounting tmpfs into composefs root")?;

        Ok(Self {
            esp_device: esp_part.path().into(),
            esp_mounted: Cell::new(false),
            _tmp: tmp,
            composefs,
            esp_subdir,
        })
    }

    /// The composefs image as a capability-safe directory (for file reads).
    pub(crate) fn dir(&self) -> &Dir {
        &self.composefs.fd
    }

    /// Real filesystem path of the composefs tmpdir root.
    pub(crate) fn root_path(&self) -> &std::path::Path {
        self.composefs.dir.path()
    }

    /// Open the mounted ESP as a capability-safe directory.
    ///
    /// Fails unless called from within a call to [`Self::with_esp`]: the ESP
    /// is only actually mounted for the duration of that call, and
    /// `esp_subdir` otherwise refers to an ordinary (empty) directory that
    /// already exists directly in the composefs image.
    pub(crate) fn open_esp_dir(&self) -> Result<Dir> {
        if !self.esp_mounted.get() {
            bail!("BUG: attempted to open the ESP directory while it is not mounted");
        }
        self.composefs
            .fd
            .open_dir(self.esp_subdir)
            .with_context(|| format!("Opening ESP at /{}", self.esp_subdir))
    }

    /// Mount the ESP at `<tmpdir>/<esp_subdir>` for the duration of `f`, then
    /// unmount it again. Nothing is mounted there outside of calls to this
    /// method, so callers that need to invoke bootloader-install tooling
    /// that itself creates a private mount namespace (e.g. via `ChrootCmd`)
    /// can safely do so without risking this mount being shadowed/duplicated
    /// by that tooling's own mount-namespace setup.
    pub(crate) fn with_esp<T>(&self, f: impl FnOnce(&Dir) -> Result<T>) -> Result<T> {
        let esp_path = self.root_path().join(self.esp_subdir);
        let _guard = mount_esp_at(self.esp_device.as_str(), esp_path)
            .context("Mounting ESP into composefs root")?;

        self.esp_mounted.set(true);
        // Reset `esp_mounted` when we return, including via `?` or panic,
        // so a later `with_esp()` call (or a stray `open_esp_dir()` call
        // after this one returns) doesn't see a stale "mounted" state.
        struct ResetOnDrop<'a>(&'a Cell<bool>);
        impl Drop for ResetOnDrop<'_> {
            fn drop(&mut self) {
                self.0.set(false);
            }
        }
        let _reset = ResetOnDrop(&self.esp_mounted);

        let dir = self.open_esp_dir()?;
        f(&dir)
    }
}

pub struct SecurebootKeys {
    pub dir: Dir,
    pub keys: Vec<Utf8PathBuf>,
}

fn get_secureboot_keys(fs: &Dir, p: &str) -> Result<Option<SecurebootKeys>> {
    let mut entries = vec![];

    // if the dir doesn't exist, return None
    let keys_dir = match fs.open_dir_optional(p)? {
        Some(d) => d,
        _ => return Ok(None),
    };

    // https://github.com/systemd/systemd/blob/26b2085d54ebbfca8637362eafcb4a8e3faf832f/man/systemd-boot.xml#L392

    for entry in keys_dir.entries()? {
        let dir_e = entry?;
        let dirname = dir_e.file_name();
        if !dir_e.file_type()?.is_dir() {
            bail!("/{p}/{dirname:?} is not a directory");
        }

        let dir_path: Utf8PathBuf = dirname.try_into()?;
        let dir = dir_e.open_dir()?;
        for entry in dir.entries()? {
            let e = entry?;
            let local: Utf8PathBuf = e.file_name().try_into()?;
            let path = dir_path.join(local);

            if path.extension() != Some(AUTH_EXT) {
                continue;
            }

            if !e.file_type()?.is_file() {
                bail!("/{p}/{path:?} is not a file");
            }
            entries.push(path);
        }
    }
    return Ok(Some(SecurebootKeys {
        dir: keys_dir,
        keys: entries,
    }));
}

fn read_aboot_payload(
    entry: &AbootEntry<Sha512HashValue>,
    repo: &ComposefsRepository,
) -> Result<Box<[u8]>> {
    read_file(&entry.payload.file, repo).context("Reading aboot payload")
}

fn compute_aboot_boot_digest(encoding: AbootEncoding, payload: &[u8]) -> Result<(String, String)> {
    let mut image = Cursor::new(payload);
    match encoding {
        AbootEncoding::Uki => {
            let cmdline = uki::get_cmdline(payload)
                .context("Getting UKI command line")?
                .to_string();
            let digest = compute_boot_digest_uki(&mut image)?;
            Ok((cmdline, digest))
        }
        AbootEncoding::AndroidV2 => {
            let metadata = AndroidBootImage::parse(&mut image)?;
            let cmdline = metadata.cmdline()?.to_string();
            let digest = compute_boot_digest_aboot(&mut image, &metadata)?;
            Ok((cmdline, digest))
        }
    }
}

fn install_ukiboot(
    root: &Dir,
    source: &FileSystem<Sha512HashValue>,
    repo: &ComposefsRepository,
    esp: &Dir,
) -> Result<()> {
    let (efi_arch, fallback_name) = match std::env::consts::ARCH {
        "x86_64" => ("x64", "BOOTX64.EFI"),
        "aarch64" => ("aa64", "BOOTAA64.EFI"),
        arch => bail!("ukiboot is not supported on {arch}"),
    };
    let get_file = |path: &str| {
        source
            .as_dir()
            .split_ref(path.as_ref())
            .and_then(|(dir, name)| dir.get_file(name))
    };

    let loader_name = format!("ukiboot{efi_arch}.efi");
    let files = [
        (
            loader_name.clone(),
            Some(fallback_name.to_string()),
            loader_name.clone(),
        ),
        (
            "ukiboot_a.efi.extra.d/slot_a.addon.efi".into(),
            None,
            "slot_a.addon.efi".into(),
        ),
        (
            "ukiboot_b.efi.extra.d/slot_b.addon.efi".into(),
            None,
            "slot_b.addon.efi".into(),
        ),
    ];
    let packaged_root_path = "usr/libexec/ukiboot/efi";
    let packaged_root = root
        .open_dir_optional(packaged_root_path)
        .context("Opening packaged ukiboot EFI directory")?;
    let mut vendor = "BOOT".to_string();
    let mut packaged_path = Path::new(packaged_root_path).to_path_buf();
    if let Some(efidir) = &packaged_root {
        // Find expected vendor name from packaged_root subdir
        for entry in efidir.entries_utf8()? {
            let entry = entry?;
            let vendor_name = entry.file_name()?;
            let vendor_path = Path::new(packaged_root_path).join(&vendor_name);
            if !root.is_file(vendor_path.join(&loader_name)) {
                continue;
            }
            vendor = vendor_name;
            packaged_path = vendor_path;
            break;
        }
    }

    // Prefer a complete set under /boot, where binaries can be signed independently.
    let boot_dir = format!("boot/efi/EFI/{vendor}");
    let use_boot_files = files.iter().all(|(ukiboot_part_path, _, _)| {
        // Leave errors other than missing files for the read below.
        !matches!(
            get_file(&format!("{boot_dir}/{ukiboot_part_path}")),
            Err(ImageError::NotFound(..))
        )
    });

    for (vendor_path, fallback_path, packaged_name) in files {
        let data = if use_boot_files {
            let source_path = format!("{boot_dir}/{vendor_path}");
            let file = get_file(&source_path)
                .with_context(|| format!("Finding ukiboot EFI file {source_path}"))?;
            read_file(file, repo).context("Reading ukiboot EFI file")?
        } else {
            root.read(packaged_path.join(&packaged_name))
                .with_context(|| format!("Reading packaged ukiboot EFI file {packaged_name}"))?
                .into_boxed_slice()
        };
        for target in std::iter::once(format!("EFI/{vendor}/{vendor_path}"))
            .chain(fallback_path.map(|path| format!("EFI/BOOT/{path}")))
        {
            let target = Utf8Path::new(&target);
            if let Some(parent) = target.parent() {
                esp.create_dir_all(parent)?;
            }
            esp.atomic_write(target, &data)
                .with_context(|| format!("Writing ukiboot EFI file to ESP at {target}"))?;
        }
    }
    Ok(())
}

pub(crate) fn validate_bootloader(
    entry: &ComposefsBootEntry<Sha512HashValue>,
    bootloader: Bootloader,
) -> Result<()> {
    if let ComposefsBootEntry::Aboot(entry) = entry {
        match (entry.encoding, bootloader) {
            (AbootEncoding::AndroidV2, Bootloader::None) => {}
            (AbootEncoding::Uki, Bootloader::Ukiboot) => {}
            (encoding, bootloader) => {
                bail!("aboot encoding {encoding:?} cannot be used with bootloader {bootloader}")
            }
        }
    } else {
        ensure!(
            bootloader != Bootloader::None,
            "Bootloader set to none is not supported with the composefs backend unless using an aboot artifact"
        );
        ensure!(
            bootloader != Bootloader::Ukiboot,
            "Bootloader ukiboot requires an aboot artifact with the composefs backend"
        );
    }
    Ok(())
}

/// Pick the first real bootable entry, skipping UKI addons.
///
/// Addons can precede primary artifacts in discovery order, including aboot
/// payloads. They must not determine the boot type or installation path.
pub(crate) fn primary_boot_entry(
    entries: &[ComposefsBootEntry<Sha512HashValue>],
) -> Result<&ComposefsBootEntry<Sha512HashValue>> {
    entries.iter().find(|entry| !matches!(entry, ComposefsBootEntry::Type2(e) if !matches!(e.pe_type, PEType::Uki)))
        .ok_or_else(|| anyhow!("No primary boot artifact"))
}

fn image_bootloader(entry: &ComposefsBootEntry<Sha512HashValue>) -> Option<Bootloader> {
    match entry {
        ComposefsBootEntry::Aboot(entry) => Some(match entry.encoding {
            AbootEncoding::AndroidV2 => Bootloader::None,
            AbootEncoding::Uki => Bootloader::Ukiboot,
        }),
        _ => None,
    }
}

fn validate_composefs_aboot_payload(
    id: &Sha512HashValue,
    boot_ids: &ExpectedBootImageIds,
    encoding: AbootEncoding,
    payload: &[u8],
    allow_missing_fsverity: bool,
) -> Result<String> {
    let (cmdline, boot_digest) = compute_aboot_boot_digest(encoding, payload)?;
    validate_aboot_composefs_candidates(id, boot_ids, &cmdline, allow_missing_fsverity)?;
    Ok(boot_digest)
}

fn validate_aboot_composefs_candidates(
    id: &Sha512HashValue,
    boot_ids: &ExpectedBootImageIds,
    cmdline: &str,
    allow_missing_fsverity: bool,
) -> Result<()> {
    let candidates = parse_uki_composefs_candidates(cmdline)
        .context("Parsing composefs kernel arguments in aboot image")?;
    let insecure = uki_candidates_policy(&candidates)?;
    validate_uki_candidates(&candidates, boot_ids, None)?;
    ensure!(
        primary_uki_candidate(&candidates).digest == *id,
        "aboot primary composefs digest does not match the selected boot image"
    );
    ensure!(
        !insecure || allow_missing_fsverity,
        "The aboot image requests insecure composefs operation, but this repository requires fs-verity"
    );
    match (allow_missing_fsverity, insecure) {
        (true, false) => tracing::warn!(
            "--allow-missing-fsverity was requested but the aboot image requires fs-verity"
        ),
        _ => {}
    }

    Ok(())
}

#[cfg(feature = "install-to-disk")]
fn aboot_partition_path(
    disk: &bootc_blockdev::Device,
    label: &str,
    payload_size: usize,
) -> Result<String> {
    let mut partitions = disk
        .children
        .iter()
        .flatten()
        .filter(|part| part.partlabel.as_deref() == Some(label));
    let partition = partitions
        .next()
        .ok_or_else(|| anyhow::anyhow!("Missing {label} partition"))?;
    ensure!(
        partitions.next().is_none(),
        "Multiple {label} partitions found"
    );
    ensure!(
        payload_size as u64 <= partition.size,
        "{label} image is larger than its partition"
    );
    Ok(partition.path())
}

#[cfg(feature = "install-to-disk")]
fn write_aboot_partition(path: &str, label: &str, payload: &[u8]) -> Result<()> {
    let mut target = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .with_context(|| format!("Opening {label} partition at {path}"))?;
    target
        .write_all(payload)
        .with_context(|| format!("Writing {label} partition at {path}"))?;
    target
        .sync_all()
        .with_context(|| format!("Syncing {path}"))?;
    Ok(())
}

#[cfg(feature = "install-to-disk")]
fn aboot_disk_partition_payloads(
    layout: AbootDiskLayout,
    artifacts: &PreparedAbootArtifacts,
) -> Result<Vec<(&'static str, &[u8])>> {
    let partitions = match layout {
        AbootDiskLayout::Android => vec![
            ("boot_b", artifacts.payload.as_ref()),
            ("vbmeta_b", artifacts.vbmeta.as_deref().unwrap_or(&[0])),
            ("boot_a", artifacts.payload.as_ref()),
            ("vbmeta_a", artifacts.vbmeta.as_deref().unwrap_or(&[0])),
        ],
        AbootDiskLayout::Ukiboot => {
            ensure!(
                artifacts.vbmeta.is_none(),
                "ukiboot layout has no vbmeta partition"
            );
            vec![
                ("ukiboot_b", artifacts.payload.as_ref()),
                ("ukiboot_a", artifacts.payload.as_ref()),
            ]
        }
    };
    Ok(partitions)
}

#[cfg(feature = "install-to-disk")]
fn install_aboot_disk_payload(
    root_setup: &RootSetup,
    layout: AbootDiskLayout,
    artifacts: &PreparedAbootArtifacts,
) -> Result<()> {
    let disk = &root_setup.device_info;
    let partitions = aboot_disk_partition_payloads(layout, artifacts)?;
    let targets = partitions
        .iter()
        .map(|(label, payload)| aboot_partition_path(disk, label, payload.len()))
        .collect::<Result<Vec<_>>>()?;
    for ((label, payload), path) in partitions.into_iter().zip(targets) {
        write_aboot_partition(&path, label, payload)?;
    }
    Ok(())
}

pub(crate) struct PreparedAbootArtifacts {
    pub(crate) boot_digest: String,
    pub(crate) payload: Box<[u8]>,
    pub(crate) vbmeta: Option<Box<[u8]>>,
}

pub(crate) fn prepare_composefs_aboot_artifacts(
    repo: &ComposefsRepository,
    id: &Sha512HashValue,
    boot_ids: &ExpectedBootImageIds,
    entry: &ComposefsBootEntry<Sha512HashValue>,
    allow_missing_fsverity: bool,
) -> Result<PreparedAbootArtifacts> {
    let ComposefsBootEntry::Aboot(entry) = entry else {
        bail!("Expected an aboot boot entry")
    };
    let payload = read_aboot_payload(entry, repo)?;
    let boot_digest = validate_composefs_aboot_payload(
        id,
        boot_ids,
        entry.encoding,
        &payload,
        allow_missing_fsverity,
    )?;
    let vbmeta = entry
        .vbmeta
        .as_ref()
        .map(|artifact| read_file(&artifact.file, repo).context("Reading vbmeta payload"))
        .transpose()?;
    Ok(PreparedAbootArtifacts {
        boot_digest,
        payload,
        vbmeta,
    })
}

/// How the composefs install puts the bootloader on the ESP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootloaderInstallMethod {
    /// `bootupctl backend install`, asked for this bootloader.
    Bootupd(Bootloader),
    /// bootupd installs GRUB, and bootc then swaps in the grub-cc binary the
    /// image stages at `usr/lib/grub-cc/grub-cc.efi` (bootc's own test images
    /// do). This covers images whose bootupd cannot install grub-cc itself; the
    /// grub-cc packages available today ship the binary inside the grub2
    /// component.
    BootupdGrubCcSwap,
    /// A bare `bootctl install` of systemd-boot. That writes systemd-boot to
    /// `EFI/BOOT/BOOT<arch>.EFI`, so firmware loads it directly and shim is
    /// never in the boot path.
    Bootctl,
}

impl BootloaderInstallMethod {
    /// The bootloader to ask bootupd for and which of its components to
    /// install, or `None` when bootupd is not used. Only GRUB also boots from
    /// BIOS; grub-cc does not, also when it is swapped in after bootupd
    /// installed GRUB.
    fn bootupd_request(self) -> Option<(Bootloader, BootupdComponents)> {
        match self {
            Self::Bootupd(Bootloader::Grub) => Some((Bootloader::Grub, BootupdComponents::Auto)),
            Self::Bootupd(bootloader) => Some((bootloader, BootupdComponents::Efi)),
            Self::BootupdGrubCcSwap => Some((Bootloader::Grub, BootupdComponents::Efi)),
            Self::Bootctl => None,
        }
    }
}

/// What the image's bootupd can install.
#[derive(Debug)]
struct BootupdCapabilities {
    /// What its `backend install` accepts.
    support: crate::bootloader::BootupdInstallSupport,
    /// The bootloaders it can install from the image, see
    /// [`crate::bootloader::bootupd_available_bootloaders`]. Empty unless the
    /// answer could matter, see [`probe_bootupd`].
    available: Vec<Bootloader>,
}

/// Whether bootc writes the boot entries and UKIs that grub-cc and
/// systemd-boot read to every ESP of the target. bootupd installs those
/// bootloaders on every ESP, so until bootc does, a target with several ESPs
/// keeps the previous install method: bootctl for systemd-boot, which installs
/// it on the first ESP only, and the GRUB swap for grub-cc.
// FIXME: Set once bootc writes entries and UKIs to every ESP,
// https://github.com/bootc-dev/bootc/issues/2653.
const ENTRIES_ON_EVERY_ESP: bool = false;

/// Whether bootupd may install grub-cc or systemd-boot on a target with
/// `esps` ESPs, see [`ENTRIES_ON_EVERY_ESP`].
fn bootupd_may_install_to(esps: usize) -> bool {
    esps == 1 || (esps > 1 && ENTRIES_ON_EVERY_ESP)
}

/// Probe what the image's bootupd can install; `None` when the image ships no
/// usable bootupd.
///
/// bootupd is only asked which bootloaders it can install when the answer can
/// change how [`choose_install_method`] installs `requested`: when bootupd
/// accepts it for `--bootloader` and may install it to the target's `esps`
/// ESPs.
#[context("Probing bootupd in the image")]
fn probe_bootupd(
    mounted_root: &MountedImageRoot,
    requested: Bootloader,
    esps: usize,
) -> Result<Option<BootupdCapabilities>> {
    if !crate::bootloader::supports_bootupd(mounted_root.dir())?
        || !crate::utils::have_executable_in_root(mounted_root.dir(), "bootupctl")?
    {
        return Ok(None);
    }
    let chroot_target = Utf8Path::from_path(mounted_root.root_path())
        .ok_or_else(|| anyhow!("composefs tmpdir path is not valid UTF-8"))?;
    let support = crate::bootloader::BootupdInstallSupport::probe(Some(chroot_target))?;
    let available = if bootupd_may_install_to(esps) && support.accepts(requested) {
        crate::bootloader::bootupd_available_bootloaders(mounted_root.dir(), chroot_target)?
    } else {
        Vec::new()
    };
    Ok(Some(BootupdCapabilities { support, available }))
}

/// Choose how to install the requested bootloader, given what the image's
/// bootupd can do (`None` when the image ships none) and how many ESPs the
/// target has.
///
/// bootupd can only be relied on for a bootloader other than GRUB when it
/// accepts that bootloader for `--bootloader` and can install it from the
/// image: bootupd 0.2.30 to 0.2.35 name components in their metadata but
/// cannot be asked for one, and packaged 0.2.36 builds accept only GRUB.
/// bootupd also installs on every ESP of the target, while bootc writes the
/// entries these bootloaders read only for the first ESP (on it, or for
/// systemd-boot on an XBOOTLDR partition next to it), so several ESPs keep
/// the previous behaviour, see [`ENTRIES_ON_EVERY_ESP`].
///
/// systemd-boot goes through bootupd whenever it can, since bootupd installs
/// shim in front of it. That lets it boot with the firmware's stock Secure Boot
/// keys, provided shim trusts systemd-boot's signer, and gives fwupd's UEFI
/// capsule updates the shim they chain through. Note `requested` is only
/// `Systemd` when it was asked for explicitly: [`PostFetchState::new`] picks
/// `Grub` whenever bootupd is present.
fn choose_install_method(
    requested: Bootloader,
    bootupd: Option<&BootupdCapabilities>,
    esps: usize,
) -> BootloaderInstallMethod {
    let bootupd_installs = |bootloader: Bootloader| {
        bootupd_may_install_to(esps)
            && bootupd
                .is_some_and(|c| c.support.accepts(bootloader) && c.available.contains(&bootloader))
    };
    match requested {
        Bootloader::GrubCC if bootupd_installs(Bootloader::GrubCC) => {
            BootloaderInstallMethod::Bootupd(Bootloader::GrubCC)
        }
        Bootloader::GrubCC => BootloaderInstallMethod::BootupdGrubCcSwap,
        Bootloader::Systemd if bootupd_installs(Bootloader::Systemd) => {
            BootloaderInstallMethod::Bootupd(Bootloader::Systemd)
        }
        Bootloader::Grub => BootloaderInstallMethod::Bootupd(Bootloader::Grub),
        // install_composefs_bootloader handles none and ukiboot before getting here.
        Bootloader::Systemd | Bootloader::Ukiboot | Bootloader::None => {
            BootloaderInstallMethod::Bootctl
        }
    }
}

fn install_composefs_bootloader(
    root_setup: &RootSetup,
    state: &State,
    bootloader: Bootloader,
    composefs_mnt_fd: std::os::fd::OwnedFd,
    repo: &ComposefsRepository,
    fs: &FileSystem<Sha512HashValue>,
) -> Result<()> {
    if bootloader == Bootloader::None {
        return Ok(());
    }
    let mounted_root = MountedImageRoot::new(composefs_mnt_fd, &root_setup.device_info)?;

    if bootloader == Bootloader::Ukiboot {
        return mounted_root.with_esp(|esp| install_ukiboot(mounted_root.dir(), fs, repo, esp));
    }
    let boot_uuid = root_setup
        .get_boot_uuid()?
        .or(root_setup.rootfs_uuid.as_deref())
        .ok_or_else(|| anyhow!("No uuid for boot/root"))?;

    // Only grub-cc and systemd-boot have more than one way to be installed,
    // and none of them applies to s390x, which always uses zipl.
    let (bootupd, esps) = match bootloader {
        Bootloader::GrubCC | Bootloader::Systemd if !cfg!(target_arch = "s390x") => {
            let esps = root_setup
                .device_info
                .find_colocated_esps()?
                .map_or(0, |esps| esps.len());
            (probe_bootupd(&mounted_root, bootloader, esps)?, esps)
        }
        _ => (None, 0),
    };
    let method = choose_install_method(bootloader, bootupd.as_ref(), esps);
    if method == BootloaderInstallMethod::Bootctl && bootupd.is_some() {
        if esps > 1
            && !bootupd_may_install_to(esps)
            && bootupd
                .as_ref()
                .is_some_and(|c| c.support.accepts(bootloader))
        {
            println!(
                "Installing systemd-boot with bootctl on one ESP, without shim: the target has {esps} ESPs, and bootc writes boot entries to one only, while bootupd would install systemd-boot on all of them"
            );
        } else {
            println!(
                "Installing systemd-boot with bootctl, without shim: bootupd in the image cannot install it (that needs a bootupd that accepts --bootloader systemd and finds systemd-boot and shim components in the image)"
            );
        }
    }

    if cfg!(target_arch = "s390x") {
        // TODO: Integrate s390x support into install_via_bootupd
        crate::bootloader::install_via_zipl(
            &root_setup.device_info.require_single_root()?,
            boot_uuid,
        )?;
    } else if let Some((bootupd_bootloader, components)) = method.bootupd_request() {
        let chroot_target = Utf8Path::from_path(mounted_root.root_path())
            .ok_or_else(|| anyhow!("composefs tmpdir path is not valid UTF-8"))?;
        // Like the ostree backend, bind the physical root's real /boot (an
        // ordinary ext4/xfs/... directory, not yet populated with kernels at
        // this point) into the chroot. This gives bootupd both a correct
        // filesystem to inspect for `--write-uuid` (rather than the ESP,
        // which is otherwise mounted at the composefs root's own /boot) and
        // an empty `boot/efi` directory for its EFI component to discover
        // and mount the real ESP into, exactly as it would on ostree.
        let bind_boot_path = root_setup.physical_root_path.join(BOOT);
        // Secure Boot key enrollment belongs to systemd-boot, whichever tool
        // installs it. Read the keys before bootupd writes anything, so a
        // malformed key directory fails the install early. A directory
        // without any .auth files in it is not worth a warning, or an ESP
        // mount.
        let autoenroll_keys = match method {
            BootloaderInstallMethod::Bootupd(Bootloader::Systemd) => {
                get_secureboot_keys(mounted_root.dir(), BOOTC_AUTOENROLL_PATH)?
                    .filter(|keys| !keys.keys.is_empty())
            }
            _ => None,
        };
        crate::bootloader::install_via_bootupd(
            &root_setup.device_info,
            &root_setup.physical_root_path,
            &state.config_opts,
            Some(chroot_target),
            Some(bind_boot_path.as_path()),
            bootupd_bootloader,
            components,
            bootupd.as_ref().map(|c| &c.support),
        )?;

        // FIXME: Drop this, and BootloaderInstallMethod::BootupdGrubCcSwap,
        // once grub-cc packages ship the binary as a bootupd component.
        if method == BootloaderInstallMethod::BootupdGrubCcSwap {
            // bootupctl wrote this under the physical root's real /boot (via
            // the bind mount above), not under the composefs root.
            root_setup
                .physical_root
                .remove_all_optional("boot/grub2")
                .context("removing grub2")?;

            // install_via_bootupd above has already returned, so it's safe
            // to mount the ESP here for the duration of this cleanup.
            mounted_root.with_esp(|esp_dir| {
                let (os_id, ..) = parse_os_release(mounted_root.dir())?
                    .ok_or_else(|| anyhow::anyhow!("Failed to parse os-release"))?;

                let dir = format!("EFI/{os_id}");

                // Files are in EFI/<os-name>/
                let efis_dir = esp_dir
                    .open_dir(&dir)
                    .with_context(|| format!("Opening {dir}"))?;

                efis_dir
                    .remove_file_optional("bootuuid.cfg")
                    .context("Removing bootuuid.cfg")?;
                efis_dir
                    .remove_file_optional("grub.cfg")
                    .context("Removing grub.cfg")?;

                let final_name = match std::env::consts::ARCH {
                    "x86_64" => "grubx64.efi",
                    "aarch64" => "grubaa64-cc.efi",
                    arch => anyhow::bail!("GrubCC not supported for: {arch}"),
                };

                mounted_root
                    .dir()
                    .copy("usr/lib/grub-cc/grub-cc.efi", &efis_dir, final_name)
                    .context("Copying grub-cc binary")?;

                Ok(())
            })?;
        }

        if method == BootloaderInstallMethod::Bootupd(Bootloader::Systemd) {
            // bootupd writes no loader.conf; use the image's, as with bootctl.
            // install_via_bootupd above has already returned, so it's safe to
            // mount the ESP here.
            mounted_root
                .with_esp(|_esp_dir| crate::bootloader::write_image_loader_conf(&mounted_root))?;
        }

        if let Some(keys) = autoenroll_keys {
            // Staging keys behind shim is newly possible, and the two can
            // disagree: enrolling a db that does not trust shim's signer
            // leaves shim unverifiable. systemd-boot enrolls a key set named
            // `auto` by itself in a VM in setup mode (secure-boot-enroll
            // defaults to if-safe) and offers any other set in its menu. A db
            // that keeps shim's signer is a legitimate combination, so warn
            // rather than refuse.
            crate::utils::medium_visibility_warning(
                "Staging Secure Boot enrollment keys for an install that boots through shim: \
                 the enrolled db must also contain the Microsoft UEFI CA 2023, which signs \
                 shim, or the firmware may refuse to start shim, and bootupd 0.3.2 and newer \
                 refuse all bootloader updates",
            );
            // install_via_bootupd above has already returned, so it's safe to
            // mount the ESP here.
            mounted_root.with_esp(|_esp_dir| {
                crate::bootloader::write_autoenroll_keys(&mounted_root, Some(keys))
            })?;
        }
    } else {
        mounted_root.with_esp(|_esp_dir| {
            crate::bootloader::install_systemd_boot(
                &mounted_root,
                &state.config_opts,
                get_secureboot_keys(mounted_root.dir(), BOOTC_AUTOENROLL_PATH)?,
            )
        })?;
    }
    Ok(())
}

fn validate_aboot_disk_layout(
    encoding: Option<AbootEncoding>,
    layout: Option<AbootDiskLayout>,
) -> Result<()> {
    match (encoding, layout) {
        (Some(encoding), Some(layout)) => {
            let expected = match encoding {
                AbootEncoding::AndroidV2 => AbootDiskLayout::Android,
                AbootEncoding::Uki => AbootDiskLayout::Ukiboot,
            };
            ensure!(
                layout == expected,
                "Selected aboot disk layout {layout:?} does not match pulled artifact encoding {encoding:?}"
            );
        }
        (Some(_), None) => bail!(
            "Pulled image contains an aboot artifact but no aboot disk layout was selected; run to-disk from a container with matching boot artifacts"
        ),
        (None, Some(layout)) => {
            bail!("Selected aboot disk layout {layout:?} but pulled image has no aboot artifact")
        }
        (None, None) => {}
    }
    Ok(())
}

#[context("Setting up composefs boot")]
pub(crate) async fn setup_composefs_boot(
    root_setup: &RootSetup,
    state: &State,
    repo: &crate::store::ComposefsRepository,
    boot_image: BootImage,
    image_root: &Dir,
    composefs_mnt_fd: std::os::fd::OwnedFd,
    pull_result: &composefs_oci::PullResult<Sha512HashValue>,
    allow_missing_fsverity: bool,
) -> Result<()> {
    const COMPOSEFS_BOOT_SETUP_JOURNAL_ID: &str = "1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5";

    tracing::info!(
        message_id = COMPOSEFS_BOOT_SETUP_JOURNAL_ID,
        bootc.operation = "boot_setup",
        bootc.config_digest = %pull_result.config_digest,
        bootc.allow_missing_fsverity = allow_missing_fsverity,
        "Setting up composefs boot",
    );

    let BootImage {
        entries,
        boot_ids,
        fs,
        id,
    } = boot_image;

    let entry = primary_boot_entry(&entries)?;
    let boot_type = BootType::from(entry);

    if root_setup.disk_install {
        let encoding = match entry {
            ComposefsBootEntry::Aboot(aboot) => Some(aboot.encoding),
            _ => None,
        };
        validate_aboot_disk_layout(encoding, root_setup.aboot_disk_layout)?;
    }

    if boot_type == BootType::Aboot {
        super::aboot::require_aboot_deploy_in_image(&image_root)?;
    }

    let postfetch = PostFetchState::new(state, &image_root, image_bootloader(entry))?;

    validate_bootloader(entry, postfetch.detected_bootloader)?;
    if matches!(boot_type, BootType::Uki | BootType::Aboot) {
        state.require_no_kargs_for_immutable_boot()?;
    }

    install_composefs_bootloader(
        root_setup,
        state,
        postfetch.detected_bootloader,
        composefs_mnt_fd,
        &repo,
        &fs,
    )?;

    let (provisional_deploy_id, provisional_format) = (id.clone(), repo.erofs_version());
    let (boot_digest, deploy_id) = match boot_type {
        BootType::Bls => (
            setup_composefs_bls_boot(
                BootSetupType::Setup((&root_setup, &state, &postfetch, allow_missing_fsverity)),
                &repo,
                &provisional_deploy_id,
                provisional_format,
                entry,
                &image_root,
            )?,
            provisional_deploy_id,
        ),
        BootType::Uki => print_uki_dumpfile_diff_on_mismatch(
            setup_composefs_uki_boot(
                BootSetupType::Setup((&root_setup, &state, &postfetch, allow_missing_fsverity)),
                &repo,
                &provisional_deploy_id,
                &boot_ids,
                entries,
            ),
            &repo,
            &fs,
        )?,
        BootType::Aboot => {
            let artifacts = prepare_composefs_aboot_artifacts(
                &repo,
                &id,
                &boot_ids,
                entry,
                allow_missing_fsverity,
            )?;
            #[cfg(feature = "install-to-disk")]
            if let Some(layout) = root_setup.aboot_disk_layout {
                install_aboot_disk_payload(root_setup, layout, &artifacts)?;
            }
            (artifacts.boot_digest, provisional_deploy_id)
        }
    };

    write_composefs_state(
        &root_setup.physical_root_path,
        &deploy_id,
        &crate::spec::ImageReference::from(state.target_imgref.clone()),
        None,
        true,
        boot_type,
        boot_digest,
        &pull_result.manifest_digest.to_string(),
        allow_missing_fsverity,
    )
    .await?;

    if let Some(contents) = state.root_ssh_authorized_keys.as_deref() {
        let deployment = root_setup
            .physical_root
            .open_dir(format!("{STATE_DIR_RELATIVE}/{}", deploy_id.to_hex()))
            .context("Opening deployment state")?;
        crate::install::osconfig::inject_root_ssh_authorized_keys(
            &image_root,
            &deployment,
            state.load_policy()?.as_ref(),
            contents,
        )?;
    }

    Ok(())
}

/// Associate every accepted boot image with its EROFS serialization format.
/// A UKI's V1 candidate must never be accepted merely because its digest is a
/// valid V2 image (or vice versa). `selected` is the freshly generated image;
/// recovered images are added with their actual format by the recovery path.
pub(crate) fn expected_boot_image_ids(
    v1: Option<Sha512HashValue>,
    v2: Option<Sha512HashValue>,
    selected: &Sha512HashValue,
    selected_format: FormatVersion,
) -> ExpectedBootImageIds {
    let mut ids = ExpectedBootImageIds::default();
    if let Some(v1) = v1 {
        ids.add(FormatVersion::V1, v1);
    }
    if let Some(v2) = v2 {
        ids.add(FormatVersion::V2, v2);
    }
    ids.add(selected_format, selected.clone());
    ids
}

#[cfg(test)]
mod tests {
    use super::*;
    use composefs::erofs::format::FormatVersion;
    use composefs_boot::bootloader::{AbootArtifact, AbootEncoding, AbootEntry, Type2Entry};

    #[test]
    fn aboot_disk_layout_matches_pulled_artifact() {
        assert!(validate_aboot_disk_layout(None, None).is_ok());
        assert!(
            validate_aboot_disk_layout(
                Some(AbootEncoding::AndroidV2),
                Some(AbootDiskLayout::Android)
            )
            .is_ok()
        );
        assert!(
            validate_aboot_disk_layout(Some(AbootEncoding::Uki), Some(AbootDiskLayout::Ukiboot))
                .is_ok()
        );
        assert!(
            validate_aboot_disk_layout(Some(AbootEncoding::Uki), Some(AbootDiskLayout::Android))
                .is_err()
        );
        assert!(validate_aboot_disk_layout(Some(AbootEncoding::Uki), None).is_err());
        assert!(validate_aboot_disk_layout(None, Some(AbootDiskLayout::Ukiboot)).is_err());
    }

    #[cfg(feature = "install-to-disk")]
    #[test]
    fn aboot_initial_partition_payloads() -> Result<()> {
        let mut artifacts = PreparedAbootArtifacts {
            boot_digest: String::new(),
            payload: Box::from(&b"boot"[..]),
            vbmeta: Some(Box::from(&b"vbmeta"[..])),
        };
        let android = aboot_disk_partition_payloads(AbootDiskLayout::Android, &artifacts)?;
        assert_eq!(
            android
                .iter()
                .map(|(label, payload)| (*label, *payload))
                .collect::<Vec<_>>(),
            [
                ("boot_b", &b"boot"[..]),
                ("vbmeta_b", &b"vbmeta"[..]),
                ("boot_a", &b"boot"[..]),
                ("vbmeta_a", &b"vbmeta"[..]),
            ]
        );
        assert!(aboot_disk_partition_payloads(AbootDiskLayout::Ukiboot, &artifacts).is_err());

        artifacts.vbmeta = None;
        let android = aboot_disk_partition_payloads(AbootDiskLayout::Android, &artifacts)?;
        assert_eq!(android[1].1, &[0]);
        assert_eq!(android[3].1, &[0]);
        let ukiboot = aboot_disk_partition_payloads(AbootDiskLayout::Ukiboot, &artifacts)?;
        assert_eq!(
            ukiboot
                .iter()
                .map(|(label, payload)| (*label, *payload))
                .collect::<Vec<_>>(),
            [("ukiboot_b", &b"boot"[..]), ("ukiboot_a", &b"boot"[..])]
        );
        Ok(())
    }

    #[test]
    fn test_choose_install_method() {
        use crate::spec::Bootloader::{Grub, GrubCC, Systemd};
        use BootloaderInstallMethod::{Bootctl, Bootupd, BootupdGrubCcSwap as Swap};
        let support = |help| crate::bootloader::BootupdInstallSupport::parse(help);
        let current = support(include_str!("../fixtures/bootupctl-install-help-0.3.2.txt"));
        let grub_only = support(include_str!(
            "../fixtures/bootupctl-install-help-0.2.36.txt"
        ));
        let too_old = support(include_str!(
            "../fixtures/bootupctl-install-help-0.2.35.txt"
        ));
        let caps = |support: &crate::bootloader::BootupdInstallSupport,
                    available: &[Bootloader]| {
            BootupdCapabilities {
                support: support.clone(),
                available: available.to_vec(),
            }
        };
        // A current bootupd with and without grub-cc and systemd-boot
        // components, a packaged 0.2.36 that accepts only GRUB, and 0.2.35,
        // which lists components but cannot be asked for one.
        let with_cc = caps(&current, &[GrubCC, Grub]);
        let with_sd = caps(&current, &[Grub, Systemd]);
        let without_cc = caps(&current, &[Grub]);
        let grub_only = caps(&grub_only, &[GrubCC, Grub, Systemd]);
        let too_old = caps(&too_old, &[GrubCC, Grub, Systemd]);
        let cases = [
            (Grub, None, 1, Bootupd(Grub)),
            (Grub, Some(&with_cc), 1, Bootupd(Grub)),
            (Grub, Some(&too_old), 2, Bootupd(Grub)),
            (GrubCC, Some(&with_cc), 1, Bootupd(GrubCC)),
            (GrubCC, Some(&with_cc), 2, Swap),
            (GrubCC, Some(&without_cc), 1, Swap),
            (GrubCC, Some(&grub_only), 1, Swap),
            (GrubCC, Some(&too_old), 1, Swap),
            (GrubCC, None, 1, Swap),
            (Systemd, Some(&with_sd), 1, Bootupd(Systemd)),
            (Systemd, Some(&with_sd), 2, Bootctl),
            (Systemd, Some(&with_sd), 0, Bootctl),
            (GrubCC, Some(&with_cc), 0, Swap),
            (Systemd, Some(&with_cc), 1, Bootctl),
            (Systemd, Some(&grub_only), 1, Bootctl),
            (Systemd, Some(&too_old), 1, Bootctl),
            (Systemd, None, 1, Bootctl),
        ];
        for (requested, bootupd, esps, expected) in cases {
            assert_eq!(
                choose_install_method(requested, bootupd, esps),
                expected,
                "{requested} with {bootupd:?} and {esps} ESPs"
            );
        }
        // What each method asks bootupd for. The swap asks for GRUB, but like
        // grub-cc itself only on EFI.
        use crate::bootloader::BootupdComponents::{Auto, Efi};
        assert_eq!(Bootupd(Grub).bootupd_request(), Some((Grub, Auto)));
        assert_eq!(Bootupd(GrubCC).bootupd_request(), Some((GrubCC, Efi)));
        assert_eq!(Bootupd(Systemd).bootupd_request(), Some((Systemd, Efi)));
        assert_eq!(Swap.bootupd_request(), Some((Grub, Efi)));
        assert_eq!(Bootctl.bootupd_request(), None);
    }

    #[test]
    fn test_grub_bls_abs_entries_path() -> Result<()> {
        let td = tempfile::tempdir()?;
        let td = Utf8Path::from_path(td.path()).unwrap();
        let boot = td.join(BOOT);
        std::fs::create_dir(&boot)?;
        // boot on the root filesystem
        assert_eq!(grub_bls_abs_entries_path(&boot)?, "/boot");
        // A separate filesystem
        assert_eq!(grub_bls_abs_entries_path(Utf8Path::new("/proc"))?, "/");
        // Nothing to check
        assert!(grub_bls_abs_entries_path(Utf8Path::new("/")).is_err());
        assert!(grub_bls_abs_entries_path(&td.join("nonexistent/boot")).is_err());
        Ok(())
    }

    #[test]
    fn test_replace_composefs_karg() {
        let mut cmdline =
            Cmdline::from("root=UUID=abc composefs=old composefs.digest=v1-sha512-12:stale");
        replace_composefs_karg(
            &mut cmdline,
            "composefs.digest=v1-sha512-12:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        )
        .unwrap();
        let rendered = cmdline.to_string();
        assert!(!rendered.contains("composefs=old"));
        assert!(!rendered.contains(":stale"));
        assert!(rendered.contains("root=UUID=abc"));
    }

    #[tokio::test]
    async fn test_install_ukiboot() -> Result<()> {
        use composefs::fs::read_filesystem;
        use composefs::repository::RepositoryConfig;

        let temp = cap_std_ext::cap_tempfile::tempdir(ambient_authority())?;
        let config = RepositoryConfig::new(composefs::fsverity::Algorithm::SHA512).set_insecure();
        let (repo, _) = ComposefsRepository::init_path(&*temp, "repo", config)?;
        let repo = Arc::new(repo);

        let (loader, fallback) = match std::env::consts::ARCH {
            "x86_64" => ("ukibootx64.efi", "BOOTX64.EFI"),
            "aarch64" => ("ukibootaa64.efi", "BOOTAA64.EFI"),
            _ => return Ok(()),
        };
        let files = [
            (loader, loader),
            ("slot_a.addon.efi", "ukiboot_a.efi.extra.d/slot_a.addon.efi"),
            ("slot_b.addon.efi", "ukiboot_b.efi.extra.d/slot_b.addon.efi"),
        ];
        let all_signed = (1 << files.len()) - 1;
        for (vendor, os_id, layout) in [
            ("redhat", Some("rhel"), "symlink"),
            ("centos", Some("autosd"), "symlink"),
            ("custom", None, "directory"),
            ("custom", None, "nested-symlink"),
            ("custom", None, "parent-symlink"),
            ("BOOT", None, "symlink"),
            ("Linux", None, "directory"),
            ("BOOT", None, "flat"),
        ] {
            for signed_mask in 0..=all_signed {
                let source = cap_std_ext::cap_tempfile::tempdir(ambient_authority())?;
                let esp = cap_std_ext::cap_tempfile::tempdir(ambient_authority())?;
                let packaged_root = "usr/libexec/ukiboot/efi";
                let packaged_path = match layout {
                    "directory" => format!("{packaged_root}/{vendor}"),
                    "nested-symlink" => format!("{packaged_root}/nested/files"),
                    "parent-symlink" => "usr/libexec/ukiboot/files".to_string(),
                    _ => packaged_root.to_string(),
                };
                source.create_dir_all(packaged_root)?;
                source.create_dir_all(&packaged_path)?;
                match layout {
                    "symlink" => source.symlink(".", format!("{packaged_root}/{vendor}"))?,
                    "nested-symlink" => {
                        source.symlink("nested/files", format!("{packaged_root}/{vendor}"))?
                    }
                    "parent-symlink" => {
                        source.symlink("../files", format!("{packaged_root}/{vendor}"))?
                    }
                    _ => {}
                }
                // Ignore broken links, regular files, and directories without a main binary.
                source.symlink("missing", format!("{packaged_root}/broken"))?;
                source.write(format!("{packaged_root}/a-file"), "not a directory")?;
                source.create_dir_all(format!("{packaged_root}/empty/{loader}"))?;
                if let Some(os_id) = os_id {
                    source.create_dir_all("usr/lib")?;
                    source.write("usr/lib/os-release", format!("ID={os_id}\n"))?;
                }
                for (index, (name, vendor_path)) in files.iter().enumerate() {
                    source.write(
                        format!("{packaged_path}/{name}"),
                        format!("unsigned-{name}").repeat(if index == 0 { 512 } else { 1 }),
                    )?;
                    // A complete /boot directory for another vendor must not be selected.
                    let unrelated = format!("boot/efi/EFI/aaa/{vendor_path}");
                    source.create_dir_all(Utf8Path::new(&unrelated).parent().unwrap())?;
                    source.write(unrelated, "other-vendor")?;
                    if signed_mask & (1 << index) != 0 {
                        let path = format!("boot/efi/EFI/{vendor}/{vendor_path}");
                        source.create_dir_all(Utf8Path::new(&path).parent().unwrap())?;
                        source.write(
                            path,
                            format!("signed-{name}").repeat(if index == 0 { 512 } else { 1 }),
                        )?;
                    }
                }
                let fs =
                    read_filesystem(source.reopen_as_ownedfd()?, ".".into(), Some(repo.clone()))
                        .await?;
                install_ukiboot(&source, &fs, &repo, &esp)?;
                for (index, (name, vendor_path)) in files.iter().enumerate() {
                    let expected = if signed_mask == all_signed {
                        format!("signed-{name}")
                    } else {
                        format!("unsigned-{name}")
                    }
                    .repeat(if index == 0 { 512 } else { 1 });
                    assert_eq!(
                        esp.read_to_string(format!("EFI/{vendor}/{vendor_path}"))?,
                        expected,
                        "vendor={vendor}, layout={layout}, signed_mask={signed_mask}"
                    );
                    if index == 0 {
                        assert_eq!(
                            esp.read_to_string(format!("EFI/BOOT/{fallback}"))?,
                            expected
                        );
                    } else if vendor != "BOOT" {
                        assert!(!esp.exists(format!("EFI/BOOT/{vendor_path}")));
                    }
                }
                assert!(!esp.exists("EFI/aaa"));

                let preferred = format!("boot/efi/EFI/{vendor}/{loader}");
                source.remove_file_optional(&preferred)?;
                if signed_mask == all_signed {
                    source.create_dir_all(&preferred)?;
                    let fs = read_filesystem(
                        source.reopen_as_ownedfd()?,
                        ".".into(),
                        Some(repo.clone()),
                    )
                    .await?;
                    assert!(install_ukiboot(&source, &fs, &repo, &esp).is_err());
                    source.remove_dir(&preferred)?;
                }
                // Vendor discovery only needs the loader; missing add-ons fail when read.
                source.remove_file(format!("{packaged_path}/slot_b.addon.efi"))?;
                let fs =
                    read_filesystem(source.reopen_as_ownedfd()?, ".".into(), Some(repo.clone()))
                        .await?;
                let error = install_ukiboot(&source, &fs, &repo, &esp).unwrap_err();
                assert!(format!("{error:#}").contains("slot_b.addon.efi"));
            }
        }
        Ok(())
    }

    fn fake_aboot_entry() -> ComposefsBootEntry<Sha512HashValue> {
        ComposefsBootEntry::Aboot(AbootEntry {
            kver: "1.0".into(),
            encoding: AbootEncoding::AndroidV2,
            payload: AbootArtifact {
                path: "/boot/aboot-1.0.img".into(),
                file: RegularFile::External(Sha512HashValue::EMPTY, 4096),
            },
            vbmeta: None,
        })
    }

    #[test]
    fn test_validate_bootloader() {
        let bls = ComposefsBootEntry::UsrLibModulesVmLinuz(UsrLibModulesVmlinuz {
            kver: "1.0".into(),
            vmlinuz: RegularFile::Inline(Default::default()),
            initramfs: Some(RegularFile::Inline(Default::default())),
            os_release: None,
        });
        let android = fake_aboot_entry();
        let mut ukiboot = fake_aboot_entry();
        if let ComposefsBootEntry::Aboot(entry) = &mut ukiboot {
            entry.encoding = AbootEncoding::Uki;
        }
        let uki = ComposefsBootEntry::Type2(Type2Entry {
            kver: None,
            file_path: "test.efi".into(),
            file: RegularFile::Inline(Default::default()),
            pe_type: PEType::Uki,
        });
        assert_eq!(image_bootloader(&android), Some(Bootloader::None));
        assert_eq!(image_bootloader(&ukiboot), Some(Bootloader::Ukiboot));
        assert_eq!(image_bootloader(&uki), None);
        assert_eq!(image_bootloader(&bls), None);
        for bootloader in [
            Bootloader::None,
            Bootloader::Ukiboot,
            Bootloader::Grub,
            Bootloader::GrubCC,
            Bootloader::Systemd,
        ] {
            for (entry, expected) in [
                (&android, bootloader == Bootloader::None),
                (&ukiboot, bootloader == Bootloader::Ukiboot),
                (
                    &uki,
                    !matches!(bootloader, Bootloader::None | Bootloader::Ukiboot),
                ),
                (
                    &bls,
                    !matches!(bootloader, Bootloader::None | Bootloader::Ukiboot),
                ),
            ] {
                assert_eq!(
                    validate_bootloader(entry, bootloader).is_ok(),
                    expected,
                    "{entry:?}, {bootloader:?}"
                );
            }
        }
    }

    #[test]
    fn test_pe_output_dir() {
        let mounted_efi = Path::new("/esp");
        let uki_id = Sha512HashValue::EMPTY;
        let uki_hex = uki_id.to_hex();

        // Boot entry paths are relative to the directory they were discovered in
        // (e.g. "/boot/EFI/Linux" or "/boot/loader/addons"), not absolute filesystem paths.

        // A UKI itself always lands directly in BOOTC_UKI_DIR.
        assert_eq!(
            pe_output_dir(
                &PEType::Uki,
                mounted_efi,
                Utf8Path::new("foo.efi"),
                &uki_id,
                false
            ),
            mounted_efi.join(BOOTC_UKI_DIR)
        );

        // A per-UKI addon (nested under a `<name>.efi.extra.d` directory) gets
        // renamed into a directory namespaced by the UKI's verity digest.
        assert_eq!(
            pe_output_dir(
                &PEType::UkiAddon,
                mounted_efi,
                Utf8Path::new("foo.efi.extra.d/bar.addon.efi"),
                &uki_id,
                false,
            ),
            mounted_efi
                .join(BOOTC_UKI_DIR)
                .join(get_uki_addon_dir_name(&uki_hex))
        );

        // A global UKI addon is written to the shared addons directory, not
        // namespaced by any particular UKI's verity digest.
        assert_eq!(
            pe_output_dir(
                &PEType::GlobalUkiAddon,
                mounted_efi,
                Utf8Path::new("bar.addon.efi"),
                &uki_id,
                false
            ),
            mounted_efi.join(GLOBAL_UKI_ADDONS_DIR)
        );

        // On upgrade/switch global addons are written to `loader/addons.staged`
        assert_eq!(
            pe_output_dir(
                &PEType::GlobalUkiAddon,
                mounted_efi,
                Utf8Path::new("bar.addon.efi"),
                &uki_id,
                true
            ),
            mounted_efi.join(STAGED_GLOBAL_UKI_ADDONS_DIR)
        );
    }

    #[test]
    fn test_type1_filename_generation() {
        // Test basic os_id without hyphens
        let filename =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_PRIMARY);
        assert_eq!(filename, "bootc_fedora-41.20251125.0-1.conf");

        // Test primary vs secondary priority
        let primary =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_PRIMARY);
        let secondary =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_SECONDARY);
        assert_eq!(primary, "bootc_fedora-41.20251125.0-1.conf");
        assert_eq!(secondary, "bootc_fedora-41.20251125.0-0.conf");

        // Test os_id with hyphens (should be replaced with underscores)
        let filename =
            type1_entry_conf_file_name("fedora-coreos", "41.20251125.0", FILENAME_PRIORITY_PRIMARY);
        assert_eq!(filename, "bootc_fedora_coreos-41.20251125.0-1.conf");

        // Test multiple hyphens in os_id
        let filename =
            type1_entry_conf_file_name("my-custom-os", "1.0.0", FILENAME_PRIORITY_PRIMARY);
        assert_eq!(filename, "bootc_my_custom_os-1.0.0-1.conf");

        // Test rhel example
        let filename = type1_entry_conf_file_name("rhel", "9.3.0", FILENAME_PRIORITY_SECONDARY);
        assert_eq!(filename, "bootc_rhel-9.3.0-0.conf");
    }

    #[test]
    fn test_grub_filename_parsing() {
        // Verify our filename format works correctly with Grub's parsing logic
        // Grub parses: bootc_fedora-41.20251125.0-1.conf
        // Expected:
        //   - name: bootc_fedora
        //   - version: 41.20251125.0
        //   - release: 1

        // For fedora-coreos (with hyphens), we convert to underscores
        let filename = type1_entry_conf_file_name("fedora-coreos", "41.20251125.0", "1");
        assert_eq!(filename, "bootc_fedora_coreos-41.20251125.0-1.conf");

        // Grub parsing simulation (from right):
        // 1. Strip .conf -> bootc_fedora_coreos-41.20251125.0-1
        // 2. Last '-' splits: release="1", remainder="bootc_fedora_coreos-41.20251125.0"
        // 3. Second-to-last '-' splits: version="41.20251125.0", name="bootc_fedora_coreos"

        let without_ext = filename.strip_suffix(".conf").unwrap();
        let parts: Vec<&str> = without_ext.rsplitn(3, '-').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], "1"); // release
        assert_eq!(parts[1], "41.20251125.0"); // version
        assert_eq!(parts[2], "bootc_fedora_coreos"); // name
    }

    #[test]
    fn test_os_id_from_sort_key() {
        for (sort_key, expected) in [
            (primary_sort_key("fedora"), Some("fedora")),
            (secondary_sort_key("fedora"), Some("fedora")),
            (primary_sort_key("fedora-coreos"), Some("fedora-coreos")),
            (secondary_sort_key("bootc"), Some("bootc")),
            ("1".to_owned(), None),
            ("bootc".to_owned(), None),
            ("other-fedora-0".to_owned(), None),
        ] {
            assert_eq!(os_id_from_sort_key(&sort_key), expected, "{sort_key}");
        }
    }

    #[test]
    fn test_sort_keys() {
        // Test sort-key generation for systemd-boot
        let primary = primary_sort_key("fedora");
        let secondary = secondary_sort_key("fedora");

        assert_eq!(primary, "bootc-fedora-0");
        assert_eq!(secondary, "bootc-fedora-1");

        // Systemd-boot sorts ascending, so "bootc-fedora-0" < "bootc-fedora-1"
        assert!(primary < secondary);

        // Test with hyphenated os_id (sort-key keeps hyphens)
        let primary_coreos = primary_sort_key("fedora-coreos");
        assert_eq!(primary_coreos, "bootc-fedora-coreos-0");
    }

    #[test]
    fn test_filename_sorting_grub_style() {
        // Simulate Grub's descending sort by (name, version, release)

        // Test 1: Same version, different release (priority)
        let primary =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_PRIMARY);
        let secondary =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_SECONDARY);

        // Descending sort: "bootc_fedora-41.20251125.0-1" > "bootc_fedora-41.20251125.0-0"
        assert!(
            primary > secondary,
            "Primary should sort before secondary in descending order"
        );

        // Test 2: Different versions
        let newer =
            type1_entry_conf_file_name("fedora", "42.20251125.0", FILENAME_PRIORITY_PRIMARY);
        let older =
            type1_entry_conf_file_name("fedora", "41.20251125.0", FILENAME_PRIORITY_PRIMARY);

        // Descending sort: version "42" > "41"
        assert!(
            newer > older,
            "Newer version should sort before older in descending order"
        );

        // Test 3: Different os_id (different name)
        let fedora = type1_entry_conf_file_name("fedora", "41.0", FILENAME_PRIORITY_PRIMARY);
        let rhel = type1_entry_conf_file_name("rhel", "9.0", FILENAME_PRIORITY_PRIMARY);

        // Names differ: bootc_rhel > bootc_fedora (descending alphabetical)
        assert!(
            rhel > fedora,
            "RHEL should sort before Fedora in descending order"
        );
    }

    /// A distinct, non-`EMPTY` digest to use as "the other" digest in
    /// `resolve_boot_image_match` tests.
    fn other_digest() -> Sha512HashValue {
        Sha512HashValue::from_hex("aa".repeat(64)).unwrap()
    }

    fn uki_v1(digest: Sha512HashValue, insecure: bool) -> String {
        ComposefsBootCmdline::new_v1(digest, insecure).to_cmdline_arg()
    }

    /// The bare legacy `composefs=<hex>` spelling.
    fn uki_v2(digest: Sha512HashValue, insecure: bool) -> String {
        ComposefsBootCmdline::new_v2(digest, insecure).to_cmdline_arg()
    }

    fn uki_explicit_v2(digest: &Sha512HashValue) -> String {
        format!("composefs.digest=v2-sha512-12:{}", digest.to_hex())
    }

    fn candidate(format: UkiCandidateFormat, digest: Sha512HashValue) -> UkiComposefsCandidate {
        UkiComposefsCandidate {
            digest,
            insecure: false,
            format,
        }
    }

    #[test]
    fn test_aboot_composefs_candidates() {
        let v1 = Sha512HashValue::EMPTY;
        let v2 = other_digest();
        let ids = ExpectedBootImageIds {
            v1: vec![v1.clone()],
            v2: vec![v2.clone()],
        };
        let dual = format!(
            "{} {}",
            uki_v1(v1.clone(), false),
            uki_v2(v2.clone(), false)
        );
        assert!(validate_aboot_composefs_candidates(&v1, &ids, &dual, false).is_ok());
        let stale_fallback = format!(
            "{} {}",
            uki_v1(v1.clone(), false),
            uki_v2(Sha512HashValue::from_hex("bb".repeat(64)).unwrap(), false)
        );
        assert!(validate_aboot_composefs_candidates(&v1, &ids, &stale_fallback, false).is_err());
        assert!(validate_aboot_composefs_candidates(&v2, &ids, &dual, false).is_err());
        let insecure = format!("{} {}", uki_v1(v1.clone(), true), uki_v2(v2, true));
        assert!(validate_aboot_composefs_candidates(&v1, &ids, &insecure, false).is_err());
        assert!(validate_aboot_composefs_candidates(&v1, &ids, &insecure, true).is_ok());
    }

    #[test]
    fn test_uki_composefs_candidates() {
        let v1 = Sha512HashValue::EMPTY;
        let v2 = other_digest();
        let secure = format!(
            "{} {}",
            uki_v1(v1.clone(), false),
            uki_v2(v2.clone(), false)
        );
        let insecure = format!("{} {}", uki_v1(v1.clone(), true), uki_v2(v2.clone(), true));
        let cases = [
            ("secure dual", secure.clone(), true),
            (
                "secure dual reversed",
                format!(
                    "{} {}",
                    uki_v2(v2.clone(), false),
                    uki_v1(v1.clone(), false)
                ),
                true,
            ),
            ("insecure dual", insecure, true),
            (
                "insecure dual reversed",
                format!("{} {}", uki_v2(v2.clone(), true), uki_v1(v1.clone(), true)),
                true,
            ),
            (
                "stale secondary",
                format!(
                    "{} {}",
                    uki_v1(v1.clone(), false),
                    uki_v2(Sha512HashValue::from_hex("bb".repeat(64)).unwrap(), false)
                ),
                true,
            ),
            (
                "swapped digests",
                format!(
                    "{} {}",
                    uki_v1(v2.clone(), false),
                    uki_v2(v1.clone(), false)
                ),
                true,
            ),
            (
                "mixed policy",
                format!("{} {}", uki_v1(v1.clone(), false), uki_v2(v2.clone(), true)),
                false,
            ),
            (
                "malformed secondary",
                format!("{} composefs=not-a-digest", uki_v1(v1.clone(), false)),
                false,
            ),
            (
                "malformed sha512 descriptor",
                "composefs.digest=v1-sha512-12:bad".to_string(),
                false,
            ),
            (
                "explicit V2 descriptor",
                format!("composefs.digest=v2-sha512-12:{}", v2.to_hex()),
                true,
            ),
            (
                "duplicate V2 key",
                format!(
                    "{} {}",
                    uki_v2(v2.clone(), false),
                    uki_v2(v2.clone(), false)
                ),
                false,
            ),
            ("missing value", "composefs".to_string(), false),
            ("no candidates", "quiet rw".to_string(), false),
        ];

        for (name, cmdline, should_pass) in cases {
            let result = parse_uki_composefs_candidates(&cmdline).and_then(|candidates| {
                uki_candidates_policy(&candidates)?;
                Ok(candidates)
            });
            assert_eq!(result.is_ok(), should_pass, "case {name}: {result:?}");
        }
        // Only the explicit descriptor identifies V2; the bare key has
        // carried both V1 and V2 digests in released UKIs.
        for (cmdline, format) in [
            (uki_explicit_v2(&v2), UkiCandidateFormat::V2),
            (uki_v1(v1.clone(), false), UkiCandidateFormat::V1),
            (uki_v2(v2.clone(), false), UkiCandidateFormat::Unspecified),
        ] {
            let candidates = parse_uki_composefs_candidates(&cmdline).unwrap();
            let formats = candidates.iter().map(|c| c.format).collect::<Vec<_>>();
            assert_eq!(formats, [format], "{cmdline}");
        }
        let candidates = parse_uki_composefs_candidates(&format!(
            "composefs.digest=v1-sha256-12:{} {} {}",
            "aa".repeat(32),
            uki_v1(v1.clone(), false),
            uki_v2(v2.clone(), false)
        ))
        .unwrap();
        assert_eq!(
            candidates
                .iter()
                .map(|candidate| candidate.digest.clone())
                .collect::<Vec<_>>(),
            vec![v1.clone(), v2.clone()]
        );

        let expected = ExpectedBootImageIds {
            v1: vec![v1.clone()],
            v2: vec![v2.clone()],
        };
        for (name, cmdline, valid) in [
            ("valid dual", secure, true),
            ("legacy V1", uki_v2(v1.clone(), false), true),
            ("legacy V2", uki_v2(v2.clone(), false), true),
            ("explicit V2", uki_explicit_v2(&v2), true),
            ("explicit V2 naming V1 image", uki_explicit_v2(&v1), false),
            (
                "stale secondary",
                format!(
                    "{} {}",
                    uki_v1(v1.clone(), false),
                    uki_v2(Sha512HashValue::from_hex("bb".repeat(64)).unwrap(), false)
                ),
                false,
            ),
            (
                "swapped digests",
                format!(
                    "{} {}",
                    uki_v1(v2.clone(), false),
                    uki_v2(v1.clone(), false)
                ),
                false,
            ),
        ] {
            let candidates = parse_uki_composefs_candidates(&cmdline).unwrap();
            assert_eq!(
                validate_uki_candidates(&candidates, &expected, Some("uki.efi".into())).is_ok(),
                valid,
                "case {name}"
            );
        }
    }

    #[test]
    fn test_resolve_boot_image_match() {
        let expected = other_digest();
        let uki_name = "uki.efi";
        // 2 xattr filtering modes x 2 EROFS format versions.
        let combinations_tried = 4;

        #[derive(Copy, Clone)]
        enum FindMatching {
            Found,
            NotFound,
            Errors,
        }

        let cases = [
            (FindMatching::Found, true, vec![]),
            (
                FindMatching::NotFound,
                false,
                vec![
                    uki_name.into(),
                    format!("{expected:?}"),
                    format!("doesn't match any of {combinations_tried} supported"),
                ],
            ),
            (
                FindMatching::Errors,
                false,
                vec![
                    "search blew up".to_string(),
                    "Searching for a boot image xattr filtering mode/format version matching \
                     the UKI digest"
                        .to_string(),
                ],
            ),
        ];

        for (find_matching, should_succeed, want_substrings) in cases {
            let find_matching_result = match find_matching {
                FindMatching::Found => Ok(composefs_oci::BootImageMatch::Found {
                    mode: composefs_oci::XattrFiltering::KeepUserXattrs,
                    version: FormatVersion::V2,
                    digest: expected.clone(),
                }),
                FindMatching::NotFound => {
                    Ok(composefs_oci::BootImageMatch::NotFound(combinations_tried))
                }
                FindMatching::Errors => Err(anyhow::anyhow!("search blew up")),
            };
            let mismatch =
                UKIDigestMismatch::unsupported_compatibility(expected.clone(), uki_name.into(), 0);
            let candidate = candidate(UkiCandidateFormat::V2, expected.clone());
            let result = resolve_boot_image_match(mismatch, &candidate, find_matching_result);
            if should_succeed {
                assert_eq!(result.unwrap(), (FormatVersion::V2, expected.clone()));
                continue;
            }
            let error = result.unwrap_err();
            let msg = format!("{error:#}");
            for want in &want_substrings {
                assert!(msg.contains(want), "expected {msg:?} to contain {want:?}");
            }
            if matches!(find_matching, FindMatching::NotFound) {
                let mismatch = error.downcast_ref::<UKIDigestMismatch>().unwrap();
                assert_eq!(mismatch.uki_name(), Some(uki_name));
            } else {
                assert!(error.downcast_ref::<UKIDigestMismatch>().is_none());
            }
        }
    }

    #[test]
    fn test_expected_boot_image_ids_keep_recovered_ids_by_format() {
        let standard_v1 = Sha512HashValue::EMPTY;
        let standard_v2 = other_digest();
        let recovered_v1 = Sha512HashValue::from_hex("bb".repeat(64)).unwrap();
        let recovered_v2 = Sha512HashValue::from_hex("cc".repeat(64)).unwrap();

        let mut ids = expected_boot_image_ids(
            Some(standard_v1.clone()),
            Some(standard_v2.clone()),
            &recovered_v1,
            FormatVersion::V1,
        );
        ids.add(FormatVersion::V2, recovered_v2.clone());

        for candidate in [
            candidate(UkiCandidateFormat::V1, standard_v1),
            candidate(UkiCandidateFormat::V1, recovered_v1),
            candidate(UkiCandidateFormat::V2, standard_v2),
            candidate(UkiCandidateFormat::V2, recovered_v2),
        ] {
            assert!(ids.contains(&candidate), "{candidate:?}");
        }
    }

    /// End-to-end candidate reconciliation for the UKI spellings bootc has
    /// shipped; `generated` are the boot images this pull produced and
    /// `searchable` what the xattr/format search would find.
    #[test]
    fn test_reconcile_uki_candidates() {
        use FormatVersion::{V1, V2};
        let v1 = Sha512HashValue::from_hex("11".repeat(64)).unwrap();
        let v2 = Sha512HashValue::from_hex("22".repeat(64)).unwrap();
        let unknown = Sha512HashValue::from_hex("33".repeat(64)).unwrap();
        let dual = format!(
            "{} {}",
            uki_v1(v1.clone(), false),
            uki_v2(v2.clone(), false)
        );
        let dual_reversed = format!(
            "{} {}",
            uki_v2(v2.clone(), false),
            uki_v1(v1.clone(), false)
        );

        /// Boot images as `(format, digest)`.
        type Images<'a> = &'a [(FormatVersion, &'a Sha512HashValue)];
        /// `(name, cmdline, generated, searchable, selected digest or error)`
        type Case<'a> = (
            &'a str,
            String,
            Images<'a>,
            Images<'a>,
            Result<&'a Sha512HashValue, &'a str>,
        );
        let cases: &[Case] = &[
            // bootc 1.16.4+: V1 under the bare key.
            (
                "legacy V1",
                uki_v2(v1.clone(), false),
                &[(V1, &v1)],
                &[],
                Ok(&v1),
            ),
            (
                "legacy V1 recovered",
                uki_v2(v1.clone(), false),
                &[(V2, &v2)],
                &[(V1, &v1)],
                Ok(&v1),
            ),
            // bootc 1.16.3: V2 under the bare key.
            (
                "legacy V2",
                uki_v2(v2.clone(), false),
                &[(V1, &v1), (V2, &v2)],
                &[],
                Ok(&v2),
            ),
            (
                "legacy V2 recovered",
                uki_v2(v2.clone(), false),
                &[(V1, &v1)],
                &[(V2, &v2)],
                Ok(&v2),
            ),
            ("dual", dual.clone(), &[(V1, &v1), (V2, &v2)], &[], Ok(&v1)),
            (
                "dual reversed",
                dual_reversed,
                &[(V1, &v1), (V2, &v2)],
                &[],
                Ok(&v1),
            ),
            (
                "dual recovered V2",
                dual,
                &[(V1, &v1)],
                &[(V2, &v2)],
                Ok(&v1),
            ),
            (
                "explicit V2",
                uki_explicit_v2(&v2),
                &[(V2, &v2)],
                &[],
                Ok(&v2),
            ),
            (
                "explicit V2 naming V1 image",
                uki_explicit_v2(&v1),
                &[(V1, &v1)],
                &[(V1, &v1)],
                Err("candidate format (V2) does not match recovered EROFS format (V1)"),
            ),
            (
                "explicit V1 naming V2 image",
                uki_v1(v2.clone(), false),
                &[(V2, &v2)],
                &[(V2, &v2)],
                Err("candidate format (V1) does not match recovered EROFS format (V2)"),
            ),
            (
                "legacy unknown",
                uki_v2(unknown.clone(), false),
                &[(V1, &v1), (V2, &v2)],
                &[],
                Err("doesn't match any of"),
            ),
        ];

        for (name, cmdline, generated, searchable, want) in cases {
            let mut ids = ExpectedBootImageIds::default();
            for (version, digest) in generated.iter() {
                ids.add(*version, (*digest).clone());
            }
            let expected = ExpectedComposefsDigest {
                candidates: parse_uki_composefs_candidates(cmdline).unwrap(),
                uki_name: "uki.efi".into(),
            };
            let result = reconcile_uki_candidates(&expected, ids, |wanted| {
                Ok(searchable
                    .iter()
                    .find(|(_, digest)| *digest == wanted)
                    .map_or(composefs_oci::BootImageMatch::NotFound(4), |(v, d)| {
                        composefs_oci::BootImageMatch::Found {
                            mode: composefs_oci::XattrFiltering::KeepUserXattrs,
                            version: *v,
                            digest: (*d).clone(),
                        }
                    }))
            });
            match (result, want) {
                (Ok(recovered), Ok(want)) => {
                    assert_eq!(&recovered.id, *want, "case {name}");
                    // Everything the UKI names must now validate at ESP-write time.
                    validate_uki_candidates(&expected.candidates, &recovered.expected_ids, None)
                        .unwrap_or_else(|e| panic!("case {name}: {e:#}"));
                }
                (Err(e), Err(want)) => {
                    let msg = format!("{e:#}");
                    assert!(msg.contains(want), "case {name}: {msg:?} lacks {want:?}");
                }
                (result, _) => panic!("case {name}: unexpected {:?}", result.map(|r| r.id)),
            }
        }
    }
}
