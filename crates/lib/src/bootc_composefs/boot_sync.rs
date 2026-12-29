//! Keeping the boot entries of every ESP on the root's disks in step.
//!
//! bootc writes the UKIs, Type #1 entries and their kernels to one boot
//! partition: at install, the first ESP of the root's disks (or the XBOOTLDR
//! partition next to it), and on a booted system, the one it booted from. On a
//! root that spans several disks, such as an md RAID1 array with an ESP on
//! each disk, the other ESPs then go stale. Booting from one of them boots an
//! old deployment, and garbage collection, which takes the live deployments
//! from the booted entries, deletes the newer ones
//! (<https://github.com/bootc-dev/bootc/issues/2653>).
//!
//! So after each change, bootc mirrors what it owns on that boot partition to
//! the boot partitions of the other ESPs, and records on the root, which the
//! disks share, the deployments it mirrored. A generation counter on the root
//! and on each boot partition tells a stale boot partition apart. When the
//! system booted from one, or another boot partition has entries for
//! deployments that neither the booted one nor the record knows, bootc does
//! not mirror, and garbage collection keeps the deployments of every boot
//! partition and of the record.
//!
//! This applies to bootloaders that read their entries from the ESP or the
//! XBOOTLDR partition. GRUB reads them from /boot on the root, which the disks
//! share already.
//!
//! While a disk is missing, its boot partition is not kept in step, and
//! garbage collection may remove the deployments it boots. It is brought up
//! to date with the next change after the disk is back.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};

use anyhow::{Context, Result};
use bootc_blockdev::Device;
use bootc_mount::tempmount::TempMount;
use camino::{Utf8Path, Utf8PathBuf};
use cap_std_ext::cap_std::fs::Dir;
use cap_std_ext::dirext::CapStdExtDirExt;
use fn_error_context::context;
use serde::{Deserialize, Serialize};

use super::boot::{
    BOOTC_UKI_DIR, EFI_LINUX, GLOBAL_UKI_ADDONS_DIR, STAGED_GLOBAL_UKI_ADDONS_DIR,
    get_type1_dir_name, get_uki_addon_dir_name, get_uki_name, mount_esp_readonly,
    mount_esp_writable,
};
use super::boot_partition::BootPartition;
use super::status::{get_bootloader, list_bootloader_entries};
use crate::composefs_consts::{
    BLS_ENTRY_FILE_PREFIX, STATE_DIR_RELATIVE, TYPE1_BOOT_DIR_PREFIX, TYPE1_ENT_PATH,
    TYPE1_ENT_PATH_STAGED, UKI_NAME_PREFIX,
};
use crate::parsers::bls_config::parse_bls_config;
use crate::spec::{Bootloader, BootloaderKind};
use crate::store::Storage;

/// The record, on the root, of the deployments with boot entries
const BOOT_RECORD: &str = "state/boot/entries.json";

/// The generation of the boot entries on a boot partition
const GENERATION_FILE: &str = "loader/bootc-generation";

/// Appended to the name of a file while copying it. It keeps the prefix of
/// the name, so that what a crash leaves behind is removed with the rest of
/// what bootc owns.
const TMP_SUFFIX: &str = ".bootc-tmp";

/// The size of the chunks in which file contents are compared
const COMPARE_CHUNK_SIZE: usize = 64 * 1024;

/// The deployments with boot entries, as of a generation of the boot entries
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct BootRecord {
    /// Incremented with every change to the boot entries
    generation: u64,
    /// The deployments with boot entries, staged ones included
    deployments: BTreeSet<String>,
}

fn read_record(root: &Dir) -> Result<Option<BootRecord>> {
    let Some(file) = root.open_optional(BOOT_RECORD)? else {
        return Ok(None);
    };
    let record = serde_json::from_reader(std::io::BufReader::new(file))
        .with_context(|| format!("Parsing {BOOT_RECORD}"))?;
    Ok(Some(record))
}

/// The record, ignoring one that cannot be read with a warning: the next
/// mirror replaces it.
fn record_or_warn(root: &Dir) -> Option<BootRecord> {
    read_record(root).unwrap_or_else(|e| {
        tracing::warn!("Ignoring /sysroot/{BOOT_RECORD}: {e:#}");
        None
    })
}

#[context("Writing {BOOT_RECORD}")]
fn write_record(root: &Dir, record: &BootRecord) -> Result<()> {
    if let Some(parent) = Utf8Path::new(BOOT_RECORD).parent() {
        root.create_dir_all(parent)?;
    }
    root.atomic_write(BOOT_RECORD, serde_json::to_vec(record)?)?;
    Ok(())
}

fn read_generation(boot: &Dir) -> Result<Option<u64>> {
    match boot.read_to_string(GENERATION_FILE) {
        Ok(generation) => {
            Ok(Some(generation.trim().parse().with_context(|| {
                format!("Parsing {GENERATION_FILE}: {generation:?}")
            })?))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("Reading {GENERATION_FILE}")),
    }
}

/// The generation of the boot entries on the boot partition `boot` of
/// `device`, ignoring one that cannot be read with a warning, as if `boot`
/// predated generations: the next mirror to it replaces it.
pub(crate) fn generation_or_warn(boot: &Dir, device: &str) -> Option<u64> {
    read_generation(boot).unwrap_or_else(|e| {
        tracing::warn!("Ignoring the boot entry generation on {device}: {e:#}");
        None
    })
}

#[context("Writing {GENERATION_FILE}")]
fn write_generation(boot: &Dir, generation: u64) -> Result<()> {
    if let Some(parent) = Utf8Path::new(GENERATION_FILE).parent() {
        boot.create_dir_all(parent)?;
    }
    boot.atomic_write(GENERATION_FILE, format!("{generation}\n"))?;
    Ok(())
}

/// Whether a boot partition with `generation` is older than the newest
/// generation known, `newest`, from the record and the other boot partitions.
/// One without a generation predates them, if there are any.
fn is_stale(generation: Option<u64>, newest: Option<u64>) -> bool {
    match (generation, newest) {
        (_, None) => false,
        (None, Some(_)) => true,
        (Some(generation), Some(newest)) => generation < newest,
    }
}

/// bootc's Type #1 entries on the boot partition `boot`, staged ones
/// included, by the deployment they boot. Entries that cannot be read or
/// parsed are left out, with a warning.
fn type1_entries(boot: &Dir) -> Result<BTreeMap<String, Vec<Utf8PathBuf>>> {
    let mut deployments = BTreeMap::<String, Vec<Utf8PathBuf>>::new();
    for path in [TYPE1_ENT_PATH, TYPE1_ENT_PATH_STAGED] {
        let Some(entries) = boot.open_dir_optional(path)? else {
            continue;
        };
        for entry in entries.entries_utf8()? {
            let name = entry?.file_name()?;
            if !(name.starts_with(BLS_ENTRY_FILE_PREFIX) && name.ends_with(".conf")) {
                continue;
            }
            let verity = entries
                .read_to_string(&name)
                .map_err(anyhow::Error::from)
                .and_then(|contents| parse_bls_config(&contents))
                .and_then(|entry| entry.get_verity());
            match verity {
                Ok(verity) => deployments
                    .entry(verity)
                    .or_default()
                    .push(Utf8Path::new(path).join(&name)),
                Err(e) => tracing::warn!("Ignoring boot entry {path}/{name}: {e:#}"),
            }
        }
    }
    Ok(deployments)
}

/// The boot partition of another ESP, as found before a sync
struct Target {
    device: Utf8PathBuf,
    mount: TempMount,
    generation: Option<u64>,
    /// bootc's entries there, by deployment
    entries: BTreeMap<String, Vec<Utf8PathBuf>>,
    /// The deployments with entries there
    deployments: BTreeSet<String>,
}

/// What bootc may have on a boot partition for `deployment`: its entries,
/// then its kernels and UKI
fn deployment_paths(deployment: &str, entries: &[Utf8PathBuf]) -> Vec<Utf8PathBuf> {
    let mut paths = entries.to_vec();
    paths.push(Utf8Path::new(EFI_LINUX).join(get_type1_dir_name(deployment)));
    paths.push(Utf8Path::new(BOOTC_UKI_DIR).join(get_uki_name(deployment)));
    paths.push(Utf8Path::new(BOOTC_UKI_DIR).join(get_uki_addon_dir_name(deployment)));
    paths
}

/// What a sync does, decided before it writes anything
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// Mirror the source to every target, as `generation`
    Mirror { generation: u64 },
    /// The source is older than the record, or than the target at index
    /// `newer`, so mirror nothing.
    Stale { newer: Option<usize> },
    /// The target at index `target` has entries for `deployments`, which
    /// still exist, and which neither the source nor the record knows, so
    /// mirror nothing.
    Diverged {
        target: usize,
        deployments: Vec<String>,
    },
}

/// Decide how to sync from the boot partition with `source_generation`
/// and entries for `source_deployments`, given the `record`, and the
/// generation and deployments of each target. `existing` holds the
/// deployments that still exist among those of the targets. At install, the
/// source is `authoritative`, whatever the targets hold from an earlier
/// install.
fn plan(
    source_generation: Option<u64>,
    source_deployments: &BTreeSet<String>,
    record: Option<&BootRecord>,
    targets: &[(Option<u64>, &BTreeSet<String>)],
    existing: &BTreeSet<String>,
    authoritative: bool,
) -> Plan {
    let newest_target = targets
        .iter()
        .enumerate()
        .filter_map(|(index, (generation, _))| generation.map(|generation| (generation, index)))
        .max();
    let newest = record
        .map(|record| record.generation)
        .into_iter()
        .chain(newest_target.map(|(generation, _)| generation))
        .max();
    if authoritative {
        return Plan::Mirror {
            generation: source_generation.max(newest).unwrap_or(0) + 1,
        };
    }
    if is_stale(source_generation, newest) {
        let newer = newest_target
            .filter(|(generation, _)| is_stale(source_generation, Some(*generation)))
            .map(|(_, index)| index);
        return Plan::Stale { newer };
    }
    // A target's entries that the record lacks were written after the last
    // sync, such as when it booted with the record older than it or had no
    // record yet, or crashed before syncing. Mirroring over them would lose
    // those deployments.
    for (index, (_, deployments)) in targets.iter().enumerate() {
        let unknown = deployments
            .iter()
            .filter(|deployment| !source_deployments.contains(*deployment))
            .filter(|deployment| !record.is_some_and(|r| r.deployments.contains(*deployment)))
            .filter(|deployment| existing.contains(*deployment))
            .cloned()
            .collect::<Vec<_>>();
        if !unknown.is_empty() {
            return Plan::Diverged {
                target: index,
                deployments: unknown,
            };
        }
    }
    Plan::Mirror {
        generation: source_generation.max(newest).unwrap_or(0) + 1,
    }
}

/// What bootc owns on a boot partition, and so mirrors, apart from the
/// generation file. Kernels and UKIs come before the entries that refer to
/// them, so that while a mirror is copying, no entry refers to one that is
/// not there yet.
enum Owned {
    /// A file or directory tree
    Path(&'static str),
    /// The entries of a directory whose names start with `prefix`
    Prefixed {
        dir: &'static str,
        prefix: &'static str,
    },
}

const OWNED: [Owned; 6] = [
    // Type #1 kernels and initramfs images, for systemd-boot
    Owned::Prefixed {
        dir: EFI_LINUX,
        prefix: TYPE1_BOOT_DIR_PREFIX,
    },
    // UKIs and the addons of each
    Owned::Path(BOOTC_UKI_DIR),
    Owned::Prefixed {
        dir: GLOBAL_UKI_ADDONS_DIR,
        prefix: UKI_NAME_PREFIX,
    },
    Owned::Path(STAGED_GLOBAL_UKI_ADDONS_DIR),
    Owned::Prefixed {
        dir: TYPE1_ENT_PATH,
        prefix: BLS_ENTRY_FILE_PREFIX,
    },
    Owned::Path(TYPE1_ENT_PATH_STAGED),
];

/// Whether `path` is a file that a copy left behind
fn is_tmp(path: &str) -> bool {
    path.ends_with(TMP_SUFFIX)
}

impl Owned {
    /// The paths of `dir` that this covers, sorted
    fn paths(&self, dir: &Dir) -> Result<Vec<Utf8PathBuf>> {
        match self {
            Owned::Path(path) => Ok(if dir.symlink_metadata_optional(path)?.is_some() {
                vec![Utf8PathBuf::from(path)]
            } else {
                Vec::new()
            }),
            Owned::Prefixed {
                dir: parent,
                prefix,
            } => {
                let Some(parent_dir) = dir.open_dir_optional(parent)? else {
                    return Ok(Vec::new());
                };
                let mut paths = Vec::new();
                for entry in parent_dir.entries_utf8()? {
                    let name = entry?.file_name()?;
                    if name.starts_with(prefix) {
                        paths.push(Utf8Path::new(parent).join(name));
                    }
                }
                paths.sort();
                Ok(paths)
            }
        }
    }
}

/// Make what bootc owns on the boot partition `dst` match `src`, leaving the
/// rest of `dst` alone. First, the paths in `gone`, of deployments that no
/// longer exist, go from `dst` unless `src` has them too, to make room on a
/// small ESP. The generation file comes last, once the rest is on disk, so
/// that a partly mirrored `dst` keeps its older generation.
#[context("Mirroring boot entries")]
fn mirror(src: &Dir, dst: &Dir, gone: &[Utf8PathBuf]) -> Result<()> {
    for path in gone {
        if src.symlink_metadata_optional(path)?.is_none()
            && dst.symlink_metadata_optional(path)?.is_some()
        {
            remove_path(dst, path)?;
        }
    }
    for owned in &OWNED {
        for path in owned.paths(src)? {
            if !is_tmp(path.as_str()) {
                copy_path(src, dst, &path)?;
            }
        }
    }
    for owned in OWNED.iter().rev() {
        let keep = owned.paths(src)?;
        for path in owned.paths(dst)? {
            if keep.contains(&path) && !is_tmp(path.as_str()) {
                prune_path(src, dst, &path)?;
            } else {
                remove_path(dst, &path)?;
            }
        }
    }
    syncfs(dst)?;
    let generation_tmp = format!("{GENERATION_FILE}{TMP_SUFFIX}");
    dst.remove_file_optional(&generation_tmp)
        .with_context(|| format!("Removing {generation_tmp}"))?;
    copy_path(src, dst, Utf8Path::new(GENERATION_FILE))?;
    syncfs(dst)?;
    Ok(())
}

/// Copy the file or directory tree at `path` from `src` to `dst`, skipping
/// files whose contents already match.
fn copy_path(src: &Dir, dst: &Dir, path: &Utf8Path) -> Result<()> {
    let metadata = src.symlink_metadata(path)?;
    let existing = dst.symlink_metadata_optional(path)?;
    if metadata.is_dir() {
        if existing.as_ref().is_some_and(|m| !m.is_dir()) {
            dst.remove_file(path)?;
        }
        dst.create_dir_all(path)
            .with_context(|| format!("Creating {path}"))?;
        for entry in src.open_dir(path)?.entries_utf8()? {
            let child = path.join(entry?.file_name()?);
            if !is_tmp(child.as_str()) {
                copy_path(src, dst, &child)?;
            }
        }
    } else if metadata.is_file() {
        if existing.as_ref().is_some_and(|m| m.is_dir()) {
            dst.remove_dir_all(path)?;
        } else if existing.is_some() && same_file(src, dst, path)? {
            return Ok(());
        }
        if let Some(parent) = path.parent().filter(|parent| !parent.as_str().is_empty()) {
            dst.create_dir_all(parent)
                .with_context(|| format!("Creating {parent}"))?;
        }
        // Copy to a temporary file and rename it into place, so that
        // `path` is never partly written.
        let tmp = Utf8PathBuf::from(format!("{path}{TMP_SUFFIX}"));
        {
            let mut from = src.open(path).with_context(|| format!("Opening {path}"))?;
            let mut to = dst
                .create(&tmp)
                .with_context(|| format!("Creating {tmp}"))?;
            std::io::copy(&mut from, &mut to).with_context(|| format!("Copying {path}"))?;
            to.sync_all().with_context(|| format!("Syncing {tmp}"))?;
        }
        dst.rename(&tmp, dst, path)
            .with_context(|| format!("Renaming {tmp} to {path}"))?;
    } else {
        tracing::warn!("Not mirroring {path}: neither a file nor a directory");
    }
    Ok(())
}

/// Remove what the directory at `path` holds in `dst` beyond what it holds in
/// `src`, throughout its tree.
fn prune_path(src: &Dir, dst: &Dir, path: &Utf8Path) -> Result<()> {
    if !(src.symlink_metadata(path)?.is_dir() && dst.symlink_metadata(path)?.is_dir()) {
        return Ok(());
    }
    for entry in dst.open_dir(path)?.entries_utf8()? {
        let child = path.join(entry?.file_name()?);
        if !is_tmp(child.as_str()) && src.symlink_metadata_optional(&child)?.is_some() {
            prune_path(src, dst, &child)?;
        } else {
            remove_path(dst, &child)?;
        }
    }
    Ok(())
}

/// Flush the filesystem of `dir` to disk.
fn syncfs(dir: &Dir) -> Result<()> {
    // Directories are opened with O_PATH, which syncfs(2) rejects.
    rustix::fs::syncfs(dir.reopen_as_ownedfd()?).context("Syncing filesystem")
}

fn remove_path(dir: &Dir, path: &Utf8Path) -> Result<()> {
    let metadata = dir.symlink_metadata(path)?;
    if metadata.is_dir() {
        dir.remove_dir_all(path)
    } else {
        dir.remove_file(path)
    }
    .with_context(|| format!("Removing {path}"))
}

/// Whether the file at `path` is named after its contents: a kernel or
/// initramfs image in the Type #1 directory of a deployment, or the UKI of
/// one.
fn named_after_contents(path: &Utf8Path) -> bool {
    let Some(parent) = path.parent() else {
        return false;
    };
    let in_type1_dir = parent.parent() == Some(Utf8Path::new(EFI_LINUX))
        && parent
            .file_name()
            .is_some_and(|name| name.starts_with(TYPE1_BOOT_DIR_PREFIX));
    let is_uki = parent == BOOTC_UKI_DIR && path.extension() == Some("efi");
    in_type1_dir || is_uki
}

/// Whether the file at `path` is the same in `a` and `b`. Files named after
/// their contents are compared by size only.
fn same_file(a: &Dir, b: &Dir, path: &Utf8Path) -> Result<bool> {
    let mut a = a.open(path)?;
    let mut b = b.open(path)?;
    if a.metadata()?.len() != b.metadata()?.len() {
        return Ok(false);
    }
    if named_after_contents(path) {
        return Ok(true);
    }
    let mut buf_a = vec![0u8; COMPARE_CHUNK_SIZE];
    let mut buf_b = vec![0u8; COMPARE_CHUNK_SIZE];
    loop {
        let n = a.read(&mut buf_a)?;
        if n == 0 {
            return Ok(true);
        }
        b.read_exact(&mut buf_b[..n])?;
        if buf_a[..n] != buf_b[..n] {
            return Ok(false);
        }
    }
}

/// The ESPs among `esps` that bootc keeps boot entries on: those that lsblk
/// reports as vfat. A member of an md RAID1 array of ESPs, which md keeps in
/// step itself, is left out quietly, and any other with a warning, such as an
/// unformatted one on a replacement disk.
pub(crate) fn usable_esps(esps: Vec<Device>) -> Vec<Device> {
    esps.into_iter()
        .filter(|esp| match esp.fstype.as_deref() {
            Some("vfat") => true,
            Some("linux_raid_member") => {
                tracing::debug!("Skipping ESP {}: a RAID member", esp.path());
                false
            }
            fstype => {
                tracing::warn!(
                    "Not keeping boot entries on ESP {}: its filesystem is {}, not vfat",
                    esp.path(),
                    fstype.unwrap_or("unknown")
                );
                false
            }
        })
        .collect()
}

/// The usable ESPs on the disks of `physical_root` other than `source`
fn other_esps(physical_root: &Dir, source: &Utf8Path) -> Result<Vec<Utf8PathBuf>> {
    let esps = bootc_blockdev::list_dev_by_dir(physical_root)?
        .find_colocated_esps()?
        .unwrap_or_default();
    Ok(usable_esps(esps)
        .into_iter()
        .map(|esp| Utf8PathBuf::from(esp.path()))
        .filter(|esp| esp != source)
        .collect())
}

/// Mount the boot partitions of the other ESPs on the disks of
/// `physical_root` (each ESP, or the XBOOTLDR partition next to it if
/// `bootloader` reads one), and read their generations and entries. An ESP
/// whose boot partition is `source` is left out, as is one that is `source`
/// itself, as when the entries on it predate the XBOOTLDR partition next to
/// it. So are those that fail, with a warning, so that a failing disk does
/// not hold up the others.
fn open_targets(
    physical_root: &Dir,
    source: &Utf8Path,
    bootloader: Bootloader,
    writable: bool,
) -> Result<Vec<Target>> {
    let mut targets = Vec::new();
    for esp in other_esps(physical_root, source)? {
        let opened = (|| -> Result<_> {
            let partition = BootPartition::for_install(esp.clone(), bootloader)?;
            let device = partition.device().to_owned();
            if device == source {
                return Ok(None);
            }
            let mount = if writable {
                mount_esp_writable(device.as_str())
            } else {
                mount_esp_readonly(device.as_str())
            }
            .with_context(|| format!("Mounting {device}"))?;
            let generation = generation_or_warn(&mount.fd, device.as_str());
            let entries = type1_entries(&mount.fd)?;
            Ok(Some(Target {
                device,
                mount,
                generation,
                deployments: entries.keys().cloned().collect(),
                entries,
            }))
        })();
        match opened {
            Ok(Some(target)) => targets.push(target),
            Ok(None) => {}
            Err(e) => tracing::warn!("Not keeping boot entries on ESP {esp}: {e:#}"),
        }
    }
    Ok(targets)
}

/// After a change to the boot entries on the boot partition `source`, opened
/// as `source_dir`, which has entries for `deployments`: mirror it to the
/// other boot partitions and update the record, unless the plan says not to.
/// With `dry_run`, only decide. Returns the deployments beyond `deployments`
/// that garbage collection must keep: none after a mirror, and otherwise
/// those of the record and of the other boot partitions.
fn sync(
    physical_root: &Dir,
    source: &Utf8Path,
    source_dir: &Dir,
    bootloader: Bootloader,
    deployments: BTreeSet<String>,
    authoritative: bool,
    dry_run: bool,
) -> Result<BTreeSet<String>> {
    let record = record_or_warn(physical_root);
    let source_generation = generation_or_warn(source_dir, source.as_str());
    let targets = open_targets(physical_root, source, bootloader, !dry_run)?;
    let mut existing = BTreeSet::new();
    for deployment in targets.iter().flat_map(|target| &target.deployments) {
        if !deployments.contains(deployment)
            && physical_root.try_exists(Utf8Path::new(STATE_DIR_RELATIVE).join(deployment))?
        {
            existing.insert(deployment.clone());
        }
    }
    let plan = plan(
        source_generation,
        &deployments,
        record.as_ref(),
        &targets
            .iter()
            .map(|target| (target.generation, &target.deployments))
            .collect::<Vec<_>>(),
        &existing,
        authoritative,
    );
    tracing::debug!("Syncing boot entries from {source}: {plan:?}");

    let generation = match plan {
        Plan::Mirror { generation } => generation,
        Plan::Stale { newer } => {
            match newer.map(|index| &targets[index].device) {
                Some(device) => tracing::warn!(
                    "The system booted from boot partition {source}, which is older than \
                     {device}; not copying boot entries between ESPs. Boot from {device} \
                     once to bring this one up to date."
                ),
                None => tracing::warn!(
                    "The system booted from boot partition {source}, which is older than the \
                     boot entries recorded on the root; not copying boot entries between ESPs. \
                     If the disk with the newer ones is gone for good, remove \
                     /sysroot/{BOOT_RECORD} to use this one from now on."
                ),
            }
            return Ok(kept_elsewhere(record, &targets));
        }
        Plan::Diverged {
            target,
            deployments: unknown,
        } => {
            let device = &targets[target].device;
            tracing::warn!(
                "Boot partition {device} has entries for deployments that the booted {source} \
                 lacks: {}; not copying boot entries between ESPs. To drop those, remove \
                 {TYPE1_ENT_PATH}/{BLS_ENTRY_FILE_PREFIX}* from {device}.",
                unknown.join(", ")
            );
            return Ok(kept_elsewhere(record, &targets));
        }
    };
    if dry_run {
        return Ok(BTreeSet::new());
    }

    write_generation(source_dir, generation)?;
    syncfs(source_dir)?;
    for target in &targets {
        let gone = target
            .entries
            .iter()
            .filter(|(deployment, _)| {
                !deployments.contains(*deployment) && !existing.contains(*deployment)
            })
            .flat_map(|(deployment, entries)| deployment_paths(deployment, entries))
            .collect::<Vec<_>>();
        if let Err(e) = mirror(source_dir, &target.mount.fd, &gone) {
            tracing::warn!("Not keeping boot entries on {}: {e:#}", target.device);
        }
    }
    // The record keeps the deployments of earlier ones that still exist: a
    // boot partition that this mirror missed may still have entries for them.
    let mut recorded = deployments;
    for deployment in record.into_iter().flat_map(|record| record.deployments) {
        if !recorded.contains(&deployment)
            && physical_root.try_exists(Utf8Path::new(STATE_DIR_RELATIVE).join(&deployment))?
        {
            recorded.insert(deployment);
        }
    }
    write_record(
        physical_root,
        &BootRecord {
            generation,
            deployments: recorded,
        },
    )?;
    Ok(BTreeSet::new())
}

/// The deployments of the record and of the boot partitions of `targets`
fn kept_elsewhere(record: Option<BootRecord>, targets: &[Target]) -> BTreeSet<String> {
    let mut kept = record.map(|record| record.deployments).unwrap_or_default();
    for target in targets {
        kept.extend(target.deployments.iter().cloned());
    }
    kept
}

/// After a change to the boot entries of a booted system that is not aboot,
/// copy them to the boot partitions of the other ESPs on the root's disks,
/// and record the deployments with entries on the root. With `dry_run`, only
/// decide. Returns the deployments beyond those with entries on the booted
/// boot partition that garbage collection must keep, see [`sync`].
#[context("Keeping boot entries on every ESP")]
pub(crate) fn sync_booted(storage: &Storage, dry_run: bool) -> Result<BTreeSet<String>> {
    let bootloader = get_bootloader()?;
    if bootloader.kind()? != BootloaderKind::BLSCompatible {
        return Ok(BTreeSet::new());
    }
    let deployments = list_bootloader_entries(storage)?
        .into_iter()
        .map(|entry| entry.fsverity)
        .collect();
    sync(
        &storage.physical_root,
        storage.require_boot_partition()?.device(),
        &storage.require_boot_mount()?.fd,
        bootloader,
        deployments,
        false,
        dry_run,
    )
}

/// At install, after writing the boot entries of `deployment` to the boot
/// partition `source`, copy them to the boot partitions of the other ESPs on
/// the disks of `physical_root`, and record `deployment` on the root.
#[context("Keeping boot entries on every ESP")]
pub(crate) fn sync_installed(
    physical_root: &Dir,
    source: &BootPartition,
    bootloader: Bootloader,
    deployment: &str,
) -> Result<()> {
    if bootloader.kind()? != BootloaderKind::BLSCompatible {
        return Ok(());
    }
    let mount = mount_esp_writable(source.device().as_str())
        .with_context(|| format!("Mounting boot partition {}", source.device()))?;
    sync(
        physical_root,
        source.device(),
        &mount.fd,
        bootloader,
        BTreeSet::from([deployment.to_owned()]),
        true,
        false,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutils::fake_digest_version;
    use cap_std_ext::cap_std;

    fn tempdir() -> Result<(cap_std_ext::cap_tempfile::TempDir, Dir)> {
        let td = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        let dir = td.try_clone()?;
        Ok((td, dir))
    }

    fn write(dir: &Dir, path: &str, contents: &str) -> Result<()> {
        if let Some(parent) = Utf8Path::new(path).parent() {
            dir.create_dir_all(parent)?;
        }
        dir.write(path, contents)?;
        Ok(())
    }

    fn set(deployments: &[&str]) -> BTreeSet<String> {
        deployments.iter().map(|d| d.to_string()).collect()
    }

    #[test]
    fn test_record_and_generation() -> Result<()> {
        let (_td, root) = tempdir()?;
        assert_eq!(read_record(&root)?, None);
        let record = BootRecord {
            generation: 3,
            deployments: set(&["a", "b"]),
        };
        write_record(&root, &record)?;
        assert_eq!(read_record(&root)?, Some(record));

        assert_eq!(read_generation(&root)?, None);
        write_generation(&root, 7)?;
        assert_eq!(read_generation(&root)?, Some(7));
        Ok(())
    }

    #[test]
    fn test_is_stale() {
        // Nothing known yet
        assert!(!is_stale(None, None));
        assert!(!is_stale(Some(2), None));
        // Predates the record, or another boot partition
        assert!(is_stale(None, Some(1)));
        assert!(is_stale(Some(1), Some(2)));
        assert!(!is_stale(Some(2), Some(2)));
        // Ahead of the record, after a crash before writing it
        assert!(!is_stale(Some(3), Some(2)));
    }

    #[test]
    fn test_type1_entries() -> Result<()> {
        let (_td, boot) = tempdir()?;
        // No entries directories at all, as on an ESP that bootc never
        // wrote entries to
        assert!(type1_entries(&boot)?.is_empty());
        let [a, b, c, d] = [1, 2, 3, 4].map(fake_digest_version);
        let entry = |verity: &str| {
            format!("title t\nversion 1\nlinux /vmlinuz\noptions rw composefs={verity}\n")
        };
        for (path, contents) in [
            ("loader/entries/bootc_a.conf", entry(&a)),
            ("loader/entries.staged/bootc_b.conf", entry(&b)),
            // Not bootc's, or not parsable
            ("loader/entries/other.conf", entry(&c)),
            ("loader/entries/bootc_broken.conf", "title broken\n".into()),
            ("loader/entries/bootc_a.conf.bootc-tmp", entry(&d)),
        ] {
            write(&boot, path, &contents)?;
        }
        assert_eq!(
            type1_entries(&boot)?,
            BTreeMap::from([
                (a, vec![Utf8PathBuf::from("loader/entries/bootc_a.conf")]),
                (
                    b,
                    vec![Utf8PathBuf::from("loader/entries.staged/bootc_b.conf")]
                ),
            ])
        );
        Ok(())
    }

    #[test]
    fn test_plan() {
        let none = BTreeSet::new();
        let ab = set(&["a", "b"]);
        let bc = set(&["b", "c"]);
        let record = |generation, deployments: &[&str]| BootRecord {
            generation,
            deployments: set(deployments),
        };

        // A fresh system, or one with a single ESP
        assert_eq!(
            plan(None, &ab, None, &[], &none, false),
            Plan::Mirror { generation: 1 }
        );
        assert_eq!(
            plan(Some(4), &ab, Some(&record(4, &["a"])), &[], &none, false),
            Plan::Mirror { generation: 5 }
        );

        // Targets in step: what the source dropped since the last sync goes
        // from them too, such as a staged deployment that another replaced.
        let r = record(4, &["a", "c"]);
        assert_eq!(
            plan(
                Some(4),
                &ab,
                Some(&r),
                &[(Some(4), &set(&["a", "c"])), (Some(2), &none)],
                &set(&["c"]),
                false
            ),
            Plan::Mirror { generation: 5 }
        );

        // Older than the record, as when the disk with the newer boot
        // partition is gone, or than another boot partition
        let r = record(6, &["c"]);
        assert_eq!(
            plan(Some(4), &ab, Some(&r), &[], &none, false),
            Plan::Stale { newer: None }
        );
        assert_eq!(
            plan(
                Some(4),
                &ab,
                Some(&r),
                &[(Some(3), &none), (Some(6), &bc)],
                &none,
                false
            ),
            Plan::Stale { newer: Some(1) }
        );
        assert_eq!(
            plan(None, &ab, None, &[(Some(1), &bc)], &none, false),
            Plan::Stale { newer: Some(0) }
        );

        // A target with entries for a deployment that still exists and that
        // neither the source nor the record knows: from before generations,
        // or a change that it did not get to sync
        assert_eq!(
            plan(None, &ab, None, &[(None, &bc)], &set(&["c"]), false),
            Plan::Diverged {
                target: 0,
                deployments: vec!["c".into()]
            }
        );
        assert_eq!(
            plan(
                Some(4),
                &ab,
                Some(&record(4, &["a", "b"])),
                &[(Some(4), &bc)],
                &set(&["c"]),
                false
            ),
            Plan::Diverged {
                target: 0,
                deployments: vec!["c".into()]
            }
        );
        // ... unless the deployment is gone already
        assert_eq!(
            plan(None, &ab, None, &[(None, &bc)], &none, false),
            Plan::Mirror { generation: 1 }
        );

        // At install, the source wins.
        assert_eq!(
            plan(
                None,
                &ab,
                Some(&record(6, &["c"])),
                &[(Some(7), &bc)],
                &set(&["c"]),
                true
            ),
            Plan::Mirror { generation: 8 }
        );
    }

    #[test]
    fn test_named_after_contents() {
        for (path, expected) in [
            ("EFI/Linux/bootc_composefs-abc/vmlinuz", true),
            ("EFI/Linux/bootc/bootc_composefs-abc.efi", true),
            (
                "EFI/Linux/bootc/bootc_composefs-abc.efi.extra.d/x.addon.efi",
                false,
            ),
            ("loader/addons/bootc_composefs-x.addon.efi", false),
            ("loader/entries/bootc_a.conf", false),
        ] {
            assert_eq!(
                named_after_contents(Utf8Path::new(path)),
                expected,
                "{path}"
            );
        }
    }

    /// The mirror makes bootc's paths match and leaves the rest alone.
    #[test]
    fn test_mirror() -> Result<()> {
        let (_src_td, src) = tempdir()?;
        let (_dst_td, dst) = tempdir()?;
        for (path, contents) in [
            ("EFI/Linux/bootc_composefs-b/vmlinuz", "kernel b"),
            ("EFI/Linux/bootc_composefs-b/initrd", "initrd b"),
            ("EFI/Linux/bootc/bootc_composefs-c.efi", "uki c"),
            (
                "EFI/Linux/bootc/bootc_composefs-c.efi.extra.d/x.addon.efi",
                "addon x",
            ),
            ("loader/addons/bootc_composefs-global.addon.efi", "addon"),
            ("loader/entries/bootc_b.conf", "entry b"),
            ("loader/entries/bootc_c.conf", "entry c"),
            ("loader/entries.staged/bootc_d.conf", "entry d"),
            ("loader/bootc-generation", "4\n"),
            // Left over from a crash
            ("EFI/Linux/bootc/bootc_composefs-c.efi.bootc-tmp", "uk"),
            // Not ours
            ("loader/entries/other.conf", "src other"),
        ] {
            write(&src, path, contents)?;
        }
        for (path, contents) in [
            // Stale
            ("EFI/Linux/bootc_composefs-a/vmlinuz", "kernel a"),
            ("EFI/Linux/bootc_composefs-b/initrd.old", "old initrd b"),
            ("EFI/Linux/bootc/bootc_composefs-a.efi", "uki a"),
            (
                "EFI/Linux/bootc/bootc_composefs-c.efi.extra.d/y.addon.efi",
                "addon y",
            ),
            ("loader/entries/bootc_a.conf", "entry a"),
            ("loader/entries/bootc_b.conf", "old entry b"),
            // Of a deployment that is gone
            ("EFI/Linux/bootc/bootc_composefs-z.efi", "uki z"),
            ("loader/entries/bootc_z.conf", "entry z"),
            // Left over from a crash
            ("loader/entries/bootc_c.conf.bootc-tmp", "entr"),
            ("loader/bootc-generation.bootc-tmp", "3"),
            ("loader/bootc-generation", "2\n"),
            // Not ours
            ("EFI/Linux/other.efi", "other uki"),
            ("EFI/BOOT/BOOTX64.EFI", "shim"),
            ("loader/entries/other.conf", "dst other"),
            ("loader/loader.conf", "timeout 3"),
        ] {
            write(&dst, path, contents)?;
        }

        let gone = deployment_paths("z", &[Utf8PathBuf::from("loader/entries/bootc_z.conf")]);
        assert_eq!(
            gone,
            [
                "loader/entries/bootc_z.conf",
                "EFI/Linux/bootc_composefs-z",
                "EFI/Linux/bootc/bootc_composefs-z.efi",
                "EFI/Linux/bootc/bootc_composefs-z.efi.extra.d",
            ]
            .map(Utf8PathBuf::from)
        );
        mirror(&src, &dst, &gone)?;

        for owned in &OWNED {
            let src_paths = owned.paths(&src)?;
            let src_paths = src_paths.iter().filter(|p| !is_tmp(p.as_str()));
            assert!(src_paths.eq(owned.paths(&dst)?.iter()));
        }
        for (path, contents) in [
            ("loader/entries/bootc_b.conf", "entry b"),
            ("loader/entries/bootc_c.conf", "entry c"),
            ("EFI/Linux/bootc/bootc_composefs-c.efi", "uki c"),
            (
                "EFI/Linux/bootc/bootc_composefs-c.efi.extra.d/x.addon.efi",
                "addon x",
            ),
        ] {
            assert_eq!(dst.read_to_string(path)?, contents, "{path}");
        }
        assert_eq!(read_generation(&dst)?, Some(4));
        for path in [
            "EFI/Linux/bootc_composefs-a",
            "EFI/Linux/bootc_composefs-b/initrd.old",
            "EFI/Linux/bootc/bootc_composefs-a.efi",
            "EFI/Linux/bootc/bootc_composefs-c.efi.extra.d/y.addon.efi",
            "loader/entries/bootc_a.conf",
            "loader/entries/bootc_z.conf",
            "EFI/Linux/bootc/bootc_composefs-z.efi",
            "loader/entries/bootc_c.conf.bootc-tmp",
            "loader/bootc-generation.bootc-tmp",
            "EFI/Linux/bootc/bootc_composefs-c.efi.bootc-tmp",
        ] {
            assert!(!dst.exists(path), "{path}");
        }
        for (path, contents) in [
            ("EFI/Linux/other.efi", "other uki"),
            ("EFI/BOOT/BOOTX64.EFI", "shim"),
            ("loader/entries/other.conf", "dst other"),
            ("loader/loader.conf", "timeout 3"),
        ] {
            assert_eq!(dst.read_to_string(path)?, contents, "{path}");
        }

        // Without staged entries in the source, they go from the target too.
        src.remove_dir_all("loader/entries.staged")?;
        mirror(&src, &dst, &[])?;
        assert!(!dst.exists("loader/entries.staged"));
        Ok(())
    }
}
