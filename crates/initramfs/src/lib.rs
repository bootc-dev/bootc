//! Mount helpers for bootc-initramfs

use std::{
    ffi::OsString,
    fmt::Debug,
    io::ErrorKind,
    os::fd::{AsFd, AsRawFd, OwnedFd},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use bootc_mount::mountinfo::{self, Mount};
use bootc_utils::{EfiError, read_uefi_var_byte};
use cap_std_ext::{cap_std::ambient_authority, dirext::CapStdExtDirExt};
use clap::Parser;
use rustix::{
    fs::{CWD, FileType, Mode, OFlags, major, minor, mkdirat, openat, stat, symlink},
    io::Errno,
    mount::{
        FsMountFlags, MountAttrFlags, OpenTreeFlags, UnmountFlags, fsconfig_create,
        fsconfig_set_string, fsmount, open_tree, unmount,
    },
    path,
};

use serde::{Deserialize, Serialize};

use composefs::{
    fsverity::{CompareVerityError, FsVerityHashValue, MeasureVerityError, Sha512HashValue},
    mount::{FsHandle, MountOptions},
    mountcompat::{overlayfs_set_fd, overlayfs_set_lower_and_data_fds, prepare_mount},
    repository::{ImageNotFound, IntegrityPolicy, Repository, VerityState},
};
use composefs_boot::cmdline::{ComposefsCmdline, KARG_COMPOSEFS_DIGEST, KARG_V2};
use composefs_ctl::composefs;
use composefs_ctl::composefs_boot;

use fn_error_context::context;

use linux_kernel_cmdline::utf8::Cmdline;

// mount_setattr syscall support
const MOUNT_ATTR_RDONLY: u64 = 0x00000001;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Set mount attributes using mount_setattr syscall
#[context("Setting mount attributes")]
#[allow(unsafe_code)]
fn mount_setattr(fd: impl AsFd, flags: libc::c_int, attr: &MountAttr) -> Result<()> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_fd().as_raw_fd(),
            c"".as_ptr(),
            flags,
            attr as *const MountAttr,
            std::mem::size_of::<MountAttr>(),
        )
    };
    if ret == -1 {
        Err(std::io::Error::last_os_error())?;
    }
    Ok(())
}

/// Set a detached mount tree read-only without reopening its path.
#[context("Setting mount readonly")]
pub fn set_mount_readonly(fd: impl AsFd) -> Result<()> {
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    mount_setattr(fd, libc::AT_EMPTY_PATH, &attr)
}

/// Set a mount and every mount below it read-only.
#[context("Setting mount tree readonly")]
pub fn set_mount_tree_readonly(fd: impl AsFd) -> Result<()> {
    let attr = MountAttr {
        attr_set: MOUNT_ATTR_RDONLY,
        attr_clr: 0,
        propagation: 0,
        userns_fd: 0,
    };
    mount_setattr(fd, libc::AT_EMPTY_PATH | libc::AT_RECURSIVE, &attr)
}

/// Types of mounts supported by the configuration
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum MountType {
    /// No mount; "root" is an alias meaning this dir is part of the root mount
    #[serde(alias = "root")]
    None,
    /// Bind mount
    Bind,
    /// Overlay mount
    Overlay,
    /// Transient mount; "volatile" is an alias (Unix convention for tmpfs)
    #[serde(alias = "volatile")]
    Transient,
}

#[derive(Debug, Default, Deserialize, PartialEq)]
struct RootConfig {
    #[serde(default)]
    transient: bool,
}

/// Configuration for mount operations
#[derive(Debug, Default, Deserialize, PartialEq)]
pub struct MountConfig {
    /// The type of mount to use
    pub mount: Option<MountType>,
    #[serde(default)]
    /// Whether this mount should be transient (temporary)
    pub transient: bool,
}

/// The setup-root configuration, see `bootc-setup-root-conf(5)`.
#[derive(Debug, Deserialize, Default, PartialEq)]
pub struct Config {
    /// How `/etc` is mounted
    #[serde(default)]
    pub etc: MountConfig,
    /// How `/var` is mounted
    #[serde(default)]
    pub var: MountConfig,
    #[serde(default)]
    root: RootConfig,
}

/// Default path to the setup-root configuration file, relative to the booted root.
pub const SETUP_ROOT_CONF_PATH: &str = "/usr/lib/composefs/setup-root-conf.toml";

/// Read [`SETUP_ROOT_CONF_PATH`] inside of `root_mnt_path` to get the
/// mount type for /etc
pub fn get_etc_mount_type(root_mnt_path: &cap_std_ext::cap_std::fs::Dir) -> Result<MountType> {
    let text = root_mnt_path
        .read_to_string_optional(SETUP_ROOT_CONF_PATH.strip_prefix("/").unwrap())
        .with_context(|| format!("Could not read {SETUP_ROOT_CONF_PATH}"))?;

    let Some(text) = text else {
        // bind is the default mount type
        return Ok(MountType::Bind);
    };

    let config: Config =
        toml::from_str(&text).with_context(|| format!("Parsing {SETUP_ROOT_CONF_PATH} as toml"))?;

    match config.etc.mount {
        Some(m_type) => Ok(m_type),
        None => {
            if config.etc.transient {
                Ok(MountType::Transient)
            } else {
                Ok(MountType::Bind)
            }
        }
    }
}

/// Returns `true` if the configuration at `path` requests a transient `/etc`
/// overlay.  Used by the systemd generator to decide whether to emit the
/// SELinux relabel unit *before* those mounts exist (the generator runs before
/// `local-fs.target`).
///
/// Returns `false` if the file is absent or unreadable (safe default: no unit
/// emitted for non-transient systems).
pub fn config_has_transient_submounts(path: &std::path::Path) -> bool {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            tracing::debug!("Could not read {}: {e:#}", path.display());
            return false;
        }
    };
    let config: Config = match toml::from_str(&text) {
        Ok(c) => c,
        Err(e) => {
            tracing::debug!("Could not parse {}: {e:#}", path.display());
            return false;
        }
    };
    // Only /etc overlay triggers the relabel unit.
    let is_transient = |mc: &MountConfig| match mc.mount {
        Some(mt) => mt == MountType::Transient,
        None => mc.transient,
    };
    is_transient(&config.etc)
}

/// Command-line arguments
#[derive(Parser, Debug)]
pub struct Args {
    #[arg(help = "Execute this command (for testing)")]
    /// Execute this command (for testing)
    pub cmd: Vec<OsString>,

    #[arg(
        long,
        default_value = "/sysroot",
        help = "sysroot directory in initramfs"
    )]
    /// sysroot directory in initramfs
    pub sysroot: PathBuf,

    #[arg(
        long,
        default_value = "/usr/lib/composefs/setup-root-conf.toml",
        help = "Config path (for testing)"
    )]
    /// Config path (for testing)
    pub config: PathBuf,

    // we want to test in a userns, but can't mount erofs there
    #[arg(long, help = "Bind mount root-fs from (for testing)")]
    /// Bind mount root-fs from (for testing)
    pub root_fs: Option<PathBuf>,

    #[arg(long, help = "Kernel commandline args (for testing)")]
    /// Kernel commandline args (for testing)
    pub cmdline: Option<Cmdline<'static>>,

    #[arg(long, help = "Mountpoint (don't replace sysroot, for testing)")]
    /// Mountpoint (don't replace sysroot, for testing)
    pub target: Option<PathBuf>,
}

/// Wrapper around [`composefs::mount::mount_at`]
pub fn mount_at_wrapper(
    fs_fd: impl AsFd,
    dirfd: impl AsFd,
    path: impl path::Arg + Debug + Clone,
) -> Result<()> {
    composefs::mount::mount_at(fs_fd, dirfd, path.clone())
        .with_context(|| format!("Mounting at path {path:?}"))
}

/// Wrapper around [`rustix::fs::openat`]
#[context("Opening dir {name:?}")]
pub fn open_dir(dirfd: impl AsFd, name: impl AsRef<Path> + Debug) -> Result<OwnedFd> {
    let res = openat(
        dirfd,
        name.as_ref(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    );

    Ok(res?)
}

#[context("Ensure dir")]
fn ensure_dir(dirfd: impl AsFd, name: &str, mode: Option<rustix::fs::Mode>) -> Result<OwnedFd> {
    match mkdirat(dirfd.as_fd(), name, mode.unwrap_or(0o700.into())) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(err) => Err(err).with_context(|| format!("Creating dir {name}"))?,
    }

    open_dir(dirfd, name)
}

#[context("Bind mounting to path {path}")]
fn bind_mount(fd: impl AsFd, path: &str) -> Result<OwnedFd> {
    let res = open_tree(
        fd.as_fd(),
        path,
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH,
    );

    Ok(res?)
}

/// Mount a tmpfs to use as the upper layer for an overlay.
///
/// TODO: sync these options with systemd's root mounting, there's some tweaks there for default tmpfs
/// and we may want to make this configurable anyways i nthe future
///
/// See <https://github.com/containers/bootc/issues/1992>.
#[context("Mounting tmpfs for overlay")]
fn mount_tmpfs_for_overlay() -> Result<OwnedFd> {
    let tmpfs = FsHandle::open("tmpfs")?;
    fsconfig_create(tmpfs.as_fd())?;
    Ok(fsmount(
        tmpfs.as_fd(),
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::empty(),
    )?)
}

/// Build an overlayfs fsmount fd from an existing state dir (upper+work).
/// The merged view takes its dir metadata from the upper, hence the explicit
/// upper mode. The work dir is kernel-internal; 0700 is fine.
/// See: <https://github.com/composefs/composefs-rs/issues/287>
pub fn build_overlay_fd(
    base: impl AsFd,
    state: impl AsFd,
    source: &str,
    upper_mode: rustix::fs::Mode,
    mount_attr_flags: Option<MountAttrFlags>,
) -> Result<OwnedFd> {
    let upper = ensure_dir(state.as_fd(), "upper", Some(upper_mode))?;
    let work = ensure_dir(state.as_fd(), "work", Some(0o700.into()))?;

    let overlayfs = FsHandle::open("overlay")?;
    fsconfig_set_string(overlayfs.as_fd(), "source", source)?;
    overlayfs_set_fd(overlayfs.as_fd(), "workdir", work.as_fd())?;
    overlayfs_set_fd(overlayfs.as_fd(), "upperdir", upper.as_fd())?;
    overlayfs_set_lower_and_data_fds(&overlayfs, base.as_fd(), &[])?;
    fsconfig_create(overlayfs.as_fd())?;
    Ok(fsmount(
        overlayfs.as_fd(),
        FsMountFlags::FSMOUNT_CLOEXEC,
        mount_attr_flags.unwrap_or(MountAttrFlags::empty()),
    )?)
}

/// Mount a persistent state directory as an overlay on top of `base`,
/// attaching the result immediately at `.` relative to `base`.
#[context("Mounting state as overlay")]
fn overlay_state(
    base: impl AsFd,
    state: impl AsFd,
    source: &str,
    mount_attr_flags: Option<MountAttrFlags>,
) -> Result<()> {
    let fs = build_overlay_fd(&base, state, source, 0o755.into(), mount_attr_flags)?;
    mount_at_wrapper(fs, base, ".").context("Moving mount")
}

/// Creates a transient overlayfs with the passed-in fd as the lowerdir.
///
/// Returns a detached (not yet attached) `OwnedFd` for the overlay mount.
/// The caller is responsible for attaching it to the filesystem tree.
///
/// `source` is used verbatim as the overlay's `source` fsconfig option and
/// appears in `/proc/self/mountinfo`.  For the composefs root, pass
/// `"transient:composefs=<digest_hex>"` so that `composefs_booted()` can
/// recover the verity digest from the mount source after switch-root.  For
/// non-root transient mounts (e.g. `/usr`, `/var`) pass `"transient"`.
///
/// The SELinux label on `/` is fixed after boot by
/// `bootc-early-overlay-relabel.service`; no initramfs-side xattr write is
/// needed (kernel `fs_use_trans tmpfs` relabeling at policy-load time would
/// overwrite anything written here).
#[context("Creating transient overlayfs")]
pub fn overlay_transient(
    base: impl AsFd,
    source: &str,
    mount_attr_flags: Option<MountAttrFlags>,
) -> Result<OwnedFd> {
    let tmpfs = mount_tmpfs_for_overlay()?;
    let state = prepare_mount(tmpfs)?;
    // The merged dir metadata comes from the upper, so match the lower root
    let stat = rustix::fs::fstat(base.as_fd())?;
    let upper_mode = rustix::fs::Mode::from_raw_mode(stat.st_mode);
    build_overlay_fd(base, state, source, upper_mode, mount_attr_flags)
}

#[context("Opening rootfs")]
fn open_root_fs(path: &Path) -> Result<OwnedFd> {
    let rootfs = open_tree(
        CWD,
        path,
        OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC,
    )?;

    set_mount_readonly(&rootfs)?;

    Ok(rootfs)
}

/// Shown when a strict `composefs=` boot finds a root filesystem without
/// fs-verity support, e.g. ext4 made without `-O verity` by another tool.
const STRICT_BOOT_WITHOUT_FSVERITY_HELP: &str = "This boot entry requires fs-verity \
(its composefs= argument has no '?'), but the root filesystem does not support it (for \
example ext4 created without '-O verity'). To boot, select the previous deployment in \
the boot menu, or add '?' right after 'composefs=' (or 'composefs.digest=') in this \
entry's kernel command line, which boots without fs-verity enforcement. To enforce \
fs-verity, reinstall onto a filesystem with fs-verity enabled";

/// Whether `error` comes from a filesystem that cannot do fs-verity at all.
fn is_fsverity_unsupported(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<CompareVerityError>(),
        Some(CompareVerityError::Measure(
            MeasureVerityError::FilesystemNotSupported
        ))
    )
}

/// Prepares a floating mount for composefs and returns the fd
///
/// # Arguments
/// * sysroot                - fd for /sysroot
/// * name                   - Expected fs-verity digest of the EROFS image
/// * allow_missing_fsverity - Whether to allow mount without fsverity support
#[context("Mounting composefs image")]
pub fn mount_composefs_image(
    sysroot: &OwnedFd,
    name: &str,
    allow_missing_fsverity: bool,
) -> Result<OwnedFd> {
    let digest = Sha512HashValue::from_hex(name).context("Parsing composefs digest")?;
    // Use open_upgrade to handle upgrades from older composefs-rs versions
    // that lack meta.json: it infers the algorithm and verity mode from
    // existing objects, writes meta.json, and opens normally.
    let (mut repo, _upgraded) = Repository::<Sha512HashValue>::open_upgrade(sysroot, "composefs")?;
    // The cmdline decides the mode, not the repository's mutable metadata:
    // meta.json lives on the same unverified filesystem as the images, and
    // older installs can legitimately have written it without fs-verity.
    // The explicit policy is final for this handle.
    let verity = if allow_missing_fsverity {
        // Missing fs-verity is tolerated, but an image whose digest can be
        // measured still has to match.
        VerityState::Disabled
    } else {
        // fs-verity is required on the image and on every object it serves.
        VerityState::Enabled
    };
    repo.set_integrity_policy(IntegrityPolicy::Explicit(verity))?;
    // mount_digest only ever looks at images/<digest>, never at named refs.
    let rootfs = repo
        .mount_digest(&digest, &MountOptions::default())
        .map_err(|error| {
            if !allow_missing_fsverity && is_fsverity_unsupported(&error) {
                error.context(STRICT_BOOT_WITHOUT_FSVERITY_HELP)
            } else {
                error
            }
        })?;

    set_mount_readonly(&rootfs)?;

    Ok(rootfs)
}

fn parse_composefs_candidates(cmdline: &str) -> Result<Vec<ComposefsCmdline<Sha512HashValue>>> {
    let mut candidates = Vec::new();
    let mut seen_legacy = false;

    // Parse the cmdline with the kernel parser so quoted parameters remain a
    // single parameter. setup_root checks that all candidates agree on policy.
    for parameter in Cmdline::from(cmdline).iter() {
        let key = parameter.key();
        if &*key != KARG_COMPOSEFS_DIGEST && &*key != KARG_V2 {
            continue;
        }

        let value = parameter
            .value()
            .ok_or_else(|| anyhow::anyhow!("{key}= composefs kernel argument has no value"))?;
        if &*key == KARG_V2 {
            anyhow::ensure!(
                !seen_legacy,
                "duplicate {KARG_V2}= composefs kernel argument"
            );
            seen_legacy = true;
        }

        let parameter = format!("{key}={value}");
        let Some(candidate) = ComposefsCmdline::<Sha512HashValue>::from_cmdline(&parameter)? else {
            continue;
        };
        // A boot artifact names one image per EROFS format, and staging checks
        // each against the container image. The command line seen here is not
        // only that artifact's: systemd-stub appends SMBIOS strings and UKI
        // addons to a UKI's own. A second image of a format is therefore not
        // a fallback to try, but a conflict.
        let same_format = |other: &&ComposefsCmdline<Sha512HashValue>| {
            std::mem::discriminant(*other) == std::mem::discriminant(&candidate)
        };
        if let Some(other) = candidates.iter().find(same_format) {
            anyhow::ensure!(
                other == &candidate,
                "conflicting composefs kernel arguments: {} and {}",
                other.to_cmdline_arg(),
                candidate.to_cmdline_arg()
            );
            continue;
        }
        candidates.push(candidate);
    }
    Ok(candidates)
}

fn select_composefs_candidate<T>(
    candidates: &[ComposefsCmdline<Sha512HashValue>],
    mut mount: impl FnMut(&ComposefsCmdline<Sha512HashValue>) -> Result<Option<T>>,
) -> Result<(T, ComposefsCmdline<Sha512HashValue>)> {
    for candidate in candidates {
        if let Some(mounted) = mount(candidate)? {
            return Ok((mounted, candidate.clone()));
        }
    }
    let tried = candidates
        .iter()
        .map(|candidate| candidate.digest().to_hex())
        .collect::<Vec<_>>()
        .join(", ");
    anyhow::bail!("no composefs image found (tried: {tried})")
}

fn mount_composefs_candidate(
    sysroot: &OwnedFd,
    candidate: &ComposefsCmdline<Sha512HashValue>,
    allow_missing_fsverity: bool,
) -> Result<Option<OwnedFd>> {
    // A candidate must not relax the fs-verity policy selected for this boot.
    if candidate.is_insecure() && !allow_missing_fsverity {
        anyhow::bail!(
            "composefs candidate requests insecure fs-verity, but the boot policy is strict"
        );
    }

    match mount_composefs_image(
        sysroot,
        &candidate.digest().to_hex(),
        allow_missing_fsverity,
    ) {
        Ok(rootfs) => Ok(Some(rootfs)),
        Err(error) if error.downcast_ref::<ImageNotFound>().is_some() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Mounts a subdirectory with the specified configuration
#[context("Mounting subdirectory")]
pub fn mount_subdir(
    new_root: impl AsFd,
    state: impl AsFd,
    subdir: &str,
    config: MountConfig,
    default: MountType,
) -> Result<()> {
    let mount_type = match config.mount {
        Some(mt) => mt,
        None => match config.transient {
            true => MountType::Transient,
            false => default,
        },
    };

    match mount_type {
        MountType::None => Ok(()),
        MountType::Bind => Ok(mount_at_wrapper(
            bind_mount(&state, subdir)?,
            &new_root,
            subdir,
        )?),
        MountType::Overlay => overlay_state(
            open_dir(&new_root, subdir)?,
            open_dir(&state, subdir)?,
            "overlay",
            None,
        ),
        MountType::Transient => {
            // For subdirectory transient mounts, create the overlay and immediately
            // attach it at the subdirectory path in new_root.
            let subdir_fd = open_dir(&new_root, subdir)?;
            let overlay_fd = overlay_transient(subdir_fd.as_fd(), "transient", None)?;
            mount_at_wrapper(overlay_fd, &new_root, subdir)
        }
    }
}

/// What a block device is stacked on, according to its `slaves` in sysfs
#[derive(Debug)]
enum Slaves {
    /// Nothing, as for a partition
    None,
    /// One or more devices on a single disk; the first of them
    OneDisk(String),
    /// Devices on more than one disk, as for RAID or LVM across disks
    SeveralDisks,
}

fn read_devnum(device: &Path) -> Result<String> {
    let path = device.join("dev");
    let devnum =
        std::fs::read_to_string(&path).with_context(|| format!("Reading {}", path.display()))?;
    Ok(devnum.trim().to_owned())
}

fn whole_disk(device: &Path) -> Result<String> {
    if device.join("partition").try_exists()? {
        read_devnum(&device.join(".."))
    } else {
        read_devnum(device)
    }
}

fn slaves(sysfs: &Path, devnum: &str) -> Result<Slaves> {
    let dir = sysfs.join("dev/block").join(devnum).join("slaves");
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Slaves::None),
        Err(e) => return Err(e).with_context(|| format!("Reading {}", dir.display())),
    };

    let mut first: Option<(String, String)> = None;
    for entry in entries {
        let slave = entry?.path();
        let disk = whole_disk(&slave)?;
        match &first {
            None => first = Some((read_devnum(&slave)?, disk)),
            Some((_, first_disk)) if *first_disk == disk => {}
            Some(_) => return Ok(Slaves::SeveralDisks),
        }
    }

    Ok(first.map_or(Slaves::None, |(devnum, _)| Slaves::OneDisk(devnum)))
}

/// Follows a stacked block device, such as an unlocked LUKS volume or an LVM
/// logical volume, down to the partition it sits on, the same way systemd's
/// get_block_device_harder() does for a root filesystem that isn't an
/// overlay. A device stacked on more than one disk is returned as it is.
fn originating_device(sysfs: &Path, devnum: &str) -> Result<String> {
    let mut current = devnum.to_owned();
    loop {
        match slaves(sysfs, &current)? {
            Slaves::None => return Ok(current),
            Slaves::OneDisk(next) => current = next,
            Slaves::SeveralDisks => return Ok(devnum.to_owned()),
        }
    }
}

/// The source of the last mount on `target`, when it is under /dev.
fn device_source<'a>(mounts: &'a [Mount], target: &Path) -> Option<&'a Path> {
    let mount = mounts.iter().rfind(|m| m.mountpoint == target)?;
    let source = Path::new(mount.source.as_deref()?);
    source.starts_with("/dev").then_some(source)
}

/// Whether the btrfs filesystem on `devnum` sits on other devices too: its
/// mount source names only one of them, so it has no one disk.
fn on_several_devices(sysfs: &Path, devnum: &str) -> Result<bool> {
    let device = std::fs::read_link(sysfs.join("dev/block").join(devnum))?;
    let Some(name) = device.file_name() else {
        return Ok(false);
    };
    let filesystems = match std::fs::read_dir(sysfs.join("fs/btrfs")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => Err(e)?,
    };
    for fs in filesystems {
        let fs = fs?.path();
        if fs.join("devices").join(name).try_exists()? {
            // devinfo lists every member, also those missing from a degraded mount
            return Ok(std::fs::read_dir(fs.join("devinfo"))?.count() > 1);
        }
    }
    Ok(false)
}

#[context("GPT workaround")]
/// Workaround for /dev/gpt-auto-root
pub fn gpt_workaround(sysroot: &Path) -> Result<()> {
    // https://github.com/systemd/systemd/issues/35017
    let devnum = match stat("/dev/gpt-auto-root") {
        Ok(r) => r.st_rdev,
        // With root=, the device behind the mounted sysroot, as ostree-prepare-root does
        Err(e) if e.kind() == ErrorKind::NotFound => stat(sysroot)?.st_dev,
        Err(e) => Err(e)?,
    };
    // An anonymous device, e.g. a btrfs subvolume or a network filesystem:
    // take the block device the filesystem was mounted from, if any
    let devnum = if major(devnum) == 0 {
        let mounts = mountinfo::read_self()?;
        let source = device_source(&mounts, sysroot).and_then(|s| stat(s).ok());
        let Some(source) =
            source.filter(|s| FileType::from_raw_mode(s.st_mode) == FileType::BlockDevice)
        else {
            return Ok(());
        };
        // Like systemd, find no disk for a filesystem on several devices
        let devnum = format!("{}:{}", major(source.st_rdev), minor(source.st_rdev));
        if on_several_devices(Path::new("/sys"), &devnum)? {
            return Ok(());
        }
        source.st_rdev
    } else {
        devnum
    };

    // systemd-gpt-auto-generator takes the device named by volatile-root as it
    // is, without looking beneath dm-crypt as it does for a real root
    // filesystem, and looks for the ESP and XBOOTLDR partitions on its disk.
    let device = originating_device(
        Path::new("/sys"),
        &format!("{}:{}", major(devnum), minor(devnum)),
    )?;
    let target = format!("/dev/block/{device}");
    // Handle the case where the symlink was already created before bootc
    // runs, e.g. by ostree-prepare-root
    // (https://github.com/ostreedev/ostree/pull/3608).
    match symlink(target, "/run/systemd/volatile-root") {
        Ok(()) | Err(Errno::EXIST) => Ok(()),
        Err(err) => Err(err).context("Creating /run/systemd/volatile-root"),
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ComposefsBootState {
    pub secure_boot: bool,
}

impl ComposefsBootState {
    fn new() -> Result<Self> {
        let s = Self {
            secure_boot: secure_boot_status()?,
        };

        Ok(s)
    }
}

/// Created by the initramfs relative to `/run`
/// Contains serialized [`ComposefsBootState`]
pub const COMPOSEFS_STATE_FILE: &str = "composefs-booted";

const SECURE_BOOT_EFIVAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";

#[context("Checking secure boot status")]
fn secure_boot_status() -> Result<bool> {
    match read_uefi_var_byte(SECURE_BOOT_EFIVAR) {
        Ok(v) => Ok(v == 1),
        Err(EfiError::SystemNotUEFI) | Err(EfiError::MissingVar) => Ok(false),
        Err(e) => anyhow::bail!("Reading {SECURE_BOOT_EFIVAR}: {e:?}"),
    }
}

/// Sets up /sysroot for switch-root
#[context("Setting up /sysroot")]
pub fn setup_root(args: Args) -> Result<()> {
    let config = match std::fs::read_to_string(args.config) {
        Ok(text) => toml::from_str(&text)?,
        Err(err) if err.kind() == ErrorKind::NotFound => Config::default(),
        Err(err) => Err(err)?,
    };

    let sysroot = open_dir(CWD, &args.sysroot)
        .with_context(|| format!("Failed to open sysroot {:?}", args.sysroot))?;

    let cmdline = args
        .cmdline
        .unwrap_or(Cmdline::from_proc().context("Failed to read cmdline")?);

    // Auto-detect systemd.volatile=state: if the kernel cmdline requests a
    // volatile /var via the systemd fstab-generator, skip our initramfs
    // bind-mount of /var from the deployment state directory.  This leaves
    // /var as an empty directory from the composefs image so that
    // systemd-fstab-generator can mount a fresh tmpfs there at local-fs.target.
    // An explicit `[var] mount = "none"` in setup-root-conf.toml has the same
    // effect; the cmdline check is a convenience so users only need the kargs.d
    // entry without also editing setup-root-conf.toml.
    let config = {
        let mut config = config;
        // value_of returns None for a missing key, Some("") for a bare flag,
        // or Some("state") / Some("overlay") / Some("yes") for key=value form.
        let volatile_val = cmdline.value_of("systemd.volatile");
        let var_volatile = matches!(volatile_val, Some("state") | Some("overlay"));
        if var_volatile && config.var.mount.is_none() && !config.var.transient {
            tracing::debug!(
                "systemd.volatile={} detected; skipping /var state bind-mount",
                volatile_val.unwrap_or("")
            );
            config.var.mount = Some(MountType::None);
        }
        config
    };

    let candidates =
        parse_composefs_candidates(&cmdline).context("Failed to parse composefs cmdline")?;
    if candidates.is_empty() {
        anyhow::bail!("No composefs image in cmdline");
    }
    let allow_missing_fsverity = candidates[0].is_insecure();
    if candidates
        .iter()
        .any(|candidate| candidate.is_insecure() != allow_missing_fsverity)
    {
        anyhow::bail!("composefs candidates have mixed fs-verity policy");
    }

    let (new_root, composefs_info) = match &args.root_fs {
        Some(path) => (
            open_root_fs(path).context("Failed to clone specified root fs")?,
            candidates[0].clone(),
        ),
        None => select_composefs_candidate(&candidates, |candidate| {
            mount_composefs_candidate(&sysroot, candidate, allow_missing_fsverity)
        })?,
    };

    // we need to clone this before the next step to make sure we get the old one
    let sysroot_clone = bind_mount(&sysroot, "")?;

    set_mount_readonly(&sysroot_clone)?;

    let mount_target = args.target.unwrap_or(args.sysroot.clone());

    // Ideally we build the new root filesystem together before we mount it, but that only works on
    // 6.15 and later.  Before 6.15 we can't mount into a floating tree, so mount it first.  This
    // will leave an abandoned clone of the sysroot mounted under it, but that's OK for now.
    if cfg!(feature = "pre-6.15") {
        mount_at_wrapper(&new_root, CWD, &mount_target)?;
    }

    // When transient root is enabled, place an overlay on top of the composefs.
    // On pre-6.15, since the composefs is already attached at `mount_target`,
    // the overlay is also immediately attached there.  We then open the overlay
    // via its path so that subsequent mounts target the visible merged tree.
    //
    // On 6.15+, the whole tree is assembled in floating mode; `overlay_transient`
    // returns a detached overlay fd that we can directly mount into.
    //
    // `new_root` always refers to the composefs fd; mounting via it after the
    // overlay is in place would land in the hidden lower layer.
    let transient_overlay_fd: Option<OwnedFd> = if config.root.transient {
        let overlay_fd = overlay_transient(
            &new_root,
            &format!("transient:composefs={}", composefs_info.digest().to_hex()),
            None,
        )?;

        if cfg!(feature = "pre-6.15") {
            // In pre-6.15, the composefs is already attached at `mount_target`.
            // Attach the overlay on top of it, then reopen the path to get a
            // dirfd that resolves through the overlay (not the hidden composefs).
            mount_at_wrapper(&overlay_fd, CWD, &mount_target)
                .context("Moving transient overlay onto sysroot")?;
            Some(open_dir(CWD, &mount_target).context("Opening attached overlay root")?)
        } else {
            // On 6.15+ we assemble in floating mode; use the detached overlay fd
            // directly for subsequent mounts into the tree.
            Some(overlay_fd)
        }
    } else {
        None
    };

    // When transient root is active the overlay sits on top of the composefs.
    // Mounts placed via `new_root` would land in the composefs lower layer and
    // be invisible from the running system.  Use the overlay fd for all
    // post-overlay mounts (sysroot, etc, var) so they appear in the merged view.
    let visible_root: &dyn AsFd = transient_overlay_fd
        .as_ref()
        .map_or(&new_root as &dyn AsFd, |fd| fd as &dyn AsFd);

    // Mount the physical sysroot (with the composefs repo) into the new root
    // so that `bootc status` and other tools can find it after switch-root.
    match composefs::mount::mount_at(&sysroot_clone, visible_root, "sysroot") {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(err) => Err(err)?,
    }

    // Write /run/composefs-booted with secureboot state
    let cfs_state = ComposefsBootState::new()?;

    let run = cap_std_ext::cap_std::fs::Dir::open_ambient_dir("/run", ambient_authority())
        .context("Opening /run")?;

    run.atomic_write(
        COMPOSEFS_STATE_FILE,
        serde_json::to_vec(&cfs_state)?.as_slice(),
    )
    .with_context(|| format!("Writing to {COMPOSEFS_STATE_FILE}"))?;

    // etc + var
    let state = open_dir(
        open_dir(&sysroot, "state/deploy")?,
        composefs_info.digest().to_hex(),
    )?;
    mount_subdir(visible_root, &state, "etc", config.etc, MountType::Bind)?;
    // /var is bind-mounted from the deployment state directory by default.
    // The systemd.volatile=state cmdline detection above (or an explicit
    // [var] mount = "none" in setup-root-conf.toml) can change this to
    // MountType::None, which skips the bind-mount entirely and leaves /var
    // as an empty directory from the composefs image for systemd to fill.
    mount_subdir(visible_root, &state, "var", config.var, MountType::Bind)?;

    if cfg!(not(feature = "pre-6.15")) {
        // Replace the /sysroot with the new composed root filesystem.
        // When a transient overlay is active, mount it rather than the bare
        // composefs so the running system sees the writable merged view.
        unmount(&args.sysroot, UnmountFlags::DETACH)?;
        mount_at_wrapper(visible_root, CWD, &mount_target)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, fs::File};

    use composefs::{
        fsverity::{Algorithm, CompareVerityError, MeasureVerityError, compute_verity},
        repository::RepositoryConfig,
    };

    use super::*;

    #[test]
    fn test_strict_mount_rejects_unverified_images() -> Result<()> {
        // A strict cmdline must not be overridden by the repository's insecure
        // mode, and an image under images/refs/ must not stand in for the
        // digest whatever the cmdline says. All of these are rejected before
        // anything is mounted, so this runs unprivileged and on tmpfs.
        let tmp = tempfile::tempdir()?;
        let sysroot: OwnedFd = File::open(tmp.path())?.into();
        let (repo, _) = Repository::<Sha512HashValue>::init_path(
            &sysroot,
            "composefs",
            RepositoryConfig::new(Algorithm::SHA512).set_insecure(),
        )?;
        drop(repo);
        let images = tmp.path().join("composefs/images");
        fs::create_dir_all(images.join("refs"))?;
        let data = b"unverified image";
        let digest = compute_verity::<Sha512HashValue>(data).to_hex();

        fs::write(images.join("refs").join(&digest), data)?;
        for allow_missing_fsverity in [false, true] {
            let error =
                mount_composefs_image(&sysroot, &digest, allow_missing_fsverity).unwrap_err();
            assert!(error.downcast_ref::<ImageNotFound>().is_some(), "{error:#}");
        }

        fs::write(images.join(&digest), data)?;
        let error = mount_composefs_image(&sysroot, &digest, false).unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<CompareVerityError>(),
                Some(CompareVerityError::Measure(
                    MeasureVerityError::VerityMissing | MeasureVerityError::FilesystemNotSupported
                ))
            ),
            "{error:#}"
        );
        // Only a filesystem without fs-verity support gets the recovery hint.
        assert_eq!(
            format!("{error:#}").contains(STRICT_BOOT_WITHOUT_FSVERITY_HELP),
            is_fsverity_unsupported(&error),
            "{error:#}"
        );

        let missing = Sha512HashValue::EMPTY.to_hex();
        let error = mount_composefs_image(&sysroot, &missing, false).unwrap_err();
        assert!(error.downcast_ref::<ImageNotFound>().is_some(), "{error:#}");
        Ok(())
    }

    fn parse(toml: &str) -> Config {
        toml::from_str(toml).expect("TOML parse failed")
    }

    #[test]
    fn test_config_defaults() {
        let config = parse("");
        assert_eq!(
            config,
            Config {
                etc: MountConfig {
                    mount: None,
                    transient: false
                },
                var: MountConfig {
                    mount: None,
                    transient: false
                },
                root: RootConfig { transient: false },
            }
        );
    }

    #[test]
    fn test_mounttype_none() {
        let config = parse("[etc]\nmount = \"none\"");
        assert_eq!(config.etc.mount, Some(MountType::None));
    }

    #[test]
    fn test_mounttype_root_alias() {
        let config = parse("[etc]\nmount = \"root\"");
        assert_eq!(config.etc.mount, Some(MountType::None));
    }

    #[test]
    fn test_etc_transient_flag() {
        let config = parse("[etc]\ntransient = true");
        assert_eq!(config.etc.transient, true);
        assert_eq!(config.etc.mount, None);
    }

    #[test]
    fn test_var_none() {
        // mount = "none" skips the state bind-mount; combine with
        // systemd.volatile=state karg to get a fresh tmpfs on every boot.
        let config = parse("[var]\nmount = \"none\"");
        assert_eq!(config.var.mount, Some(MountType::None));
    }

    #[test]
    fn test_root_transient() {
        let config = parse("[root]\ntransient = true");
        assert_eq!(config.root.transient, true);
    }

    #[test]
    fn test_combined_config() {
        let config = parse("[root]\ntransient = true\n[etc]\nmount = \"root\"");
        assert_eq!(config.root.transient, true);
        assert_eq!(config.etc.mount, Some(MountType::None));
    }

    fn v1(digest: Sha512HashValue, insecure: bool) -> String {
        ComposefsCmdline::new_v1(digest, insecure).to_cmdline_arg()
    }

    fn v2(digest: Sha512HashValue, insecure: bool) -> String {
        ComposefsCmdline::new_v2(digest, insecure).to_cmdline_arg()
    }

    #[test]
    fn test_composefs_candidate_priority_and_selected_state() {
        let v1_digest = Sha512HashValue::EMPTY;
        let v2_digest = Sha512HashValue::from_hex("aa".repeat(64)).unwrap();
        let cmdline = format!(
            "quiet {} {}",
            v1(v1_digest.clone(), false),
            v2(v2_digest.clone(), false)
        );
        let candidates = parse_composefs_candidates(&cmdline).unwrap();
        let (selected, selected_cmdline) = select_composefs_candidate(&candidates, |candidate| {
            Ok((candidate.digest() == &v2_digest).then_some(candidate.digest().to_hex()))
        })
        .unwrap();
        assert_eq!(selected, v2_digest.to_hex());
        assert_eq!(selected_cmdline.digest(), &v2_digest);

        let (selected, _) = select_composefs_candidate(&candidates, |candidate| {
            Ok(Some(candidate.digest().to_hex()))
        })
        .unwrap();
        assert_eq!(selected, v1_digest.to_hex());
    }

    #[test]
    fn test_composefs_candidate_parse_and_policy_errors() {
        let malformed = ["composefs=not-a-digest", "composefs.digest=v9-sha512-12:aa"];
        for cmdline in malformed {
            assert!(
                parse_composefs_candidates(cmdline).is_err(),
                "expected parse error for {cmdline:?}"
            );
        }

        let strict = parse_composefs_candidates(&v1(Sha512HashValue::EMPTY, false)).unwrap();
        let insecure = parse_composefs_candidates(&v2(Sha512HashValue::EMPTY, true)).unwrap();
        assert_ne!(strict[0].is_insecure(), insecure[0].is_insecure());
    }

    #[test]
    fn test_composefs_candidate_parser_cases() {
        let first = Sha512HashValue::EMPTY;
        let second = Sha512HashValue::from_hex("aa".repeat(64)).unwrap();
        let cases = [
            ("single v1", v1(first.clone(), false), vec![first.clone()]),
            ("single v2", v2(first.clone(), false), vec![first.clone()]),
            (
                "dual preserves cmdline order",
                format!("{} {}", v2(first.clone(), false), v1(second.clone(), false)),
                vec![first.clone(), second.clone()],
            ),
            (
                "quoted parameter",
                format!("quiet \"{}\" rw", v1(first.clone(), false)),
                vec![first.clone()],
            ),
            (
                "skips sha256 descriptor",
                format!(
                    "composefs.digest=v1-sha256-12:{} {} {}",
                    "aa".repeat(32),
                    v1(first.clone(), false),
                    v2(second.clone(), false)
                ),
                vec![first.clone(), second.clone()],
            ),
        ];

        for (name, cmdline, expected_digests) in cases {
            let candidates = parse_composefs_candidates(&cmdline)
                .unwrap_or_else(|error| panic!("{name} unexpectedly failed: {error:#}"));
            assert_eq!(
                candidates
                    .iter()
                    .map(|candidate| candidate.digest().clone())
                    .collect::<Vec<_>>(),
                expected_digests,
                "case {name}"
            );
        }

        // The same image named twice in one format is one candidate.
        let explicit_v2 = |digest: &Sha512HashValue| {
            format!("{KARG_COMPOSEFS_DIGEST}=v2-sha512-12:{}", digest.to_hex())
        };
        for cmdline in [
            format!("{} {}", v1(first.clone(), false), v1(first.clone(), false)),
            format!("{} {}", explicit_v2(&first), v2(first.clone(), false)),
        ] {
            let candidates = parse_composefs_candidates(&cmdline).unwrap();
            assert_eq!(candidates.len(), 1, "{cmdline}");
            assert_eq!(candidates[0].digest(), &first, "{cmdline}");
        }

        let duplicate_cases = [
            format!("{} {}", v2(first.clone(), false), v2(second.clone(), false)),
            format!("{} {}", v2(first.clone(), false), v2(first.clone(), false)),
            // A second image of a format, wherever it comes from, is a
            // conflict and not another candidate.
            format!("{} {}", v1(first.clone(), false), v1(second.clone(), false)),
            format!(
                "{} {} {}",
                v1(first.clone(), false),
                v2(second.clone(), false),
                v1(second.clone(), false)
            ),
            format!("{} {}", explicit_v2(&first), v2(second.clone(), false)),
            format!("{} {}", v2(first.clone(), false), explicit_v2(&second)),
            // ...and so is the same image with another fs-verity policy.
            format!("{} {}", v1(first.clone(), false), v1(first.clone(), true)),
        ];
        for cmdline in duplicate_cases {
            assert!(
                parse_composefs_candidates(&cmdline).is_err(),
                "duplicate recognized key accepted: {cmdline}"
            );
        }

        let irrelevant = [
            "quiet splash rw",
            "root=UUID=abc composefs.digest=v1-sha256-12:aa",
        ];
        for cmdline in irrelevant {
            assert!(
                parse_composefs_candidates(cmdline).unwrap().is_empty(),
                "irrelevant argument was treated as a candidate: {cmdline}"
            );
        }
    }

    fn add_device(sysfs: &Path, path: &str, devnum: &str) -> Result<PathBuf> {
        let dir = sysfs.join("devices").join(path);
        fs::create_dir_all(&dir)?;
        fs::write(dir.join("dev"), format!("{devnum}\n"))?;
        fs::create_dir_all(sysfs.join("dev/block"))?;
        std::os::unix::fs::symlink(&dir, sysfs.join("dev/block").join(devnum))?;
        Ok(dir)
    }

    fn add_partition(sysfs: &Path, path: &str, devnum: &str) -> Result<PathBuf> {
        let dir = add_device(sysfs, path, devnum)?;
        fs::write(dir.join("partition"), "1\n")?;
        Ok(dir)
    }

    fn add_stacked(sysfs: &Path, path: &str, devnum: &str, on: &[&Path]) -> Result<PathBuf> {
        let dir = add_device(sysfs, path, devnum)?;
        fs::create_dir(dir.join("slaves"))?;
        for slave in on {
            std::os::unix::fs::symlink(slave, dir.join("slaves").join(slave.file_name().unwrap()))?;
        }
        Ok(dir)
    }

    #[test]
    fn test_device_source() -> Result<()> {
        let mounts = mountinfo::parse(
            b"22 1 0:21 / / rw - overlay overlay rw
31 1 0:35 /root /sysroot ro,relatime - btrfs /dev/mapper/luks-1 rw,subvol=/root
32 1 0:40 / /mnt rw - ext4 /dev/vda3 rw
33 31 0:41 / /sysroot rw - nfs host:/export rw
",
        )?;
        let source = |mounts, t| device_source(mounts, Path::new(t));
        assert_eq!(source(&mounts, "/mnt"), Some(Path::new("/dev/vda3")));
        // The last mount on a path wins, and only a device node counts
        assert_eq!(source(&mounts, "/sysroot"), None);
        assert_eq!(source(&mounts, "/"), None);
        assert_eq!(
            source(&mounts[..2], "/sysroot"),
            Some(Path::new("/dev/mapper/luks-1"))
        );
        Ok(())
    }

    #[test]
    fn test_on_several_devices() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let sysfs = tmp.path();
        let vda3 = add_device(sysfs, "vda/vda3", "252:3")?;
        let vdb1 = add_device(sysfs, "vdb/vdb1", "252:17")?;
        add_device(sysfs, "vda/vda4", "252:4")?;
        // `on` are the present members, `missing` the members a degraded mount lacks
        let btrfs = |fsid: &str, on: &[&Path], missing: usize| -> Result<()> {
            let fs = sysfs.join("fs/btrfs").join(fsid);
            fs::create_dir_all(fs.join("devices"))?;
            for (devid, dev) in on.iter().enumerate() {
                let link = fs.join("devices").join(dev.file_name().unwrap());
                std::os::unix::fs::symlink(dev, link)?;
                fs::create_dir_all(fs.join("devinfo").join((devid + 1).to_string()))?;
            }
            for devid in on.len() + 1..=on.len() + missing {
                fs::create_dir_all(fs.join("devinfo").join(devid.to_string()))?;
            }
            Ok(())
        };
        assert!(!on_several_devices(sysfs, "252:3")?, "no btrfs at all");
        btrfs("one", &[&vda3], 0)?;
        assert!(!on_several_devices(sysfs, "252:3")?, "btrfs on one device");
        btrfs("two", &[&vdb1, &sysfs.join("devices/vda/vda4")], 0)?;
        assert!(on_several_devices(sysfs, "252:17")?, "btrfs on two devices");
        let vdc1 = add_device(sysfs, "vdc/vdc1", "252:33")?;
        btrfs("degraded", &[&vdc1], 1)?;
        assert!(
            on_several_devices(sysfs, "252:33")?,
            "degraded btrfs on two devices"
        );
        Ok(())
    }

    #[test]
    fn test_originating_device() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let sysfs = tmp.path();
        add_device(sysfs, "vda", "252:0")?;
        add_device(sysfs, "vdb", "252:16")?;
        let vda = |n: u32| add_partition(sysfs, &format!("vda/vda{n}"), &format!("252:{n}"));
        let vdb = |n: u32| add_partition(sysfs, &format!("vdb/vdb{n}"), &format!("252:{}", 16 + n));
        let dm = |n: u32, on: &[&Path]| {
            add_stacked(
                sysfs,
                &format!("virtual/block/dm-{n}"),
                &format!("253:{n}"),
                on,
            )
        };

        let luks = dm(0, &[&vda(3)?])?;
        dm(1, &[&luks])?;
        dm(2, &[&vda(4)?, &vda(5)?])?;
        dm(3, &[&vda(6)?, &vdb(1)?])?;
        let raid = add_stacked(sysfs, "virtual/block/md0", "9:0", &[&vda(7)?, &vdb(2)?])?;
        dm(4, &[&raid])?;
        dm(5, &[])?;

        let cases = [
            ("252:3", &["252:3"][..], "partition"),
            ("252:0", &["252:0"], "whole disk"),
            ("253:0", &["252:3"], "LUKS on a partition"),
            ("253:1", &["252:3"], "LVM on LUKS"),
            (
                "253:2",
                &["252:4", "252:5"],
                "dm-verity with data and hash on one disk",
            ),
            ("253:3", &["253:3"], "LVM across two disks"),
            ("253:4", &["253:4"], "LUKS on RAID across two disks"),
            ("253:5", &["253:5"], "mapping without slaves"),
        ];
        for (devnum, expected, case) in cases {
            let found = originating_device(sysfs, devnum)?;
            assert!(expected.contains(&found.as_str()), "{case}: {found}");
        }
        Ok(())
    }
}
