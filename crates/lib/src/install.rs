//! # Writing a container to a block device in a bootable way
//!
//! This module implements the core installation logic for bootc, enabling a container
//! image to be written to storage in a bootable form. It bridges the gap between
//! OCI container images and traditional bootable Linux systems.
//!
//! ## Overview
//!
//! The installation process transforms a container image into a bootable system by:
//!
//! 1. **Preparing the environment**: Validating we're running in a privileged container,
//!    handling SELinux re-execution if needed, and loading configuration.
//!
//! 2. **Setting up storage**: Either creating partitions (`to-disk`) or using
//!    externally-prepared filesystems (`to-filesystem`).
//!
//! 3. **Deploying the image**: Pulling the container image into an ostree repository
//!    and creating a deployment, or setting up a composefs-based root.
//!
//! 4. **Installing the bootloader**: Using bootupd, systemd-boot, or zipl depending
//!    on architecture and configuration.
//!
//! 5. **Finalizing**: Trimming the filesystem, flushing writes, and freezing/thawing
//!    the journal.
//!
//! ## Installation Modes
//!
//! ### `bootc install to-disk`
//!
//! Creates a complete bootable system on a block device. This is the simplest path
//! and handles partitioning automatically using the Discoverable Partitions
//! Specification (DPS). The partition layout includes:
//!
//! - **ESP** (EFI System Partition): Required for UEFI boot
//! - **BIOS boot partition**: For legacy boot on x86_64
//! - **Boot partition**: Optional, used when LUKS encryption is enabled
//! - **Root partition**: Uses architecture-specific DPS type GUIDs for auto-discovery
//!
//! ### `bootc install to-filesystem`
//!
//! Installs to a pre-mounted filesystem, allowing external tools to handle complex
//! storage layouts (RAID, LVM, custom LUKS configurations). The caller is responsible
//! for creating and mounting the filesystem, then providing appropriate `--karg`
//! options or mount specifications.
//!
//! ### `bootc install to-existing-root`
//!
//! "Alongside" installation mode that converts an existing Linux system. The boot
//! partition is wiped and replaced, but the root filesystem content is preserved
//! until reboot. Post-reboot, the old system is accessible at `/sysroot` for
//! data migration.
//!
//! ### `bootc install reset`
//!
//! Creates a new stateroot within an existing bootc system, effectively providing
//! a factory-reset capability without touching other stateroots.
//!
//! ## Storage Backends
//!
//! ### OSTree Backend (Default)
//!
//! Uses ostree-ext to convert container layers into an ostree repository. The
//! deployment is created via `ostree admin deploy`, and bootloader entries are
//! managed via BLS (Boot Loader Specification) files.
//!
//! ### Composefs Backend (Experimental)
//!
//! Alternative backend using composefs overlayfs for the root filesystem. Provides
//! stronger integrity guarantees via fs-verity and supports UKI (Unified Kernel
//! Images) for measured boot scenarios.
//!
//! ## Discoverable Partitions Specification (DPS)
//!
//! As of bootc 1.11, partitions are created with DPS type GUIDs from the
//! [UAPI Group specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/).
//! This enables:
//!
//! - **Auto-discovery**: systemd-gpt-auto-generator can mount partitions without
//!   explicit configuration
//! - **Architecture awareness**: Root partition types are architecture-specific,
//!   preventing cross-architecture boot issues
//! - **Future extensibility**: Enables systemd-repart for declarative partition
//!   management
//!
//! See [`bootc_blockdev::dps`] for the partition type GUIDs.
//!
//! ## Installation Flow
//!
//! The high-level flow is:
//!
//! 1. **CLI entry** → [`install_to_disk`], [`install_to_filesystem`], or [`install_to_existing_root`]
//! 2. **Preparation** → [`prepare_install`] validates environment, handles SELinux, loads config
//! 3. **Storage setup** → (to-disk only) [`baseline::install_create_rootfs`] partitions and formats
//! 4. **Deployment** → [`install_to_filesystem_impl`] branches to OSTree or Composefs backend
//! 5. **Bootloader** → [`crate::bootloader::install_via_bootupd`] or architecture-specific installer
//! 6. **Finalization** → [`finalize_filesystem`] trims, flushes, and freezes the filesystem
//!
//! For a visual diagram of this flow, see the bootc documentation.
//!
//! ## Key Types
//!
//! - [`State`]: Immutable global state for the installation, including source image
//!   info, SELinux state, configuration, and composefs options.
//!
//! - [`RootSetup`]: Represents the prepared root filesystem, including mount paths,
//!   device information, boot partition specs, and kernel arguments.
//!
//! - [`SourceInfo`]: Information about the source container image, including the
//!   ostree-container reference and whether SELinux labels are present.
//!
//! - [`SELinuxFinalState`]: Tracks SELinux handling during installation (enabled,
//!   disabled, host-disabled, or force-disabled).
//!
//! ## Configuration
//!
//! Installation is configured via TOML files loaded from multiple paths in
//! systemd-style priority order:
//!
//! - `/usr/lib/bootc/install/*.toml` - Distribution/image defaults
//! - `/etc/bootc/install/*.toml` - Local overrides
//!
//! Files are merged alphanumerically, with higher-numbered files taking precedence.
//! See [`config::InstallConfiguration`] for the schema.
//!
//! Key configurable options include:
//! - Root filesystem type (xfs, ext4, btrfs)
//! - Allowed block setups (direct, tpm2-luks)
//! - Default kernel arguments
//! - Architecture-specific overrides
//!
//! ## Submodules
//!
//! - [`baseline`]: The "baseline" installer for simple partitioning (to-disk)
//! - [`config`]: TOML configuration parsing and merging
//! - [`completion`]: Post-installation hooks for external installers (Anaconda)
//! - [`osconfig`]: SSH key injection and OS configuration
//! - [`aleph`]: Installation provenance tracking (.bootc-aleph.json)
//! - `osbuild`: Helper APIs for bootc-image-builder integration

// This sub-module is the "basic" installer that handles creating basic block device
// and filesystem setup.
mod aleph;
#[cfg(feature = "install-to-disk")]
pub(crate) mod baseline;
pub(crate) mod completion;
pub(crate) mod config;
pub(crate) mod migrate;
mod osbuild;
pub(crate) mod osconfig;

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process;
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use aleph::InstallAleph;
use anyhow::{Context, Result, anyhow, ensure};
use bootc_utils::journal_ids::{
    INSTALL_EXISTING_ROOT_JOURNAL_ID, INSTALL_FILESYSTEM_JOURNAL_ID, INSTALL_FINALIZE_JOURNAL_ID,
};
use bootc_utils::{CommandRunExt, EFIVARFS};
use camino::Utf8Path;
use camino::Utf8PathBuf;
use canon_json::CanonJsonSerialize;
use cap_std::fs::{Dir, MetadataExt};
use cap_std_ext::cap_std;
use cap_std_ext::cap_std::fs::FileType;
use cap_std_ext::cap_std::fs_utf8::DirEntry as DirEntryUtf8;
use cap_std_ext::cap_tempfile::TempDir;
use cap_std_ext::cmdext::CapStdExtCommandExt;
use cap_std_ext::prelude::CapStdExtDirExt;
use clap::ValueEnum;
use fn_error_context::context;
use linux_kernel_cmdline::utf8::{Cmdline, CmdlineOwned};
use ostree::gio;
use ostree_ext::composefs::fsverity::FsVerityHashValue;
use ostree_ext::ostree;
use ostree_ext::ostree_prepareroot::{ComposefsState, Tristate};
use ostree_ext::prelude::Cast;
use ostree_ext::sysroot::{SysrootLock, allocate_new_stateroot, list_stateroots};
use ostree_ext::{container as ostree_container, ostree_prepareroot};
#[cfg(feature = "install-to-disk")]
use rustix::fs::FileTypeExt;
use rustix::fs::MetadataExt as _;
use serde::{Deserialize, Serialize};

#[cfg(feature = "install-to-disk")]
use self::baseline::InstallBlockDeviceOpts;
use crate::bootc_composefs::status::ComposefsCmdline;
use crate::bootc_composefs::{
    boot::setup_composefs_boot,
    repo::{
        finalize_fresh_repository_policy, initialize_composefs_repository,
        pull_install_composefs_repository, tag_pulled_image, validate_repository_policy,
    },
    status::get_container_manifest_and_config,
};
use crate::bootc_kargs::{INITRD_ARG_PREFIX, ROOTFLAGS_KEY};
use crate::boundimage::{BoundImage, ResolvedBoundImage, pull_images};
use crate::containerenv::ContainerExecutionInfo;
use crate::deploy::{
    MergeState, PreparedPullResult, PullProgress, prepare_for_pull, pull_from_prepared,
    retry_pull_operation,
};
use crate::install::config::Filesystem as FilesystemEnum;
use crate::lsm;
use crate::progress_jsonl::ProgressWriter;
use crate::spec::{Bootloader, ImageReference};
use crate::store::Storage;
use crate::task::Task;
use crate::utils::sigpolicy_from_opt;
use bootc_mount::Filesystem;
use linux_kernel_cmdline::{bytes, utf8};

/// The toplevel boot directory
pub(crate) const BOOT: &str = "boot";
/// Directory for transient runtime state
#[cfg(feature = "install-to-disk")]
const RUN_BOOTC: &str = "/run/bootc";
/// The default path for the host rootfs
const ALONGSIDE_ROOT_MOUNT: &str = "/target";
/// Global flag to signal the booted system was provisioned via an alongside bootc install
pub(crate) const DESTRUCTIVE_CLEANUP: &str = "etc/bootc-destructive-cleanup";
/// This is an ext4 special directory we need to ignore.
const LOST_AND_FOUND: &str = "lost+found";
/// The mount path for selinux
const SELINUXFS: &str = "/sys/fs/selinux";
pub(crate) const ARCH_USES_EFI: bool = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

pub(crate) const EFI_LOADER_INFO: &str = "LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The ostree repository option for the bootloader backend.
const REPO_BOOTLOADER: &str = "sysroot.bootloader";

const DEFAULT_REPO_CONFIG: &[(&str, &str)] = &[
    // Default to avoiding grub2-mkconfig etc.
    (REPO_BOOTLOADER, "none"),
    // Always flip this one on because we need to support alongside installs
    // to systems without a separate boot partition.
    ("sysroot.bootprefix", "true"),
    ("sysroot.readonly", "true"),
];

/// Kernel argument used to specify we want the rootfs mounted read-write by default
pub(crate) const RW_KARG: &str = "rw";

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InstallTargetOpts {
    // TODO: A size specifier which allocates free space for the root in *addition* to the base container image size
    // pub(crate) root_additional_size: Option<String>
    /// The transport; e.g. oci, oci-archive, containers-storage.  Defaults to `registry`.
    #[clap(long, default_value = "registry")]
    #[serde(default)]
    pub(crate) target_transport: String,

    /// Specify the image to fetch for subsequent updates
    #[clap(long)]
    pub(crate) target_imgref: Option<String>,

    /// This command line argument does nothing; it exists for compatibility.
    ///
    /// As of newer versions of bootc, this value is enabled by default,
    /// i.e. it is not enforced that a signature
    /// verification policy is enabled.  Hence to enable it, one can specify
    /// `--target-no-signature-verification=false`.
    ///
    /// It is likely that the functionality here will be replaced with a different signature
    /// enforcement scheme in the future that integrates with `podman`.
    #[clap(long, hide = true)]
    #[serde(default)]
    pub(crate) target_no_signature_verification: bool,

    /// This is the inverse of the previous `--target-no-signature-verification` (which is now
    /// a no-op).  Enabling this option enforces that `containers-policy.json` (see `man
    /// containers-policy.json` for the full search path) includes a default policy which
    /// requires signatures.
    #[clap(long)]
    #[serde(default)]
    pub(crate) enforce_container_sigpolicy: bool,

    /// Verify the image can be fetched from the bootc image. Updates may fail when the installation
    /// host is authenticated with the registry but the pull secret is not in the bootc image.
    #[clap(long)]
    #[serde(default)]
    pub(crate) run_fetch_check: bool,

    /// Verify the image can be fetched from the bootc image. Updates may fail when the installation
    /// host is authenticated with the registry but the pull secret is not in the bootc image.
    #[clap(long)]
    #[serde(default)]
    pub(crate) skip_fetch_check: bool,

    /// Use unified storage path to pull images (experimental)
    ///
    /// When enabled, this uses bootc's container storage (/usr/lib/bootc/storage) to pull
    /// the image first, then imports it from there. This is the same approach used for
    /// logically bound images.
    #[clap(long = "experimental-unified-storage", hide = true)]
    #[serde(default)]
    pub(crate) unified_storage_exp: bool,
}

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InstallSourceOpts {
    /// Install the system from an explicitly given source.
    ///
    /// By default, bootc install and install-to-filesystem assumes that it runs in a podman container, and
    /// it takes the container image to install from the podman's container registry.
    /// If --source-imgref is given, bootc uses it as the installation source, instead of the behaviour explained
    /// in the previous paragraph. See skopeo(1) for accepted formats.
    #[clap(long)]
    pub(crate) source_imgref: Option<String>,
}

#[derive(ValueEnum, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum BoundImagesOpt {
    /// Bound images must exist in the source's root container storage (default)
    #[default]
    Stored,
    #[clap(hide = true)]
    /// Do not resolve any "logically bound" images at install time.
    Skip,
    // TODO: Once we implement https://github.com/bootc-dev/bootc/issues/863 update this comment
    // to mention source's root container storage being used as lookaside cache
    /// Bound images will be pulled and stored directly in the target's bootc container storage
    Pull,
}

impl std::fmt::Display for BoundImagesOpt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_possible_value().unwrap().get_name().fmt(f)
    }
}

#[derive(clap::Args, Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InstallConfigOpts {
    /// Disable SELinux in the target (installed) system.
    ///
    /// This is currently necessary to install *from* a system with SELinux disabled
    /// but where the target does have SELinux enabled.
    #[clap(long)]
    #[serde(default)]
    pub(crate) disable_selinux: bool,

    /// Add a kernel argument.  This option can be provided multiple times.
    ///
    /// Example: --karg=nosmt --karg=console=ttyS0,115200n8
    #[clap(long)]
    pub(crate) karg: Option<Vec<CmdlineOwned>>,

    /// Remove a kernel argument.  This option can be provided multiple times.
    ///
    /// Example: --karg-delete=nosmt --karg=console=ttyS0,115200n8
    #[clap(long)]
    pub(crate) karg_delete: Option<Vec<String>>,

    /// The path to an `authorized_keys` that will be injected into the `root` account.
    ///
    /// The implementation of this uses systemd `tmpfiles.d`, writing to a file named
    /// `/etc/tmpfiles.d/bootc-root-ssh.conf`.  This will have the effect that by default,
    /// the SSH credentials will be set if not present.  The intention behind this
    /// is to allow mounting the whole `/root` home directory as a `tmpfs`, while still
    /// getting the SSH key replaced on boot.
    #[clap(long)]
    root_ssh_authorized_keys: Option<Utf8PathBuf>,

    /// Perform configuration changes suitable for a "generic" disk image.
    /// At the moment:
    ///
    /// - All bootloader types will be installed
    /// - Changes to the system firmware will be skipped
    #[clap(long)]
    #[serde(default)]
    pub(crate) generic_image: bool,

    /// How should logically bound images be retrieved.
    #[clap(long)]
    #[serde(default)]
    #[arg(default_value_t)]
    pub(crate) bound_images: BoundImagesOpt,

    /// The stateroot name to use. Defaults to `default`.
    #[clap(long)]
    pub(crate) stateroot: Option<String>,

    /// Don't pass --write-uuid to bootupd during bootloader installation.
    #[clap(long)]
    #[serde(default)]
    pub(crate) bootupd_skip_boot_uuid: bool,

    /// The bootloader to use.
    #[clap(long)]
    #[serde(default)]
    pub(crate) bootloader: Option<Bootloader>,
}

#[derive(Debug, Default, Clone, clap::Parser, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct UkiAddonOpts {
    /// Experimental.
    /// Name of the local/scoped UKI addons to install without the ".addon.efi" suffix.
    /// This option can be provided multiple times if multiple addons are to be installed
    /// (composefs backend only). On upgrade and switch, scoped addons already installed
    /// are carried forward; passing this flag adds further addons on top.
    #[clap(long = "uki-addon")]
    #[serde(default, rename = "uki_addon")]
    pub(crate) scoped: Option<Vec<String>>,

    /// Experimental.
    /// Name of the global UKI addons to install without the ".addon.efi" suffix.
    /// This option can be provided multiple times if multiple addons are to be installed
    /// (composefs backend only). On upgrade and switch, global addons already installed
    /// are carried forward; passing this flag adds further addons on top.
    #[clap(long = "global-uki-addon")]
    #[serde(default, rename = "global_uki_addon")]
    pub(crate) global: Option<Vec<String>>,
}

#[derive(Debug, Default, Clone, clap::Parser, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InstallComposefsOpts {
    /// Use the composefs backend instead of ostree. This is the default for images with a UKI,
    /// and for images with /usr/lib/composefs/setup-root-conf.toml and no ostree prepare-root.conf
    #[clap(long, default_value_t)]
    #[serde(default)]
    pub(crate) composefs_backend: bool,

    /// Make fs-verity optional: add the `?` marker to the composefs kernel argument
    /// (`composefs.digest=?...` or `composefs=?...`) and don't require fs-verity in the
    /// repository (composefs backend only). Installing onto ext4 created without `-O verity`
    /// still fails; use ext4 with `-O verity`, or XFS.
    ///
    /// This is the default on XFS. For an image with a UKI or an aboot image, the command line
    /// built into it decides instead (see `bootc container ukify --allow-missing-verity`).
    #[clap(long, default_value_t)]
    #[serde(default)]
    pub(crate) allow_missing_verity: bool,

    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) uki_addon_opts: UkiAddonOpts,
}

impl InstallComposefsOpts {
    /// Check that the options fit together, once `composefs_backend` says
    /// whether the composefs backend is used (passed, or selected by the image).
    /// `config_stateroot` comes from the install configuration; the caller
    /// passes `None` when `--stateroot` overrides it.
    pub(crate) fn validate(
        &self,
        bootloader: Option<&Bootloader>,
        stateroot: Option<&str>,
        config_stateroot: Option<&str>,
    ) -> Result<()> {
        if self.composefs_backend {
            let default = ostree_container::deploy::STATEROOT_DEFAULT;
            if let Some(stateroot) = stateroot.filter(|&s| s != default) {
                anyhow::bail!(
                    "--stateroot {stateroot} is not supported with the composefs backend, which only uses {default}"
                );
            }
            if let Some(stateroot) = config_stateroot.filter(|&s| s != default) {
                anyhow::bail!(
                    "stateroot {stateroot} in the install configuration is not supported with the composefs backend, which only uses {default}"
                );
            }
        } else {
            anyhow::ensure!(
                !matches!(bootloader, Some(Bootloader::Ukiboot)),
                "ukiboot requires the composefs backend"
            );
            anyhow::ensure!(
                !self.allow_missing_verity,
                "--allow-missing-verity requires the composefs backend"
            );
            anyhow::ensure!(
                self.uki_addon_opts.scoped.is_none(),
                "--uki-addon requires the composefs backend"
            );
            anyhow::ensure!(
                self.uki_addon_opts.global.is_none(),
                "--global-uki-addon requires the composefs backend"
            );
        }
        Ok(())
    }
}

#[cfg(feature = "install-to-disk")]
#[derive(Debug, Clone, clap::Parser, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct InstallToDiskOpts {
    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) block_opts: InstallBlockDeviceOpts,

    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) source_opts: InstallSourceOpts,

    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) target_opts: InstallTargetOpts,

    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) config_opts: InstallConfigOpts,

    /// Instead of targeting a block device, write to a file via loopback.
    #[clap(long)]
    #[serde(default)]
    pub(crate) via_loopback: bool,

    #[clap(flatten)]
    #[serde(flatten)]
    pub(crate) composefs_opts: InstallComposefsOpts,

    /// Whether to use systemd-repart for partitioning.
    /// This requires the image to have repart.d definitions
    #[clap(long)]
    #[serde(default)]
    pub(crate) run_repart: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AbootDiskLayout {
    Android,
    Ukiboot,
}

impl From<composefs_ctl::composefs_boot::bootloader::AbootEncoding> for AbootDiskLayout {
    fn from(encoding: composefs_ctl::composefs_boot::bootloader::AbootEncoding) -> Self {
        match encoding {
            composefs_ctl::composefs_boot::bootloader::AbootEncoding::AndroidV2 => Self::Android,
            composefs_ctl::composefs_boot::bootloader::AbootEncoding::Uki => Self::Ukiboot,
        }
    }
}

#[derive(ValueEnum, Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ReplaceMode {
    /// Completely wipe the contents of the target filesystem.  This cannot
    /// be done if the target filesystem is the one the system is booted from.
    Wipe,
    /// This is a destructive operation in the sense that the bootloader state
    /// will have its contents wiped and replaced.  However,
    /// the running system (and all files) will remain in place until reboot.
    ///
    /// As a corollary to this, you will also need to remove all the old operating
    /// system binaries after the reboot into the target system; this can be done
    /// with code in the new target system, or manually.
    Alongside,
}

impl std::fmt::Display for ReplaceMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.to_possible_value().unwrap().get_name().fmt(f)
    }
}

/// Options for installing to a filesystem
#[derive(Debug, Clone, clap::Args, PartialEq, Eq)]
pub(crate) struct InstallTargetFilesystemOpts {
    /// Path to the mounted root filesystem.
    ///
    /// By default, the filesystem UUID will be discovered and used for mounting.
    /// To override this, use `--root-mount-spec`.
    pub(crate) root_path: Utf8PathBuf,

    /// Source device specification for the root filesystem.  For example, `UUID=2e9f4241-229b-4202-8429-62d2302382e1`.
    /// If not provided, the UUID of the target filesystem will be used. This option is provided
    /// as some use cases might prefer to mount by a label instead via e.g. `LABEL=rootfs`.
    #[clap(long)]
    pub(crate) root_mount_spec: Option<String>,

    /// Mount specification for the /boot filesystem.
    ///
    /// This is optional. If `/boot` is detected as a mounted partition, then
    /// its UUID will be used.
    #[clap(long)]
    pub(crate) boot_mount_spec: Option<String>,

    /// Initialize the system in-place; at the moment, only one mode for this is implemented.
    /// In the future, it may also be supported to set up an explicit "dual boot" system.
    #[clap(long)]
    pub(crate) replace: Option<ReplaceMode>,

    /// If the target is the running system's root filesystem, this will skip any warnings.
    #[clap(long)]
    pub(crate) acknowledge_destructive: bool,

    /// The default mode is to "finalize" the target filesystem by invoking `fstrim` and similar
    /// operations, and finally mounting it readonly.  This option skips those operations.  It
    /// is then the responsibility of the invoking code to perform those operations.
    #[clap(long)]
    pub(crate) skip_finalize: bool,
}

#[derive(Debug, Clone, clap::Parser, PartialEq, Eq)]
pub(crate) struct InstallToFilesystemOpts {
    #[clap(flatten)]
    pub(crate) filesystem_opts: InstallTargetFilesystemOpts,

    #[clap(flatten)]
    pub(crate) source_opts: InstallSourceOpts,

    #[clap(flatten)]
    pub(crate) target_opts: InstallTargetOpts,

    #[clap(flatten)]
    pub(crate) config_opts: InstallConfigOpts,

    #[clap(flatten)]
    pub(crate) composefs_opts: InstallComposefsOpts,
}

#[derive(Debug, Clone, clap::Parser, PartialEq, Eq)]
pub(crate) struct InstallToExistingRootOpts {
    /// Configure how existing data is treated.
    #[clap(long, default_value = "alongside")]
    pub(crate) replace: Option<ReplaceMode>,

    #[clap(flatten)]
    pub(crate) source_opts: InstallSourceOpts,

    #[clap(flatten)]
    pub(crate) target_opts: InstallTargetOpts,

    #[clap(flatten)]
    pub(crate) config_opts: InstallConfigOpts,

    /// Accept that this is a destructive action and skip a warning timer.
    #[clap(long)]
    pub(crate) acknowledge_destructive: bool,

    /// Add the bootc-destructive-cleanup systemd service to delete files from
    /// the previous install on first boot
    #[clap(long)]
    pub(crate) cleanup: bool,

    /// Path to the mounted root; this is now not necessary to provide.
    /// Historically it was necessary to ensure the host rootfs was mounted at here
    /// via e.g. `-v /:/target`.
    #[clap(default_value = ALONGSIDE_ROOT_MOUNT)]
    pub(crate) root_path: Utf8PathBuf,

    #[clap(flatten)]
    pub(crate) composefs_opts: InstallComposefsOpts,

    /// Acknowledge that this feature is experimental.
    #[clap(long)]
    pub(crate) experimental: bool,

    /// Experimental. Requires `--experimental`; preserve the running system's `/var` data into the
    /// new bootc deployment.
    ///
    /// Non-excluded content is copied with reflinks where individual files
    /// support them, falling back to ordinary copies as needed. Reflinks are
    /// created per file and are not a snapshot; stop stateful services or use
    /// a consistent snapshot before copying live database data.
    ///
    /// `/var/tmp`, `/var/cache`, `/var/log/journal`, and `/var/lib/containers`
    /// are always excluded. Repeat `--preserve-var-skip` to add paths relative
    /// to `/var`. Nested mountpoints are represented by empty directories.
    ///
    /// Do not combine this with `--replace=wipe`: wiping the target would erase
    /// the source `/var` before it can be copied. An abrupt termination may
    /// leave hidden `.bootc-preserve-var.*` staging directories in the new
    /// `/var`; they are not automatically removed later. Verify an individual
    /// entry is an abandoned migration artifact before manually removing it.
    /// Staged publication is atomic for visibility, but is not guaranteed
    /// durable across sudden power loss.
    #[clap(long, requires = "experimental")]
    pub(crate) preserve_var: bool,

    /// Relative paths below `/var` to leave out while preserving `/var`.
    /// Requires `--preserve-var`.
    #[clap(
        long = "preserve-var-skip",
        value_name = "PATH",
        requires = "preserve_var"
    )]
    pub(crate) preserve_var_skip: Vec<String>,

    /// Experimental. Requires `--experimental`; reconcile package-mode host
    /// `/etc` with the image before first boot.
    /// The image is authoritative for paths it provides; existing paths it
    /// does not provide are preserved as local modifications. Account files
    /// merge by record. The plan is shown for acceptance before changes; bypass
    /// the prompt with `--acknowledge-destructive`. Requires OSTree and
    /// `--replace=alongside`; does not support `--source-imgref`.
    #[clap(long, requires = "experimental")]
    pub(crate) merge_etc: bool,

    /// Write a machine-readable audit report for `--merge-etc`.
    ///
    /// PATH must be relative and beneath `var/` in the root selected for
    /// publication, so reports cannot add unplanned files under `/etc`. It must
    /// not contain `..` or control characters. By default, bootc writes a unique
    /// JSON report under `var/lib/bootc/install-merge-etc/`.
    #[clap(long, value_name = "PATH", requires = "merge_etc")]
    pub(crate) merge_etc_report: Option<std::path::PathBuf>,
}

#[derive(Debug, clap::Parser, PartialEq, Eq)]
pub(crate) struct InstallResetOpts {
    /// Acknowledge that this command is experimental.
    #[clap(long)]
    pub(crate) experimental: bool,

    #[clap(flatten)]
    pub(crate) source_opts: InstallSourceOpts,

    #[clap(flatten)]
    pub(crate) target_opts: InstallTargetOpts,

    /// Name of the target stateroot. If not provided, one will be automatically
    /// generated of the form `s<year>-<serial>` where `<serial>` starts at zero and
    /// increments automatically.
    #[clap(long)]
    pub(crate) stateroot: Option<String>,

    /// Don't display progress
    #[clap(long)]
    pub(crate) quiet: bool,

    #[clap(flatten)]
    pub(crate) progress: crate::cli::ProgressOptions,

    /// Restart or reboot into the new target image.
    ///
    /// Currently, this option always reboots.  In the future this command
    /// will detect the case where no kernel changes are queued, and perform
    /// a userspace-only restart.
    #[clap(long)]
    pub(crate) apply: bool,

    /// Skip inheriting any automatically discovered root file system kernel arguments.
    #[clap(long)]
    no_root_kargs: bool,

    /// Add a kernel argument.  This option can be provided multiple times.
    ///
    /// Example: --karg=nosmt --karg=console=ttyS0,115200n8
    #[clap(long)]
    karg: Option<Vec<CmdlineOwned>>,
}

#[derive(Debug, clap::Parser, PartialEq, Eq)]
pub(crate) struct InstallPrintConfigurationOpts {
    /// Print all configuration.
    ///
    /// Print configuration that is usually handled internally, like kargs.
    #[clap(long)]
    pub(crate) all: bool,
}

/// Global state captured from the container.
#[derive(Debug, Clone)]
pub(crate) struct SourceInfo {
    /// Original image reference, retained for user-facing output and origin data.
    pub(crate) imageref: ostree_container::ImageReference,
    /// Manifest digest reported by `podman inspect`, if this is a running
    /// container.  This is not the image's containers-storage config ID.
    pub(crate) digest: Option<String>,
    /// Running container's immutable containers-storage config ID, if any.
    pub(crate) host_image_id: Option<String>,
    /// Whether or not SELinux appears to be enabled in the source commit
    pub(crate) selinux: bool,
    /// Whether the source is available in the host mount namespace
    pub(crate) in_host_mountns: bool,
}

// Shared read-only global state
#[derive(Debug)]
pub(crate) struct State {
    pub(crate) source: SourceInfo,
    /// Force SELinux off in target system
    pub(crate) selinux_state: SELinuxFinalState,
    #[allow(dead_code)]
    pub(crate) config_opts: InstallConfigOpts,
    pub(crate) target_opts: InstallTargetOpts,
    pub(crate) target_imgref: ostree_container::OstreeImageReference,
    #[allow(dead_code)]
    pub(crate) ostree_prepareroot_config: HashMap<String, String>,
    pub(crate) install_config: Option<config::InstallConfiguration>,
    /// The parsed contents of the authorized_keys (not the file path)
    pub(crate) root_ssh_authorized_keys: Option<String>,
    #[allow(dead_code)]
    pub(crate) host_is_container: bool,
    /// The running installer container's root filesystem, which may include
    /// writable-layer changes and is not the immutable image `/etc` baseline.
    pub(crate) container_root: Dir,
    pub(crate) tempdir: TempDir,

    /// Set if we have determined that composefs is required
    #[allow(dead_code)]
    pub(crate) composefs_required: bool,

    // If Some, then --composefs_native is passed
    pub(crate) composefs_options: InstallComposefsOpts,
    pub(crate) composefs_fsverity_supported: bool,
    pub(crate) allow_missing_verity_explicit: bool,
    #[cfg(feature = "install-to-disk")]
    pub(crate) aboot_disk_layout: Option<AbootDiskLayout>,
}

// Shared read-only global state
#[derive(Debug)]
pub(crate) struct PostFetchState {
    /// Detected bootloader type for the target system
    pub(crate) detected_bootloader: crate::spec::Bootloader,
}

impl InstallTargetOpts {
    pub(crate) fn imageref(&self) -> Result<Option<ostree_container::OstreeImageReference>> {
        let Some(target_imgname) = self.target_imgref.as_deref() else {
            return Ok(None);
        };
        let target_transport =
            ostree_container::Transport::try_from(self.target_transport.as_str())?;
        let target_imgref = ostree_container::OstreeImageReference {
            sigverify: ostree_container::SignatureSource::ContainerPolicyAllowInsecure,
            imgref: ostree_container::ImageReference {
                transport: target_transport,
                name: target_imgname.to_string(),
            },
        };
        Ok(Some(target_imgref))
    }
}

impl State {
    #[context("Loading SELinux policy")]
    pub(crate) fn load_policy(&self) -> Result<Option<ostree::SePolicy>> {
        if !self.selinux_state.enabled() {
            return Ok(None);
        }
        // We always use the physical container root to bootstrap policy
        let r = lsm::new_sepolicy_at(&self.container_root)?
            .ok_or_else(|| anyhow::anyhow!("SELinux enabled, but no policy found in root"))?;
        // SAFETY: Policy must have a checksum here
        tracing::debug!("Loaded SELinux policy: {}", r.csum().unwrap());
        Ok(Some(r))
    }

    #[context("Finalizing state")]
    #[allow(dead_code)]
    pub(crate) fn consume(self) -> Result<()> {
        self.tempdir.close()?;
        // If we had invoked `setenforce 0`, then let's re-enable it.
        if let SELinuxFinalState::Enabled(Some(guard)) = self.selinux_state {
            guard.consume()?;
        }
        Ok(())
    }

    /// The kernel arguments for a new install; see [`merge_install_kargs`].
    pub(crate) fn install_kargs(&self, root_kargs: &Cmdline, kargsd: &Cmdline) -> CmdlineOwned {
        merge_install_kargs(
            root_kargs,
            self.install_config.as_ref(),
            kargsd,
            self.config_opts.karg_delete.as_deref(),
            self.config_opts.karg.as_deref(),
        )
    }

    /// Return an error if kernel arguments are provided, for prebuilt boot artifacts
    pub(crate) fn require_no_kargs_for_immutable_boot(&self) -> Result<()> {
        if self
            .config_opts
            .karg
            .as_ref()
            .map(|v| !v.is_empty())
            .unwrap_or_default()
        {
            anyhow::bail!(
                "Cannot use externally specified kernel arguments with a prebuilt boot image"
            );
        }
        Ok(())
    }

    fn stateroot(&self) -> &str {
        // CLI takes precedence over config file
        self.config_opts
            .stateroot
            .as_deref()
            .or_else(|| {
                self.install_config
                    .as_ref()
                    .and_then(|c| c.stateroot.as_deref())
            })
            .unwrap_or(ostree_ext::container::deploy::STATEROOT_DEFAULT)
    }
}

/// A mount specification is a subset of a line in `/etc/fstab`.
///
/// There are 3 (ASCII) whitespace separated values:
///
/// `SOURCE TARGET [OPTIONS]`
///
/// Examples:
///   - /dev/vda3 /boot ext4 ro
///   - /dev/nvme0n1p4 /
///   - /dev/sda2 /var/mnt xfs
#[derive(Debug, Clone)]
pub(crate) struct MountSpec {
    pub(crate) source: String,
    pub(crate) target: String,
    pub(crate) fstype: String,
    pub(crate) options: Option<String>,
}

impl MountSpec {
    const AUTO: &'static str = "auto";

    pub(crate) fn new(src: &str, target: &str) -> Self {
        MountSpec {
            source: src.to_string(),
            target: target.to_string(),
            fstype: Self::AUTO.to_string(),
            options: None,
        }
    }

    /// Construct a new mount that uses the provided uuid as a source.
    pub(crate) fn new_uuid_src(uuid: &str, target: &str) -> Self {
        Self::new(&format!("UUID={uuid}"), target)
    }

    pub(crate) fn get_source_uuid(&self) -> Option<&str> {
        if let Some((t, rest)) = self.source.split_once('=') {
            if t.eq_ignore_ascii_case("uuid") {
                return Some(rest);
            }
        }
        None
    }

    pub(crate) fn to_fstab(&self) -> String {
        let options = self.options.as_deref().unwrap_or("defaults");
        format!(
            "{} {} {} {} 0 0",
            self.source, self.target, self.fstype, options
        )
    }

    /// Append a mount option
    pub(crate) fn push_option(&mut self, opt: &str) {
        let options = self.options.get_or_insert_with(Default::default);
        if !options.is_empty() {
            options.push(',');
        }
        options.push_str(opt);
    }
}

impl FromStr for MountSpec {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut parts = s.split_ascii_whitespace().fuse();
        let source = parts.next().unwrap_or_default();
        if source.is_empty() {
            tracing::debug!("Empty mount specification");
            return Ok(Self {
                source: String::new(),
                target: String::new(),
                fstype: Self::AUTO.into(),
                options: None,
            });
        }
        let target = parts
            .next()
            .ok_or_else(|| anyhow!("Missing target in mount specification {s}"))?;
        let fstype = parts.next().unwrap_or(Self::AUTO);
        let options = parts.next().map(ToOwned::to_owned);
        Ok(Self {
            source: source.to_string(),
            fstype: fstype.to_string(),
            target: target.to_string(),
            options,
        })
    }
}

impl SourceInfo {
    /// Return the source reference used by composefs.  Host-container imports
    /// must use the config ID rather than the mutable human-facing tag.
    pub(crate) fn composefs_fetch_reference(&self) -> ostree_container::ImageReference {
        composefs_fetch_reference(&self.imageref, self.host_image_id.as_deref())
    }

    /// Whether the source is a temporary local copy of an image, as when
    /// installing via osbuild. Its path (e.g. `/tmp/...`) is not worth recording.
    pub(crate) fn is_temporary(&self) -> bool {
        self.imageref.name.starts_with("/tmp")
    }

    // Inspect container information and convert it to an ostree image reference
    // that pulls from containers-storage.
    #[context("Gathering source info from container env")]
    pub(crate) fn from_container(
        root: &Dir,
        container_info: &ContainerExecutionInfo,
    ) -> Result<Self> {
        if !container_info.engine.starts_with("podman") {
            anyhow::bail!("Currently this command only supports being executed via podman");
        }
        if container_info.imageid.is_empty() {
            anyhow::bail!("Invalid empty imageid");
        }
        let imageref = ostree_container::ImageReference {
            transport: ostree_container::Transport::ContainerStorage,
            name: container_info.image.clone(),
        };
        tracing::debug!("Finding digest for image ID {}", container_info.imageid);
        let digest = crate::podman::imageid_to_digest(&container_info.imageid)?;
        Self::new(
            imageref,
            Some(digest),
            Some(container_info.imageid.clone()),
            root,
            true,
        )
    }

    #[context("Creating source info from a given imageref")]
    pub(crate) fn from_imageref(imageref: &str, root: &Dir) -> Result<Self> {
        let imageref = ostree_container::ImageReference::try_from(imageref)?;
        Self::new(imageref, None, None, root, false)
    }

    /// Whether the ostree commit embedded in the image has SELinux labels, or
    /// `None` if the image doesn't embed an ostree repository.
    #[context("Checking /ostree/repo for SELinux labels")]
    fn have_selinux_from_repo(root: &Dir) -> Result<Option<bool>> {
        const REPO: &str = "ostree/repo";
        let cancellable = ostree::gio::Cancellable::NONE;

        // cap-std refuses to follow an absolute /ostree symlink
        match rustix::fs::statat(root, REPO, rustix::fs::AtFlags::empty()) {
            Ok(_) => {}
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        // An image can embed a repository without shipping the ostree command,
        // so use libostree here.
        let repo = ostree::Repo::open_at_dir(root.as_fd(), REPO)?;
        let commits: Vec<_> = repo
            .list_commit_objects_starting_with(None, cancellable)
            .context("Listing commits")?
            .into_iter()
            .collect();
        let commit = match commits.as_slice() {
            [commit] => commit,
            [] => anyhow::bail!("No commit objects found"),
            _ => anyhow::bail!("Multiple commit objects found"),
        };
        let root = repo
            .read_commit(commit, cancellable)
            .context("Reading commit")?
            .0;
        let root = root.downcast_ref::<ostree::RepoFile>().unwrap();
        let xattrs = root.xattrs(cancellable)?;
        Ok(Some(crate::lsm::xattrs_have_selinux(&xattrs)))
    }

    /// Construct a new source information structure
    fn new(
        imageref: ostree_container::ImageReference,
        digest: Option<String>,
        host_image_id: Option<String>,
        root: &Dir,
        in_host_mountns: bool,
    ) -> Result<Self> {
        let selinux = match Self::have_selinux_from_repo(root)? {
            Some(selinux) => selinux,
            None => lsm::have_selinux_policy(root)?,
        };
        Ok(Self {
            imageref,
            digest,
            host_image_id,
            selinux,
            in_host_mountns,
        })
    }
}

fn composefs_fetch_reference(
    imageref: &ostree_container::ImageReference,
    host_image_id: Option<&str>,
) -> ostree_container::ImageReference {
    host_image_id
        .map(|config_id| ostree_container::ImageReference {
            transport: ostree_container::Transport::ContainerStorage,
            name: config_id.to_owned(),
        })
        .unwrap_or_else(|| imageref.clone())
}

pub(crate) fn print_configuration(opts: InstallPrintConfigurationOpts) -> Result<()> {
    let mut install_config = config::load_config()?.unwrap_or_default();
    if !opts.all {
        install_config.filter_to_external();
    }
    let stdout = std::io::stdout().lock();
    anyhow::Ok(install_config.to_canon_json_writer(stdout)?)
}

/// Set `section.key` options in the configuration of an ostree repository,
/// like `ostree config set`.
#[context("Setting ostree repo config")]
fn set_repo_config(repo: &ostree::Repo, options: &[(&str, &str)]) -> Result<()> {
    let config = repo.copy_config();
    for (option, value) in options {
        let (section, key) = option
            .split_once('.')
            .ok_or_else(|| anyhow!("Expected section.key, found {option}"))?;
        config.set_string(section, key, value);
    }
    repo.write_config_and_reload(&config)?;
    Ok(())
}

#[context("Creating ostree deployment")]
async fn initialize_ostree_root(state: &State, root_setup: &RootSetup) -> Result<(Storage, bool)> {
    let sepolicy = state.load_policy()?;
    let sepolicy = sepolicy.as_ref();
    // Load a fd for the mounted target physical root
    let rootfs_dir = &root_setup.physical_root;
    let cancellable = gio::Cancellable::NONE;

    let stateroot = state.stateroot();

    let sysroot = {
        let path = format!(
            "/proc/{}/fd/{}",
            process::id(),
            rootfs_dir.as_fd().as_raw_fd()
        );
        ostree::Sysroot::new(Some(&gio::File::for_path(path)))
    };

    let has_ostree = rootfs_dir.try_exists("ostree/repo")?;
    if !has_ostree {
        println!("Initializing ostree layout");
        // This is what `ostree admin init-fs --modern` does
        rootfs_dir
            .create_dir_all(BOOT)
            .with_context(|| format!("Creating {BOOT}"))?;
        sysroot
            .ensure_initialized(cancellable)
            .context("Initializing ostree layout")?;
    } else {
        println!("Reusing extant ostree layout");

        let path = ".".into();
        let _ = crate::utils::open_dir_remount_rw(rootfs_dir, path)
            .context("remounting target as read-write")?;
        crate::utils::remove_immutability(rootfs_dir, path)?;
    }

    // Ensure that the physical root is labeled.
    // Another implementation: https://github.com/coreos/coreos-assembler/blob/3cd3307904593b3a131b81567b13a4d0b6fe7c90/src/create_disk.sh#L295
    crate::lsm::ensure_dir_labeled(rootfs_dir, "", Some("/".into()), 0o755.into(), sepolicy)?;

    // If we're installing alongside existing ostree and there's a separate boot partition,
    // we need to mount it to the sysroot's /boot so ostree can write bootloader entries there
    if has_ostree && root_setup.boot.is_some() {
        if let Some(boot) = &root_setup.boot {
            let source_boot = &boot.source;
            let target_boot = root_setup.physical_root_path.join(BOOT);
            tracing::debug!("Mount {source_boot} to {target_boot} on ostree");
            bootc_mount::mount(source_boot, &target_boot)?;
        }
    }

    // And also label /boot AKA xbootldr, if it exists
    if rootfs_dir.try_exists(BOOT)? {
        crate::lsm::ensure_dir_labeled(rootfs_dir, BOOT, None, 0o755.into(), sepolicy)?;
    }

    // Build the list of ostree repo config options: defaults + install config
    let ostree_opts = state
        .install_config
        .as_ref()
        .and_then(|c| c.ostree.as_ref())
        .into_iter()
        .flat_map(|o| o.to_config_tuples());

    let repo_config: Vec<_> = DEFAULT_REPO_CONFIG
        .iter()
        .copied()
        .chain(ostree_opts)
        .collect();

    sysroot.load(cancellable)?;
    let repo = &sysroot.repo();
    set_repo_config(repo, &repo_config)?;

    let repo_verity_state = ostree_ext::fsverity::is_verity_enabled(&repo)?;
    let prepare_root_composefs = state
        .ostree_prepareroot_config
        .get("composefs.enabled")
        .map(|v| ComposefsState::from_str(&v))
        .transpose()?
        .unwrap_or(ComposefsState::default());
    if prepare_root_composefs.requires_fsverity() || repo_verity_state.desired == Tristate::Enabled
    {
        ostree_ext::fsverity::ensure_verity(repo).await?;
    }

    if let Some(booted) = sysroot.booted_deployment() {
        if stateroot == booted.stateroot() {
            anyhow::bail!("Cannot redeploy over booted stateroot {stateroot}");
        }
    }

    let sysroot_dir = crate::utils::sysroot_dir(&sysroot)?;

    // init_osname fails when ostree/deploy/{stateroot} already exists
    // the stateroot directory can be left over after a failed install attempt,
    // so only create it via init_osname if it doesn't exist
    // (ideally this would be handled by init_osname)
    let stateroot_path = format!("ostree/deploy/{stateroot}");
    if !sysroot_dir.try_exists(stateroot_path)? {
        sysroot
            .init_osname(stateroot, cancellable)
            .context("initializing stateroot")?;
    }

    state.tempdir.create_dir("temp-run")?;
    let temp_run = state.tempdir.open_dir("temp-run")?;

    // Bootstrap the initial labeling of the /ostree directory as usr_t
    // and create the imgstorage with the same labels as /var/lib/containers
    if let Some(policy) = sepolicy {
        let ostree_dir = rootfs_dir.open_dir("ostree")?;
        crate::lsm::ensure_dir_labeled(
            &ostree_dir,
            ".",
            Some("/usr".into()),
            0o755.into(),
            Some(policy),
        )?;
    }

    sysroot.load(cancellable)?;
    let sysroot = SysrootLock::new_from_sysroot(&sysroot).await?;
    let storage = Storage::new_ostree(sysroot, &temp_run)?;

    Ok((storage, has_ostree))
}

async fn pull_ostree_install_once(
    repo: &ostree::Repo,
    imgref: &ImageReference,
    target_imgref: &ostree_container::OstreeImageReference,
    progress: PullProgress,
) -> Result<Box<crate::deploy::ImageState>> {
    let prepared = prepare_for_pull(repo, imgref, Some(target_imgref), None).await?;
    pull_ostree_install_from_prepared(repo, imgref, prepared, progress).await
}

async fn pull_ostree_install_from_prepared(
    repo: &ostree::Repo,
    imgref: &ImageReference,
    prepared: PreparedPullResult,
    progress: PullProgress,
) -> Result<Box<crate::deploy::ImageState>> {
    match prepared {
        PreparedPullResult::AlreadyPresent(existing) => Ok(existing),
        PreparedPullResult::Ready(image_meta) => {
            crate::deploy::check_disk_space_ostree(repo, &image_meta, imgref)?;
            pull_from_prepared(imgref, progress, *image_meta).await
        }
    }
}

#[context("Creating ostree deployment")]
async fn install_container(
    state: &State,
    root_setup: &RootSetup,
    sysroot: &ostree::Sysroot,
    storage: &Storage,
    has_ostree: bool,
) -> Result<(ostree::Deployment, InstallAleph)> {
    let sepolicy = state.load_policy()?;
    let sepolicy = sepolicy.as_ref();
    let stateroot = state.stateroot();

    // TODO factor out this
    let (src_imageref, proxy_cfg) = if !state.source.in_host_mountns {
        (state.source.imageref.clone(), None)
    } else {
        let src_imageref = {
            // We always use exactly the digest of the running image to ensure predictability.
            let digest = state
                .source
                .digest
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("Missing container image digest"))?;
            let spec = crate::utils::digested_pullspec(&state.source.imageref.name, digest);
            ostree_container::ImageReference {
                transport: ostree_container::Transport::ContainerStorage,
                name: spec,
            }
        };

        let proxy_cfg = crate::deploy::new_proxy_config();
        (src_imageref, Some(proxy_cfg))
    };
    let src_imageref = ostree_container::OstreeImageReference {
        // There are no signatures to verify since we're fetching the already
        // pulled container.
        sigverify: ostree_container::SignatureSource::ContainerPolicyAllowInsecure,
        imgref: src_imageref,
    };

    // Pull the container image into the target root filesystem. Since this is
    // an install path, we don't need to fsync() individual layers.
    let spec_imgref = ImageReference::from(src_imageref.clone());
    let repo = &sysroot.repo();
    repo.set_disable_fsync(true);

    // Determine whether to use unified storage path.
    // During install, we only use unified storage if explicitly requested.
    // Auto-detection (None) is only appropriate for upgrade/switch on a running system.
    let use_unified = state.target_opts.unified_storage_exp;
    let progress = PullProgress::new(false, ProgressWriter::default());

    let pulled_image = if use_unified {
        tracing::info!("Using unified storage path for installation");
        let prepared = crate::deploy::prepare_for_pull_unified(
            repo,
            &spec_imgref,
            Some(&state.target_imgref),
            storage,
            None,
        )
        .await?;
        pull_ostree_install_from_prepared(repo, &spec_imgref, prepared, progress.clone()).await?
    } else {
        let operation =
            || pull_ostree_install_once(repo, &spec_imgref, &state.target_imgref, progress.clone());
        if spec_imgref.transport == "registry" {
            retry_pull_operation(&progress, operation).await?
        } else {
            operation().await?
        }
    };

    repo.set_disable_fsync(false);

    // We need to read the kargs from the target merged ostree commit before
    // we do the deployment.
    let merged_ostree_root = sysroot
        .repo()
        .read_commit(pulled_image.ostree_commit.as_str(), gio::Cancellable::NONE)?
        .0;
    let kargsd = crate::bootc_kargs::get_kargs_from_ostree_root(
        &sysroot.repo(),
        merged_ostree_root.downcast_ref().unwrap(),
        std::env::consts::ARCH,
    )?;

    // If the target uses aboot, then we need to set that bootloader in the ostree
    // config before deploying the commit
    if ostree_ext::bootabletree::commit_has_aboot_img(&merged_ostree_root, None)? {
        tracing::debug!("Setting bootloader to aboot");
        set_repo_config(&sysroot.repo(), &[(REPO_BOOTLOADER, "aboot")])
            .context("Setting bootloader config to aboot")?;
    }

    // Keep this in sync with install/completion.rs for the Anaconda fixups
    let kargs = state.install_kargs(&root_setup.kargs, &kargsd);

    // Finally map into &[&str] for ostree_container
    let kargs_strs: Vec<&str> = kargs.iter_str().collect();

    let mut options = ostree_container::deploy::DeployOpts::default();
    options.kargs = Some(kargs_strs.as_slice());
    options.target_imgref = Some(&state.target_imgref);
    options.proxy_cfg = proxy_cfg;
    options.skip_completion = true; // Must be set to avoid recursion!
    options.no_clean = has_ostree;
    let imgstate = crate::utils::async_task_with_spinner(
        "Deploying container image",
        ostree_container::deploy::deploy(&sysroot, stateroot, &src_imageref, Some(options)),
    )
    .await?;

    let deployment = sysroot
        .deployments()
        .into_iter()
        .next()
        .ok_or_else(|| anyhow::anyhow!("Failed to find deployment"))?;
    // SAFETY: There must be a path
    let path = sysroot.deployment_dirpath(&deployment);
    let root = root_setup
        .physical_root
        .open_dir(path.as_str())
        .context("Opening deployment dir")?;

    // And do another recursive relabeling pass over the ostree-owned directories
    // but avoid recursing into the deployment root (because that's a *distinct*
    // logical root).
    if let Some(policy) = sepolicy {
        let deployment_root_meta = root.dir_metadata()?;
        let deployment_root_devino = (deployment_root_meta.dev(), deployment_root_meta.ino());
        for d in ["ostree", BOOT] {
            let mut pathbuf = Utf8PathBuf::from(d);
            crate::lsm::ensure_dir_labeled_recurse(
                &root_setup.physical_root,
                &mut pathbuf,
                policy,
                Some(deployment_root_devino),
            )
            .with_context(|| format!("Recursive SELinux relabeling of {d}"))?;
        }

        if let Some(cfs_super) = root.open_optional(ostree_prepareroot::COMPOSEFS_IMAGE)? {
            let label = crate::lsm::require_label(policy, "/usr".into(), 0o644)?;
            crate::lsm::set_security_selinux(cfs_super.as_fd(), label.as_bytes())?;
        } else {
            tracing::warn!(
                "Missing {}; composefs is not enabled?",
                ostree_prepareroot::COMPOSEFS_IMAGE
            );
        }
    }

    // Write the entry for /boot to /etc/fstab.  TODO: Encourage OSes to use the karg?
    // Or better bind this with the grub data.
    // We omit it if the boot mountspec argument was empty
    if let Some(boot) = root_setup.boot.as_ref() {
        if !boot.source.is_empty() {
            crate::lsm::atomic_replace_labeled(&root, "etc/fstab", 0o644.into(), sepolicy, |w| {
                writeln!(w, "{}", boot.to_fstab()).map_err(Into::into)
            })?;
        }
    }

    if let Some(contents) = state.root_ssh_authorized_keys.as_deref() {
        osconfig::inject_root_ssh_authorized_keys(&root, &root, sepolicy, contents)?;
    }

    let aleph = InstallAleph::new(
        (!state.source.is_temporary()).then_some(&src_imageref),
        &state.target_imgref,
        &imgstate.manifest_digest,
        &imgstate.manifest,
        &imgstate.configuration,
        &state.selinux_state,
    )?;
    Ok((deployment, aleph))
}

/// Merge the kernel arguments for a new install, in order:
/// - root filesystem kargs
/// - install config kargs
/// - kargs.d from the container image
/// - args specified on the CLI
///
/// The install config and CLI deletes are applied before the CLI kargs, so
/// CLI kargs can override all other configs.
pub(crate) fn merge_install_kargs(
    root_kargs: &Cmdline,
    install_config: Option<&config::InstallConfiguration>,
    kargsd: &Cmdline,
    cli_karg_deletes: Option<&[String]>,
    cli_kargs: Option<&[CmdlineOwned]>,
) -> CmdlineOwned {
    let mut kargs = Cmdline::new();
    kargs.extend(root_kargs);

    for karg in install_config
        .and_then(|c| c.kargs.as_deref())
        .unwrap_or_default()
    {
        kargs.extend(&Cmdline::from(karg.as_str()));
    }

    kargs.extend(kargsd);

    let karg_deletes = install_config
        .and_then(|c| c.karg_deletes.as_deref())
        .unwrap_or_default()
        .iter()
        .chain(cli_karg_deletes.unwrap_or_default())
        .map(String::as_str)
        .collect::<Vec<_>>();
    delete_kargs(&mut kargs, &karg_deletes);

    for karg in cli_kargs.unwrap_or_default() {
        kargs.extend(karg);
    }

    kargs
}

pub(crate) fn delete_kargs(existing: &mut Cmdline, deletes: &Vec<&str>) {
    for delete in deletes {
        if let Some(param) = utf8::Parameter::parse(&delete) {
            if param.value().is_some() {
                existing.remove_exact(&param);
            } else {
                existing.remove(&param.key());
            }
        }
    }
}

/// Run a command in the host mount namespace
pub(crate) fn run_in_host_mountns(cmd: &str) -> Result<Command> {
    let mut c = Command::new(bootc_utils::reexec::executable_path()?);
    c.lifecycle_bind()
        .args(["exec-in-host-mount-namespace", cmd]);
    Ok(c)
}

#[context("Re-exec in host mountns")]
pub(crate) fn exec_in_host_mountns(args: &[std::ffi::OsString]) -> Result<()> {
    let (cmd, args) = args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("Missing command"))?;
    tracing::trace!("{cmd:?} {args:?}");
    let pid1mountns = std::fs::File::open("/proc/1/ns/mnt").context("open pid1 mountns")?;
    rustix::thread::move_into_link_name_space(
        pid1mountns.as_fd(),
        Some(rustix::thread::LinkNameSpaceType::Mount),
    )
    .context("setns")?;
    rustix::process::chdir("/").context("chdir")?;
    // Work around supermin doing chroot() and not pivot_root
    // https://github.com/libguestfs/supermin/blob/5230e2c3cd07e82bd6431e871e239f7056bf25ad/init/init.c#L288
    if !Utf8Path::new("/usr").try_exists().context("/usr")?
        && Utf8Path::new("/root/usr")
            .try_exists()
            .context("/root/usr")?
    {
        tracing::debug!("Using supermin workaround");
        rustix::process::chroot("/root").context("chroot")?;
    }
    Err(Command::new(cmd).args(args).arg0(bootc_utils::NAME).exec()).context("exec")?
}

#[derive(Debug)]
pub(crate) struct RootSetup {
    #[cfg(feature = "install-to-disk")]
    luks_device: Option<String>,
    pub(crate) device_info: bootc_blockdev::Device,
    /// Absolute path to the location where we've mounted the physical
    /// root filesystem for the system we're installing.
    pub(crate) physical_root_path: Utf8PathBuf,
    /// Directory file descriptor for the above physical root.
    pub(crate) physical_root: Dir,
    /// Target root path /target.
    pub(crate) target_root_path: Option<Utf8PathBuf>,
    pub(crate) rootfs_uuid: Option<String>,
    pub(crate) aboot_disk_layout: Option<AbootDiskLayout>,
    pub(crate) disk_install: bool,
    /// True if we should skip finalizing
    skip_finalize: bool,
    boot: Option<MountSpec>,
    pub(crate) kargs: CmdlineOwned,
}

fn require_boot_uuid(spec: &MountSpec) -> Result<&str> {
    spec.get_source_uuid()
        .ok_or_else(|| anyhow!("/boot is not specified via UUID= (this is currently required)"))
}

/// Resolve the physical sysroot when `root_path` points at an OSTree deployment root.
fn physical_sysroot_path(root_path: &std::path::Path) -> std::path::PathBuf {
    let possible_sysroot = root_path.join("sysroot");
    if possible_sysroot.join("ostree").exists() {
        possible_sysroot
    } else {
        root_path.to_owned()
    }
}

fn write_destructive_cleanup_marker(root_path: &std::path::Path) -> Result<()> {
    let physical_root = physical_sysroot_path(root_path);
    let sysroot = Dir::open_ambient_dir(&physical_root, cap_std::ambient_authority())
        .with_context(|| format!("Opening physical sysroot {physical_root:?}"))?;
    tracing::debug!("Writing {DESTRUCTIVE_CLEANUP}");
    sysroot.atomic_write(DESTRUCTIVE_CLEANUP, b"")?;
    Ok(())
}

impl RootSetup {
    /// Get the UUID= mount specifier for the /boot filesystem; if there isn't one, the root UUID will
    /// be returned.
    pub(crate) fn get_boot_uuid(&self) -> Result<Option<&str>> {
        self.boot.as_ref().map(require_boot_uuid).transpose()
    }

    /// Get the boot mount spec, if a separate /boot partition exists.
    pub(crate) fn boot_mount_spec(&self) -> Option<&MountSpec> {
        self.boot.as_ref()
    }

    // Drop any open file descriptors and return just the mount path and backing luks device, if any
    #[cfg(feature = "install-to-disk")]
    fn into_storage(self) -> (Utf8PathBuf, Option<String>) {
        (self.physical_root_path, self.luks_device)
    }
}

#[derive(Debug)]
#[allow(dead_code)]
pub(crate) enum SELinuxFinalState {
    /// Host and target both have SELinux, but user forced it off for target
    ForceTargetDisabled,
    /// Host and target both have SELinux
    Enabled(Option<crate::lsm::SetEnforceGuard>),
    /// Host has SELinux disabled, target is enabled.
    HostDisabled,
    /// Neither host or target have SELinux
    Disabled,
}

impl SELinuxFinalState {
    /// Returns true if the target system will have SELinux enabled.
    pub(crate) fn enabled(&self) -> bool {
        match self {
            SELinuxFinalState::ForceTargetDisabled | SELinuxFinalState::Disabled => false,
            SELinuxFinalState::Enabled(_) | SELinuxFinalState::HostDisabled => true,
        }
    }

    /// Returns the canonical stringified version of self.  This is only used
    /// for debugging purposes.
    pub(crate) fn to_aleph(&self) -> &'static str {
        match self {
            SELinuxFinalState::ForceTargetDisabled => "force-target-disabled",
            SELinuxFinalState::Enabled(_) => "enabled",
            SELinuxFinalState::HostDisabled => "host-disabled",
            SELinuxFinalState::Disabled => "disabled",
        }
    }
}

/// If we detect that the target ostree commit has SELinux labels,
/// and we aren't passed an override to disable it, then ensure
/// the running process is labeled with install_t so it can
/// write arbitrary labels.
pub(crate) fn reexecute_self_for_selinux_if_needed(
    srcdata: &SourceInfo,
    override_disable_selinux: bool,
    reexec_env: &[(&str, &str)],
) -> Result<SELinuxFinalState> {
    // If the target state has SELinux enabled, we need to check the host state.
    if srcdata.selinux {
        let host_selinux = crate::lsm::host_selinux_enabled()?;
        tracing::debug!("Target has SELinux, host={host_selinux}");
        let r = if override_disable_selinux {
            println!("notice: Target has SELinux enabled, overriding to disable");
            SELinuxFinalState::ForceTargetDisabled
        } else if host_selinux {
            // /sys/fs/selinuxfs is not normally mounted, so we do that now.
            // Because SELinux enablement status is cached process-wide and was very likely
            // already queried by something else (e.g. glib's constructor), we would also need
            // to re-exec.  But, selinux_ensure_install does that unconditionally right now too,
            // so let's just fall through to that.
            setup_sys_mount("selinuxfs", SELINUXFS)?;
            // This will re-execute the current process (once).
            let g = crate::lsm::selinux_ensure_install_or_setenforce(reexec_env)?;
            SELinuxFinalState::Enabled(g)
        } else {
            SELinuxFinalState::HostDisabled
        };
        Ok(r)
    } else {
        Ok(SELinuxFinalState::Disabled)
    }
}

/// Trim, flush outstanding writes, and freeze/thaw the target mounted filesystem;
/// these steps prepare the filesystem for its first booted use.
pub(crate) fn finalize_filesystem(
    fsname: &str,
    root: &Dir,
    path: impl AsRef<Utf8Path>,
) -> Result<()> {
    let path = path.as_ref();
    // fstrim ensures the underlying block device knows about unused space
    Task::new(format!("Trimming {fsname}"), "fstrim")
        .args(["--quiet-unsupported", "-v", path.as_str()])
        .cwd(root)?
        .run()?;
    // Remounting readonly will flush outstanding writes and ensure we error out if there were background
    // writeback problems.
    Task::new(format!("Finalizing filesystem {fsname}"), "mount")
        .cwd(root)?
        .args(["-o", "remount,ro", path.as_str()])
        .run()?;
    // Finally, freezing (and thawing) the filesystem will flush the journal, which means the next boot is clean.
    // VFAT has no journal and does not support fsfreeze. Might need to be expanded in the future
    // to also *not* fsfreeze other filesystems.
    let fsdir = root.open_dir(path.as_str())?;
    let st = rustix::fs::fstatfs(fsdir.as_fd())?;
    if st.f_type == libc::MSDOS_SUPER_MAGIC {
        tracing::debug!("Filesystem {fsname} is VFAT, skipping fsfreeze");
    } else {
        for a in ["-f", "-u"] {
            Command::new("fsfreeze")
                .cwd_dir(root.try_clone()?)
                .args([a, path.as_str()])
                .run_capture_stderr()?;
        }
    }
    Ok(())
}

/// A heuristic check that we were invoked with --pid=host
fn require_host_pidns() -> Result<()> {
    if rustix::process::getpid().is_init() {
        anyhow::bail!("This command must be run with the podman --pid=host flag")
    }
    tracing::trace!("OK: we're not pid 1");
    Ok(())
}

/// Verify that we can access /proc/1, which will catch rootless podman (with --pid=host)
/// for example.
fn require_host_userns() -> Result<()> {
    let proc1 = "/proc/1";
    let pid1_uid = Path::new(proc1)
        .metadata()
        .with_context(|| format!("Querying {proc1}"))?
        .uid();
    // We must really be in a rootless container, or in some way
    // we're not part of the host user namespace.
    ensure!(
        pid1_uid == 0,
        "{proc1} is owned by {pid1_uid}, not zero; this command must be run in the root user namespace (e.g. not rootless podman)"
    );
    tracing::trace!("OK: we're in a matching user namespace with pid1");
    Ok(())
}

/// Ensure that /tmp is a tmpfs because in some cases we might perform
/// operations which expect it (as it is on a proper host system).
/// Ideally we have people run this container via podman run --read-only-tmpfs
/// actually.
pub(crate) fn setup_tmp_mount() -> Result<()> {
    let st = rustix::fs::statfs("/tmp")?;
    if st.f_type == libc::TMPFS_MAGIC {
        tracing::trace!("Already have tmpfs /tmp")
    } else {
        // Note we explicitly also don't want a "nosuid" tmp, because that
        // suppresses our install_t transition
        Command::new("mount")
            .args(["tmpfs", "-t", "tmpfs", "/tmp"])
            .run_capture_stderr()?;
    }
    Ok(())
}

/// By default, podman/docker etc. when passed `--privileged` mount `/sys` as read-only,
/// but non-recursively.  We selectively grab sub-filesystems that we need.
#[context("Ensuring sys mount {fspath} {fstype}")]
pub(crate) fn setup_sys_mount(fstype: &str, fspath: &str) -> Result<()> {
    tracing::debug!("Setting up sys mounts");
    let rootfs = format!("/proc/1/root/{fspath}");
    // Does mount point even exist in the host?
    if !Path::new(rootfs.as_str()).try_exists()? {
        return Ok(());
    }

    // Now, let's find out if it's populated
    if std::fs::read_dir(rootfs)?.next().is_none() {
        return Ok(());
    }

    // Check that the path that should be mounted is even populated.
    // Since we are dealing with /sys mounts here, if it's populated,
    // we can be at least a little certain that it's mounted.
    if Path::new(fspath).try_exists()? && std::fs::read_dir(fspath)?.next().is_some() {
        return Ok(());
    }

    // This means the host has this mounted, so we should mount it too
    Command::new("mount")
        .args(["-t", fstype, fstype, fspath])
        .run_capture_stderr()?;

    Ok(())
}

/// Verify that we can load the manifest of the target image
#[context("Verifying fetch")]
async fn verify_target_fetch(
    tmpdir: &Dir,
    imgref: &ostree_container::OstreeImageReference,
) -> Result<()> {
    let tmpdir = &TempDir::new_in(&tmpdir)?;
    let tmprepo = &ostree::Repo::create_at_dir(tmpdir.as_fd(), ".", ostree::RepoMode::Bare, None)
        .context("Init tmp repo")?;

    tracing::trace!("Verifying fetch for {imgref}");
    let mut imp =
        ostree_container::store::ImageImporter::new(tmprepo, imgref, Default::default()).await?;
    use ostree_container::store::PrepareResult;
    let prep = match imp.prepare().await? {
        // SAFETY: It's impossible that the image was already fetched into this newly created temporary repository
        PrepareResult::AlreadyPresent(_) => unreachable!(),
        PrepareResult::Ready(r) => r,
    };
    tracing::debug!("Fetched manifest with digest {}", prep.manifest_digest);
    Ok(())
}

/// Carries the content of `--root-ssh-authorized-keys` across re-execs; see `prepare_install`.
const ROOT_SSH_AUTHORIZED_KEYS_ENV: &str = "_BOOTC_ROOT_SSH_AUTHORIZED_KEYS";

/// Preparation for an install; validates and prepares some (thereafter immutable) global state.
async fn prepare_install(
    mut config_opts: InstallConfigOpts,
    source_opts: InstallSourceOpts,
    mut target_opts: InstallTargetOpts,
    mut composefs_options: InstallComposefsOpts,
    target_fs: Option<FilesystemEnum>,
    disk_install: bool,
) -> Result<Arc<State>> {
    tracing::trace!("Preparing install");

    let allow_missing_verity_explicit = composefs_options.allow_missing_verity;
    let rootfs = cap_std::fs::Dir::open_ambient_dir("/", cap_std::ambient_authority())
        .context("Opening /")?;

    let host_is_container = crate::containerenv::is_container(&rootfs);
    let external_source = source_opts.source_imgref.is_some();
    let (source, target_rootfs) = match source_opts.source_imgref {
        None => {
            ensure!(
                host_is_container,
                "Either --source-imgref must be defined or this command must be executed inside a podman container."
            );

            crate::cli::require_root(true)?;

            require_host_pidns()?;
            // Out of conservatism we only verify the host userns path when we're expecting
            // to do a self-install (e.g. not bootc-image-builder or equivalent).
            require_host_userns()?;
            let container_info = crate::containerenv::get_container_execution_info(&rootfs)?;
            // This command currently *must* be run inside a privileged container.
            match container_info.rootless.as_deref() {
                Some("1") => anyhow::bail!(
                    "Cannot install from rootless podman; this command must be run as root"
                ),
                Some(o) => tracing::debug!("rootless={o}"),
                // This one shouldn't happen except on old podman
                None => tracing::debug!(
                    "notice: Did not find rootless= entry in {}",
                    crate::containerenv::PATH,
                ),
            };
            tracing::trace!("Read container engine info {:?}", container_info);

            let source = SourceInfo::from_container(&rootfs, &container_info)?;
            (source, Some(rootfs.try_clone()?))
        }
        Some(source) => {
            crate::cli::require_root(false)?;
            let source = SourceInfo::from_imageref(&source, &rootfs)?;
            (source, None)
        }
    };

    // Load install configuration from TOML drop-in files early, so that
    // config values are available when constructing the target image reference.
    let install_config = config::load_config()?;
    if let Some(ref config) = install_config {
        tracing::debug!("Loaded install configuration");
        // Merge config file values into config_opts (CLI takes precedence)
        // Only apply config file value if CLI didn't explicitly set it
        if !config_opts.bootupd_skip_boot_uuid {
            config_opts.bootupd_skip_boot_uuid = config
                .bootupd
                .as_ref()
                .and_then(|b| b.skip_boot_uuid)
                .unwrap_or(false);
        }

        if config_opts.bootloader.is_none() {
            config_opts.bootloader = config.bootloader.clone();
        }

        if !target_opts.enforce_container_sigpolicy {
            target_opts.enforce_container_sigpolicy =
                config.enforce_container_sigpolicy.unwrap_or(false);
        }
    } else {
        tracing::debug!("No install configuration found");
    }

    // Parse the target CLI image reference options and create the *target* image
    // reference, which defaults to pulling from a registry.
    if target_opts.target_no_signature_verification {
        // Perhaps log this in the future more prominently, but no reason to annoy people.
        tracing::debug!(
            "Use of --target-no-signature-verification flag which is enabled by default"
        );
    }
    let target_sigverify = sigpolicy_from_opt(target_opts.enforce_container_sigpolicy);
    let target_imgname = target_opts
        .target_imgref
        .as_deref()
        .unwrap_or(source.imageref.name.as_str());
    let target_transport =
        ostree_container::Transport::try_from(target_opts.target_transport.as_str())?;
    let target_imgref = ostree_container::OstreeImageReference {
        sigverify: target_sigverify,
        imgref: ostree_container::ImageReference {
            transport: target_transport,
            name: target_imgname.to_string(),
        },
    };
    tracing::debug!("Target image reference: {target_imgref}");

    let kernel = target_rootfs
        .as_ref()
        .map(|rootfs| crate::kernel::find_kernel(rootfs, Some(&composefs_options.uki_addon_opts)))
        .transpose()?
        .flatten();
    let composefs_required = kernel.as_ref().is_some_and(|k| k.k_type.is_unified());
    #[cfg(feature = "install-to-disk")]
    let aboot_disk_layout = if disk_install {
        kernel.as_ref().and_then(|k| match k.k_type {
            crate::kernel::KernelType::Aboot { encoding, .. } => {
                Some(AbootDiskLayout::from(encoding))
            }
            _ => None,
        })
    } else {
        None
    };

    tracing::debug!("Composefs required: {composefs_required}");

    // ostree's prepare-root.conf is read from the running root even with
    // --source-imgref, like the install configuration: tools such as
    // bootc-image-builder run bootc from the image they install. Convert the
    // keyfile to a hashmap because GKeyFile isn't Send for probably bad reasons.
    let ostree_prepareroot_config = ostree_prepareroot::load_config_from_root(&rootfs)?
        .map(|kf| -> Result<HashMap<String, String>> {
            let mut r = HashMap::new();
            for grp in kf.groups() {
                for key in kf.keys(&grp)? {
                    let key = key.as_str();
                    let value = kf.value(&grp, key)?;
                    r.insert(format!("{grp}.{key}"), value.to_string());
                }
            }
            Ok(r)
        })
        .transpose()?;

    // A UKI or aboot image requires the composefs backend, and a composefs-native image
    // without ostree's configuration defaults to it.
    let composefs_default = crate::bootc_composefs::image::defaults_to_composefs_backend(
        &rootfs,
        ostree_prepareroot_config.is_some(),
    )?;
    tracing::debug!("Composefs default: {composefs_default}");
    composefs_options.composefs_backend |= composefs_required || composefs_default;
    // An image may set a stateroot in its install configuration for its ostree
    // installs, so only check it when the image can't be installed with ostree.
    let config_stateroot = install_config
        .as_ref()
        .and_then(|c| c.stateroot.as_deref())
        .filter(|_| config_opts.stateroot.is_none())
        .filter(|_| composefs_required || composefs_default);
    composefs_options.validate(
        config_opts.bootloader.as_ref(),
        config_opts.stateroot.as_deref(),
        config_stateroot,
    )?;

    if !composefs_options.composefs_backend
        && (composefs_options.uki_addon_opts.scoped.is_some()
            || composefs_options.uki_addon_opts.global.is_some())
    {
        anyhow::bail!("UKI Addons are only supported on composefs backends");
    }

    // Read the file eagerly so we error out early, and before the mount changes
    // below hide a file bind mounted under e.g. /tmp. We may re-exec further down
    // and run this again with those mounts in place, so pass the content to the
    // re-exec'd child via the environment.
    let root_ssh_authorized_keys = config_opts
        .root_ssh_authorized_keys
        .as_ref()
        .map(|p| -> Result<String> {
            use std::env::VarError;
            match std::env::var(ROOT_SSH_AUTHORIZED_KEYS_ENV) {
                // Set by our parent
                Ok(v) => Ok(v),
                Err(VarError::NotPresent) => {
                    std::fs::read_to_string(p).with_context(|| format!("Reading {p}"))
                }
                Err(e) => Err(e).with_context(|| format!("Parsing {ROOT_SSH_AUTHORIZED_KEYS_ENV}")),
            }
        })
        .transpose()?;
    let reexec_env: Vec<(&str, &str)> = root_ssh_authorized_keys
        .as_deref()
        .map(|v| (ROOT_SSH_AUTHORIZED_KEYS_ENV, v))
        .into_iter()
        .collect();

    // We need to access devices that are set up by the host udev
    bootc_mount::ensure_mirrored_host_mount("/dev")?;
    // We need to read our own container image (and any logically bound images)
    // from the host container store.
    bootc_mount::ensure_mirrored_host_mount("/var/lib/containers")?;
    // In some cases we may create large files, and it's better not to have those
    // in our overlayfs.
    bootc_mount::ensure_mirrored_host_mount("/var/tmp")?;
    // udev state is required for running lsblk during install to-disk
    // see https://github.com/bootc-dev/bootc/pull/688
    bootc_mount::ensure_mirrored_host_mount("/run/udev")?;
    // We also always want /tmp to be a proper tmpfs on general principle.
    setup_tmp_mount()?;
    // Allocate a temporary directory we can use in various places to avoid
    // creating multiple.
    let tempdir = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
    // And continue to init global state
    osbuild::adjust_for_bootc_image_builder(&rootfs, &tempdir)?;

    if target_opts.run_fetch_check {
        verify_target_fetch(&tempdir, &target_imgref).await?;
    }

    // Even though we require running in a container, the mounts we create should be specific
    // to this process, so let's enter a private mountns to avoid leaking them.
    if !external_source && std::env::var_os("BOOTC_SKIP_UNSHARE").is_none() {
        super::cli::ensure_self_unshared_mount_namespace(&reexec_env)?;
    }

    setup_sys_mount("efivarfs", EFIVARFS)?;

    // Now, deal with SELinux state.
    let selinux_state =
        reexecute_self_for_selinux_if_needed(&source, config_opts.disable_selinux, &reexec_env)?;
    tracing::debug!("SELinux state: {selinux_state:?}");

    println!("Installing image: {:#}", &target_imgref);
    if let Some(digest) = source.digest.as_deref() {
        println!("Digest: {digest}");
    }

    // Don't error out if a filesystem is not passed in via cli as we could have
    // repart.d definitions available
    let root_filesystem = target_fs.or(install_config
        .as_ref()
        .and_then(|c| c.filesystem_root())
        .and_then(|r| r.fstype));

    let mut immutable_boot = false;

    // For composefs backend, automatically disable fs-verity hard requirement if the
    // filesystem doesn't support it
    //
    // If we have a sealed UKI on our hands, then we can assume that user wanted fs-verity so
    // we hard require it in that particular case
    //
    // NOTE: This isn't really 100% accurate 100% of the time as the cmdline can be in an addon
    if let Some(root_filesystem) = root_filesystem {
        if let Some(kernel) = kernel.as_ref().filter(|k| k.k_type.is_unified()) {
            let allow_missing_fsverity = match kernel.k_type.cmdline() {
                Some(cmdline) => ComposefsCmdline::find_in_cmdline(cmdline)?
                    .is_some_and(|cfs_cmdline| cfs_cmdline.allow_missing_fsverity),
                None => false,
            };

            if !allow_missing_fsverity {
                anyhow::ensure!(
                    root_filesystem.supports_fsverity(),
                    "Specified filesystem {root_filesystem} does not support fs-verity"
                );
            }

            composefs_options.allow_missing_verity = allow_missing_fsverity;
            immutable_boot = true;
        }

        // If `--allow-missing-verity` is already passed via CLI, don't modify
        if composefs_options.composefs_backend
            && !composefs_options.allow_missing_verity
            && !immutable_boot
        {
            composefs_options.allow_missing_verity = !root_filesystem.supports_fsverity();
        }
    }

    tracing::info!(
        root_filesystem = root_filesystem
            .map(|f| f.to_string())
            .unwrap_or("None".into()),
        allow_missing_fsverity = composefs_options.allow_missing_verity,
        immutable_boot = immutable_boot,
        "ComposeFS install prep",
    );

    if let Some(crate::spec::Bootloader::None) = config_opts.bootloader {
        if cfg!(target_arch = "s390x") {
            anyhow::bail!("Bootloader set to none is not supported for the s390x architecture");
        }
    }

    // Only the ostree backend uses prepare-root.conf, and composefs-native
    // images needn't have one.
    let ostree_prepareroot_config = match ostree_prepareroot_config {
        Some(c) => c,
        None if composefs_options.composefs_backend => HashMap::new(),
        None => anyhow::bail!(
            "Failed to find {} in /usr/lib or /etc",
            ostree_prepareroot::CONF_PATH
        ),
    };

    // Create our global (read-only) state which gets wrapped in an Arc
    // so we can pass it to worker threads too. Right now this just
    // combines our command line options along with some bind mounts from the host.
    let state = Arc::new(State {
        selinux_state,
        source,
        config_opts,
        target_opts,
        target_imgref,
        install_config,
        ostree_prepareroot_config,
        root_ssh_authorized_keys,
        container_root: rootfs,
        tempdir,
        host_is_container,
        composefs_required,
        composefs_options,
        // assume fs-verity is supported as that's the safer option
        composefs_fsverity_supported: root_filesystem
            .map(|fs| fs.supports_fsverity())
            .unwrap_or(true),
        allow_missing_verity_explicit,
        #[cfg(feature = "install-to-disk")]
        aboot_disk_layout,
    });

    Ok(state)
}

impl PostFetchState {
    pub(crate) fn new(
        state: &State,
        d: &Dir,
        image_bootloader: Option<Bootloader>,
    ) -> Result<Self> {
        // Determine bootloader type for the target system
        // Priority: user-specified > image-required > bootupd availability > systemd-boot fallback
        let detected_bootloader =
            select_bootloader(state.config_opts.bootloader, image_bootloader, d)?;
        println!("Bootloader: {detected_bootloader}");
        let r = Self {
            detected_bootloader,
        };
        Ok(r)
    }
}

fn select_bootloader(
    configured: Option<Bootloader>,
    image: Option<Bootloader>,
    root: &Dir,
) -> Result<Bootloader> {
    if let Some(bootloader) = configured.or(image) {
        return Ok(bootloader);
    }
    if crate::bootloader::supports_bootupd(root)? {
        Ok(Bootloader::Grub)
    } else {
        Ok(Bootloader::Systemd)
    }
}

/// Given a baseline root filesystem with an ostree sysroot initialized:
/// - install the container to that root
/// - install the bootloader
/// - Other post operations, such as pulling bound images
async fn install_with_sysroot(
    state: &State,
    rootfs: &RootSetup,
    storage: &Storage,
    boot_uuid: &str,
    bound_images: BoundImages,
    has_ostree: bool,
) -> Result<camino::Utf8PathBuf> {
    let ostree = storage.get_ostree()?;

    // And actually set up the container in that root, returning a deployment and
    // the aleph state (see below).
    let (deployment, aleph) = install_container(state, rootfs, ostree, storage, has_ostree).await?;
    // Write the aleph data that captures the system state at the time of provisioning for aid in future debugging.
    aleph.write_to(&rootfs.physical_root)?;

    let deployment_path = ostree.deployment_dirpath(&deployment);

    let deployment_dir = rootfs
        .physical_root
        .open_dir(&deployment_path)
        .context("Opening deployment dir")?;
    let postfetch = PostFetchState::new(state, &deployment_dir, None)?;

    if cfg!(target_arch = "s390x") {
        // TODO: Integrate s390x support into install_via_bootupd
        // zipl only supports single device
        crate::bootloader::install_via_zipl(&rootfs.device_info.require_single_root()?, boot_uuid)?;
    } else {
        match postfetch.detected_bootloader {
            Bootloader::Grub => {
                let root_path = rootfs
                    .target_root_path
                    .clone()
                    .unwrap_or(rootfs.physical_root_path.clone());
                let chroot_target = root_path.join(deployment_path.as_str());
                let bind_boot_path = root_path.join(BOOT);
                crate::bootloader::install_via_bootupd(
                    &rootfs.device_info,
                    &root_path,
                    &state.config_opts,
                    Some(chroot_target.as_path()),
                    Some(bind_boot_path.as_path()),
                )?;
            }
            Bootloader::Systemd | Bootloader::GrubCC | Bootloader::Ukiboot => {
                anyhow::bail!("bootupd is required for ostree-based installs");
            }
            Bootloader::None => {
                tracing::debug!("Skip bootloader installation due set to None");
            }
        }
    }
    tracing::debug!("Installed bootloader");

    tracing::debug!("Performing post-deployment operations");

    match bound_images {
        BoundImages::Skip => {}
        BoundImages::Resolved(resolved_bound_images) => {
            // Now copy each bound image from the host's container storage into the target.
            for image in resolved_bound_images {
                let image = image.image.as_str();
                let c_storage = storage.get_ensure_imgstore()?;
                c_storage.pull_from_host_storage(image).await?;
            }
        }
        BoundImages::Unresolved(bound_images) => {
            crate::boundimage::pull_images(storage, bound_images)
                .await
                .context("pulling bound images")?;
        }
    }

    Ok(camino::Utf8PathBuf::from(deployment_path.to_string()))
}

#[derive(Debug)]
pub enum BoundImages {
    Skip,
    Resolved(Vec<ResolvedBoundImage>),
    Unresolved(Vec<BoundImage>),
}

impl BoundImages {
    pub(crate) async fn from_state(state: &State) -> Result<Self> {
        Self::from_config(state.config_opts.bound_images, &state.container_root).await
    }

    async fn from_config(bound_images_opt: BoundImagesOpt, root: &Dir) -> Result<Self> {
        if bound_images_opt == BoundImagesOpt::Skip {
            return Ok(BoundImages::Skip);
        }

        let queried_images = crate::boundimage::query_bound_images(root)?;
        Self::from_queried(bound_images_opt, queried_images).await
    }

    async fn from_queried(
        bound_images_opt: BoundImagesOpt,
        queried_images: Vec<BoundImage>,
    ) -> Result<Self> {
        match bound_images_opt {
            BoundImagesOpt::Stored => {
                let mut resolved_images = Vec::with_capacity(queried_images.len());
                for image in queried_images {
                    let resolved = ResolvedBoundImage::from_image(&image).await?;
                    tracing::debug!("Resolved {}: {}", resolved.image, resolved.digest);
                    resolved_images.push(resolved);
                }
                Ok(BoundImages::Resolved(resolved_images))
            }
            BoundImagesOpt::Pull => Ok(BoundImages::Unresolved(queried_images)),
            BoundImagesOpt::Skip => Ok(BoundImages::Skip),
        }
    }
}

async fn ostree_install(
    state: &State,
    rootfs: &RootSetup,
    cleanup: Cleanup,
    pre_resolved_bound_images: Option<BoundImages>,
) -> Result<camino::Utf8PathBuf> {
    // We verify this upfront because it's currently required by bootupd
    let boot_uuid = rootfs
        .get_boot_uuid()?
        .or(rootfs.rootfs_uuid.as_deref())
        .ok_or_else(|| anyhow!("No uuid for boot/root"))?;
    tracing::debug!("boot uuid={boot_uuid}");

    let bound_images = match pre_resolved_bound_images {
        Some(bound_images) => bound_images,
        None => BoundImages::from_state(state).await?,
    };

    // Initialize the ostree sysroot (repo, stateroot, etc.)

    let deployment_path = {
        let (sysroot, has_ostree) = initialize_ostree_root(state, rootfs).await?;

        let deployment_path = install_with_sysroot(
            state,
            rootfs,
            &sysroot,
            &boot_uuid,
            bound_images,
            has_ostree,
        )
        .await?;
        let ostree = sysroot.get_ostree()?;

        if matches!(cleanup, Cleanup::TriggerOnNextBoot) {
            let sysroot_dir = crate::utils::sysroot_dir(ostree)?;
            tracing::debug!("Writing {DESTRUCTIVE_CLEANUP}");
            sysroot_dir.atomic_write(DESTRUCTIVE_CLEANUP, b"")?;
        }

        // Ensure the image storage is SELinux-labeled. This must happen
        // after all image pulls are complete.
        sysroot.ensure_imgstore_labeled()?;

        // We must drop the sysroot here in order to close any open file
        // descriptors.
        deployment_path
    };

    // Run this on every install as the penultimate step
    install_finalize(&rootfs.physical_root_path).await?;

    Ok(deployment_path)
}

async fn install_to_filesystem_impl(
    state: &State,
    rootfs: &mut RootSetup,
    cleanup: Cleanup,
    pre_resolved_bound_images: Option<BoundImages>,
    skip_relabel: Option<(u64, u64)>,
) -> Result<Option<camino::Utf8PathBuf>> {
    if matches!(state.selinux_state, SELinuxFinalState::ForceTargetDisabled) {
        rootfs.kargs.extend(&Cmdline::from("selinux=0"));
    }
    // Drop exclusive ownership since we're done with mutation
    let rootfs = &*rootfs;

    match rootfs.device_info.pttype.as_deref() {
        Some("dos") => crate::utils::medium_visibility_warning(
            "Installing to `dos` format partitions is not recommended",
        ),
        Some("gpt") => {
            // The only thing we should be using in general
        }
        Some(o) => {
            crate::utils::medium_visibility_warning(&format!("Unknown partition table type {o}"))
        }
        None => {
            // No partition table type - may be a filesystem install or loop device
        }
    }

    let deployment_path = if state.composefs_options.composefs_backend {
        let fetch_ref = state.source.composefs_fetch_reference();
        let (manifest, _) = get_container_manifest_and_config(&fetch_ref).await?;
        // A capable filesystem gets a strict provisional repository.  The
        // imported image is inspected below; only a fresh repository may then
        // atomically adopt the image's explicit relaxed policy.
        let provisional_relaxed = !state.composefs_fsverity_supported;
        let fetch_imgref = Some(fetch_ref.clone().into());
        let initialized = initialize_composefs_repository(state, rootfs, provisional_relaxed)?;
        crate::deploy::check_disk_space_composefs(
            &initialized.repo,
            &manifest.manifest,
            &ImageReference {
                image: fetch_ref.name.clone(),
                transport: fetch_ref.transport.to_string(),
                signature: None,
            },
        )?;
        let pull_result = pull_install_composefs_repository(
            state,
            rootfs,
            &initialized.repo,
            state.target_opts.unified_storage_exp,
            fetch_imgref.as_ref(),
        )
        .await?;
        let image_fsverity_policy = crate::bootc_composefs::repo::inspect_image_fsverity_policy(
            &initialized.repo,
            &pull_result,
        )?;

        let requested_relaxed = crate::bootc_composefs::repo::final_repository_policy(
            image_fsverity_policy,
            state.composefs_options.allow_missing_verity,
        );
        if !initialized.created {
            validate_repository_policy(
                initialized.repository_insecure,
                requested_relaxed,
                state.allow_missing_verity_explicit,
            )?;
        } else if !requested_relaxed && provisional_relaxed {
            anyhow::bail!(
                "Initial boot artifact requires fs-verity, but the target filesystem does not support it"
            );
        }
        // Repository handles retain LOCK_SH, so no Arc may remain before the
        // fresh-policy replacement below takes LOCK_EX.
        drop(initialized.repo);
        if initialized.created && requested_relaxed && !provisional_relaxed {
            finalize_fresh_repository_policy(
                &rootfs.physical_root,
                crate::bootc_composefs::repo::composefs_repository_config(false),
            )?;
        }
        let allow_missing_verity = requested_relaxed;
        tag_pulled_image(&rootfs.physical_root, &pull_result)?;

        state.tempdir.create_dir("temp-run")?;
        let temp_run = state.tempdir.open_dir("temp-run")?;
        let storage = Storage::new_composefs_from_state(rootfs, &temp_run)?;

        let repo = storage.get_ensure_composefs()?;

        let boot_image = crate::bootc_composefs::repo::prepare_boot_image(&repo, &pull_result)?;

        let composefs_mnt_fd = repo
            .mount(&boot_image.id.to_hex())
            .context("Failed to mount composefs image")?;
        let image_root = Dir::reopen_dir(&composefs_mnt_fd)?;

        match BoundImages::from_state(state).await? {
            BoundImages::Skip => {
                tracing::debug!("Skipping pulling bound images");
            }
            BoundImages::Resolved(resolved_bound_images) => {
                // Now copy each bound image from the host's container storage into the target.
                for image in resolved_bound_images {
                    let image = image.image.as_str();
                    let c_storage = storage.get_ensure_imgstore()?;
                    c_storage.pull_from_host_storage(image).await?;
                }
            }
            BoundImages::Unresolved(bound_images) => {
                pull_images(&storage, bound_images).await?;
            }
        }

        setup_composefs_boot(
            rootfs,
            state,
            &repo,
            boot_image,
            &image_root,
            composefs_mnt_fd,
            &pull_result,
            allow_missing_verity,
        )
        .await?;

        // Build the aleph from the image as pulled, so the digest, manifest
        // and config describe the same image. A source running in a
        // container gets the pulled manifest's digest in its pullspec.
        let digest = &pull_result.manifest_digest;
        let pulled = composefs_ctl::composefs_oci::OciImage::open(&repo, digest, None)
            .with_context(|| format!("Opening OCI image for manifest {digest}"))?;
        let config = pulled
            .config()
            .ok_or_else(|| anyhow::anyhow!("OCI image {digest} has no config"))?;
        let mut imgref = state.source.imageref.clone();
        if state.source.in_host_mountns {
            imgref.name = crate::utils::digested_pullspec(&imgref.name, &digest.to_string());
        }
        let src_imageref = ostree_container::OstreeImageReference {
            sigverify: ostree_container::SignatureSource::ContainerPolicyAllowInsecure,
            imgref,
        };
        InstallAleph::new(
            (!state.source.is_temporary()).then_some(&src_imageref),
            &state.target_imgref,
            digest,
            pulled.manifest(),
            config,
            &state.selinux_state,
        )?
        .write_to(&rootfs.physical_root)?;

        // Label composefs objects as /usr so they get usr_t rather than
        // default_t (which has no policy match).
        if let Some(policy) = state.load_policy()? {
            tracing::info!("Labeling composefs objects as /usr");
            crate::lsm::relabel_recurse(
                &rootfs.physical_root,
                "composefs",
                Some("/usr".into()),
                &policy,
            )
            .context("SELinux labeling of composefs objects")?;
        }
        // Ensure the image storage is SELinux-labeled. This must happen
        // after all image pulls are complete.
        storage.ensure_imgstore_labeled()?;

        None
    } else {
        let deployment_path =
            ostree_install(state, rootfs, cleanup, pre_resolved_bound_images).await?;

        // For s390x, we set zipl as the bootloader
        // this needs to be done after the ostree commit is deployed,
        // as we don't want zipl to run during the initial ostree deployment.
        if cfg!(target_arch = "s390x") {
            let repo = ostree::Repo::open_at_dir(rootfs.physical_root.as_fd(), "ostree/repo")?;
            set_repo_config(&repo, &[(REPO_BOOTLOADER, "zipl")])
                .context("Setting bootloader config to zipl")?;
        }
        Some(deployment_path)
    };

    // As the very last step before filesystem finalization, do a full SELinux
    // relabel of the physical root filesystem.  Any files that are already
    // labeled (e.g. ostree deployment contents, composefs objects) are skipped.
    if let Some(policy) = state.load_policy()? {
        tracing::info!("Performing final SELinux relabeling of physical root");
        let mut path = Utf8PathBuf::from("");
        crate::lsm::ensure_dir_labeled_recurse(
            &rootfs.physical_root,
            &mut path,
            &policy,
            skip_relabel.map(|(dev, ino)| (dev as libc::dev_t, ino as libc::ino64_t)),
        )
        .context("Final SELinux relabeling of physical root")?;
    } else {
        tracing::debug!("Skipping final SELinux relabel (SELinux is disabled)");
    }

    // Finalize mounted filesystems
    if !rootfs.skip_finalize {
        let bootfs = rootfs.boot.as_ref().map(|_| ("boot", BOOT));
        for (fsname, fs) in std::iter::once(("root", ".")).chain(bootfs) {
            finalize_filesystem(fsname, &rootfs.physical_root, fs)?;
        }
    }

    Ok(deployment_path)
}

fn installation_complete() {
    println!("Installation complete!");
}

/// Implementation of the `bootc install to-disk` CLI command.
#[context("Installing to disk")]
#[cfg(feature = "install-to-disk")]
pub(crate) async fn install_to_disk(mut opts: InstallToDiskOpts) -> Result<()> {
    // Only this feature-gated function uses the ID, so import it here.
    use bootc_utils::journal_ids::INSTALL_DISK_JOURNAL_ID;

    // Log the disk installation operation to systemd journal
    let source_image = opts
        .source_opts
        .source_imgref
        .as_ref()
        .map(|s| s.as_str())
        .unwrap_or("none");
    let target_device = opts.block_opts.device.as_str();

    tracing::info!(
        message_id = INSTALL_DISK_JOURNAL_ID,
        bootc.source_image = source_image,
        bootc.target_device = target_device,
        bootc.via_loopback = if opts.via_loopback { "true" } else { "false" },
        "Starting disk installation from {} to {}",
        source_image,
        target_device
    );

    let mut block_opts = opts.block_opts;
    let target_blockdev_meta = block_opts
        .device
        .metadata()
        .with_context(|| format!("Querying {}", &block_opts.device))?;
    if opts.via_loopback {
        if !opts.config_opts.generic_image {
            crate::utils::medium_visibility_warning(
                "Automatically enabling --generic-image when installing via loopback",
            );
            opts.config_opts.generic_image = true;
        }
        if !target_blockdev_meta.file_type().is_file() {
            anyhow::bail!(
                "Not a regular file (to be used via loopback): {}",
                block_opts.device
            );
        }
    } else if !target_blockdev_meta.file_type().is_block_device() {
        anyhow::bail!("Not a block device: {}", block_opts.device);
    }

    let state = prepare_install(
        opts.config_opts,
        opts.source_opts,
        opts.target_opts,
        opts.composefs_opts,
        block_opts.filesystem,
        true,
    )
    .await?;

    // This is all blocking stuff
    let (mut rootfs, loopback) = {
        let loopback_dev = if opts.via_loopback {
            let loopback_dev =
                bootc_blockdev::LoopbackDevice::new(block_opts.device.as_std_path())?;
            block_opts.device = loopback_dev.path().into();
            Some(loopback_dev)
        } else {
            None
        };

        let state = state.clone();
        let rootfs = tokio::task::spawn_blocking(move || {
            baseline::install_create_rootfs(&state, block_opts, opts.run_repart)
        })
        .await??;
        (rootfs, loopback_dev)
    };

    install_to_filesystem_impl(&state, &mut rootfs, Cleanup::Skip, None, None).await?;

    // Drop all data about the root except the bits we need to ensure any file descriptors etc. are closed.
    let (root_path, luksdev) = rootfs.into_storage();
    Task::new_and_run(
        "Unmounting filesystems",
        "umount",
        ["-R", root_path.as_str()],
    )?;
    if let Some(luksdev) = luksdev.as_deref() {
        Task::new_and_run("Closing root LUKS device", "cryptsetup", ["close", luksdev])?;
    }

    if let Some(loopback_dev) = loopback {
        loopback_dev.close()?;
    }

    // At this point, all other threads should be gone.
    if let Some(state) = Arc::into_inner(state) {
        state.consume()?;
    } else {
        // This shouldn't happen...but we will make it not fatal right now
        tracing::warn!("Failed to consume state Arc");
    }

    installation_complete();

    Ok(())
}

/// Require that a directory contains only mount points recursively.
/// Returns Ok(()) if all entries in the directory tree are either:
/// - Mount points (on different filesystems)
/// - Directories that themselves contain only mount points (recursively)
/// - The lost+found directory
///
/// Returns an error if any non-mount entry is found.
///
/// This handles cases like /var containing /var/lib (not a mount) which contains
/// /var/lib/containers (a mount point).
#[context("Requiring directory contains only mount points")]
fn require_dir_contains_only_mounts(parent_fd: &Dir, dir_name: &str) -> Result<()> {
    tracing::trace!("Checking directory {dir_name} for non-mount entries");
    let Some(dir_fd) = parent_fd.open_dir_noxdev(dir_name)? else {
        // The directory itself is a mount point
        tracing::trace!("{dir_name} is a mount point");
        return Ok(());
    };

    if dir_fd.entries()?.next().is_none() {
        anyhow::bail!("Found empty directory: {dir_name}");
    }

    for entry in dir_fd.entries()? {
        tracing::trace!("Checking entry in {dir_name}");
        let entry = DirEntryUtf8::from_cap_std(entry?);
        let entry_name = entry.file_name()?;

        if entry_name == LOST_AND_FOUND {
            continue;
        }

        let etype = entry.file_type()?;
        if etype == FileType::dir() {
            require_dir_contains_only_mounts(&dir_fd, &entry_name)?;
        } else {
            anyhow::bail!("Found entry in {dir_name}: {entry_name}");
        }
    }

    Ok(())
}

#[context("Verifying empty rootfs")]
fn require_empty_rootdir(rootfs_fd: &Dir) -> Result<()> {
    for e in rootfs_fd.entries()? {
        let e = DirEntryUtf8::from_cap_std(e?);
        let name = e.file_name()?;
        if name == LOST_AND_FOUND {
            continue;
        }

        // Check if this entry is a directory
        let etype = e.file_type()?;
        if etype == FileType::dir() {
            require_dir_contains_only_mounts(rootfs_fd, &name)?;
        } else {
            anyhow::bail!("Non-empty root filesystem; found {name:?}");
        }
    }
    Ok(())
}

/// Remove all entries in a directory, but do not traverse across distinct devices.
/// If mount_err is true, then an error is returned if a mount point is found;
/// otherwise it is silently ignored.
fn remove_all_in_dir_no_xdev(d: &Dir, mount_err: bool) -> Result<()> {
    for entry in d.entries()? {
        let entry = entry?;
        let name = entry.file_name();
        let etype = entry.file_type()?;
        if etype == FileType::dir() {
            remove_dir_no_xdev(d, &name, mount_err)?;
        } else {
            d.remove_file_optional(&name)?;
        }
    }
    anyhow::Ok(())
}

/// Recursively remove the directory `name` in `d`, without crossing devices.
/// A mount point is left alone, or is an error if `mount_err` is true.
fn remove_dir_no_xdev(d: &Dir, name: impl AsRef<Path>, mount_err: bool) -> Result<()> {
    let name = name.as_ref();
    if let Some(subdir) = d.open_dir_noxdev(name)? {
        remove_all_in_dir_no_xdev(&subdir, mount_err)?;
        d.remove_dir(name)?;
    } else if mount_err {
        anyhow::bail!("Found unexpected mount point {name:?}");
    }
    Ok(())
}

#[context("Removing boot directory content except loader dir on ostree")]
fn remove_all_except_loader_dirs(bootdir: &Dir, is_ostree: bool) -> Result<()> {
    let entries = bootdir
        .entries()
        .context("Reading boot directory entries")?;

    for entry in entries {
        let entry = entry.context("Reading directory entry")?;
        let file_name = entry.file_name();
        let file_name = if let Some(n) = file_name.to_str() {
            n
        } else {
            anyhow::bail!("Invalid non-UTF8 filename: {file_name:?} in /boot");
        };

        // TODO: Preserve basically everything (including the bootloader entries
        // on non-ostree) by default until the very end of the install. And ideally
        // make the "commit" phase an optional step after.
        if is_ostree && file_name.starts_with("loader") {
            continue;
        }

        let etype = entry.file_type()?;
        if etype == FileType::dir() {
            remove_dir_no_xdev(bootdir, file_name, false)
                .with_context(|| format!("Removing directory: {file_name}"))?;
        } else {
            bootdir
                .remove_file_optional(&file_name)
                .with_context(|| format!("Removing file: {}", file_name))?;
        }
    }
    Ok(())
}

/// Remove the bootloader dirs (bootupd/grub, systemd-boot) from the ESP.
/// Other content, e.g. Asahi's `m1n1/` and `vendorfw/`, may be firmware
/// or earlier boot stages we cannot recreate, so it is preserved.
// TODO: be more selective, e.g. keep other OSes' `EFI/<vendor>` and
// non-bootc `loader/` entries, and drop old Type #1 kernels (see #2243).
#[context("Removing bootloader content from EFI system partition")]
fn clean_esp_bootloader_dirs(efidir: &Dir) -> Result<()> {
    for name in ["EFI", "loader"] {
        if efidir.try_exists(name)? {
            remove_dir_no_xdev(efidir, name, false)
                .with_context(|| format!("Removing directory: {name}"))?;
        }
    }
    Ok(())
}

#[context("Removing boot directory content")]
fn clean_boot_directories(rootfs: &Dir, rootfs_path: &Utf8Path, is_ostree: bool) -> Result<()> {
    let bootdir =
        crate::utils::open_dir_remount_rw(rootfs, BOOT.into()).context("Opening /boot")?;

    if ARCH_USES_EFI {
        // On booted FCOS, esp is not mounted by default
        // Mount ESP part at /boot/efi before clean
        crate::bootloader::mount_esp_part(&rootfs, &rootfs_path, is_ostree)?;
    }

    // This should not remove /boot/efi note.
    remove_all_except_loader_dirs(&bootdir, is_ostree).context("Emptying /boot")?;

    if ARCH_USES_EFI {
        if let Some(efidir) = bootdir
            .open_dir_optional(crate::bootloader::EFI_DIR)
            .context("Opening /boot/efi")?
        {
            clean_esp_bootloader_dirs(&efidir)?;
        }
    }

    Ok(())
}

struct RootMountInfo {
    mount_spec: String,
    kargs: Vec<String>,
}

/// Discover how to mount the root filesystem, using existing kernel arguments and information
/// about the root mount.
fn find_root_args_to_inherit(
    cmdline: &bytes::Cmdline,
    root_info: &Filesystem,
) -> Result<RootMountInfo> {
    // If we have a root= karg, then use that
    let root = cmdline
        .find_utf8("root")?
        .and_then(|p| p.value().map(|p| p.to_string()));
    let (mount_spec, kargs) = if let Some(root) = root {
        let rootflags = cmdline.find(ROOTFLAGS_KEY);
        let inherit_kargs = cmdline.find_all_starting_with(INITRD_ARG_PREFIX);
        (
            root,
            rootflags
                .into_iter()
                .chain(inherit_kargs)
                .map(|p| utf8::Parameter::try_from(p).map(|p| p.to_string()))
                .collect::<Result<Vec<_>, _>>()?,
        )
    } else {
        let uuid = root_info
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow!("No filesystem uuid found in target root"))?;
        (format!("UUID={uuid}"), Vec::new())
    };

    Ok(RootMountInfo { mount_spec, kargs })
}

fn warn_on_host_root(rootfs_fd: &Dir) -> Result<()> {
    // Seconds for which we wait while warning
    const DELAY_SECONDS: u64 = 20;

    let host_root_dfd = &Dir::open_ambient_dir("/proc/1/root", cap_std::ambient_authority())?;
    let host_root_devstat = rustix::fs::fstatvfs(host_root_dfd)?;
    let target_devstat = rustix::fs::fstatvfs(rootfs_fd)?;
    if host_root_devstat.f_fsid != target_devstat.f_fsid {
        tracing::debug!("Not the host root");
        return Ok(());
    }
    let dashes = "----------------------------";
    let timeout = Duration::from_secs(DELAY_SECONDS);
    eprintln!("{dashes}");
    crate::utils::medium_visibility_warning(
        "WARNING: This operation will OVERWRITE THE BOOTED HOST ROOT FILESYSTEM and is NOT REVERSIBLE.",
    );
    eprintln!("Waiting {timeout:?} to continue; interrupt (Control-C) to cancel.");
    eprintln!("{dashes}");

    let bar = indicatif::ProgressBar::new_spinner();
    bar.enable_steady_tick(Duration::from_millis(100));
    std::thread::sleep(timeout);
    bar.finish();

    Ok(())
}

pub enum Cleanup {
    Skip,
    TriggerOnNextBoot,
}

/// Implementation of the `bootc install to-filesystem` CLI command.
#[context("Installing to filesystem")]
pub(crate) async fn install_to_filesystem(
    opts: InstallToFilesystemOpts,
    targeting_host_root: bool,
    cleanup: Cleanup,
    require_ostree_backend: bool,
    merge_etc: bool,
    audit_path: Option<&Path>,
    audit_state: &mut Option<migrate::MergeEtcAuditState>,
) -> Result<Option<camino::Utf8PathBuf>> {
    let result = install_to_filesystem_inner(
        opts,
        targeting_host_root,
        cleanup,
        require_ostree_backend,
        merge_etc,
        audit_path,
        audit_state,
    )
    .await;
    finish_install_to_filesystem_result(result, audit_state)
}

pub(crate) fn finish_install_to_filesystem_result<T>(
    result: Result<T>,
    audit_state: &mut Option<migrate::MergeEtcAuditState>,
) -> Result<T> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => match audit_state.as_mut() {
            Some(audit) => {
                migrate::record_apply_failure(audit, &error);
                Err(audit.finish_failed_preserving_error(error, true))
            }
            None => Err(error),
        },
    }
}

async fn install_to_filesystem_inner(
    opts: InstallToFilesystemOpts,
    targeting_host_root: bool,
    cleanup: Cleanup,
    require_ostree_backend: bool,
    merge_etc: bool,
    audit_path: Option<&Path>,
    audit_state: &mut Option<migrate::MergeEtcAuditState>,
) -> Result<Option<camino::Utf8PathBuf>> {
    // Log the installation operation to systemd journal
    let source_image = opts
        .source_opts
        .source_imgref
        .as_ref()
        .map(|s| s.as_str())
        .unwrap_or("none");
    let target_path = opts.filesystem_opts.root_path.as_str();

    tracing::info!(
        message_id = INSTALL_FILESYSTEM_JOURNAL_ID,
        bootc.source_image = source_image,
        bootc.target_path = target_path,
        bootc.targeting_host_root = if targeting_host_root { "true" } else { "false" },
        "Starting filesystem installation from {} to {}",
        source_image,
        target_path
    );

    // And the last bit of state here is the fsopts, which we also destructure now.
    let mut fsopts = opts.filesystem_opts;

    if targeting_host_root {
        mount_alongside_root_if_needed(&fsopts.root_path)?;
    }

    let target_root_path = fsopts.root_path.clone();

    // Get a file descriptor for the root path /target
    let target_rootfs_fd =
        Dir::open_ambient_dir(&target_root_path, cap_std::ambient_authority())
            .with_context(|| format!("Opening target root directory {target_root_path}"))?;

    tracing::debug!("Target root filesystem: {target_root_path}");

    if let Some(false) = target_rootfs_fd.is_mountpoint(".")? {
        anyhow::bail!("Not a mountpoint: {target_root_path}");
    }

    // Check that the target is a directory
    {
        let root_path = &fsopts.root_path;
        let st = root_path
            .symlink_metadata()
            .with_context(|| format!("Querying target filesystem {root_path}"))?;
        if !st.is_dir() {
            anyhow::bail!("Not a directory: {root_path}");
        }
    }

    // If we're installing to an ostree root, then find the physical root from
    // the deployment root.
    let possible_physical_root = fsopts.root_path.join("sysroot");
    let possible_ostree_dir = possible_physical_root.join("ostree");
    let is_already_ostree = possible_ostree_dir.exists();
    if is_already_ostree {
        tracing::debug!(
            "ostree detected in {possible_ostree_dir}, assuming target is a deployment root and using {possible_physical_root}"
        );
        fsopts.root_path = possible_physical_root;
    };

    // Get a file descriptor for the root path
    // It will be /target/sysroot on ostree OS, or will be /target
    let rootfs_fd = if is_already_ostree {
        let root_path = &fsopts.root_path;
        let rootfs_fd = Dir::open_ambient_dir(&fsopts.root_path, cap_std::ambient_authority())
            .with_context(|| format!("Opening target root directory {root_path}"))?;

        tracing::debug!("Root filesystem: {root_path}");

        if let Some(false) = rootfs_fd.is_mountpoint(".")? {
            anyhow::bail!("Not a mountpoint: {root_path}");
        }
        rootfs_fd
    } else {
        target_rootfs_fd.try_clone()?
    };

    // Gather data about the root filesystem
    let inspect = bootc_mount::inspect_filesystem(&fsopts.root_path)?;

    // Gather global state, destructuring the provided options.
    // IMPORTANT: We might re-execute the current process in this function (for SELinux among other things)
    // IMPORTANT: and hence anything that is done before MUST BE IDEMPOTENT.
    // IMPORTANT: In practice, we should only be gathering information before this point,
    // IMPORTANT: and not performing any mutations at all.
    let state = prepare_install(
        opts.config_opts,
        opts.source_opts,
        opts.target_opts,
        opts.composefs_opts,
        Some(inspect.fstype.as_str().try_into()?),
        false,
    )
    .await?;

    // Preflight every /etc collision before replacement or boot-directory
    // cleanup. Read the baseline from a verified mount of the exact host image
    // imported by install, not from the running container's writable layer.
    let etc_merge = if merge_etc {
        ensure!(
            matches!(fsopts.replace, Some(ReplaceMode::Alongside)),
            "--merge-etc requires --replace=alongside"
        );
        ensure!(
            state.source.in_host_mountns,
            "--merge-etc cannot be used with --source-imgref because the exact source image /usr/etc is unavailable"
        );
        let image_id =
            state.source.host_image_id.as_deref().ok_or_else(|| {
                anyhow!("Missing host container image ID for --merge-etc preflight")
            })?;
        let digest = state
            .source
            .digest
            .as_deref()
            .ok_or_else(|| anyhow!("Missing source image digest for --merge-etc preflight"))?;
        let mut audit = migrate::MergeEtcAuditState::new(audit_path, digest)?;
        audit.set_target_root(&target_rootfs_fd)?;
        *audit_state = Some(audit);
        let mut source_image = crate::podman::MountedImage::mount(image_id, digest)?;
        let preflight = (|| -> Result<_> {
            let image_root = source_image.open_root()?;
            let root_etc = source_image.open_root_etc()?;
            let usr_etc = source_image.open_etc()?;
            let host_etc = target_rootfs_fd
                .open_dir("etc")
                .context("Opening target /etc for --merge-etc preflight")?;
            let preflight = migrate::preflight_etc_host_priority_layered_with_image_root(
                &root_etc,
                &usr_etc,
                &host_etc,
                &image_root,
                state.root_ssh_authorized_keys.is_some(),
                fsopts.root_path.as_std_path(),
                &rootfs_fd,
            );
            if let Err(error) = &preflight {
                let conflicts = migrate::audit_preflight_conflicts(error);
                if let Some(audit) = audit_state.as_mut() {
                    audit.fail("preflight", conflicts);
                }
            }
            if state.selinux_state.enabled()
                && let Ok(preflight) = &preflight
            {
                validate_host_priority_selinux_labels(
                    &image_root,
                    preflight,
                    audit_state.as_mut(),
                )?;
            }
            if let Ok(preflight) = &preflight
                && let Some(audit) = audit_state.as_mut()
            {
                // Keep the plan once all preflight validation (including
                // SELinux label validation) succeeds, before unmount can fail.
                audit.set_preflight(preflight)?;
            }
            // Do not keep an open directory handle into the cloned mount while
            // explicitly unmounting either the local clone or Podman's mount.
            drop(usr_etc);
            drop(root_etc);
            drop(image_root);
            preflight
        })();
        let unmount = source_image.unmount();
        let preflight = combine_preflight_and_unmount(preflight, unmount)?;
        let report_path = audit_state
            .as_ref()
            .context("Missing --merge-etc audit state after preflight")?
            .report_path()
            .to_path_buf();
        let stdin = std::io::stdin();
        let stdout = std::io::stdout();
        let interactive = stdin.is_terminal();
        let mut input = stdin.lock();
        let mut output = stdout.lock();
        migrate::prompt_merge_etc_plan(
            &preflight,
            &report_path,
            fsopts.acknowledge_destructive,
            interactive,
            &mut input,
            &mut output,
        )?;
        Some(preflight)
    } else {
        None
    };

    if let Some(audit) = audit_state.as_mut() {
        audit.phase("install");
    }

    // The image can select the composefs backend during preparation, so defer
    // this compatibility check until that choice is resolved. Keep it before
    // replacement and boot-directory cleanup mutations below.
    validate_migration_backend(
        require_ostree_backend,
        state.composefs_options.composefs_backend,
    )?;

    // Migrations that need OSTree resolve stored bound images before any
    // replacement or boot-directory cleanup mutates the existing root. Pull
    // mode remains unresolved here; its actual pull happens during deployment.
    let pre_resolved_bound_images = if targeting_host_root && require_ostree_backend {
        Some(BoundImages::from_state(&state).await?)
    } else {
        None
    };

    // Check to see if this happens to be the real host root
    if !fsopts.acknowledge_destructive {
        warn_on_host_root(&target_rootfs_fd)?;
    }

    match fsopts.replace {
        Some(ReplaceMode::Wipe) => {
            let rootfs_fd = rootfs_fd.try_clone()?;
            println!("Wiping contents of root");
            tokio::task::spawn_blocking(move || {
                wipe_install_target(&rootfs_fd, require_ostree_backend)
            })
            .await??;
        }
        Some(ReplaceMode::Alongside) => {
            clean_boot_directories(&target_rootfs_fd, &target_root_path, is_already_ostree)?
        }
        None => require_empty_rootdir(&rootfs_fd)?,
    }

    // We support overriding the mount specification for root (i.e. LABEL vs UUID versus
    // raw paths).
    // We also support an empty specification as a signal to omit any mountspec kargs.
    // CLI takes precedence over config file.
    let config_root_mount_spec = state
        .install_config
        .as_ref()
        .and_then(|c| c.root_mount_spec.as_ref());
    let root_info = if let Some(s) = fsopts.root_mount_spec.as_ref().or(config_root_mount_spec) {
        RootMountInfo {
            mount_spec: s.to_string(),
            kargs: Vec::new(),
        }
    } else if targeting_host_root {
        // In the to-existing-root case, look at /proc/cmdline
        let cmdline = bytes::Cmdline::from_proc()?;
        find_root_args_to_inherit(&cmdline, &inspect)?
    } else {
        // Otherwise, gather metadata from the provided root and use its provided UUID as a
        // default root= karg.
        let uuid = inspect
            .uuid
            .as_deref()
            .ok_or_else(|| anyhow!("No filesystem uuid found in target root"))?;
        let kargs = match inspect.fstype.as_str() {
            "btrfs" => {
                let subvol = crate::utils::find_mount_option(&inspect.options, "subvol");
                subvol
                    .map(|vol| format!("rootflags=subvol={vol}"))
                    .into_iter()
                    .collect::<Vec<_>>()
            }
            _ => Vec::new(),
        };
        RootMountInfo {
            mount_spec: format!("UUID={uuid}"),
            kargs,
        }
    };
    tracing::debug!("Root mount: {} {:?}", root_info.mount_spec, root_info.kargs);

    let boot_is_mount = {
        if let Some(boot_metadata) = target_rootfs_fd.symlink_metadata_optional(BOOT)? {
            let root_dev = rootfs_fd.dir_metadata()?.dev();
            let boot_dev = boot_metadata.dev();
            tracing::debug!("root_dev={root_dev} boot_dev={boot_dev}");
            root_dev != boot_dev
        } else {
            tracing::debug!("No /{BOOT} directory found");
            false
        }
    };
    // Find the UUID of /boot because we need it for GRUB.
    let boot_uuid = if boot_is_mount {
        let boot_path = target_root_path.join(BOOT);
        tracing::debug!("boot_path={boot_path}");
        let u = bootc_mount::inspect_filesystem(&boot_path)
            .with_context(|| format!("Inspecting /{BOOT}"))?
            .uuid
            .ok_or_else(|| anyhow!("No UUID found for /{BOOT}"))?;
        Some(u)
    } else {
        None
    };
    tracing::debug!("boot UUID: {boot_uuid:?}");

    // Find the real underlying backing device for the root.  This is currently just required
    // for GRUB (BIOS) and in the future zipl (I think).
    let device_info = {
        let dev = bootc_blockdev::list_dev(Utf8Path::new(&inspect.source))?;
        tracing::debug!("Target filesystem backing device: {}", dev.path());
        dev
    };

    let rootarg = format!("root={}", root_info.mount_spec);
    // CLI takes precedence over config file.
    let config_boot_mount_spec = state
        .install_config
        .as_ref()
        .and_then(|c| c.boot_mount_spec.as_ref());
    let mut boot = if let Some(spec) = fsopts.boot_mount_spec.as_ref().or(config_boot_mount_spec) {
        // An empty boot mount spec signals to omit the mountspec kargs
        // See https://github.com/bootc-dev/bootc/issues/1441
        if spec.is_empty() {
            None
        } else {
            Some(MountSpec::new(&spec, &format!("/{BOOT}")))
        }
    } else {
        // Read /etc/fstab to get boot entry, but only use it if it's UUID-based
        // Otherwise fall back to boot_uuid
        read_boot_fstab_entry(&rootfs_fd)?
            .filter(|spec| spec.get_source_uuid().is_some())
            .or_else(|| {
                boot_uuid
                    .as_deref()
                    .map(|boot_uuid| MountSpec::new_uuid_src(boot_uuid, &format!("/{BOOT}")))
            })
    };
    // Ensure that we mount /boot readonly because it's really owned by bootc/ostree
    // and we don't want e.g. apt/dnf trying to mutate it.
    if let Some(boot) = boot.as_mut() {
        boot.push_option("ro");
    }
    // By default, we inject a boot= karg because things like FIPS compliance currently
    // require checking in the initramfs.
    let bootarg = boot.as_ref().map(|boot| format!("boot={}", &boot.source));

    // If the root mount spec is empty, we omit the mounts kargs entirely.
    // https://github.com/bootc-dev/bootc/issues/1441
    let mut kargs = if root_info.mount_spec.is_empty() {
        Vec::new()
    } else {
        [rootarg]
            .into_iter()
            .chain(root_info.kargs)
            .collect::<Vec<_>>()
    };

    kargs.push(RW_KARG.to_string());

    if let Some(bootarg) = bootarg {
        kargs.push(bootarg);
    }

    let kargs = Cmdline::from(kargs.join(" "));

    let skip_finalize =
        matches!(fsopts.replace, Some(ReplaceMode::Alongside)) || fsopts.skip_finalize;
    let mut rootfs = RootSetup {
        #[cfg(feature = "install-to-disk")]
        luks_device: None,
        device_info,
        physical_root_path: fsopts.root_path,
        physical_root: rootfs_fd,
        target_root_path: Some(target_root_path.clone()),
        rootfs_uuid: inspect.uuid.clone(),
        aboot_disk_layout: None,
        disk_install: false,
        boot,
        kargs,
        skip_finalize,
    };

    let staging_identity = etc_merge
        .as_ref()
        .map(migrate::EtcHostPriorityPreflight::staging_identity);
    let deployment_path = install_to_filesystem_impl(
        &state,
        &mut rootfs,
        cleanup,
        pre_resolved_bound_images,
        staging_identity,
    )
    .await?;

    if let Some(audit) = audit_state.as_mut() {
        audit.phase("apply");
    }

    if let Some(preflight) = etc_merge {
        println!();
        println!("Reconciling running /etc into new deployment...");
        let deployment_path = deployment_path
            .as_ref()
            .context("--merge-etc install did not produce an ostree deployment")?;
        let deployment = rootfs
            .physical_root
            .open_dir(deployment_path.as_str())
            .context("Opening new deployment for --merge-etc")?;
        let stateroot_path = deployment_stateroot_path(deployment_path.as_path())?;
        let stateroot = rootfs
            .physical_root
            .open_dir(stateroot_path)
            .context("Opening physical OSTree stateroot for --merge-etc audit report")?;
        if let Some(audit) = audit_state.as_mut() {
            audit.set_stateroot_root(&stateroot)?;
            audit.set_deployment_root(&deployment)?;
        }
        let deploy_etc = deployment
            .open_dir("etc")
            .context("Opening new deployment /etc for --merge-etc")?;
        // Reconcile after install-time /etc/fstab writes, including the
        // to-existing-root /boot entry, so a host fstab can remain authoritative.
        migrate::merge_etc_host_priority(
            &preflight,
            &deployment,
            &deploy_etc,
            state.selinux_state.enabled(),
        )
        .context("Post-install host-priority /etc reconciliation")?;
        if let Some(audit) = audit_state.as_mut() {
            audit.reconciliation_committed();
        }
    }

    // Drop all data about the root except the path to ensure any file descriptors etc. are closed.
    drop(rootfs);

    if !merge_etc {
        installation_complete();
    }

    Ok(deployment_path)
}

/// Set up the host root mount for the default alongside target if it has not
/// already been provided by the caller (e.g. with `-v /:/target`).
fn mount_alongside_root_if_needed(root_path: &Utf8Path) -> Result<()> {
    if root_path.as_str() == ALONGSIDE_ROOT_MOUNT && !root_path.try_exists()? {
        tracing::debug!("Mounting host / to {ALONGSIDE_ROOT_MOUNT}");
        std::fs::create_dir(ALONGSIDE_ROOT_MOUNT)?;
        bootc_mount::bind_mount_from_pidns(
            bootc_mount::PID1,
            "/".into(),
            ALONGSIDE_ROOT_MOUNT.into(),
            true,
        )
        .context("Mounting host / to {ALONGSIDE_ROOT_MOUNT}")?;
    }
    Ok(())
}

fn validate_migration_backend(require_ostree_backend: bool, composefs_backend: bool) -> Result<()> {
    anyhow::ensure!(
        !require_ostree_backend || !composefs_backend,
        "--preserve-var and --merge-etc require the ostree backend"
    );
    Ok(())
}

/// Resolve skip paths only for preserve-var installs. The loader is deferred
/// so an unrelated to-existing-root install never validates these options.
fn resolve_preserve_var_skip(
    preserve_var: bool,
    mut cli_skip: Vec<String>,
    load_config_skip: impl FnOnce() -> Result<Option<Vec<String>>>,
) -> Result<Vec<String>> {
    if !preserve_var {
        return Ok(Vec::new());
    }
    if let Some(config_skip) = load_config_skip()? {
        cli_skip.extend(config_skip);
    }
    migrate::validate_exclusions(&cli_skip)
}

fn validate_preserve_var_replace(preserve_var: bool, replace: Option<ReplaceMode>) -> Result<()> {
    anyhow::ensure!(
        !(preserve_var && matches!(replace, Some(ReplaceMode::Wipe))),
        "--preserve-var cannot be used with --replace=wipe: wiping the target would erase the source /var before it can be copied"
    );
    Ok(())
}

fn wipe_install_target(rootfs: &Dir, preserve_var: bool) -> Result<()> {
    validate_preserve_var_replace(preserve_var, Some(ReplaceMode::Wipe))?;
    remove_all_in_dir_no_xdev(rootfs, true)?;
    Ok(())
}

/// Validate target-policy labels for every staged host winner, merged account
/// file, and displaced-image backup before boot cleanup can begin.
fn validate_host_priority_selinux_labels(
    image_root: &Dir,
    preflight: &migrate::EtcHostPriorityPreflight,
    audit: Option<&mut migrate::MergeEtcAuditState>,
) -> Result<()> {
    validate_host_priority_selinux_labels_with(
        preflight.labels(),
        || {
            crate::lsm::new_sepolicy_at(image_root)?.ok_or_else(|| {
                anyhow!("SELinux is enabled, but the source image has no SELinux policy")
            })
        },
        |policy, path, mode| crate::lsm::require_label(policy, path, mode).map(|_| ()),
        audit,
    )
}

fn validate_host_priority_selinux_labels_with<P>(
    labels: &[(std::path::PathBuf, u32)],
    load_policy: impl FnOnce() -> Result<P>,
    mut require_label: impl FnMut(&P, &Utf8Path, u32) -> Result<()>,
    mut audit: Option<&mut migrate::MergeEtcAuditState>,
) -> Result<()> {
    if labels.is_empty() {
        return Ok(());
    }
    // A failure to load the image-wide policy is not attributable to any one
    // path. Leave the initialized preflight report generic in that case.
    let policy = load_policy()?;
    for (path, mode) in labels {
        let relpath = Utf8Path::from_path(path)
            .ok_or_else(|| anyhow!("Non-UTF-8 planned /etc path: {path:?}"))?;
        let policy_path = etc_policy_path(relpath);
        if let Err(error) = require_label(&policy, &policy_path, *mode) {
            if let Some(audit) = audit.as_deref_mut() {
                audit.fail_selinux_label(path)?;
            }
            return Err(error).with_context(|| {
                format!("SELinux policy cannot label planned /etc path {path:?}")
            });
        }
    }
    Ok(())
}

fn combine_preflight_and_unmount<T>(preflight: Result<T>, unmount: Result<()>) -> Result<T> {
    match (preflight, unmount) {
        (Ok(preflight), Ok(())) => Ok(preflight),
        (Err(preflight_error), Ok(())) => Err(preflight_error),
        (Ok(_), Err(unmount_error)) => Err(unmount_error),
        (Err(preflight_error), Err(unmount_error)) => Err(preflight_error.context(format!(
            "Additionally failed to unmount source image: {unmount_error:#}"
        ))),
    }
}

fn etc_policy_path(relpath: &Utf8Path) -> Utf8PathBuf {
    Utf8Path::new("/etc").join(relpath)
}

fn deployment_stateroot_path(deployment_path: &Utf8Path) -> Result<&Utf8Path> {
    deployment_path
        .parent()
        .and_then(|deploy_dir| deploy_dir.parent())
        .context("Deployment path is not beneath an OSTree stateroot")
}

pub(crate) async fn install_to_existing_root(opts: InstallToExistingRootOpts) -> Result<()> {
    // Reject this before configuration loading, mounting, preparation, or any
    // target changes: a wipe would destroy the running source /var.
    validate_preserve_var_replace(opts.preserve_var, opts.replace)?;

    // Log the existing root installation operation to systemd journal
    let source_image = opts
        .source_opts
        .source_imgref
        .as_ref()
        .map(|s| s.as_str())
        .unwrap_or("none");
    let target_path = opts.root_path.as_str();

    tracing::info!(
        message_id = INSTALL_EXISTING_ROOT_JOURNAL_ID,
        bootc.source_image = source_image,
        bootc.target_path = target_path,
        bootc.cleanup = if opts.cleanup {
            "trigger_on_next_boot"
        } else {
            "skip"
        },
        "Starting installation to existing root from {} to {}",
        source_image,
        target_path
    );

    let cleanup = match opts.cleanup {
        true => Cleanup::TriggerOnNextBoot,
        false => Cleanup::Skip,
    };

    let preserve_var = opts.preserve_var;
    // Extract migration flags before opts is consumed.
    let merge_etc = opts.merge_etc;
    let audit_path = opts.merge_etc_report;
    anyhow::ensure!(
        merge_etc || audit_path.is_none(),
        "--merge-etc-report requires --merge-etc"
    );
    if let Some(path) = audit_path.as_deref() {
        // Validate before installation mutates the target root.
        migrate::MergeEtcAuditState::new(Some(path), "validation")?;
    }
    let mut audit_state = None;
    let defer_cleanup = opts.cleanup && (preserve_var || merge_etc);
    let root_path = std::path::PathBuf::from(opts.root_path.as_str());
    let preserve_var_skip =
        resolve_preserve_var_skip(preserve_var, opts.preserve_var_skip, || {
            Ok(config::load_config()?.and_then(|config| config.preserve_var_skip))
        })?;
    let require_ostree_backend = preserve_var || merge_etc;
    validate_migration_backend(
        require_ostree_backend,
        opts.composefs_opts.composefs_backend,
    )?;

    // Inspect source /var before installation can remove or replace the old
    // system's bootable state. The actual copy runs afterward and can still
    // fail, for example from concurrent changes or insufficient space.
    let var_migration = if preserve_var {
        mount_alongside_root_if_needed(&opts.root_path)?;
        Some(migrate::VarMigrationPlan::prepare(
            &root_path.join("var"),
            &preserve_var_skip,
        )?)
    } else {
        None
    };

    let fs_opts = InstallToFilesystemOpts {
        filesystem_opts: InstallTargetFilesystemOpts {
            root_path: opts.root_path,
            root_mount_spec: None,
            boot_mount_spec: None,
            replace: opts.replace,
            skip_finalize: true,
            acknowledge_destructive: opts.acknowledge_destructive,
        },
        source_opts: opts.source_opts,
        target_opts: opts.target_opts,
        config_opts: opts.config_opts,
        composefs_opts: opts.composefs_opts,
    };

    let deployment_path = install_to_filesystem(
        fs_opts,
        true,
        if defer_cleanup {
            Cleanup::Skip
        } else {
            cleanup
        },
        require_ostree_backend,
        merge_etc,
        audit_path.as_deref(),
        &mut audit_state,
    )
    .await?;

    if let Some(var_migration) = var_migration {
        println!();
        println!("Preserving /var...");
        let deployment_path = deployment_path
            .as_ref()
            .context("Install did not produce an ostree deployment")?;
        let physical_root = physical_sysroot_path(&root_path);
        let deploy_dir = physical_root.join(deployment_path);
        let new_var = migrate::deployment_var_path(&deploy_dir)?;
        let sysroot = Dir::open_ambient_dir(&physical_root, cap_std::ambient_authority())
            .with_context(|| format!("Opening physical sysroot {physical_root:?}"))?;
        let deployment_dir = sysroot
            .open_dir(deployment_path)
            .with_context(|| format!("Opening installed deployment {deployment_path:?}"))?;
        let target_policy = crate::lsm::new_sepolicy_at(&deployment_dir)?;
        migrate::preserve_var(&var_migration, &new_var, target_policy.as_ref())
            .context("Post-install /var preservation")?;
    }

    // Run all remaining operations before marking the report successful.
    let post_install = async {
        if defer_cleanup {
            write_destructive_cleanup_marker(&root_path)?;
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;

    if let Err(error) = post_install {
        if let Some(audit) = audit_state.as_mut() {
            audit.fail("post_install", Vec::new());
            return Err(audit.finish_failed_preserving_error(error, true));
        }
        return Err(error);
    }

    if let Some(audit) = audit_state.as_mut() {
        audit.success();
        audit.publish_success()?;
        installation_complete();
        println!("{}", audit.summary());
    }

    Ok(())
}

/// Read the /boot entry from /etc/fstab, if it exists
fn read_boot_fstab_entry(root: &Dir) -> Result<Option<MountSpec>> {
    let fstab_path = "etc/fstab";
    let fstab = match root.open_optional(fstab_path)? {
        Some(f) => f,
        None => return Ok(None),
    };

    let reader = std::io::BufReader::new(fstab);
    for line in std::io::BufRead::lines(reader) {
        let line = line?;
        let line = line.trim();

        // Skip empty lines and comments
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Parse the mount spec
        let spec = MountSpec::from_str(line)?;

        // Check if this is a /boot entry
        if spec.target == format!("/{BOOT}") {
            return Ok(Some(spec));
        }
    }

    Ok(None)
}

pub(crate) async fn install_reset(opts: InstallResetOpts) -> Result<()> {
    let rootfs = &Dir::open_ambient_dir("/", cap_std::ambient_authority())?;
    if !opts.experimental {
        anyhow::bail!("This command requires --experimental");
    }

    let prog: ProgressWriter = opts.progress.try_into()?;

    let sysroot = &crate::cli::get_storage().await?;
    let ostree = sysroot.get_ostree()?;
    let repo = &ostree.repo();
    let (booted_ostree, _deployments, host) = crate::status::get_status_require_booted(ostree)?;

    let stateroots = list_stateroots(ostree)?;
    let target_stateroot = if let Some(s) = opts.stateroot {
        s
    } else {
        let now = chrono::Utc::now();
        let r = allocate_new_stateroot(&ostree, &stateroots, now)?;
        r.name
    };

    let booted_stateroot = booted_ostree.stateroot();
    assert!(booted_stateroot.as_str() != target_stateroot);
    let (fetched, spec) = if let Some(target) = opts.target_opts.imageref()? {
        let mut new_spec = host.spec;
        new_spec.image = Some(target.into());
        let fetched = crate::deploy::pull(
            repo,
            &new_spec.image.as_ref().unwrap(),
            None,
            opts.quiet,
            prog.clone(),
            None,
        )
        .await?;
        (fetched, new_spec)
    } else {
        let imgstate = host
            .status
            .booted
            .map(|b| b.query_image(repo))
            .transpose()?
            .flatten()
            .ok_or_else(|| anyhow::anyhow!("No image source specified"))?;
        (Box::new((*imgstate).into()), host.spec)
    };
    let spec = crate::deploy::RequiredHostSpec::from_spec(&spec)?;

    // Compute the kernel arguments to inherit. By default, that's only those involved
    // in the root filesystem.
    let mut kargs = crate::bootc_kargs::get_kargs_in_root(rootfs, std::env::consts::ARCH)?;

    // Extend with root kargs
    if !opts.no_root_kargs {
        let bootcfg = booted_ostree
            .deployment
            .bootconfig()
            .ok_or_else(|| anyhow!("Missing bootcfg for booted deployment"))?;
        if let Some(options) = bootcfg.get("options") {
            let options_cmdline = Cmdline::from(options.as_str());
            let root_kargs = crate::bootc_kargs::root_args_from_cmdline(&options_cmdline);
            kargs.extend(&root_kargs);
        }
    }

    // Extend with user-provided kargs
    if let Some(user_kargs) = opts.karg.as_ref() {
        for karg in user_kargs {
            kargs.extend(karg);
        }
    }

    let from = MergeState::Reset {
        stateroot: target_stateroot.clone(),
        kargs,
    };
    crate::deploy::stage(sysroot, from, &fetched, &spec, prog.clone(), false, None).await?;

    // Copy /boot entry from /etc/fstab to the new stateroot if it exists
    if let Some(boot_spec) = read_boot_fstab_entry(rootfs)? {
        let staged_deployment = ostree
            .staged_deployment()
            .ok_or_else(|| anyhow!("No staged deployment found"))?;
        let deployment_path = ostree.deployment_dirpath(&staged_deployment);
        let sysroot_dir = crate::utils::sysroot_dir(ostree)?;
        let deployment_root = sysroot_dir.open_dir(&deployment_path)?;

        // Write the /boot entry to /etc/fstab in the new deployment
        crate::lsm::atomic_replace_labeled(
            &deployment_root,
            "etc/fstab",
            0o644.into(),
            None,
            |w| writeln!(w, "{}", boot_spec.to_fstab()).map_err(Into::into),
        )?;

        tracing::debug!(
            "Copied /boot entry to new stateroot: {}",
            boot_spec.to_fstab()
        );
    }

    sysroot.update_mtime()?;

    if opts.apply {
        crate::reboot::reboot()?;
    }
    Ok(())
}

/// Implementation of `bootc install finalize`.
pub(crate) async fn install_finalize(target: &Utf8Path) -> Result<()> {
    // Log the installation finalization operation to systemd journal
    tracing::info!(
        message_id = INSTALL_FINALIZE_JOURNAL_ID,
        bootc.target_path = target.as_str(),
        "Starting installation finalization for target: {}",
        target
    );

    crate::cli::require_root(false)?;
    let sysroot = ostree::Sysroot::new(Some(&gio::File::for_path(target)));
    sysroot.load(gio::Cancellable::NONE)?;
    let deployments = sysroot.deployments();
    // Verify we find a deployment
    if deployments.is_empty() {
        anyhow::bail!("Failed to find deployment in {target}");
    }

    // Log successful finalization
    tracing::info!(
        message_id = INSTALL_FINALIZE_JOURNAL_ID,
        bootc.target_path = target.as_str(),
        "Successfully finalized installation for target: {}",
        target
    );

    // For now that's it! We expect to add more validation/postprocessing
    // later, such as munging `etc/fstab` if needed. See

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_have_selinux_from_repo() -> Result<()> {
        let cancellable = gio::Cancellable::NONE;
        // (whether each commit has SELinux labels, None without a repository) => result
        let cases: &[(Option<&[bool]>, Result<Option<bool>, &str>)] = &[
            (None, Ok(None)),
            (Some(&[]), Err("No commit objects found")),
            (Some(&[false]), Ok(Some(false))),
            (Some(&[true]), Ok(Some(true))),
            (Some(&[true, true]), Err("Multiple commit objects found")),
        ];
        for (commits, expected) in cases {
            let td = tempfile::tempdir()?;
            let root = Dir::open_ambient_dir(td.path(), cap_std::ambient_authority())?;
            root.create_dir_all("sysroot/ostree")?;
            root.symlink_contents(td.path().join("sysroot/ostree"), "ostree")?;
            if let Some(commits) = commits {
                let repo = ostree::Repo::create_at_dir(
                    root.as_fd(),
                    "ostree/repo",
                    ostree::RepoMode::BareUser,
                    None,
                )?;
                for (i, selinux) in commits.iter().enumerate() {
                    let tx = repo.auto_transaction(cancellable)?;
                    let dirmeta =
                        ostree_ext::fixture::require_dirmeta(&repo, Utf8Path::new("/"), *selinux)?;
                    let tree = ostree::MutableTree::new();
                    tree.set_metadata_checksum(&dirmeta);
                    let tree = repo.write_mtree(&tree, cancellable)?;
                    let tree = tree.downcast_ref::<ostree::RepoFile>().unwrap();
                    // A different subject gives each commit its own checksum
                    let subject = i.to_string();
                    repo.write_commit(None, Some(&subject), None, None, tree, cancellable)?;
                    tx.commit(cancellable)?;
                }
            }
            let result =
                SourceInfo::have_selinux_from_repo(&root).map_err(|e| e.root_cause().to_string());
            assert_eq!(result, expected.map_err(str::to_owned), "{commits:?}");
        }
        Ok(())
    }

    #[test]
    fn preflight_error_remains_primary_when_unmount_also_fails() -> Result<()> {
        let preflight = Err(anyhow!("preflight failed"));
        let unmount = Err(anyhow!("unmount failed"));
        let error = combine_preflight_and_unmount::<()>(preflight, unmount).unwrap_err();
        let chain = format!("{error:#}");
        assert_eq!(
            error.chain().last().unwrap().to_string(),
            "preflight failed"
        );
        assert!(chain.contains("preflight failed"));
        assert!(chain.contains("unmount failed"));

        let error = combine_preflight_and_unmount::<()>(Ok(()), Err(anyhow!("unmount failed")))
            .unwrap_err();
        assert!(format!("{error:#}").contains("unmount failed"));

        let temp = tempfile::tempdir()?;
        std::fs::create_dir_all(temp.path().join("var/audit"))?;
        let target = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
        let mut audit = migrate::MergeEtcAuditState::new(
            Some(Path::new("var/audit/preflight-and-unmount.json")),
            "sha256:test-digest",
        )?;
        audit.set_target_root(&target)?;
        audit.fail("preflight", Vec::new());
        let primary = combine_preflight_and_unmount::<()>(
            Err(anyhow!("preflight failed")),
            Err(anyhow!("unmount failed")),
        )
        .unwrap_err();
        let primary = audit.finish_failed_preserving_error(primary, false);
        assert_eq!(
            primary.chain().last().unwrap().to_string(),
            "preflight failed"
        );
        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(
            temp.path().join("var/audit/preflight-and-unmount.json"),
        )?)?;
        assert_eq!(report["code"], "preflight_failed");
        assert_eq!(report["phase"], "preflight");
        assert_eq!(report["reconciliation_state"], "not_started");
        assert_eq!(
            report["completed"],
            serde_json::json!({
                "counts": {
                    "added_host_only_paths": 0,
                    "overwritten_by_image": 0,
                    "account_file_merges": 0,
                    "preserved_host_directory_metadata": 0,
                    "install_generated_entries_superseded": 0
                },
                "added_host_only_paths": [],
                "overwritten_by_image": [],
                "account_file_merges": [],
                "preserved_host_directory_metadata": [],
                "install_generated_entries_superseded": []
            })
        );
        assert!(
            report["plan"]["added_host_only_paths"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        Ok(())
    }

    #[test]
    fn unmount_only_failure_report_retains_successful_preflight_plan() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let image_root_path = temp.path().join("image");
        let root_etc_path = image_root_path.join("etc");
        let usr_etc_path = image_root_path.join("usr/etc");
        let host_etc_path = temp.path().join("host/etc");
        for path in [&root_etc_path, &usr_etc_path, &host_etc_path] {
            std::fs::create_dir_all(path)?;
        }
        std::fs::write(host_etc_path.join("host-only.conf"), "host value\n")?;
        std::fs::create_dir_all(temp.path().join("var/audit"))?;

        let image_root = Dir::open_ambient_dir(&image_root_path, cap_std::ambient_authority())?;
        let root_etc = Dir::open_ambient_dir(&root_etc_path, cap_std::ambient_authority())?;
        let usr_etc = Dir::open_ambient_dir(&usr_etc_path, cap_std::ambient_authority())?;
        let host_etc = Dir::open_ambient_dir(&host_etc_path, cap_std::ambient_authority())?;
        let target = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
        let preflight = migrate::preflight_etc_host_priority_layered_with_image_root(
            &root_etc,
            &usr_etc,
            &host_etc,
            &image_root,
            false,
            temp.path(),
            &target,
        )?;

        let mut audit = migrate::MergeEtcAuditState::new(
            Some(Path::new("var/audit/unmount-only.json")),
            "sha256:test-digest",
        )?;
        audit.set_target_root(&target)?;
        // This is the pre-unmount point in the install flow: the fully
        // validated plan is audited before the unmount outcome is combined.
        audit.set_preflight(&preflight)?;
        let combined = combine_preflight_and_unmount(
            Ok(preflight),
            Err(anyhow!("injected source image unmount failure")),
        );
        let error = match combined {
            Ok(_) => anyhow::bail!("injected source image unmount failure was ignored"),
            Err(error) => error,
        };
        assert!(format!("{error:#}").contains("injected source image unmount failure"));
        let _ = audit.finish_failed_preserving_error(error, false);

        let report: serde_json::Value = serde_json::from_slice(&std::fs::read(
            temp.path().join("var/audit/unmount-only.json"),
        )?)?;
        assert_eq!(report["code"], "preflight_failed");
        assert_eq!(report["phase"], "preflight");
        assert_eq!(report["reconciliation_state"], "not_started");
        assert_eq!(report["plan"]["counts"]["added_host_only_paths"], 1);
        assert_eq!(
            report["plan"]["added_host_only_paths"][0]["path"],
            "/etc/host-only.conf"
        );
        assert_eq!(
            report["completed"],
            serde_json::json!({
                "counts": {
                    "added_host_only_paths": 0,
                    "overwritten_by_image": 0,
                    "account_file_merges": 0,
                    "preserved_host_directory_metadata": 0,
                    "install_generated_entries_superseded": 0
                },
                "added_host_only_paths": [],
                "overwritten_by_image": [],
                "account_file_merges": [],
                "preserved_host_directory_metadata": [],
                "install_generated_entries_superseded": []
            })
        );
        Ok(())
    }

    #[test]
    fn selinux_policy_load_failure_is_generic_but_path_lookup_failure_is_conflict() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = Dir::open_ambient_dir(temp.path(), cap_std::ambient_authority())?;
        let labels = vec![(std::path::PathBuf::from("settings"), 0o100644)];

        let mut global_failure = migrate::MergeEtcAuditState::new(
            Some(Path::new("var/audit/global.json")),
            "sha256:test-digest",
        )?;
        global_failure.set_target_root(&target)?;
        assert!(
            validate_host_priority_selinux_labels_with(
                &labels,
                || Err::<(), _>(anyhow!("injected policy load failure")),
                |_, _, _| Ok(()),
                Some(&mut global_failure),
            )
            .is_err()
        );
        global_failure.finish_failed(false)?;
        let global_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(temp.path().join("var/audit/global.json"))?)?;
        assert_eq!(global_json["outcome"], "failed");
        assert_eq!(global_json["code"], "preflight_failed");
        assert!(global_json["conflicts"].as_array().unwrap().is_empty());

        let mut path_failure = migrate::MergeEtcAuditState::new(
            Some(Path::new("var/audit/path.json")),
            "sha256:test-digest",
        )?;
        path_failure.set_target_root(&target)?;
        assert!(
            validate_host_priority_selinux_labels_with(
                &labels,
                || Ok(()),
                |_, _, _| Err(anyhow!("injected path label failure")),
                Some(&mut path_failure),
            )
            .is_err()
        );
        path_failure.finish_failed(false)?;
        let path_json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(temp.path().join("var/audit/path.json"))?)?;
        assert_eq!(path_json["outcome"], "conflict");
        assert_eq!(path_json["code"], "preflight_conflict");
        assert_eq!(path_json["conflicts"][0]["path"], "/etc/settings");
        assert_eq!(path_json["conflicts"][0]["code"], "selinux_label_conflict");
        Ok(())
    }

    #[test]
    fn test_composefs_opts_validate() {
        let addon = || Some(vec!["addon".to_string()]);
        // (composefs_backend, allow_missing_verity, uki_addon, bootloader, stateroot, valid)
        let cases = [
            (false, false, None, None, None, true),
            (false, false, None, Some(Bootloader::None), None, true),
            (false, true, None, None, None, false),
            (false, false, addon(), None, None, false),
            (false, false, None, None, Some("myroot"), true),
            (true, false, None, None, None, true),
            (true, true, addon(), Some(Bootloader::Systemd), None, true),
            (true, false, None, Some(Bootloader::None), None, true),
            (true, false, None, Some(Bootloader::Ukiboot), None, true),
            (false, false, None, Some(Bootloader::Ukiboot), None, false),
            (true, false, None, None, Some("default"), true),
            (true, false, None, None, Some("myroot"), false),
        ];
        for (composefs_backend, allow_missing_verity, uki_addon, bootloader, stateroot, valid) in
            cases
        {
            let opts = InstallComposefsOpts {
                composefs_backend,
                allow_missing_verity,
                uki_addon_opts: UkiAddonOpts {
                    scoped: uki_addon,
                    global: None,
                },
            };
            assert_eq!(
                opts.validate(bootloader.as_ref(), stateroot, None).is_ok(),
                valid,
                "{opts:?} {bootloader:?} {stateroot:?}"
            );
        }

        let opts = InstallComposefsOpts {
            composefs_backend: true,
            ..Default::default()
        };
        assert_eq!(
            opts.validate(None, Some("myroot"), None)
                .unwrap_err()
                .to_string(),
            "--stateroot myroot is not supported with the composefs backend, which only uses default"
        );

        assert!(opts.validate(None, None, Some("default")).is_ok());
        assert!(
            InstallComposefsOpts::default()
                .validate(None, None, Some("myroot"))
                .is_ok()
        );
        assert_eq!(
            opts.validate(None, None, Some("myroot"))
                .unwrap_err()
                .to_string(),
            "stateroot myroot in the install configuration is not supported with the composefs backend, which only uses default"
        );
    }

    #[test]
    fn test_select_bootloader() -> Result<()> {
        let root = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        assert_eq!(select_bootloader(None, None, &root)?, Bootloader::Systemd);
        assert_eq!(
            select_bootloader(None, Some(Bootloader::None), &root)?,
            Bootloader::None
        );
        assert_eq!(
            select_bootloader(None, Some(Bootloader::Ukiboot), &root)?,
            Bootloader::Ukiboot
        );
        assert_eq!(
            select_bootloader(Some(Bootloader::Grub), Some(Bootloader::None), &root)?,
            Bootloader::Grub
        );
        Ok(())
    }

    #[test]
    fn audit_root_is_the_physical_stateroot_not_deployment_var() -> Result<()> {
        let deployment = Utf8Path::new("ostree/deploy/default/deploy/commit.0");
        assert_eq!(
            deployment_stateroot_path(deployment)?,
            "ostree/deploy/default"
        );
        assert!(deployment_stateroot_path(Utf8Path::new("deployment")).is_err());
        Ok(())
    }

    #[test]
    fn etc_policy_path_includes_etc_prefix() {
        let relpath = Utf8Path::new("ssh/sshd_config");
        assert_eq!(etc_policy_path(relpath), "/etc/ssh/sshd_config");
        assert_eq!(relpath, "ssh/sshd_config");
    }

    #[test]
    #[cfg(feature = "install-to-disk")]
    fn install_opts_serializable() {
        let c: InstallToDiskOpts = serde_json::from_value(serde_json::json!({
            "device": "/dev/vda"
        }))
        .unwrap();
        assert_eq!(c.block_opts.device, "/dev/vda");
    }

    #[test]
    fn source_fetch_reference_uses_config_id_for_host_images() {
        let cases = [
            (
                "containers-storage:localhost/os:latest",
                Some("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
                "containers-storage:sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
            (
                "docker://quay.io/example/os:latest",
                None,
                "docker://quay.io/example/os:latest",
            ),
            ("oci:/tmp/image", None, "oci:/tmp/image"),
        ];
        for (original, config_id, expected) in cases {
            let original = original.parse().unwrap();
            let fetched = composefs_fetch_reference(&original, config_id);
            assert_eq!(fetched.to_string(), expected);
        }
    }

    #[test]
    fn test_mountspec() {
        let mut ms = MountSpec::new("/dev/vda4", "/boot");
        assert_eq!(ms.to_fstab(), "/dev/vda4 /boot auto defaults 0 0");
        ms.push_option("ro");
        assert_eq!(ms.to_fstab(), "/dev/vda4 /boot auto ro 0 0");
        ms.push_option("relatime");
        assert_eq!(ms.to_fstab(), "/dev/vda4 /boot auto ro,relatime 0 0");
    }

    #[test]
    fn test_gather_root_args() {
        // A basic filesystem using a UUID
        let inspect = Filesystem {
            source: "/dev/vda4".into(),
            target: "/".into(),
            fstype: "xfs".into(),
            maj_min: "252:4".into(),
            options: "rw".into(),
            uuid: Some("965eb3c7-5a3f-470d-aaa2-1bcf04334bc6".into()),
            children: None,
        };
        let kargs = bytes::Cmdline::from("");
        let r = find_root_args_to_inherit(&kargs, &inspect).unwrap();
        assert_eq!(r.mount_spec, "UUID=965eb3c7-5a3f-470d-aaa2-1bcf04334bc6");

        let kargs = bytes::Cmdline::from(
            "root=/dev/mapper/root rw someother=karg rd.lvm.lv=root systemd.debug=1",
        );

        // In this case we take the root= from the kernel cmdline
        let r = find_root_args_to_inherit(&kargs, &inspect).unwrap();
        assert_eq!(r.mount_spec, "/dev/mapper/root");
        assert_eq!(r.kargs.len(), 1);
        assert_eq!(r.kargs[0], "rd.lvm.lv=root");

        // non-UTF8 data in non-essential parts of the cmdline should be ignored
        let kargs = bytes::Cmdline::from(
            b"root=/dev/mapper/root rw non-utf8=\xff rd.lvm.lv=root systemd.debug=1",
        );
        let r = find_root_args_to_inherit(&kargs, &inspect).unwrap();
        assert_eq!(r.mount_spec, "/dev/mapper/root");
        assert_eq!(r.kargs.len(), 1);
        assert_eq!(r.kargs[0], "rd.lvm.lv=root");

        // non-UTF8 data in `root` should fail
        let kargs = bytes::Cmdline::from(
            b"root=/dev/mapper/ro\xffot rw non-utf8=\xff rd.lvm.lv=root systemd.debug=1",
        );
        let r = find_root_args_to_inherit(&kargs, &inspect);
        assert!(r.is_err());

        // non-UTF8 data in `rd.` should fail
        let kargs = bytes::Cmdline::from(
            b"root=/dev/mapper/root rw non-utf8=\xff rd.lvm.lv=ro\xffot systemd.debug=1",
        );
        let r = find_root_args_to_inherit(&kargs, &inspect);
        assert!(r.is_err());
    }

    // As this is a unit test we don't try to test mountpoints, just verify
    // that we have the equivalent of rm -rf *
    #[test]
    fn test_remove_all_noxdev() -> Result<()> {
        let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;

        td.create_dir_all("foo/bar/baz")?;
        td.write("foo/bar/baz/test", b"sometest")?;
        td.symlink_contents("/absolute-nonexistent-link", "somelink")?;
        td.write("toptestfile", b"othertestcontents")?;

        remove_all_in_dir_no_xdev(&td, true).unwrap();

        assert_eq!(td.entries()?.count(), 0);

        Ok(())
    }

    #[test]
    fn test_clean_esp_bootloader_dirs() -> Result<()> {
        let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;

        td.create_dir_all("EFI/BOOT")?;
        td.write("EFI/BOOT/BOOTAA64.EFI", b"shim")?;
        td.create_dir_all("loader/entries")?;
        td.write("loader/entries/foo.conf", b"entry")?;
        // Asahi content which must survive
        td.create_dir_all("m1n1")?;
        td.write("m1n1/boot.bin", b"m1n1")?;
        td.write("ubootefi.var", b"efivars")?;

        clean_esp_bootloader_dirs(&td)?;
        assert!(!td.exists("EFI"));
        assert!(!td.exists("loader"));
        assert_eq!(td.read("m1n1/boot.bin")?, b"m1n1");
        assert_eq!(td.read("ubootefi.var")?, b"efivars");

        // Idempotent
        clean_esp_bootloader_dirs(&td)?;
        assert_eq!(td.entries()?.count(), 2);

        Ok(())
    }

    #[test]
    fn test_read_boot_fstab_entry() -> Result<()> {
        let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;

        // Test with no /etc/fstab
        assert!(read_boot_fstab_entry(&td)?.is_none());

        // Test with /etc/fstab but no /boot entry
        td.create_dir("etc")?;
        td.write("etc/fstab", "UUID=test-uuid / ext4 defaults 0 0\n")?;
        assert!(read_boot_fstab_entry(&td)?.is_none());

        // Test with /boot entry
        let fstab_content = "\
# /etc/fstab
UUID=root-uuid / ext4 defaults 0 0
UUID=boot-uuid /boot ext4 ro 0 0
UUID=home-uuid /home ext4 defaults 0 0
";
        td.write("etc/fstab", fstab_content)?;
        let boot_spec = read_boot_fstab_entry(&td)?.unwrap();
        assert_eq!(boot_spec.source, "UUID=boot-uuid");
        assert_eq!(boot_spec.target, "/boot");
        assert_eq!(boot_spec.fstype, "ext4");
        assert_eq!(boot_spec.options, Some("ro".to_string()));

        // Test with /boot entry with comments
        let fstab_content = "\
# /etc/fstab
# Created by anaconda
UUID=root-uuid / ext4 defaults 0 0
# Boot partition
UUID=boot-uuid /boot ext4 defaults 0 0
";
        td.write("etc/fstab", fstab_content)?;
        let boot_spec = read_boot_fstab_entry(&td)?.unwrap();
        assert_eq!(boot_spec.source, "UUID=boot-uuid");
        assert_eq!(boot_spec.target, "/boot");

        Ok(())
    }

    #[test]
    fn test_require_dir_contains_only_mounts() -> Result<()> {
        // Test 1: Empty directory should fail (not a mount point)
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir("empty")?;
            assert!(require_dir_contains_only_mounts(&td, "empty").is_err());
        }

        // Test 2: Directory with only lost+found should succeed (lost+found is ignored)
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("var/lost+found")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_ok());
        }

        // Test 3: Directory with a regular file should fail
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir("var")?;
            td.write("var/test.txt", b"content")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        // Test 4: Nested directory structure with a file should fail
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("var/lib/containers")?;
            td.write("var/lib/containers/storage.db", b"data")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        // Test 5: boot directory with grub should fail (grub2 is not a mount and contains files)
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("boot/grub2")?;
            td.write("boot/grub2/grub.cfg", b"config")?;
            assert!(require_dir_contains_only_mounts(&td, "boot").is_err());
        }

        // Test 6: Nested empty directories should fail (empty directories are not mount points)
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("var/lib/containers")?;
            td.create_dir_all("var/log/journal")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        // Test 7: Directory with lost+found and a file should fail (lost+found is ignored, but file is not allowed)
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("var/lost+found")?;
            td.write("var/data.txt", b"content")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        // Test 8: Directory with a symlink should fail
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir("var")?;
            td.symlink_contents("../usr/lib", "var/lib")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        // Test 9: Deeply nested directory with a file should fail
        {
            let td = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
            td.create_dir_all("var/lib/containers/storage/overlay")?;
            td.write("var/lib/containers/storage/overlay/file.txt", b"data")?;
            assert!(require_dir_contains_only_mounts(&td, "var").is_err());
        }

        Ok(())
    }

    #[test]
    fn test_delete_kargs() -> Result<()> {
        let mut cmdline = Cmdline::from("console=tty0 quiet debug nosmt foo=bar foo=baz bar=baz");

        let deletions = vec!["foo=bar", "bar", "debug"];

        delete_kargs(&mut cmdline, &deletions);

        let result = cmdline.to_string();
        assert!(!result.contains("foo=bar"));
        assert!(!result.contains("bar"));
        assert!(!result.contains("debug"));
        assert!(result.contains("foo=baz"));

        Ok(())
    }

    #[test]
    fn test_migration_backend_compatibility() {
        let cases = [
            (false, false, true),
            (false, true, true),
            (true, false, true),
            (true, true, false),
        ];
        for (require_ostree_backend, composefs_backend, valid) in cases {
            assert_eq!(
                validate_migration_backend(require_ostree_backend, composefs_backend).is_ok(),
                valid,
                "require_ostree_backend={require_ostree_backend}, composefs_backend={composefs_backend}"
            );
        }
    }

    #[test]
    fn preserve_var_requires_experimental_and_skip_requires_preserve_var() {
        assert!(InstallToExistingRootOpts::try_parse_from(["bootc"]).is_ok());
        assert!(
            InstallToExistingRootOpts::try_parse_from(["bootc", "--preserve-var-skip", "lib/rpm"])
                .is_err()
        );
        assert!(InstallToExistingRootOpts::try_parse_from(["bootc", "--preserve-var"]).is_err());
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--preserve-var",
                "--experimental"
            ])
            .is_ok()
        );
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--preserve-var",
                "--preserve-var-skip",
                "lib/rpm"
            ])
            .is_err()
        );
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--experimental",
                "--preserve-var-skip",
                "lib/rpm"
            ])
            .is_err()
        );
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--experimental",
                "--preserve-var",
                "--preserve-var-skip",
                "lib/rpm"
            ])
            .is_ok()
        );
    }

    #[test]
    fn merge_etc_requires_experimental_and_report_requires_merge_etc() {
        assert!(InstallToExistingRootOpts::try_parse_from(["bootc"]).is_ok());
        assert!(InstallToExistingRootOpts::try_parse_from(["bootc", "--merge-etc"]).is_err());
        assert!(
            InstallToExistingRootOpts::try_parse_from(["bootc", "--experimental", "--merge-etc"])
                .is_ok()
        );
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--merge-etc-report",
                "var/x.json"
            ])
            .is_err()
        );
        assert!(
            InstallToExistingRootOpts::try_parse_from([
                "bootc",
                "--experimental",
                "--merge-etc",
                "--merge-etc-report",
                "var/x.json"
            ])
            .is_ok()
        );
    }

    #[test]
    fn preserve_var_skip_config_is_ignored_unless_preserving_var() -> Result<()> {
        let mut config_loaded = false;
        let ordinary = resolve_preserve_var_skip(false, Vec::new(), || {
            config_loaded = true;
            Ok(Some(vec!["../invalid".to_string()]))
        })?;
        assert!(ordinary.is_empty());
        assert!(
            !config_loaded,
            "ordinary installs must not load skip config"
        );

        let error = resolve_preserve_var_skip(true, Vec::new(), || {
            Ok(Some(vec!["../invalid".to_string()]))
        })
        .unwrap_err();
        assert!(format!("{error:#}").contains("invalid /var exclusion"));

        assert_eq!(
            resolve_preserve_var_skip(true, vec!["lib/cli".to_string()], || {
                Ok(Some(vec!["lib/config".to_string()]))
            })?,
            ["lib/cli", "lib/config"]
        );
        Ok(())
    }

    #[test]
    fn preserve_var_rejects_wipe_before_target_contents_can_be_removed() -> Result<()> {
        let target = tempfile::tempdir()?;
        let sentinel = target.path().join("var/state.db");
        std::fs::create_dir_all(sentinel.parent().unwrap())?;
        std::fs::write(&sentinel, b"must remain untouched")?;

        let rootfs = Dir::open_ambient_dir(target.path(), cap_std::ambient_authority())?;
        let error = wipe_install_target(&rootfs, true).unwrap_err();

        assert!(error.to_string().contains("--preserve-var"));
        assert_eq!(std::fs::read(&sentinel)?, b"must remain untouched");
        Ok(())
    }

    #[tokio::test]
    async fn test_bound_images_pull_mode_stays_unresolved() {
        let queried_images = vec![BoundImage {
            image: "quay.io/example/app:latest".to_string(),
            auth_file: None,
        }];

        let bound_images = BoundImages::from_queried(BoundImagesOpt::Pull, queried_images)
            .await
            .unwrap();
        let BoundImages::Unresolved(images) = bound_images else {
            panic!("pull mode should defer bound image resolution until deployment");
        };
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].image, "quay.io/example/app:latest");
    }

    #[tokio::test]
    async fn test_bound_images_skip_does_not_query_malformed_directory() -> Result<()> {
        let root = cap_std_ext::cap_tempfile::TempDir::new(cap_std::ambient_authority())?;
        root.create_dir_all(crate::boundimage::BOUND_IMAGE_DIR)?;
        root.write(
            format!("{}/broken.image", crate::boundimage::BOUND_IMAGE_DIR),
            b"not a symlink or valid bound-image file",
        )?;

        let bound_images = BoundImages::from_config(BoundImagesOpt::Skip, &root).await?;
        assert!(matches!(bound_images, BoundImages::Skip));
        Ok(())
    }

    #[test]
    fn test_destructive_cleanup_marker_uses_physical_sysroot() -> Result<()> {
        let td = tempfile::tempdir()?;
        let deployment_root = td.path();
        let physical_sysroot = deployment_root.join("sysroot");
        std::fs::create_dir_all(deployment_root.join("etc"))?;
        std::fs::create_dir_all(physical_sysroot.join("ostree"))?;
        std::fs::create_dir_all(physical_sysroot.join("etc"))?;

        write_destructive_cleanup_marker(deployment_root)?;

        assert!(physical_sysroot.join(DESTRUCTIVE_CLEANUP).is_file());
        assert!(!deployment_root.join(DESTRUCTIVE_CLEANUP).exists());
        Ok(())
    }

    #[test]
    fn test_destructive_cleanup_marker_uses_root_without_nested_sysroot() -> Result<()> {
        let td = tempfile::tempdir()?;
        let root = td.path();
        std::fs::create_dir_all(root.join("etc"))?;

        write_destructive_cleanup_marker(root)?;

        assert!(root.join(DESTRUCTIVE_CLEANUP).is_file());
        Ok(())
    }

    #[test]
    fn test_merge_install_kargs() {
        let root = Cmdline::from("root=UUID=abc rw");
        let kargsd = Cmdline::from("kd=1 other=2");
        let strings = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();

        // (config kargs, config karg-deletes, --karg-delete, --karg, expected)
        let cases: &[(&[&str], &[&str], &[&str], &[&str], &str)] = &[
            (&[], &[], &[], &[], "root=UUID=abc rw kd=1 other=2"),
            (
                &["cfg=1"],
                &[],
                &[],
                &[],
                "root=UUID=abc rw cfg=1 kd=1 other=2",
            ),
            // Deletes apply to config kargs and kargs.d alike
            (
                &["cfg=1"],
                &["kd=1"],
                &["cfg"],
                &[],
                "root=UUID=abc rw other=2",
            ),
            // A karg deleted from kargs.d can be set again on the CLI
            (
                &[],
                &[],
                &["kd"],
                &["kd=3"],
                "root=UUID=abc rw other=2 kd=3",
            ),
        ];

        for (cfg_kargs, cfg_deletes, cli_deletes, cli_kargs, expected) in cases {
            let config = config::InstallConfiguration {
                kargs: Some(strings(cfg_kargs)),
                karg_deletes: Some(strings(cfg_deletes)),
                ..Default::default()
            };
            let cli_deletes = strings(cli_deletes);
            let cli_kargs = cli_kargs
                .iter()
                .map(|k| Cmdline::from(k.to_string()))
                .collect::<Vec<_>>();
            let kargs = merge_install_kargs(
                &root,
                Some(&config),
                &kargsd,
                Some(cli_deletes.as_slice()),
                Some(cli_kargs.as_slice()),
            );
            assert_eq!(kargs.to_string(), *expected);
        }

        // No install config and no CLI options
        let kargs = merge_install_kargs(&root, None, &kargsd, None, None);
        assert_eq!(kargs.to_string(), "root=UUID=abc rw kd=1 other=2");
    }

    #[test]
    fn test_set_repo_config() -> Result<()> {
        let td = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        let repo =
            ostree::Repo::create_at_dir(td.as_fd(), "repo", ostree::RepoMode::BareUser, None)?;

        set_repo_config(&repo, DEFAULT_REPO_CONFIG)?;
        set_repo_config(&repo, &[(REPO_BOOTLOADER, "aboot")])?;
        assert!(set_repo_config(&repo, &[("nosection", "value")]).is_err());

        // Both the open repository and the file on disk have the new values
        let reopened = ostree::Repo::open_at_dir(td.as_fd(), "repo")?;
        for repo in [repo, reopened] {
            let config = repo.copy_config();
            assert_eq!(config.string("sysroot", "bootloader")?, "aboot");
            assert_eq!(config.string("sysroot", "readonly")?, "true");
        }
        Ok(())
    }
}
