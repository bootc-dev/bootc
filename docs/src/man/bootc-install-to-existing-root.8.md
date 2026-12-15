# NAME

bootc-install-to-existing-root - Install to the host root filesystem

# SYNOPSIS

**bootc install to-existing-root** \[*OPTIONS...*\] \[*ROOT_PATH*\]

# DESCRIPTION

Install to the host root filesystem.

This is a variant of `install to-filesystem` that is designed to
install \"alongside\" the running host root filesystem. Currently, the
host root filesystem\'s `/boot` partition will be wiped, but the
content of the existing root will otherwise be retained, and will need
to be cleaned up if desired when rebooted into the new root.

The experimental `--preserve-var` option copies the running system's `/var` into
the new deployment before rebooting. It requires `--experimental` and the OSTree
backend, uses reflinks
when supported, and otherwise performs a full copy. Reflinks are created per
file. Each new entry is staged and renamed into place atomically for namespace
visibility, but the migration is not a tree-wide point-in-time snapshot or a
global all-or-nothing transaction: it proceeds over time, and a later failure
can leave a partial migration. The copy is not a consistent snapshot of live
data; stop stateful services or use a consistent snapshot before copying live
database data. There is no crash-durability guarantee: copied content and
renames are not guaranteed to survive sudden power loss or a kernel failure.
Do not combine `--preserve-var` with `--replace=wipe`, which would erase the
source `/var` before it can be copied. An interrupted migration may leave
hidden `.bootc-preserve-var.*` staging directories in the new `/var`; they are
not automatically cleaned up, so make sure no migration is still running and
verify an individual directory is abandoned before removing it.
The paths `tmp`, `cache`, `log/journal`, and `lib/containers` are always excluded. Repeat
`--preserve-var-skip` to exclude additional paths relative to `/var`; each path
may contain at most one slash, for example `lib/rpm`.

Existing destination entries are never overwritten: matching directories merge
recursively, while other collisions keep the destination entry, skip the source
entry, and report the collision in the install output. An incompatible
destination type for a nested mountpoint placeholder fails preservation. The
preservation copy itself does not modify the old system's source `/var`. If
`--cleanup` is also specified, cleanup of the previous install is scheduled for
the next boot only after the preservation copy succeeds. Verify important state
before separately cleaning the old system.

See the [experimental preserve-var guide](../bootc-experimental-preserve-var.7.md)
for usage details and limitations.

## Managing configuration: before and after reboot

When using `to-existing-root`, there are two distinct scenarios for managing
configuration files:

1. **Before rebooting**: Injecting new configuration into the newly installed system
2. **After rebooting**: Migrating configuration from the old system to the new system

By default, the old host `/etc` is not migrated into the new deployment. The
ostree-only `--merge-etc` option currently requires `--experimental`; it
reconciles the old host `/etc` before the first reboot. The image
is authoritative for the paths it provides: image-only paths remain, and where a
path exists on both sides and differs, the image's entry is used. Existing paths
the image does not provide are preserved as local modifications. Top-level
`/etc/passwd`, `group`, `shadow`, and `gshadow` are merged by record: image-only
records remain, host-only records are added, and same-name host records win;
an image account file displaced by a merge is represented in the audit report
by its SHA-256 digest; no account sidecar is created in `/etc`. The image's
original account file remains available in the deployment's `/usr/etc`. Matching
`passwd` names must have equal UID/GID and matching `group` names equal GID;
otherwise the merge fails. Shared directories that receive carried additions
use host metadata; untouched shared directories keep image metadata.

Before installation proceeds, the reconciliation plan is printed for acceptance:
the paths the image will overwrite and the existing paths preserved as local
modifications, with the full plan recorded in the audit report. Press enter to
continue or press Ctrl-D to cancel; interrupting the process (Ctrl-C) aborts
without writing the audit report. `--acknowledge-destructive` bypasses the prompt;
a non-interactive invocation without it fails instead of proceeding silently.
Include any required changes to image-provided configuration in the image itself.
Image-provided paths always follow the image, including on later upgrades;
preserved paths persist like any local `/etc` change, and a later image that
starts shipping a preserved path does not reclaim it.

The immutable source image includes both its root `/etc` and `/usr/etc` trees:
`/usr/etc` wins overlapping leaves and supplies metadata for shared directories,
while root `/etc` supplies fallback paths missing from `/usr/etc`. Preflight does not
use the installer's runtime `/etc`. A host `/etc/fstab` is kept as machine-local
state, even when the image ships an fstab, so entries such as data mounts continue
to work; a fresh bootc system's fstab is not installed over the host copy. When root
SSH keys are configured, a host-only
`/etc/tmpfiles.d/bootc-root-ssh.conf` is superseded by the install-generated snippet
and recorded in the audit report. If the image ships that path, normal
image-authoritative reconciliation applies. This option requires alongside mode
and cannot be used with `--source-imgref`, because its exact image tree is
unavailable for preflight.

`--merge-etc-report` writes a versioned JSON audit report with the outcome, phase,
reconciliation state, stable status and conflict codes, source image manifest digest
(`source_digest`), and categorized path/action records. Schema version 5 separates
intended actions in `plan` from successfully applied actions in `completed`; paths
the image overwrites appear only in the plan, and completed actions remain empty
unless reconciliation commits. The account-file merge entries include only the
image-side `image_sha256`, never account contents. Host-only entries superseded by
install-generated configuration are informational plan entries and never appear in
`completed`; host directory metadata updates appear in both when reconciliation
commits.
Apply failures also include a terse `failure_summary` describing the boot and
rollback state. `reconciliation_state` is
`not_started`, `committed`, `rolled_back`, or `rollback_incomplete`. The report
excludes file contents, account records, host-file hashes, symlink targets, and raw
error messages; `image_sha256` is the digest of the displaced image account file
only. Preflight conflicts include safe paths and codes when known; other failures
remain generic. Image `/usr/lib/passwd` and `/usr/lib/group` databases are
validated only when effective `nsswitch.conf` enables the corresponding `altfiles`
source and are never copied into `/etc`. Malformed or oversized active databases
use `altfiles_account_conflict` and identify `/usr/lib/passwd` or `/usr/lib/group`;
`account_conflict` identifies errors in the `/etc` account files. The report is
diagnostic, not a recovery journal.

Audit paths must be UTF-8 and cannot contain control characters. An `/etc` path
with either property that must be included in the report currently causes the merge
to fail before installation; this is a known limitation.

The default path is unique beneath `var/lib/bootc/install-merge-etc/` and includes
a UTC timestamp and source digest. `--merge-etc-report PATH` overrides it; PATH must
be relative beneath `var/`, cannot contain `..` or control characters, and different
existing reports are never overwritten. Reports are not pruned. Preflight failures
use the existing target's `/var`; successful reports use the physical stateroot's
`/var`. Later failures prefer that stateroot, then the deployment root, and otherwise
fall back to the target root. The stdout summary prints the relative report path and
its `scope`. Failure to publish an explicitly requested report is fatal; failure to
publish a default report is a warning. A success-report publication error can occur
after the deployment is already applied.

The apply step syncs regular-file data and metadata before publication and syncs
the containing directory after namespace changes. This is not a crash-atomic
multi-path transaction: a power loss can leave hidden `.bootc-etc-*` staging or
undo entries in the deployment's `/etc` (symlink metadata cannot be synced via a
file descriptor). After interruption, back up the affected `/etc` and inspect
the report and each artifact alongside its visible path. A `.stage.*` entry can
be a staged output awaiting publication or a displaced entry retained for
rollback; `.directory.*` is a temporary directory. Account-file originals are
not stored as `/etc` sidecars. Do not broadly delete `.bootc-etc-*`
entries. Remove one only after confirming it is redundant or empty and preserving
any displaced data; if its role is ambiguous, leave it in place and seek help
before retrying or cleaning up.

### Before reboot: Injecting new configuration

If you need to inject new configuration files (such as custom `/etc/fstab` entries,
systemd mount units, or other configuration) into the newly installed system before
rebooting, mount it with **bootc-install-mount**(8) and modify it through the
mounted view. For example, to add a systemd mount unit:

```bash
mkdir /mnt/installed
bootc install mount --sysroot /target --latest /mnt/installed
vi /mnt/installed/etc/systemd/system/data.mount
umount -R /mnt/installed
```

#### Injecting kernel arguments for local state

A better approach for machine-local configuration like filesystem mounts is to
inject kernel arguments during installation. Kernel arguments are ideal for
local/machine-specific state in a bootc system.

For filesystem mounts, use `systemd.mount-extra` instead of `/etc/fstab`:

```bash
# Add a mount via kernel argument (preferred over /etc/fstab)
bootc install to-existing-root \
  --karg="systemd.mount-extra=UUID=<uuid>:/data:xfs:defaults"
```

The `systemd.mount-extra` syntax is: `source:path:type:options`

You can also inject other local kernel arguments for machine-specific configuration:

```bash
# Add console settings for serial access
bootc install to-existing-root --karg="console=ttyS0,115200"

# Add storage-specific options
bootc install to-existing-root --karg="rootflags=subvol=root"
```

This approach is cleaner than editing configuration files because kernel arguments
are explicitly designed for local/machine-specific state in a bootc system.

**Note:** In the future, this functionality will be provided via a dedicated
bootc API to make finding and modifying the deployment more straightforward.

### After reboot: Migrating data from the old system

After rebooting into the new bootc system, the previous root filesystem data
is accessible at `/sysroot` (the "physical root"). This allows you to migrate
data from the old system to the new one.

With the default installation behavior, configuration data from the old `/etc`
remains at `/sysroot/etc` and is not applied to the new system. Copy or merge any
needed configuration manually after reboot, unless `--merge-etc` was used.

For example, to migrate configuration after rebooting:

```bash
# After rebooting into the new system
# Copy network configuration from the old system
cp /sysroot/etc/sysconfig/network-scripts/ifcfg-eth0 /etc/sysconfig/network-scripts/

# Copy application configuration
cp -r /sysroot/etc/myapp /etc/

# Identify the old resolver policy, then migrate its authoritative
# network manager profiles or resolver configuration
stat -c '%F %N' /sysroot/etc/resolv.conf

# For user accounts, use proper tools
vipw  # Carefully review and merge users from /sysroot/etc/passwd
```

This applies to network configurations, user accounts, application settings,
and other system configuration stored in `/etc` when `--merge-etc` was not used.
Review files in `/sysroot/etc` and manually copy or merge what you need into `/etc`.

**Note:** A generated `/etc/resolv.conf` should not normally be copied or
edited directly. It may be a dangling symlink after reboot or contain only a
local resolver address such as `127.0.0.53`, rather than the upstream DNS
servers. Migrate the authoritative configuration, such as NetworkManager
connection profiles or resolver drop-ins, into the configuration used by the
new system. If both systems intentionally use a hand-managed static file, it
may instead be selectively migrated. See
[DNS and `/etc/resolv.conf`](../building/bootc-dns.7.md) for details.

**Note:** For filesystem mounts from `/etc/fstab` in the old system, consider
using kernel arguments (via `systemd.mount-extra`) injected before reboot instead
of migrating the fstab entries. See the "Injecting kernel arguments" section above.

# OPTIONS

<!-- BEGIN GENERATED OPTIONS -->
**ROOT_PATH**

    Path to the mounted root; this is now not necessary to provide. Historically it was necessary to ensure the host rootfs was mounted at here via e.g. `-v /:/target`

**--replace**=*REPLACE*

    Configure how existing data is treated

    Possible values:
    - wipe
    - alongside

    Default: alongside

**--source-imgref**=*SOURCE_IMGREF*

    Install the system from an explicitly given source

**--target-transport**=*TARGET_TRANSPORT*

    The transport; e.g. oci, oci-archive, containers-storage.  Defaults to `registry`

    Default: registry

**--target-imgref**=*TARGET_IMGREF*

    Specify the image to fetch for subsequent updates

**--enforce-container-sigpolicy**

    This is the inverse of the previous `--target-no-signature-verification` (which is now a no-op).  Enabling this option enforces that `containers-policy.json` (see `man containers-policy.json` for the full search path) includes a default policy which requires signatures

**--run-fetch-check**

    Verify the image can be fetched from the bootc image. Updates may fail when the installation host is authenticated with the registry but the pull secret is not in the bootc image

**--skip-fetch-check**

    Verify the image can be fetched from the bootc image. Updates may fail when the installation host is authenticated with the registry but the pull secret is not in the bootc image

**--disable-selinux**

    Disable SELinux in the target (installed) system

**--karg**=*KARG*

    Add a kernel argument.  This option can be provided multiple times

**--karg-delete**=*KARG_DELETE*

    Remove a kernel argument.  This option can be provided multiple times

**--root-ssh-authorized-keys**=*ROOT_SSH_AUTHORIZED_KEYS*

    The path to an `authorized_keys` that will be injected into the `root` account

**--generic-image**

    Perform configuration changes suitable for a "generic" disk image. At the moment:

**--bound-images**=*BOUND_IMAGES*

    How should logically bound images be retrieved

    Possible values:
    - stored
    - skip
    - pull

    Default: stored

**--stateroot**=*STATEROOT*

    The stateroot name to use. Defaults to `default`

**--bootupd-skip-boot-uuid**

    Don't pass --write-uuid to bootupd during bootloader installation

**--bootloader**=*BOOTLOADER*

    The bootloader to use

    Possible values:
    - grub
    - grub-cc
    - systemd
    - ukiboot
    - none

**--acknowledge-destructive**

    Accept that this is a destructive action and skip a warning timer

**--cleanup**

    Add the bootc-destructive-cleanup systemd service to delete files from the previous install on first boot

**--composefs-backend**

    Use the composefs backend instead of ostree. This is the default for images with a UKI, and for images with /usr/lib/composefs/setup-root-conf.toml and no ostree prepare-root.conf

    Default: false

**--allow-missing-verity**

    Make fs-verity optional: add the `?` marker to the composefs kernel argument (`composefs.digest=?...` or `composefs=?...`) and don't require fs-verity in the repository (composefs backend only). Installing onto ext4 created without `-O verity` still fails; use ext4 with `-O verity`, or XFS

    Default: false

**--uki-addon**=*SCOPED*

    Experimental. Name of the local/scoped UKI addons to install without the ".addon.efi" suffix. This option can be provided multiple times if multiple addons are to be installed (composefs backend only). On upgrade and switch, scoped addons already installed are carried forward; passing this flag adds further addons on top

**--global-uki-addon**=*GLOBAL*

    Experimental. Name of the global UKI addons to install without the ".addon.efi" suffix. This option can be provided multiple times if multiple addons are to be installed (composefs backend only). On upgrade and switch, global addons already installed are carried forward; passing this flag adds further addons on top

**--experimental**

    Acknowledge that this feature is experimental

**--preserve-var**

    Experimental. Requires `--experimental`; preserve the running system's `/var` data into the new bootc deployment

**--preserve-var-skip**=*PATH*

    Relative paths below `/var` to leave out while preserving `/var`. Requires `--preserve-var`

**--merge-etc**

    Experimental. Requires `--experimental`; reconcile package-mode host `/etc` with the image before first boot. The image is authoritative for paths it provides; existing paths it does not provide are preserved as local modifications. Account files merge by record. The plan is shown for acceptance before changes; bypass the prompt with `--acknowledge-destructive`. Requires OSTree and `--replace=alongside`; does not support `--source-imgref`

**--merge-etc-report**=*PATH*

    Write a machine-readable audit report for `--merge-etc`

<!-- END GENERATED OPTIONS -->

# VERSION

<!-- VERSION PLACEHOLDER -->
