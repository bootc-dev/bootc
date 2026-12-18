# NAME

bootc-install-to-filesystem - Install to an externally created
filesystem structure

# SYNOPSIS

**bootc install to-filesystem** \[*OPTIONS...*\] <*ROOT_PATH*>

# DESCRIPTION

Install to an externally created filesystem structure.

In this variant of installation, the root filesystem alongside any
necessary platform partitions (such as the EFI system partition) are
prepared and mounted by an external tool or script. The root filesystem
is currently expected to be empty by default.

With `--defer-var`, the deployment's state directory for `/var`
(`ostree/deploy/STATEROOT/var`, or `state/os/default/var` with composefs) is not
seeded from the image's `/var`, and the installed system starts with an empty
`/var` for the caller to fill, for example on a separate filesystem. Before the
first deployment, bootc sets the extended attribute `user.bootc.defer-var` on
that directory, so the root filesystem must support user extended attributes.
The attribute keeps bootc's composefs backend from seeding the directory, and
stays as a record that `/var` was deferred. libostree seeds it only while it is
empty, on every deployment, so on ostree bootc also writes libostree's
`.ostree-selabeled` stamp there, which libostree otherwise writes itself on the
first deployment.
Having a completely empty `/var` is supported by bootc, but may have some
operating system level caveats. For example, on composefs `/var` is already
visible in the initramfs, before the SELinux policy is loaded, and directories
created there then (such as `/var/lib`, for `/var/lib/nfs/rpc_pipefs`) are
unlabeled, which can keep a mount below them from working. Filling `/var`, or
the filesystems mounted there, before the first boot avoids these.
On composefs, the attribute also tells setup-root that `/var` is the caller's:
when the deployment's `/etc/fstab` has a mount entry for `/var`, it doesn't
bind-mount the state directory over it (see **bootc-setup-root-conf**(5)),
except on a sealed image (a UKI or Android boot image with fs-verity
enforced), where the image's setup-root configuration decides alone.
Switching or rolling back to an image whose initramfs predates this
hides that `/var` behind the empty state directory.
`--defer-var` is an error over an existing ostree system or with
`--replace=alongside`. Tools can tell whether a bootc binary supports it by
looking for `defer-var` in the `Features:` list of `bootc --version`.

# OPTIONS

<!-- BEGIN GENERATED OPTIONS -->
**ROOT_PATH**

    Path to the mounted root filesystem

    This argument is required.

**--root-mount-spec**=*ROOT_MOUNT_SPEC*

    Source device specification for the root filesystem.  For example, `UUID=2e9f4241-229b-4202-8429-62d2302382e1`. If not provided, the UUID of the target filesystem will be used. This option is provided as some use cases might prefer to mount by a label instead via e.g. `LABEL=rootfs`

**--boot-mount-spec**=*BOOT_MOUNT_SPEC*

    Mount specification for the /boot filesystem

**--defer-var**

    Do not seed the deployment's state directory with the image's /var

**--replace**=*REPLACE*

    Initialize the system in-place; at the moment, only one mode for this is implemented. In the future, it may also be supported to set up an explicit "dual boot" system

    Possible values:
    - wipe
    - alongside

**--acknowledge-destructive**

    If the target is the running system's root filesystem, this will skip any warnings

**--skip-finalize**

    The default mode is to "finalize" the target filesystem by invoking `fstrim` and similar operations, and finally mounting it readonly.  This option skips those operations.  It is then the responsibility of the invoking code to perform those operations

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

<!-- END GENERATED OPTIONS -->

# VERSION

<!-- VERSION PLACEHOLDER -->

