# Installing "bootc compatible" images

A key goal of the bootc project is to think of bootable operating systems
as container images.  Docker/OCI container images are just tarballs
wrapped with some JSON.  But in order to boot a system (whether on bare metal
or virtualized), one needs a few key components:

- bootloader
- kernel (and optionally initramfs)
- root filesystem (xfs/ext4/btrfs etc.)

Bootloader installation depends on the platform and selected bootloader.
For example, GRUB installation uses [bootupd](https://github.com/coreos/bootupd/),
while systemd-boot uses `bootctl` and s390x uses `zipl`. Bootloader installation
can also be disabled. The default expectation is that bootloader contents
and install logic come from the container image in a `bootc` based system.

The Linux kernel (and optionally initramfs) is embedded in the container image; the canonical location
is `/usr/lib/modules/$kver/vmlinuz`, and the initramfs should be in `initramfs.img`
in that directory.

The `bootc install` command bridges the two worlds of a standard, runnable OCI image
and a bootable system by running tooling logic embedded
in the container image to create the filesystem and bootloader setup dynamically.
This requires running the container via `--privileged`; it uses the running Linux kernel
on the host to write the file content from the running container image; not the kernel
inside the container.

There are two sub-commands: `bootc install to-disk` and `bootc install to-filesystem`.

However, nothing *else* (external) is required to perform a basic installation
to disk - the container image itself comes with a baseline self-sufficient installer
that sets things up ready to boot.

## Internal vs external installers

The `bootc install to-disk` process only sets up a very simple
filesystem layout, using the default filesystem type defined in the container image,
plus hardcoded requisite platform-specific partitions such as the ESP.

In general, the `to-disk` flow should be considered mainly a "demo" for
the `bootc install to-filesystem` flow, which can be used by "external" installers
today.  For example, in the  [Fedora/CentOS bootc project](https://docs.fedoraproject.org/en-US/bootc/)
project, there are two "external" installers in Anaconda and `bootc-image-builder`.

More on this below.

## Executing `bootc install`

The two installation commands allow you to install the container image
either directly to a block device (`bootc install to-disk`) or to an existing
filesystem (`bootc install to-filesystem`).

The installation commands **MUST** be run **from** the container image
that will be installed, using `--privileged` and a few
other options. This means you are (currently) not able to install `bootc`
to an existing system and install your container image. Failure to run
`bootc` from a container image will result in an error.

Here's an example of using `bootc install` (root/elevated permission required):

```bash
podman run --rm --privileged --pid=host --ipc=host \
  -v /var/lib/containers:/var/lib/containers -v /dev:/dev \
  --security-opt label=type:unconfined_t \
  <image> bootc install to-disk /path/to/disk
```

Note that while `--privileged` is used, this command will not perform any
destructive action on the host system.  Among other things, `--privileged`
makes sure that all host devices are mounted into container. `/path/to/disk` is
the host's block device where `<image>` will be installed on.

The `--pid=host --ipc=host --security-opt label=type:unconfined_t` today
make it more convenient for bootc to perform some privileged
operations; in the future these requirements may be dropped.

The `-v /var/lib/containers:/var/lib/containers` option is required in order
for the container to access its own underlying image, which is used by
the installation process.

Jump to the section for [`install to-filesystem`](#more-advanced-installation) later
in this document for additional information about that method.

### "day 2" updates, security and fetch configuration

By default the `bootc install` path will find the pull specification used
for the `podman run` invocation and use it to set up "day 2" OS updates that `bootc update`
will use.

For example, if you invoke `podman run --privileged ... quay.io/examplecorp/exampleos:latest bootc install ...`
then the installed operating system will fetch updates from `quay.io/examplecorp/exampleos:latest`.
This can be overridden via `--target_imgref`; this is handy in cases like performing
installation in a manufacturing environment from a mirrored registry.

By default, the installation process will verify that the container (representing the target OS)
can fetch its own updates.

Additionally note that to perform an upgrade with a target image reference set to an
authenticated registry, you must provide a pull secret.  One path is to embed the pull secret into
the image in `/etc/ostree/auth.json`.

### Configuring the default root filesystem type

To use the `to-disk` installation flow, the container should include a root filesystem
type.  If it does not, then each user will need to specify `install to-disk --filesystem`.

To set a default filesystem type for `bootc install to-disk` as part of your OS/distribution base image,
create a file named `/usr/lib/bootc/install/00-<osname>.toml` with the contents of the form:

```toml
[install.filesystem.root]
type = "xfs"
```

For example, a derived image can supply `50-myos.toml` with
`type = "btrfs"` to override this default.
See [bootc-install-config](man/bootc-install-config.5.md) for file discovery,
merge precedence, and the available configuration fields.

### The storage backend

The storage backend is determined by the image. It is installed with the
[composefs backend](bootc-composefs.7.md) when it
ships a UKI, or when it matches both of these rules:

- it ships `/usr/lib/composefs/setup-root-conf.toml` (which may be empty; see
  [bootc-setup-root-conf.toml(5)](man/bootc-setup-root-conf.5.md));
- it has no ostree `prepare-root.conf`, in either `/usr/lib/ostree` or `/etc/ostree`.

Any other image is installed with ostree. `bootc container lint` uses the same
`setup-root-conf.toml` marker to stop requiring the ostree-specific parts of
an image, such as the `/ostree` symlink.

Like the install configuration, these files are read from the root `bootc` runs
in, also with `--source-imgref`.

## Installing an "unconfigured" image

The bootc project aims to support generic/general-purpose operating
systems and distributions that will ship unconfigured images.  An
unconfigured image does not have a default password or SSH key, etc.

For more information, see [Image building and configuration guidance](building/bootc-building-images.7.md).

## composefs backend

The [storage backend](#the-storage-backend) is selected by the image; see
[composefs backend](bootc-composefs.7.md) and [sealed images](building/bootc-sealed-images.7.md).

With a traditional kernel and initramfs, the initramfs of a composefs image
must also include bootc's dracut module (`51bootc`), which mounts the composefs
root. That module is not enabled by default: the reference
[baseimage](https://github.com/bootc-dev/bootc/tree/main/baseimage) configuration
enables it, and other base images need to as well; see
[bootc-root-setup.service(5)](man/bootc-root-setup.service.5.md).

On XFS, which lacks fs-verity, fs-verity is made optional automatically for
a traditional kernel install; `--allow-missing-verity` does this explicitly.
On ext4, fs-verity is required, so with `to-filesystem` or `to-existing-root`
the filesystem must have been created with `-O verity` (`to-disk` does this).

## More advanced installation with `to-filesystem`

The basic `bootc install to-disk` logic is really a pretty small (but opinionated) wrapper
for a set of lower level tools that can also be invoked independently.

The `bootc install to-disk` command is effectively:

- `mkfs.$fs /dev/disk`
- `mount /dev/disk /mnt`
- `bootc install to-filesystem --karg=root=UUID=<uuid of /mnt> --imgref $self /mnt`

There may be a bit more involved here; for example configuring
`--block-setup tpm2-luks` will configure the root filesystem
with LUKS bound to the TPM2 chip, currently via [systemd-cryptenroll](https://www.freedesktop.org/software/systemd/man/systemd-cryptenroll.html#).
**We don't recommend this for new deployments**; see [Disk encryption (e.g. LUKS)](bootc-filesystem-encryption.7.md)
for why, and for the recommended approach of setting up encryption
independently of bootc via `systemd-cryptsetup` or Ignition.

Some OS/distributions may not want to enable it at all; it
can be configured off at build time via Cargo features.

### Using `bootc install to-filesystem`

The usual expected way for an external storage system to work
is to provide `root=<UUID>` and `rootflags` kernel arguments
to describe to the initial RAM disk how to find and mount the
root partition. For more on this, see the below section
discussing mounting the root filesystem.

Note that if a separate `/boot` is needed (e.g. for LUKS) you will also need to provide `--boot-mount-spec UUID=...`.

The `bootc install to-filesystem` command allows an operating
system or distribution to ship a separate installer that creates more complex block
storage or filesystem setups, but reuses the "top half" of the logic.
For example, [Anaconda](https://github.com/rhinstaller/anaconda/) has
a `bootc` kickstart command that drives `to-filesystem` this way.

#### Postprocessing after to-filesystem

Some installation tools may want to inject additional data, such as adding an
`/etc/hostname` into the target root. Mount the offline deployment explicitly
in the caller's mount namespace:

```bash
mkdir /mnt/installed
bootc install mount --sysroot /path/to/target --latest /mnt/installed
# mutate /mnt/installed/etc and /mnt/installed/var as needed
umount -R /mnt/installed
```

The deployment root and `/usr` are always read-only, while `/etc` and `/var`
are writable unless `--read-only` is given. `/var` is the deployment's state
directory on the target sysroot; if you set up a separate `/var` filesystem,
mount it on top yourself.
The mounts live in the caller's mount namespace until it removes them with
`umount -R`, so use a target with no unrelated mounts below it. See
[bootc-install-mount(8)](man/bootc-install-mount.8.md).

However, for tools that do perform any changes, there is a new
`bootc install finalize` command which is optional, but recommended
to run as the penultimate step before unmounting the target filesystem.

This command will perform some basic sanity checks and may also
perform fixups on the target root. For example, a direction
currently for bootc is to stop using `/etc/fstab`. While `install finalize`
does not do this today, in the future it may automatically migrate
`etc/fstab` to `rootflags` kernel arguments.

### Using `bootc install to-disk --via-loopback`

Because every `bootc` system comes with an opinionated default installation
process, you can create a raw disk image that you can boot via virtualization. Run these commands as root:

```bash
truncate -s 10G myimage.raw
podman run --rm --privileged --pid=host --ipc=host \
  --security-opt label=type:unconfined_t -v /dev:/dev \
  -v /var/lib/containers:/var/lib/containers -v .:/output \
  <yourimage> bootc install to-disk --generic-image \
  --via-loopback /output/myimage.raw
```

Notice that we use `--generic-image` for this use case.

Set the environment variable `BOOTC_DIRECT_IO=on` to create the loopback device with direct-io enabled.

### Using `bootc install to-existing-root`

This is a variant of `install to-filesystem`, which maximizes convenience for using
an existing Linux system, converting it into the target container image.  Note that
the `/boot` partition and the `EFI/` and `loader/` directories of the ESP
*will be reinitialized* - so this is a somewhat destructive operation for the
existing Linux installation. Other ESP content (e.g. Asahi's `m1n1/`) is preserved.

Also, because the filesystem is reused, it's required that the target system kernel
support the root storage setup already initialized.

The core command should look like this (root/elevated permission required):

```bash
podman run --rm --privileged -v /dev:/dev \
  -v /var/lib/containers:/var/lib/containers -v /:/target \
  --pid=host --security-opt label=type:unconfined_t \
  <image> \
  bootc install to-existing-root
```

It is assumed in this command that the target rootfs is passed via `-v /:/target` at this time.

As noted above, the data in `/boot` will be wiped, but everything else in the existing
operating `/` is **NOT** automatically cleaned up.  This can
be useful, because it allows the new image to access data from the previous
host system.  For example, container images, database, user home directory data, and
config files in `/etc` are all available after the subsequent reboot in `/sysroot` (which
is the "physical root").

However, previous mount points or subvolumes will not be automatically
mounted in the new system, e.g. a btrfs subvolume for /home will not be automatically mounted to
/sysroot/home. These filesystems will persist and can be handled any way you want like manually
mounting them or defining the mount points as part of the bootc image.

#### Managing configuration: before and after reboot

There are two distinct scenarios for managing configuration with `to-existing-root`:

**Before rebooting (injecting new configuration):** You can inject new configuration
files into the newly installed deployment before the first boot. This is useful for
adding custom `/etc/fstab` entries, systemd mount units, or other fresh configuration
that the new system should have from the start.

**After rebooting (migrating old configuration):** You can copy or migrate configuration
and data from the old system (now accessible at `/sysroot`) to the new system. This is
useful for preserving network settings, user accounts, or application data from the
previous installation.

With the OSTree backend, the experimental `--preserve-var` option copies the
old `/var` into the new deployment before rebooting. See the
[experimental `/var` preservation guide](bootc-experimental-preserve-var.7.md)
for its usage, exclusions, configuration, and limitations.

The OSTree-only `--merge-etc` option currently requires both `--experimental`
and alongside replacement mode. It reconciles the existing package-mode system's
`/etc` with the image before the first reboot. The image is authoritative for
the paths it provides; existing paths the image does not provide are preserved
as local modifications. At a high level, each path is handled as follows:

```mermaid
flowchart TD
    A[Image configuration: /usr/etc plus image /etc fallback] --> C{Compare each path}
    B[Existing package-mode system's /etc] --> C
    C -->|Non-account path: image only| D[Keep the image entry]
    C -->|Non-account path: host only| E[Keep the host entry as a local modification]
    C -->|Non-account file or symlink: identical| F[Keep the entry]
    C -->|Non-account file or symlink: different| G[Use the image entry]
    C -->|Top-level passwd, group, shadow, or gshadow| H[Merge records instead of choosing a whole file]
    H --> I[Keep image-only; add host-only; same-name host records win]
    I --> J[passwd UID/GID and group GID must match; otherwise merge fails]
```

For non-account paths, existing entries the image does not provide are kept as
local modifications, and image-only entries remain. Where a path exists on both
sides and differs, the image's entry is used; the overwritten host paths are
reported in the acceptance prompt and the audit plan. Shared directories merge
their children; directories that receive preserved host entries keep the host's
metadata (matching OSTree's behavior for changed directories), while untouched
shared directories keep image metadata. Changed directory metadata is recorded
in the audit report.

The top-level `/etc/passwd`, `group`, `shadow`, and `gshadow` files merge by record.
Image-only records remain and host-only records are added. Same-name host records
win; `passwd` UID/GID and `group` GID must match, or the merge fails.
When the effective `nsswitch.conf` enables `altfiles` for `passwd` or `group`, the
corresponding image `/usr/lib` database is validated against the account files but
is not copied into `/etc`.

The image baseline uses `/usr/etc` first and image root `/etc` as fallback; the
installer’s runtime `/etc` is not used. `--merge-etc` requires the OSTree backend
and alongside mode and does not support `--source-imgref`. Existing image or host
`/etc/fstab` is treated as machine-local state: when the host has one, it is kept
even if the image ships an fstab. Its entries, such as data mounts, therefore keep
working; a fresh bootc system’s fstab is not installed over the host copy.
When root SSH keys are configured, a host-only
`/etc/tmpfiles.d/bootc-root-ssh.conf` is superseded by the install-generated snippet
and recorded in the audit report. If the image ships that path, normal
image-authoritative reconciliation applies.

Before installation proceeds, the plan is printed for acceptance: the paths the
image will overwrite and the existing paths preserved as local modifications,
with the full plan recorded in the audit report. Press enter to continue or
Ctrl-D to cancel; interrupting the process (Ctrl-C) aborts without writing the
audit report. `--acknowledge-destructive` bypasses the prompt; a non-interactive
invocation without it fails instead of proceeding silently. Include any required
changes to image-provided configuration in the image itself. Because
image-provided paths always follow the image, later
upgrades update them; preserved paths persist like any local `/etc` change, and a
later image that starts shipping a preserved path does not reclaim it. After the
conversion, `ostree admin config-diff` lists the deployment's `/etc` differences
from the image defaults and is the recommended way to review the result.

**Known limitation:** A non-UTF-8 or control-character `/etc` path that must
appear in the audit report currently makes the merge fail.

An audit report and count summary are written by default; `--merge-etc-report PATH`
overrides the report location. Version 5 separates the preflight `plan` from
`completed` actions; overwritten paths appear only in the plan. `reconciliation_state`
is `not_started`, `committed`, `rolled_back`, or `rollback_incomplete`.
Install-generated entries that supersede host-only entries are informational plan
items and do not appear in `completed`.
The final summary prints the report path and its `scope`; the JSON report contains
the same scope and safe path/action codes, but no file contents, account records,
or raw errors, and no host-file hashes; the image-side `image_sha256` digest of a
displaced image account file is recorded so the original can be recovered from the
image or the deployment's `/usr/etc`. Malformed or oversized active image
altfiles databases identify their `/usr/lib/passwd` or `/usr/lib/group` source with
the `altfiles_account_conflict` code; `/etc` account-data conflicts use
`account_conflict`. See the
[bootc-install-to-existing-root(8)](man/bootc-install-to-existing-root.8.md) man
page for report locations and failure behavior.

##### Before reboot: Injecting new configuration

After running `bootc install to-existing-root`, you may want to inject
configuration files (such as `/etc/fstab`, systemd units, or other
configuration) into the newly installed system before rebooting. Mount the
target explicitly and mutate it through the mounted view:

```bash
mkdir /mnt/installed
bootc install mount --sysroot /target --latest /mnt/installed

# Add a systemd mount unit
cat > /mnt/installed/etc/systemd/system/data.mount <<EOF
[Unit]
Description=Data partition

[Mount]
What=UUID=...
Where=/data
Type=xfs

[Install]
WantedBy=local-fs.target
EOF
umount -R /mnt/installed
```

###### Injecting kernel arguments for local state

An alternative approach is to key machine-local configuration from kernel arguments
via the `--karg` option to `bootc install to-existing-root`.

For example with filesystem mounts, systemd offers a `systemd.mount-extra` that
can be used instead of `/etc/fstab`:

```bash
bootc install to-existing-root \
  --karg="systemd.mount-extra=UUID=<uuid>:/data:xfs:defaults"
```

The `systemd.mount-extra` syntax is: `source:path:type:options`

##### After reboot: Migrating data from the old system

After rebooting into the new bootc system, the previous root filesystem is
mounted at `/sysroot`. You can then migrate configuration and data from the
old system to the new one.

Without `--merge-etc`, configuration data from the old `/etc` remains at
`/sysroot/etc` and is not applied to the new system. Manually copy or merge any data
you need after rebooting. This applies to network configurations, user accounts,
application settings, and other system configuration stored in `/etc`.

For example, after rebooting:

```bash
# Copy network configuration from the old system
cp /sysroot/etc/sysconfig/network-scripts/ifcfg-eth0 /etc/sysconfig/network-scripts/

# Copy application configuration
cp -r /sysroot/etc/myapp /etc/
```

A special case is using the `--root-ssh-authorized-keys` flag during installation
to automatically inherit root's SSH keys (which may have been injected from e.g.
cloud instance userdata via a tool like `cloud-init`). To do this, add
`--root-ssh-authorized-keys /target/root/.ssh/authorized_keys` to the install command.

This only preserves root's **authorized keys** for inbound access; SSH host keys
from the old `/etc/ssh` are not migrated. Provision host keys for the new system
before rebooting, or arrange for the new system to generate them on first boot.
If `/var/lib/cloud` is preserved, cloud-init may consider its initialization
already complete and skip first-boot key generation. An image that relies on
cloud-init for SSH host keys can therefore boot without usable SSH service
credentials unless they are provisioned separately.

See also the [bootc-install-to-existing-root(8)](man/bootc-install-to-existing-root.8.md)
man page for more details.

### Using `system-reinstall-bootc`

This is a separate binary included with bootc. It is an opinionated, interactive CLI that wraps `bootc install to-existing-root`. See [bootc install to-existing-root](#Using-bootc-install-to-existing-root) for details on the installation operation.

`system-reinstall-bootc` can be run from an existing Linux system. It will pull the supplied image, prompt to setup SSH keys for accessing the system, and run `bootc install to-existing-root` with all the bind mounts and SSH keys configured.

It will also add the `bootc-destructive-cleanup.service` systemd unit that will run on first boot to clean up parts of the previous system. The cleanup actions can be configured per distribution by creating a script and packaging it similar to [this one for Fedora](https://github.com/bootc-dev/bootc/blob/main/contrib/scripts/fedora-bootc-destructive-cleanup).

### Using `bootc install to-filesystem --source-imgref <imgref>`

By default, `bootc install` has to be run inside a podman container. With this assumption,
it can escape the container, find the source container image (including its layers) in
the podman's container storage and use it to create the image.

When `--source-imgref <imgref>` is given, `bootc` no longer assumes that it runs inside podman.
Instead, the given container image reference (see [containers-transports(5)](https://github.com/containers/image/blob/main/docs/containers-transports.5.md)
for accepted formats) is used to fetch the image. Note that `bootc install` still has to be
run inside a chroot created from the container image. However, this allows users to use
a different sandboxing tool (e.g. [bubblewrap](https://github.com/containers/bubblewrap)).

This argument is mainly useful for 3rd-party tooling for building disk images from bootable
containers (e.g. based on [osbuild](https://github.com/osbuild/osbuild)).   


## Discoverable Partitions Specification (DPS)

As of bootc 1.11, the default partitioning layout for `bootc install to-disk` uses the
[Discoverable Partitions Specification (DPS)](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/)
from the UAPI Group. This is an important foundation for modern Linux systems.

### What is DPS?

The Discoverable Partitions Specification defines well-known partition type GUIDs for
different purposes (root filesystem, ESP, swap, /home, etc.) and for different CPU
architectures. When partitions use these standardized type GUIDs, systemd and other
tools can automatically discover and mount them without explicit configuration.

Each supported CPU architecture has its own root partition type GUID. See the
[DPS specification](https://uapi-group.org/specifications/specs/discoverable_partitions_specification/)
for the complete list of partition types.

### How bootc uses DPS

When `bootc install to-disk` creates partitions, it sets the appropriate DPS partition
type GUID based on the target architecture. This enables:

1. **Automatic root discovery**: With a DPS-aware bootloader and initramfs, the root
   filesystem can be discovered automatically without a `root=` kernel argument.
   This is handled by [systemd-gpt-auto-generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-gpt-auto-generator.html).

2. **Sealed/verified boot paths**: When using composefs with UKIs (Unified Kernel Images),
   bootc can omit the `root=` kernel argument entirely. The initramfs uses DPS to find
   the root partition, and composefs provides integrity verification.

3. **Future systemd-repart integration**: DPS partition types allow systemd-repart to
   automatically grow or create partitions based on declarative configuration.

### When is DPS used vs explicit kernel arguments?

| Installation Mode | Root Discovery Method |
|-------------------|----------------------|
| `to-disk` | Explicit `root=UUID=...` karg |
| `to-filesystem --root-mount-spec=""` | DPS auto-discovery (no `root=` karg) |
| `to-filesystem` (default) | Uses filesystem UUID as `root=UUID=...` karg |
| `to-existing-root` | Inherits from existing system |

For `to-disk`, bootc always injects a `root=UUID=<uuid>` kernel argument for
compatibility, even though the partition type is set to the DPS GUID. This
ensures the system boots on initramfs implementations that don't support
DPS auto-discovery.

For `to-filesystem`, the `--root-mount-spec=""` option (empty string) can be
used to omit the `root=` kernel argument entirely, enabling DPS auto-discovery.
This is useful when the bootloader and initramfs both support the
[Boot Loader Interface](https://systemd.io/BOOT_LOADER_INTERFACE/).

### Bootloader requirements for DPS auto-discovery

DPS auto-discovery requires a bootloader that implements the Boot Loader
Interface and sets the `LoaderDevicePartUUID` EFI variable. Supported
bootloaders include:

- **GRUB 2.12+** with the `bli` module (included in Fedora 43+, requires EFI boot)
- **systemd-boot** (always supports the Boot Loader Interface)

Older GRUB versions (without the `bli` module) do not set this variable and
DPS auto-discovery will not work.

### Implications for external installers

If you're building tooling that uses `bootc install to-filesystem`, you should:

1. **Set appropriate partition types**: Use the DPS type GUID for the root partition
   when creating partitions externally.

2. **Consider auto-discovery**: If your bootloader and initramfs support DPS, you
   may be able to omit `root=` kernel arguments entirely.

3. **Use `rootflags` for mount options**: Prefer the `rootflags=` kernel argument
   over `/etc/fstab` for root mount options, as this works better with composefs
   and DPS auto-discovery.

## systemd-repart

With `--run-repart`, when `systemd-repart` is available and repart.d
definitions are present in the container image, `bootc install to-disk` uses
systemd-repart instead of sfdisk to partition the target disk.

### How definitions are discovered

Definitions are searched in the standard systemd-repart locations relative
to the container root:

- `/etc/repart.d/*.conf`
- `/run/repart.d/*.conf`
- `/usr/local/lib/repart.d/*.conf`
- `/usr/lib/repart.d/*.conf`

If `systemd-repart` is not installed or no `.conf` files exist in any of these
directories, bootc falls back to its built-in sfdisk partitioning.

### Root partition handling

All repart.d definitions are passed to systemd-repart together so that it can
plan a correct layout with proper space allocation across all partitions,
except as described under Firstboot definitions below.

If the image's repart.d definitions do **not** include a root partition
(`Type=root`), bootc generates one and passes it to systemd-repart along with
the image's definitions, without writing to `/run/repart.d/`.  The generated
root partition definition:

- Uses `Type=root` (architecture-specific DPS GUID is resolved by systemd-repart)
- Applies `Format=<fs>` from the configured root filesystem type
- Honours `--root-size` if specified (via `SizeMinBytes`/`SizeMaxBytes`)
- Otherwise is sized as systemd-repart plans it among all the image's
  definitions, as if the image defined a root partition without a size: it
  takes the space they leave, shared by `Weight=` with any of them that can
  grow. Use `Weight=` in those definitions or `--root-size` to steer it.

This means images can ship repart.d definitions for additional partitions
(e.g. `/home`, swap, `/var`) without needing to also define root.
All definitions are considered at install time so that systemd-repart can
plan the layout with correct space allocation across all partitions.  This is
important because the root filesystem is mounted read-only on bootc
systems (`/sysroot` is ro), so systemd-repart cannot resize it after
installation.

**Important:** A root filesystem type is always required. It can come from
any of these sources (checked in order):

1. `--filesystem` CLI argument
2. `install.filesystem.root.type` in the install configuration
3. `Format=` in the repart.d root partition definition

If none of these provide a filesystem type, the installation will fail.

### Firstboot definitions

Images may include repart.d definitions for partitions beyond root and the
ESP, for example `/home`, swap, or `/var`.  Without `--generic-image`,
systemd-repart creates all of them at install time.  With `--generic-image`
(implied by `--via-loopback`) only root, the ESP and the BIOS boot partition
are created at install time, and the others on first boot, in the space left
for them.  When bootc generates root and no `--root-size` is given, it plans
the layout with all definitions and pins these three partitions to their
planned sizes, which leaves the space planned for the others.  Otherwise their
definitions must keep them from growing into that space.

### DPS auto-mount and symlinked directories

`systemd-gpt-auto-generator` maps DPS partition types to fixed mount points
(e.g. `Type=home` mounts at `/home`).  If the mount point is a symlink
as is common in ostree-based systems where `/home -> /var/home`, the
auto-generated mount unit will fail.

For this to work, the container image must ensure that `/home` is a real
directory, not a symlink.  Alternatively, use `Type=linux-generic` with a
partition label and mount it explicitly via a `systemd.mount-extra` kernel
argument:

```
systemd.mount-extra=PARTLABEL=home:/var/home:ext4
```

### Filesystem creation

When systemd-repart creates partitions, it also creates filesystems according
to the `Format=` directive in each definition.  In this case bootc reads
the filesystem UUIDs assigned by systemd-repart rather than running `mkfs`
itself.

### LUKS (tpm2-luks)

systemd-repart integration is not supported with `--block-setup tpm2-luks`.
When LUKS is configured, bootc always falls back to sfdisk partitioning.
This is because LUKS needs to format the root partition with `cryptsetup
luksFormat` after partitioning, which conflicts with systemd-repart having
already created a filesystem on that partition.

### Examples

For the full definition file format, see
[repart.d(5)](https://www.freedesktop.org/software/systemd/man/latest/repart.d.html).

#### Minimal: let bootc handle root

An image that only wants a custom ESP size:

```ini
# /usr/lib/repart.d/00-esp.conf
[Partition]
Type=esp
Format=vfat
SizeMinBytes=2G
SizeMaxBytes=2G
```

bootc will inject a root partition definition automatically.

## Finding and configuring the physical root filesystem

On a bootc system, the "physical root" is different from
the "logical root" of the booted container. For more on
that, see [filesystem](bootc-filesystem.7.md). This section
is about how the physical root filesystem is discovered.

Systems using systemd will often default to using
[systemd-fstab-generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-fstab-generator.html)
and/or [systemd-gpt-auto-generator](https://www.freedesktop.org/software/systemd/man/latest/systemd-gpt-auto-generator.html#).
Support for the latter though for the root filesystem is conditional on EFI and a bootloader implementing the bootloader interface.

Outside of the discoverable partition model, a common baseline default for installers is to set `root=UUID=`
(and optionally `rootflags=`) kernel arguments as machine specific state.
When using `install to-filesystem`, you should provide these as explicit
kernel arguments.

Some installation tools may want to generate an `/etc/fstab`. An important
consideration is that when composefs is on by default (as it is expected
to be) it will no longer work to have an entry for `/` in `/etc/fstab`
(or a systemd `.mount` unit) that handles remounting the rootfs with
updated options after exiting the initrd.

In general, prefer using the `rootflags` kernel argument for that
use case; it ensures that the filesystem is mounted with the
correct options to start, and avoid having an entry for `/`
in `/etc/fstab`.

The physical root is mounted at `/sysroot`. It is an option
for legacy `/etc/fstab` references for `/` to use
`/sysroot` by default, but `rootflags` is preferred.

## Configuring machine-local state

Per the [filesystem](bootc-filesystem.7.md) section, `/etc` and `/var` are
machine-local state by default. To inject additional content after installation,
use `bootc install mount --sysroot /path/to/target --latest /mnt/installed`
and mutate `/mnt/installed/etc` or `/mnt/installed/var`. This is the
backend-neutral interface for installation software such as
[Anaconda](https://github.com/rhinstaller/anaconda) to implement `%post`
scripts before first boot.

## Provisioning and first boot

After `bootc install` completes, the system is ready for first boot. A key
design principle is that **minimal machine-specific configuration should be
injected at install time**. Instead, most configuration should happen at
runtime—either at first boot or on every boot—using standard Linux mechanisms.

This approach has several benefits:

- **Simpler installation**: The install process doesn't need to know about
  every possible configuration option
- **Better fits the container model**: Configuration logic lives in the
  container image, not in external tooling
- **Easier updates**: Runtime configuration naturally applies to updated
  deployments

### Install-time configuration

When some machine-specific data must be provided at install time, the preferred
approaches depend on your boot setup:

- **Type 1 BLS setups**: Use `bootc install --karg` to inject kernel arguments.
  For example, `--karg ip=192.168.1.100::192.168.1.1:255.255.255.0:host1::none`
  for static IP configuration, or `--karg console=ttyS0,115200` for serial console.

- **UKI setups**: Use [UKI addons](https://uapi-group.org/specifications/specs/unified_kernel_image/#addon-uki-format)
  (additional signed PE binaries containing extra kernel arguments or initrd content)
  to provide machine-specific configuration while preserving the signed UKI.

### Runtime configuration approaches

Since bootc systems are standard Linux systems, any provisioning tool that
works on Linux will work with bootc. Common approaches include:

- **cloud-init**: If included in your container image, runs at first boot to
  configure users, SSH keys, networking, and run custom scripts
- **Ignition**: Runs in the initramfs before the real root is mounted; used
  by Fedora CoreOS-style systems
- **systemd-firstboot**: Configures locale, timezone, hostname, etc. on first boot
- **Custom systemd services**: Use `ConditionFirstBoot=yes` for one-time setup,
  or run on every boot for dynamic configuration

The choice of provisioning tool depends on your base image and deployment
environment—bootc itself is agnostic.

Growing the root filesystem to fill a larger disk is commonly done by
a separate service in the image rather than by the provisioning tool;
see [expanding the root filesystem](bootc-sysroot.7.md#expanding-the-root-filesystem).

### SSH key injection

For simple SSH access without a full provisioning system, bootc provides the
`--root-ssh-authorized-keys` option:

```bash
bootc install to-disk --root-ssh-authorized-keys /path/to/authorized_keys /dev/sda
```

This writes a systemd-tmpfiles configuration that ensures the SSH keys are
present on every boot, even if `/root` is a tmpfs.

### The `.bootc-aleph.json` file

After installation, bootc writes a JSON file at the root of the physical
filesystem (`.bootc-aleph.json`) containing installation provenance information:

- The source image reference and digest
- The target image reference (if provided)
- The OCI image labels from the installed image
- The image creation timestamp
- bootc version
- Kernel version
- SELinux state

This file is useful for auditing and understanding how a system was provisioned.
From the booted system, this file is accessible at `/sysroot/.bootc-aleph.json`.
