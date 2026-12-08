# Bootloaders in `bootc`

`bootc` supports two ways to manage bootloaders.

## bootupd

[bootupd](https://github.com/coreos/bootupd/) is a project explicitly designed to abstract over and manage bootloader installation and configuration.
Today it primarily supports GRUB+shim. There are pending patches for it to support systemd-boot as well. 

When you run `bootc install`, it invokes `bootupctl backend install` to install the bootloader to the target disk or filesystem. The specific bootloader configuration is determined by the container image and the target system's hardware.

`bootc` considers bootupd present only when `bootupctl` is available to the installing environment and the image carries the update payload that `bootupctl backend generate-update-metadata` writes to `/usr/lib/bootupd/updates`, so an image that installs bootupd must run that command as part of its build. Without it, bootupd is not detected: automatic selection picks systemd-boot, and `--bootloader grub` cannot install GRUB.

Currently, `bootc` only runs `bootupd` during the installation process. It does **not** automatically run `bootupctl update` to update the bootloader after installation. This means that bootloader updates must be handled separately, typically by the user or an automated system update process.

## systemd-boot

NOTE: systemd-boot is only supported for Composefs Backend and not for Ostree

If bootupd is not present in the input container image, then systemd-boot will be used
by default (except on s390x).

### Initial loader configuration

`bootc` does not synthesize a systemd-boot [`loader.conf`](https://www.freedesktop.org/software/systemd/man/latest/loader.conf.html).
Instead, if the container image ships one at `/usr/lib/bootc/install/systemd-boot/loader.conf`,
`bootc` copies it verbatim onto the ESP (as `loader/loader.conf`) after running
`bootctl install`. This lets the base image or a package define the initial
configuration for the boot menu timeout, for example.

If the image does not ship this file, the commented-out template written by `bootctl install`
is left in place.

## s390x

bootc uses `zipl`.

## none

It is possible to skip bootloader installation entirely by using `--bootloader=none` (or `bootloader = "none"` in the [install] section of the config file).

With this option, users can have explicit control over how the boot loading is handled, without bootc or bootupd intervention.

NOTE: none is only supported for the Ostree backend and not for Composefs. It is also not supported for the s390x architecture. If used with `--generic-image`, it will lead to a generic image that does not have support for any bootloader.

## composefs backend

Whenever the container image has a UKI, bootc automatically selects the composefs backend during installation. The [prerequisites for sealed images](building/bootc-sealed-images.7.md#prerequisites) describe the currently-supported UKI + systemd-boot configuration. Note that having a UKI does not by itself make an install sealed — that also depends on whether [fs-verity enforcement](bootc-composefs.7.md#overview) is on.

Composefs installs using a traditional `vmlinuz`/`initramfs.img` layout instead of a UKI can enforce fs-verity, but are never sealed, since nothing authenticates the root digest. They can use either `bootupd` (GRUB) or systemd-boot. Under the hood, bootc writes standard BLS boot entries for both UKI and traditional kernels; see the [composefs boot module documentation](https://github.com/bootc-dev/bootc/blob/main/crates/lib/src/bootc_composefs/boot.rs) for details on how entry filenames and sort-keys are chosen to sort correctly on both GRUB and systemd-boot.

### XBOOTLDR partitions

With systemd-boot, if the ESP's disk also has an [Extended Boot Loader Partition](https://uapi-group.org/specifications/specs/boot_loader_specification/#the-partitions) (XBOOTLDR) formatted as VFAT, bootc writes the UKIs, the BLS entries and their kernels and initramfs images there, and only the bootloader goes on the ESP. This is useful when the ESP is too small to hold the UKIs of the booted, staged and rollback deployments, which is common on disks shared with Windows. The partition has to exist when installing; bootc uses it from then on for upgrades, rollbacks and garbage collection. A system whose boot entries are on the ESP keeps them there, even if an XBOOTLDR partition is added later.

### Multiple disks

When the root filesystem spans several disks with an ESP on each, such as an md RAID1 array, bootc installs systemd-boot or grub-cc on every ESP, so that each disk can boot. After each change to the boot entries, bootc copies the UKIs, the BLS entries and their kernels and initramfs images to the other ESPs (or the XBOOTLDR partitions next to them), so that the system boots the same deployments from any disk. GRUB reads its entries from `/boot` on the root filesystem, which the disks share. ESPs that are members of an md RAID1 array themselves are left to md. On systems installed with an earlier version of bootc, the other ESPs get the boot entries but not the bootloader; for systemd-boot, mount each and run `bootctl install --no-variables --esp-path=<mountpoint>`. While a disk is missing, its ESP is not kept up to date, and garbage collection may remove the deployments it boots; it catches up with the next change once the disk is back.

Each ESP carries a generation number in `loader/bootc-generation`, and the root filesystem records the newest one in `/sysroot/state/boot/entries.json`. When the system boots from an ESP that is behind, for example from a disk that was missing while the system was upgraded, bootc warns and copies nothing until the system boots from the up-to-date ESP again; until then, garbage collection keeps the deployments of every ESP. If the disk with the up-to-date ESP is gone for good, remove `/sysroot/state/boot/entries.json` to make the booted ESP the one bootc copies from.
