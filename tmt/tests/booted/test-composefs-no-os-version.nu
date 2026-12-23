# number: 74
# tmt:
#   summary: Test composefs upgrade and rollback without a version in os-release
#   duration: 30m
# extra:
#   skip_if_ostree: true
#
# Without VERSION_ID and VERSION, a boot entry's version is the deployment's
# digest. GRUB orders entries by file name, so the digest must stay out of it,
# or the default deployment depends on how the digests sort.
# https://github.com/bootc-dev/bootc/issues/2669
use std assert
use tap.nu

let st = bootc status --json | from json
let is_uki = ($st.status.booted.composefs.bootType | str downcase) == "uki"
let bootloader = $st.status.booted.composefs.bootloader | str downcase

# GRUB boots UKIs through menuentries, which have no version
if $is_uki and $bootloader == "grub" {
    exit 0
}

# Build an image without a version in os-release and switch to it
def switch_to [marker: string] {
    let containerfile = $"
        FROM localhost/bootc as base
        RUN sed -i -e '/^VERSION_ID=/d' -e '/^VERSION=/d' /usr/lib/os-release
        RUN echo '($marker)' > /usr/share/deployment-marker
    "

    (tap make_uki_containerfile $containerfile) | podman build -t $"localhost/bootc-($marker)" . -f -

    bootc switch --transport containers-storage $"localhost/bootc-($marker)"
}

def assert_booted [marker: string] {
    assert equal (open /usr/share/deployment-marker | str trim) $marker
}

# GRUB puts the entry with the higher version first, whatever the priority is.
# The booted image has a version, so its entry would win over one without.
# Rewrite that entry as if the system was installed without a version.
def drop_booted_version [] {
    let verity = $st.status.booted.composefs.verity

    systemd-run -p MountFlags=slave -qdPG -- /bin/sh -c $"
        set -eu
        mount -orw,remount /sysroot
        sed -i 's/^version .*/version ($verity)/' /sysroot/boot/loader/entries/bootc_*.conf
        grep -q '^version ($verity)$' /sysroot/boot/loader/entries/bootc_*.conf
    "
}

# Both deployments have no version, so only the priority may differ in the
# names of their entries
def assert_entry_names [] {
    let entries_dir = if $bootloader == "grub" {
        "/sysroot/boot/loader/entries"
    } else {
        if not ("/var/tmp/efi/loader" | path exists) {
            mkdir /var/tmp/efi
            mount /dev/disk/by-partlabel/EFI-SYSTEM /var/tmp/efi
        }
        "/var/tmp/efi/loader/entries"
    }

    let names = glob $"($entries_dir)/bootc_*.conf" | each { path basename } | sort
    print $names

    assert equal ($names | length) 2
    assert ($names.0 | str ends-with "-0-0.conf")
    assert ($names.1 | str ends-with "-0-1.conf")
}

def first_boot [] {
    tap begin "composefs upgrade and rollback without a version in os-release"

    # systemd-boot orders by sort-key, the version doesn't matter there
    if $bootloader == "grub" {
        drop_booted_version
    }

    bootc image copy-to-storage
    switch_to "first"
    tmt-reboot
}

def second_boot [] {
    assert_booted "first"

    switch_to "second"
    tmt-reboot
}

def third_boot [] {
    assert_booted "second"
    assert_entry_names

    bootc rollback
    assert_entry_names
    tmt-reboot
}

def fourth_boot [] {
    assert_booted "first"

    tap ok
}

def main [] {
    match $env.TMT_REBOOT_COUNT? {
        null | "0" => first_boot,
        "1" => second_boot,
        "2" => third_boot,
        "3" => fourth_boot,
        $o => { error make { msg: $"Invalid TMT_REBOOT_COUNT ($o)" } },
    }
}
