# number: 40
# tmt:
#   summary: Test bootc install --karg-delete
#   duration: 30m
# extra:
#   # A derived layer wouldn't match the composefs digest embedded in a UKI,
#   # and a UKI doesn't take kernel arguments at install time.
#   fixme_skip_if_uki: true
#
use std assert
use tap.nu

def ostree_install [] {
    # Use an OS-matched target image to avoid version mismatches
    let target_image = (tap get_target_image)

    # setup filesystem
    mkdir /var/mnt
    truncate -s 10G disk.img
    mkfs.ext4 disk.img
    mount -o loop disk.img /var/mnt

    # Mask off the bootupd state to reproduce https://github.com/bootc-dev/bootc/issues/1778
    # Also it turns out that installation outside of containers dies due to `error: Multiple commit objects found`
    # so we mask off /sysroot/ostree
    # And using systemd-run here breaks our install_t so we disable SELinux enforcement
    setenforce 0

    mkdir /etc/bootc/install
    { install: { kargs: ["foo=bar"] } } | to toml | save /etc/bootc/install/99-test.toml

    tap run_install $"bootc install to-filesystem --disable-selinux --bootloader none --source-imgref ($target_image) --karg-delete localtestkarg --karg-delete foo /var/mnt"


    # Verify the karg is gone from the bootloader entries
    let entries = (glob /var/mnt/boot/loader/entries/*.conf
        | each { open $in | lines }
        | flatten)

    let localtestkarg_found = ($entries | find "localtestkarg" | is-empty)
    assert $localtestkarg_found "Found localtestkarg in bootloader entries, but it should have been deleted"

    let foo_found = ($entries | find "foo" | is-empty)
    assert $foo_found "Found foo in bootloader entries, but it should have been deleted"

    # Clean up
    umount -l /var/mnt
    rm -rf disk.img
}

# The composefs backend doesn't support --bootloader none, so install a whole
# disk from a derived image instead, as test-install-composefs-native does.
# https://github.com/bootc-dev/bootc/issues/2539
def composefs_install [] {
    const IMAGE = "localhost/bootc-karg-delete"
    const DISK = "/var/tmp/karg-delete.img"
    const MNT = "/var/mnt/karg-delete"

    # The test image has these install config kargs and kargs.d entries:
    #   localtestkarg=somevalue otherlocalkarg=42
    #   kargsd-test=1 kargsd-othertest=2 testing-kargsd=3
    bootc image copy-to-storage
    let td = mktemp -d
    { install: { karg-deletes: ["testing-kargsd=3"] } } | to toml | save $"($td)/99-karg-delete.toml"
    "FROM localhost/bootc
RUN rm -rf /usr/lib/bootc/bound-images.d/*
COPY 99-karg-delete.toml /usr/lib/bootc/install/
" | save $"($td)/Containerfile"
    podman build --format oci -t $IMAGE $td
    rm -rf $td

    # Install with the booted bootloader, which tells us where the entries are:
    # on the ESP with systemd-boot, and under /boot on the root partition with GRUB.
    let bootloader = (bootc status --json | from json).status.booted.composefs.bootloader | str downcase
    let target = match $bootloader {
        "systemd" => { label: "EFI-SYSTEM", entries: "loader/entries" },
        "grub" => { label: "root", entries: "boot/loader/entries" },
        $o => { error make { msg: $"unexpected bootloader ($o)" } },
    }

    truncate -s 15G $DISK
    (podman run --rm --privileged --pid=host
        --security-opt label=type:unconfined_t
        -v /dev:/dev -v /var/lib/containers:/var/lib/containers -v /var/tmp:/var/tmp
        $IMAGE
        bootc install to-disk --disable-selinux --via-loopback --filesystem ext4
        --composefs-backend --bootloader $bootloader
        --karg-delete localtestkarg --karg-delete kargsd-test
        --karg clitestkarg=1 $DISK)

    # blkid -p reads the label from the superblock rather than the udev cache
    let loop = losetup --find --show --partscan $DISK | str trim
    udevadm settle
    let part = lsblk --json --list --paths --output PATH,TYPE $loop | from json
        | get blockdevices
        | where type == "part"
        | where {|p| (do { blkid -p -s LABEL -o value $p.path } | complete).stdout | str trim | $in == $target.label }
        | get path
        | first
    mkdir $MNT
    mount -o ro $part $MNT
    let options = glob $"($MNT)/($target.entries)/*.conf"
        | each {|f| open $f | lines | where {|l| $l | str starts-with "options " } }
        | flatten
    umount $MNT
    losetup -d $loop
    rm -f $DISK

    assert equal ($options | length) 1 "one BLS entry"
    let kargs = $options | first | split row " "
    print $"kargs: ($kargs)"

    for karg in ["otherlocalkarg=42" "kargsd-othertest=2" "clitestkarg=1"] {
        assert ($karg in $kargs) $"($karg) missing"
    }
    for karg in ["localtestkarg=somevalue" "kargsd-test=1" "testing-kargsd=3"] {
        assert not ($karg in $kargs) $"($karg) should have been deleted"
    }
}

def main [] {
    tap begin "bootc install --karg-delete"
    if (tap is_composefs) {
        composefs_install
    } else {
        ostree_install
    }
    tap ok
}
