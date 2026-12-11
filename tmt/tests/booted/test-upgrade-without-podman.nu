# number: 73
# tmt:
#   summary: Verify upgrade and switch on an image without podman or bound images
#   duration: 30m
#
# Without logically bound images, bootc never creates its container storage,
# and so never runs podman.
use std assert
use tap.nu

const STORAGE = "/sysroot/ostree/bootc/storage"
const IMAGE = "localhost/bootc-without-podman"

# This code runs on *each* boot
bootc status
let st = bootc status --json | from json
let booted = $st.status.booted.image

def assert_no_storage [] {
    assert (not ($STORAGE | path exists)) $"($STORAGE) must not exist"
}

def assert_without_podman [version: string] {
    assert equal $booted.image.image $"($IMAGE):($version)"
    assert equal (open /usr/share/bootc-without-podman.txt | str trim) $version
    assert (which podman | is-empty) "podman must not be installed"
    assert_no_storage
}

# Build v1, v2, and v3, all without podman or bound images, and switch to v1
# while podman is installed
def initial_build [] {
    tap begin "upgrade and switch without podman"

    # The test image's bound images made the installer create the storage, so
    # remove it to start as a system installed from an image without them.
    mount -o remount,rw /sysroot
    rm -rf $STORAGE

    let td = mktemp -d
    cd $td
    bootc image copy-to-storage
    for version in [v1 v2 v3] {
        let dockerfile = $"FROM localhost/bootc as base
RUN rpm -e --nodeps podman && rm -rf /usr/lib/bootc/bound-images.d/* && echo ($version) > /usr/share/bootc-without-podman.txt
"
        (tap make_uki_containerfile $dockerfile) | save --force Dockerfile
        podman build -t $"($IMAGE):($version)" .
    }

    bootc switch --transport containers-storage $"($IMAGE):v1"
    assert_no_storage
    tmt-reboot
}

def second_boot [] {
    assert_without_podman v1
    bootc upgrade --tag v2
    assert_no_storage
    tmt-reboot
}

def third_boot [] {
    assert_without_podman v2
    bootc switch --transport containers-storage $"($IMAGE):v3"
    assert_no_storage
    tmt-reboot
}

def fourth_boot [] {
    assert_without_podman v3
    tap ok
}

def main [] {
    match $env.TMT_REBOOT_COUNT? {
        null | "0" => initial_build,
        "1" => second_boot,
        "2" => third_boot,
        "3" => fourth_boot,
        $o => { error make { msg: $"Invalid TMT_REBOOT_COUNT ($o)" } },
    }
}
