# number: 36
# tmt:
#   summary: Test bootc rollback functionality
#   duration: 30m
#
# This test verifies bootc rollback functionality:
# 1. Captures the initial deployment state
# 2. Switches to a different image
# 3. Verifies the switch was successful
# 4. Performs bootc rollback
# 5. Reboots and verifies we're back to the original deployment

use std assert
use tap.nu
use bootc_testlib.nu

bootc status
journalctl --list-boots

let st = bootc status --json | from json
let booted = $st.status.booted.image
let is_composefs = (tap is_composefs)

# MESSAGE_IDs from crates/utils/src/journal_ids.rs. bootc-rollback(8) documents
# the first one.
const rollback_message_id = "26f3b1eb24464d12aa5e7b544a6b5468"
const rollback_remove_staged_message_id = "7f44769a86f540dbbe7c9859c0f17554"

def imgsrc [] {
    $env.BOOTC_upgrade_image? | default "localhost/bootc-derived-local"
}

# Assert that bootc status reports the expected rollbackQueued value.
# Regression check for https://github.com/bootc-dev/bootc/issues/2405 where
# the composefs sd-boot UKI path reported the inverse.
def assert_rollback_queued [expected: bool] {
    let queued = (bootc status --json | from json).status.rollbackQueued
    assert equal $queued $expected
}

# The name each boot entry starts with and its sort-key, which a rollback keeps
# while swapping the versions they belong to. Only systemd-boot orders entries
# by sort-key.
def boot_entries [] {
    if not $is_composefs or (($st.status.booted.composefs.bootloader | str downcase) != "systemd") {
        return []
    }

    if not ("/var/tmp/efi/loader" | path exists) {
        mkdir /var/tmp/efi
        mount /dev/disk/by-partlabel/EFI-SYSTEM /var/tmp/efi
    }

    glob /var/tmp/efi/loader/entries/bootc_*.conf
    | each { |f|
        {
            name: ($f | path basename | split row "-" | first),
            sort_key: (open $f | lines | parse "sort-key {key}" | get 0.key),
        }
    }
    | sort-by sort_key
}

# Run on the first boot - capture initial state and switch to new image
def initial_switch [] {
    tap begin "bootc rollback test"

    print "=== Initial boot - capturing state and switching image ==="

    # Store initial deployment information for later verification
    let initial_st = bootc status --json | from json
    let initial_image = $initial_st.status.booted.image

    $initial_image | to json | save /var/bootc-initial-state.json

    let imgsrc = imgsrc

    if ($imgsrc | str ends-with "-local") {
        bootc image copy-to-storage

        print "Building derived container"
        let dockerfile = $"FROM localhost/bootc as base
RUN echo 'This is the rollback target image' > /usr/share/bootc-rollback-marker
"
        (tap make_uki_containerfile $dockerfile) | save Dockerfile

        podman build -t $imgsrc .
        print $"Built derived image: ($imgsrc)"
    }

    print $"Switching to ($imgsrc)"
    bootc switch --transport containers-storage $imgsrc

    print "Switch completed, rebooting to new image..."
    tmt-reboot
}

# Check that we successfully switched to the new image and then rollback
def second_boot_rollback [] {
    print "=== Second boot - verifying switch and performing rollback ==="

    # Verify we're running the new image
    assert equal $booted.image.image $"(imgsrc)"
    print "Successfully switched to new image"

    assert ("/usr/share/bootc-rollback-marker" | path exists)
    print "New image artifacts verified"

    # A freshly booted deployment has no rollback queued
    assert_rollback_queued false

    if ($is_composefs and ("/boot/loader/entries" | path exists)) {
        ("
            title Test
            version 1
            sort-key 9
            efi /EFI/boot/test.efi
        ") | save /boot/loader/entries/entry.conf
    }

    print "Performing bootc rollback..."
    let entries = (boot_entries)
    bootc rollback
    assert equal (boot_entries) $entries

    if ($is_composefs and ("/boot/loader/entries" | path exists)) {
        assert ("/boot/loader/entries/entry.conf" | path exists) "custom BLS entry must exist"
    }

    # ...and a real queued rollback must be reported as one
    assert_rollback_queued true

    # bootc-rollback(8) documents this query, on both backends
    let logged = tap journal_entries $rollback_message_id
    assert equal ($logged | length) 1 $"Expected one journal entry with MESSAGE_ID=($rollback_message_id)"
    let entry = $logged | first
    assert equal $entry.BOOTC_BACKEND (if $is_composefs { "composefs" } else { "ostree" })
    assert equal $entry.BOOTC_ROLLBACK_TYPE "rollback"
    if $is_composefs {
        assert equal $entry.BOOTC_TARGET_DEPLOYMENT $st.status.rollback.composefs.verity
    }

    print "Rollback initiated, rebooting to previous deployment..."
    tmt-reboot
}

def back_to_first_depl [boot_count] {
    print $"=== ($boot_count) boot - verifying rollback success ==="

    # Load the original state we saved and verify we're back to the original image
    let original_state = cat /var/bootc-initial-state.json | from json

    assert equal $booted.image $original_state.image
    print $"Successfully rolled back to original image: ($booted.image.image)"

    if ("/usr/share/bootc-rollback-marker" | path exists) {
        error make { msg: "Rollback target marker still present - rollback may have failed" }
    }

    # Booting the intended deployment consumes any queued rollback
    assert_rollback_queued false
}

# Verify that rollback was successful and we're back to original deployment
def third_boot_verify [] {
    back_to_first_depl Third

    # Finally test a double rollback, to make sure the rollback state is queued then unqueued
    bootc rollback
    assert_rollback_queued true
    bootc rollback
    assert_rollback_queued false

    # The second rollback reverts the first, so the booted deployment boots next
    let logged = tap journal_entries $rollback_message_id
    assert equal ($logged | get BOOTC_ROLLBACK_TYPE) ["rollback", "revert"]
    if $is_composefs {
        assert equal ($logged | last | get BOOTC_TARGET_DEPLOYMENT) $st.status.booted.composefs.verity
    }

    # Hosts never updated through bootc have no /sysroot/ostree/bootc, and
    # rollback must still succeed there.
    # https://github.com/bootc-dev/bootc/issues/2687
    if not $is_composefs {
        unshare -m /bin/sh -c 'mount -o remount,rw /sysroot && mv /sysroot/ostree/bootc /sysroot/ostree/bootc.saved'
        bootc rollback
        assert ("/sysroot/ostree/bootc" | path exists)
        bootc rollback
        assert_rollback_queued false
        unshare -m /bin/sh -c 'mount -o remount,rw /sysroot && rm -rf /sysroot/ostree/bootc && mv /sysroot/ostree/bootc.saved /sysroot/ostree/bootc'
    }

    tmt-reboot
}

def fourth_boot_verify [] {
    back_to_first_depl Fourth

    # Stage a new deployment, then rollback -> staged deployment should be removed
    let dockerfile = $"
        FROM localhost/bootc as base
        RUN echo 'Second Stage' > /usr/share/second-stage
    "

    (tap make_uki_containerfile $dockerfile) | podman build -t localhost/second-stage . -f -

    bootc switch --transport containers-storage localhost/second-stage

    let staged = (bootc status --json | from json).status.staged
    assert ($staged | is-not-empty)

    bootc rollback

    assert (
        (bootc status --json | from json).status
        | get staged
        | is-empty
    )

    # Discarding the staged deployment has its own ID, not the rollback one
    let logged = tap journal_entries $rollback_message_id
    assert equal ($logged | length) 1 $"Expected one journal entry with MESSAGE_ID=($rollback_message_id)"
    assert not ($logged | first | get MESSAGE | str starts-with "Removing currently staged")

    # Only composefs logs discarding the staged deployment
    if $is_composefs {
        let removed = tap journal_entries $rollback_remove_staged_message_id
        assert equal ($removed | length) 1 $"Expected one journal entry with MESSAGE_ID=($rollback_remove_staged_message_id)"
        assert ($removed | first | get MESSAGE | str contains $staged.composefs.verity)
    }

    tap ok
}

def main [] {
    # See https://tmt.readthedocs.io/en/stable/stories/features.html#reboot-during-test
    match $env.TMT_REBOOT_COUNT? {
        null | "0" => initial_switch,
        "1" => second_boot_rollback,
        "2" => third_boot_verify,
        "3" => fourth_boot_verify,
        $o => { error make { msg: $"Invalid TMT_REBOOT_COUNT ($o)" } },
    }
}
