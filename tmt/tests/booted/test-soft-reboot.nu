# number: 25
# tmt:
#   summary: Verify soft-reboot preparation
#   duration: 30m
#
# Verify soft-reboot preparation for a new target and for an already-staged target
use std assert
use tap.nu

let soft_reboot_capable = "/usr/lib/systemd/system/soft-reboot.target" | path exists
if not $soft_reboot_capable {
    echo "Skipping, system is not soft reboot capable"
    return
}

# This code runs on *each* boot.
# Here we just capture information.
bootc status

# Run on the first boot
def initial_build [] {
    tap begin "local image push + pull + upgrade"

    let td = mktemp -d
    cd $td

    bootc image copy-to-storage

    # A simple derived container that adds a file, but also injects some kargs
    let dockerfile = $"FROM localhost/bootc as base
RUN echo test content > /usr/share/testfile-for-soft-reboot.txt
"
    (tap make_uki_containerfile $dockerfile) | save Dockerfile
    # Build it
    podman build -t localhost/bootc-derived .

    assert (not ("/run/nextroot" | path exists))

    # First switch to the changed target: stages the deployment and prepares
    # the soft reboot.
    bootc switch --soft-reboot=auto --transport containers-storage localhost/bootc-derived
    let st = bootc status --json | from json
    assert $st.status.staged.softRebootCapable

    assert ("/run/nextroot" | path exists)

    if not (tap is_composefs) {
        assert ("/run/ostree/nextroot-booted" | path exists) "OSTree soft-reboot preparation metadata should exist"
        # See ../../bug-soft-reboot.md - plain tmt-reboot cannot detect soft-reboots
        ostree admin prepare-soft-reboot --reset

        # Switching again with the same target takes the unchanged-spec path
        # with the already-staged deployment; it must prepare the soft reboot
        # again. The command output proves the fast path ran the preparation,
        # independent of leftover state from the reset above.
        # https://github.com/bootc-dev/bootc/issues/2741
        let unchanged = (bootc switch --soft-reboot=auto --transport containers-storage localhost/bootc-derived | complete)
        assert ($unchanged.exit_code == 0) "same-target switch should succeed"
        assert ($unchanged.stdout | str contains "preparing for soft-reboot") "same-target switch must prepare the soft reboot"
        assert ("/run/nextroot" | path exists)
        ostree admin prepare-soft-reboot --reset
    } else {
        bootc internals prep-soft-reboot --reset
    }

    # https://tmt.readthedocs.io/en/stable/stories/features.html#reboot-during-test
    tmt-reboot
}

# The second boot; verify we're in the derived image
def second_boot [] {
    assert ("/usr/share/testfile-for-soft-reboot.txt" | path exists)
    # See ../../bug-soft-reboot.md: this test verifies preparation, then
    # resets it so plain tmt-reboot can detect the following full reboot.

    # A new derived with new kargs which should stop the soft reboot.
    let dockerfile = $"FROM localhost/bootc as base
RUN echo test content > /usr/share/testfile-for-soft-reboot.txt
RUN echo 'kargs = [\"foo1=bar2\"]' | tee /usr/lib/bootc/kargs.d/00-foo1bar2.toml > /dev/null
"
    (tap make_uki_containerfile $dockerfile) | save Dockerfile
    # Build it
    podman build -t localhost/bootc-derived .

    bootc upgrade --soft-reboot=auto
    let st = bootc status --json | from json
    # Should not be soft-reboot capable because of kargs diff
    assert (not $st.status.staged.softRebootCapable)

    # And reboot into it
    tmt-reboot
}

# The third boot; verify we're in the derived image
def third_boot [] {
    assert ("/usr/lib/bootc/kargs.d/00-foo1bar2.toml" | path exists)

    assert equal (systemctl show -P SoftRebootsCount) "0"
}

def main [] {
    # See https://tmt.readthedocs.io/en/stable/stories/features.html#reboot-during-test
    match $env.TMT_REBOOT_COUNT? {
        null | "0" => initial_build,
        "1" => second_boot,
        "2" => third_boot,
        $o => { error make { msg: $"Invalid TMT_REBOOT_COUNT ($o)" } },
    }
}
