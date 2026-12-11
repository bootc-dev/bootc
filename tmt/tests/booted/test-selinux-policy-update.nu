# number: 68
# tmt:
#   summary: Make sure SeLinux policy is updated on switch/update
#   duration: 15m
#   adjust:
#     - when: running_env != image_mode
#       enabled: false
#       because: these tests require features only available in image mode
# extra:
#   fixme_skip_if_uki: true

use std assert
use tap.nu

def selinux_boolean_exists [name: string] {
    $"/sys/fs/selinux/booleans/($name)" | path exists
}

bootc status

def first_boot [] {
    # Install a local module
    echo '(boolean cfs_local_change false)' | save /tmp/cfs_local_change.cil
    sudo semodule -i /tmp/cfs_local_change.cil

    assert (selinux_boolean_exists "cfs_local_change")

    # A derived image whose policy differs from the booted one
    bootc image copy-to-storage

    (
      tap make_uki_containerfile "
      FROM localhost/bootc as base

      RUN echo '(boolean cfs_incoming_change false)' > /var/cfs_incoming_change.cil
      RUN semodule -i /var/cfs_incoming_change.cil

      RUN rm -rf /var/cfs_incoming_change.cil
      "
    ) | save Dockerfile

    podman build -t localhost/bootc-selinux .

    bootc switch --transport containers-storage localhost/bootc-selinux

    tmt-reboot
}

def second_boot [] {
    let st = bootc status --json | from json
    assert ($st.status.booted.image.image.image | str contains "bootc-selinux")

    let modules = semodule -l | lines
    assert ("cfs_local_change" in $modules) "local module missing from the module store"
    assert ("cfs_incoming_change" in $modules) "image module missing from the module store"

    assert (selinux_boolean_exists "cfs_local_change") "local module missing from the loaded policy"
    assert (selinux_boolean_exists "cfs_incoming_change") "new image's policy was not loaded"

    # Now try with overlay /etc
    
    # Install a local module
    echo '(boolean cfs_local_change false)' | save /tmp/cfs_local_change.cil
    sudo semodule -i /tmp/cfs_local_change.cil

    assert (selinux_boolean_exists "cfs_local_change")

    (
      tap make_uki_containerfile r#'
      FROM localhost/bootc as base

      RUN echo '(boolean cfs_incoming_change_2 false)' > /var/cfs_incoming_change_2.cil
      RUN semodule -i /var/cfs_incoming_change_2.cil

      RUN mkdir -p /usr/lib/composefs
      RUN echo "[etc]\\nmount = 'overlay'" > /usr/lib/composefs/setup-root-conf.toml

      RUN rm -rf /var/cfs_incoming_change_2.cil
      '#
    ) | save --force Dockerfile

    podman build -t localhost/bootc-selinux-2 .

    bootc switch --transport containers-storage localhost/bootc-selinux-2
}

def third_boot [] {
    let st = bootc status --json | from json
    assert ($st.status.booted.image.image.image | str contains "bootc-selinux-2")

    let modules = semodule -l | lines

    # NOTE: The /etc 3-way merge writes carried-forward modules (cfs_local_change, cfs_incoming_change) 
    # into state/etc, but overlay serves state/etc/upper. So those modules land in a dir the overlay 
    # never shows. Only cfs_incoming_change_2 survives.
    assert ("cfs_local_change" in $modules) "local module missing from the module store"
    assert ("cfs_incoming_change_2" in $modules) "second image module missing from the module store"

    assert (selinux_boolean_exists "cfs_local_change") "local module missing from the loaded policy"
    assert (selinux_boolean_exists "cfs_incoming_change_2") "new image's policy was not loaded"
}

def main [] {
    if not ("/sys/fs/selinux/enforce" | path exists) {
        print "SeLinux is not enabled. Skipping"
        tap ok
        exit 0
    }

    match $env.TMT_REBOOT_COUNT? {
        null | "0" => first_boot,
        "1" => second_boot,
        "2" => third_boot,
        $o => { error make { msg: $"Invalid TMT_REBOOT_COUNT ($o)" } },
    }
}
