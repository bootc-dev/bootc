# number: 43
# tmt:
#   summary: Switch composefs update origins without redeploying identical content
#   duration: 10m
# extra:
#   skip_if_ostree: true
#
use std assert
use tap.nu

const retag = "localhost/bootc-same-digest:latest"
const labeled = "localhost/bootc-labeled:latest"

def status [] { bootc status --json | from json | get status }

def switch_origin [image: string, initial: record] {
    bootc switch --transport containers-storage $image
    let current = (status)
    assert equal $current.booted.image.image.image $image
    assert equal $current.booted.image.image.transport "containers-storage"
    assert equal $current.booted.composefs.verity $initial.booted.composefs.verity
    assert equal $current.booted.image.imageDigest $initial.booted.image.imageDigest
    assert equal $current.staged null
}

tap begin "switch composefs origins on identical content"
let initial = (status)
bootc image copy-to-storage
podman tag localhost/bootc $retag
switch_origin $retag $initial
switch_origin $retag $initial

# A new config bypasses the cached config check but produces the same root.
cd (mktemp -d)
"FROM localhost/bootc\nLABEL test.same-digest=true\n" | save Containerfile
podman build -t $labeled -f Containerfile .
switch_origin $labeled $initial

# Only the newly selected tag gets a filesystem change.
let containerfile = "FROM localhost/bootc as base\nRUN touch /usr/share/test-switch-same-digest\n"
(tap make_uki_containerfile $containerfile) | save --force Containerfile
podman build -t $labeled -f Containerfile .
bootc upgrade
let staged = (status).staged
assert equal $staged.image.image.image $labeled
assert equal $staged.image.image.transport "containers-storage"
assert ($staged.composefs.verity != $initial.booted.composefs.verity)
assert ($staged.image.imageDigest != $initial.booted.image.imageDigest)

tap ok
