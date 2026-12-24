# number: 43
# tmt:
#   summary: Error on bootc switch to identical fs-verity digest; mutate-in-place updates origin
#   duration: 10m
# extra:
#   skip_if_ostree: true
#
# Verify that `bootc switch` errors out when the target image produces the
# same composefs fs-verity digest as an existing deployment, and that
# `bootc switch --mutate-in-place` updates only the tracked image reference.
# The simplest way to produce two registry images with identical content is
# to tag the same local image under a second name.
use std assert
use tap.nu

const retag = "localhost/bootc-same-digest:latest"

def status [] { bootc status --json | from json | get status }

tap begin "bootc switch to same-digest image must error"

let initial = (status)

# Copy the booted image into podman storage so we can retag it.
bootc image copy-to-storage

# Tag the same image under a second name — identical bits, so the composefs
# EROFS digest will be the same as the currently booted deployment.
podman tag localhost/bootc $retag

# bootc switch should refuse: the target produces the same fs-verity digest
# as the booted deployment.
let result = do { bootc switch --transport containers-storage $retag } | complete
assert ($result.exit_code != 0) "Expected bootc switch to fail for same-digest image"

# --mutate-in-place rewrites only the booted deployment's origin.
bootc switch --transport containers-storage --mutate-in-place $retag
let current = (status)
assert equal $current.booted.image.image.image $retag
assert equal $current.booted.image.image.transport "containers-storage"
assert equal $current.booted.composefs.verity $initial.booted.composefs.verity
assert equal $current.booted.image.imageDigest $initial.booted.image.imageDigest
assert equal $current.staged null

tap ok
