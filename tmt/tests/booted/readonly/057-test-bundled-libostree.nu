# Verify that an image built with bundled_libostree=1 (see the Justfile) runs
# a bootc that loads its private libostree, not the system's.
use std assert
use tap.nu

tap begin "verify bootc uses the bundled libostree"

let lib = "/usr/lib/bootc/lib/libostree-1.so.1"

if ($env.BOOTC_bundled_libostree? | default "") != "1" {
    # This also catches a bundled image whose tests lost the variable
    assert (not ($lib | path exists)) $"($lib) should only exist with BOOTC_bundled_libostree=1"
    tap ok
    exit 0
}

assert ($lib | path exists) $"($lib) should exist"

let resolved = (ldd /usr/bin/bootc | lines | where { |l| $l | str contains "libostree-1.so.1" })
print $"# ($resolved | str join ', ')"
assert equal ($resolved | length) 1 "bootc should link to exactly one libostree"
assert ($resolved | first | str contains $"=> ($lib) ") $"bootc should load ($lib), got: ($resolved | first)"

tap ok
