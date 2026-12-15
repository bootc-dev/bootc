# Test if /run/composefs-booted as the correct secureboot state or not

use std assert
use tap.nu

let st = bootc status --json | from json

if not (tap is_composefs) {
  tap ok
  exit 0
}

if ($env.BOOTC_seal_state? | default "" | is-empty) {
 print "# skip: BOOTC_seal_state not configured"
 tap ok
 exit 0
}

let secure_boot = open /run/composefs-booted | from json | get secure_boot 

if $env.BOOTC_seal_state == "sealed" {
  assert $secure_boot
}

# Not testing the "else" branch here as "unsealed" can also have secureboot
# enabled
