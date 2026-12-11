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

let seal_state = $st.status.booted.composefs.sealed

if $env.BOOTC_seal_state == "unsealed" {
  assert ($seal_state == false)
} else {
  assert ($seal_state == true)
}
