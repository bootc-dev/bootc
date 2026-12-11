# number: 72
# tmt:
#   summary: Switch with --enforce-container-sigpolicy records and enforces the policy
#   duration: 20m
#
# `bootc switch --enforce-container-sigpolicy` refuses an insecureAcceptAnything default
# policy and records the verification in the staged origin, which `bootc upgrade` enforces.
use std assert
use tap.nu

const image = "localhost/bootc-sigpolicy"
const policy = "/etc/containers/policy.json"
const insecure_policy = '{"default": [{"type": "insecureAcceptAnything"}]}'

def staged [] { (bootc status --json | from json).status.staged }

def switch_enforcing [] { do { bootc switch --enforce-container-sigpolicy --transport containers-storage $image } | complete }

tap begin "switch with --enforce-container-sigpolicy"

bootc image copy-to-storage
cd (mktemp -d)
(tap make_uki_containerfile "FROM localhost/bootc as base\nRUN echo sigpolicy > /usr/share/testing-sigpolicy\n") | save --force Containerfile
podman build -t $image -f Containerfile .

# Every command runs before the asserts, so the original policy is back even when one fails.
# Some images keep their default policy in /usr/share/containers and have no /etc copy.
let had_policy = ($policy | path exists)
if $had_policy { cp $policy policy.json.orig }
$insecure_policy | save --force $policy
let refused = (switch_enforcing)
let staged_after_refusal = (staged)
'{"default": [{"type": "reject"}], "transports": {"containers-storage": {"": [{"type": "insecureAcceptAnything"}]}}}' | save --force $policy
let switched = (switch_enforcing)
let staged_after_switch = (staged)
$insecure_policy | save --force $policy
let upgrade = do { bootc upgrade } | complete
if $had_policy { cp policy.json.orig $policy } else { rm $policy }

assert ($refused.exit_code != 0)
assert ($refused.stderr | str contains "insecureAcceptAnything")
assert equal $staged_after_refusal null
assert equal $switched.exit_code 0 $switched.stderr
assert equal $staged_after_switch.image.image.image $image
assert equal $staged_after_switch.image.image.signature "containerPolicy"
assert ($upgrade.exit_code != 0)
assert ($upgrade.stderr | str contains "insecureAcceptAnything")
tap ok
