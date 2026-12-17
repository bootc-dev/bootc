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

$insecure_policy | save --force $policy
let refused = (switch_enforcing)
assert ($refused.exit_code != 0)
assert ($refused.stderr | str contains "insecureAcceptAnything")
assert equal (staged) null

'{"default": [{"type": "reject"}], "transports": {"containers-storage": {"": [{"type": "insecureAcceptAnything"}]}}}' | save --force $policy
let switched = (switch_enforcing)
assert equal $switched.exit_code 0 $switched.stderr
let staged_image = (staged).image.image
assert equal $staged_image.image $image
assert equal $staged_image.signature "containerPolicy"

$insecure_policy | save --force $policy
let upgrade = do { bootc upgrade } | complete
assert ($upgrade.exit_code != 0)
assert ($upgrade.stderr | str contains "insecureAcceptAnything")
tap ok
