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

def restore_policy [had_policy: bool] { if $had_policy { cp policy.json.orig $policy } else { rm $policy } }

def switch_enforcing [] { do { bootc switch --enforce-container-sigpolicy --transport containers-storage $image } | complete }

tap begin "switch with --enforce-container-sigpolicy"

bootc image copy-to-storage
cd (mktemp -d)
(tap make_uki_containerfile "FROM localhost/bootc as base\nRUN echo sigpolicy > /usr/share/testing-sigpolicy\n") | save --force Containerfile
podman build -t $image -f Containerfile .

# Later tests on this host read the policy file, so a failed assert restores it first.
# Some images keep their default policy only in /usr/share/containers.
let had_policy = ($policy | path exists)
if $had_policy { cp $policy policy.json.orig }
try {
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
} catch {|e|
    restore_policy $had_policy
    print -e $e.debug
    error make { msg: $e.msg }
}
restore_policy $had_policy
tap ok
