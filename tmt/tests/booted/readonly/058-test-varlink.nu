# Verify the varlink interface on a booted host.
#
# See: https://github.com/bootc-dev/bootc/issues/522
use std assert
use tap.nu

tap begin "verify the varlink interface"

# CentOS Stream 9 has a systemd without varlinkctl
if (which varlinkctl | is-empty) {
    print "# SKIP: no varlinkctl"
    tap ok
    exit 0
}

const SERVICE = "exec:/usr/bin/bootc"
const GET_STATUS = "containers.bootc.GetStatus"
# The uid and gid of nobody
const NOBODY = 65534

# Querying the status re-executes bootc, which must not lose the socket
let reply = (varlinkctl call $SERVICE $GET_STATUS '{}' | from json)
let expected = (bootc status --json --format-version=1 | from json)
assert equal $reply.status $expected
assert ($reply.status.status.booted != null) "the status should have a booted entry"

# An unprivileged client gets an error reply, not a closed connection
let unprivileged = (
    do { setpriv $"--reuid=($NOBODY)" $"--regid=($NOBODY)" --clear-groups varlinkctl call $SERVICE $GET_STATUS '{}' }
    | complete
)
assert not equal $unprivileged.exit_code 0
assert ($unprivileged.stderr | str contains "containers.bootc.Failed") $"unexpected error: ($unprivileged.stderr)"

tap ok
