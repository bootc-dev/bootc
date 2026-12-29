use std assert
use tap.nu

tap begin "blockdev ls-filesystem works without udev"

# Normal invocation should populate parttype via udev
let normal = (bootc internals blockdev ls-filesystem /sysroot | from json)
assert ($normal.parttype != null) "expected parttype set (with udev)"

# Run with udev hidden via InaccessiblePaths to force the blkid -p fallback
let no_udev = (systemd-run -qPG -p InaccessiblePaths=/run/udev -- bootc internals blockdev ls-filesystem /sysroot | from json)
assert ($no_udev.parttype != null) "expected parttype set (without udev, via blkid fallback)"

# The values should match
assert equal $no_udev.parttype $normal.parttype "parttype mismatch between udev and blkid fallback"

# So should the filesystem type
assert ($no_udev.fstype != null) "expected fstype set (without udev, via blkid fallback)"
assert equal $no_udev.fstype $normal.fstype "fstype mismatch between udev and blkid fallback"

# Install skips ESPs that are not vfat, so the ESPs need theirs too
let esp_type = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
let esps = (lsblk --json --paths --list --output PATH,PARTTYPE | from json | get blockdevices
    | where {|d| ($d.parttype | default "" | str downcase) == $esp_type })
for esp in $esps {
    let esp_normal = (bootc internals blockdev ls $esp.path | from json)
    assert equal $esp_normal.fstype "vfat" $"expected vfat on ESP ($esp.path) with udev"
    let esp_no_udev = (systemd-run -qPG -p InaccessiblePaths=/run/udev -- bootc internals blockdev ls $esp.path | from json)
    assert equal $esp_no_udev.fstype "vfat" $"expected vfat on ESP ($esp.path) without udev, via the blkid fallback"
}

tap ok
