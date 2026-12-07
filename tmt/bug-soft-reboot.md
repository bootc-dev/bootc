# TMT and systemd soft reboots

Plain `tmt-reboot` detects a reboot by checking whether `/proc/stat`'s `btime`
(boot time) changes. A systemd soft reboot does not change `btime`, so this
reboot mode cannot detect or wait for a soft reboot.

TMT 1.63.0 added an explicit soft-reboot mode, `tmt-reboot -s`, for
systemd-managed guests. Availability depends on the TMT version and guest
support; this repository does not assume the Testing Farm runner provides it.
See the
[TMT 1.63.0 release notes](https://tmt.readthedocs.io/en/1.63.0/releases/index.html)
and [reboot during test](https://tmt.readthedocs.io/en/stable/stories/features.html#reboot-during-test).

## Testing bootc soft-reboot preparation

Tests can verify that bootc prepared a soft reboot by checking the staged
deployment's `softRebootCapable` status and `/run/nextroot`. For OSTree,
`/run/ostree/nextroot-booted` records the prepared deployment.

When a test uses plain `tmt-reboot` to continue after this check, it must clear
the prepared soft reboot first so that the next reboot is a full reboot TMT can
detect:

```nushell
# OSTree
ostree admin prepare-soft-reboot --reset

# Composefs
bootc internals prep-soft-reboot --reset

tmt-reboot
```

This verifies soft-reboot preparation, not that systemd completed a soft reboot.
To test the actual systemd transition, use `tmt-reboot -s` only when the TMT
version and guest systemd support its `SoftRebootsCount` tracking.

## Testing Farm

This repository's Packit/Testing Farm configuration does not pin the TMT
version. Tests should not assume `tmt-reboot -s` is available there without
verifying the runner and guest versions. The reset-and-full-reboot pattern is
portable for tests that only need to verify preparation.
