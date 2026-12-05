#!/bin/bash
# All network-fetching operations needed to provision a derived test image.
# Separated from provision-configure.sh so this phase can be retried
# independently on transient network failures (Koji 503s, Copr outages, etc.)
#
# This script is idempotent: re-running it after a partial failure is safe.
set -xeu

cloudinit=0
case ${1:-} in
  cloudinit) cloudinit=1 ;;
  "") ;;
  *) echo "Unhandled flag: ${1:-}" 1>&2; exit 1 ;;
esac

# We don't want openh264
rm -f "/etc/yum.repos.d/fedora-cisco-openh264.repo"

. /usr/lib/os-release

# Install nushell (used in our test suite).
# It's available in most distro repos except CentOS/RHEL 10 where we
# fetch a binary from GitHub releases.
case "${ID}-${VERSION_ID}" in
    "centos-9")
        dnf config-manager --set-enabled crb
        dnf -y install epel-release epel-next-release
        dnf -y install nu
        ;;
    "rhel-9."*)
        dnf -y install https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm
        dnf -y install nu
        ;;
    "centos-10"|"rhel-10."*)
        # nu is not available in CS10
        td=$(mktemp -d)
        cd $td
        curl -fL --retry 5 --retry-delay 5 --retry-all-errors "https://github.com/nushell/nushell/releases/download/0.103.0/nu-0.103.0-$(uname -m)-unknown-linux-gnu.tar.gz" --output nu.tar.gz
        mkdir -p nu && tar zvxf nu.tar.gz --strip-components=1 -C nu
        mv nu/nu /usr/bin/nu
        rm -rf nu nu.tar.gz
        cd -
        rm -rf "${td}"
        ;;
    "fedora-43")
        # no oci-delta on f43 (https://github.com/bootc-dev/bootc/issues/2604)
        # this can go away when f43 is EOL
        dnf -y install nu
        ;;
    "fedora-"*)
        dnf -y install nu oci-delta
        ;;
esac

# Extra packages needed by tmt and integration tests
grep -Ev -e '^#' packages.txt | xargs dnf install --allowerasing -y

if test $cloudinit = 1; then
  dnf -y install cloud-init
fi

# Temporary: upgrade ostree to 2026.1 for bootconfig-extra support
# (required by loader-entries source tracking)
# xref https://github.com/ostreedev/ostree/pull/3570
# TODO: Remove this block once all base images ship ostree >= 2026.1
if ! rpm -q ostree 2>/dev/null | grep -q "2026\." ; then
    arch=$(uname -m)
    case "${ID}-${VERSION_ID}" in
        "centos-9")
            koji_base="https://kojihub.stream.centos.org/kojifiles/packages/ostree/2026.1/1.el9/${arch}"
            dnf -y install \
                "${koji_base}/ostree-2026.1-1.el9.${arch}.rpm" \
                "${koji_base}/ostree-libs-2026.1-1.el9.${arch}.rpm"
            if rpm -q ostree-grub2 &>/dev/null; then
                dnf -y install "${koji_base}/ostree-grub2-2026.1-1.el9.${arch}.rpm"
            fi
            ;;
        "centos-10")
            koji_base="https://kojihub.stream.centos.org/kojifiles/vol/koji02/packages/ostree/2026.1/1.el10/${arch}"
            dnf -y install \
                "${koji_base}/ostree-2026.1-1.el10.${arch}.rpm" \
                "${koji_base}/ostree-libs-2026.1-1.el10.${arch}.rpm"
            if rpm -q ostree-grub2 &>/dev/null; then
                dnf -y install "${koji_base}/ostree-grub2-2026.1-1.el10.${arch}.rpm"
            fi
            ;;
        "fedora-"*)
            dnf -y --enablerepo=updates-testing install \
                ostree-2026.1 ostree-libs-2026.1
            ;;
    esac
fi

# Temporary: ostree before 2026.7 drops a staged deployment at shutdown
# ("Remounting /boot read-write: Invalid argument") when the ESP automount
# that systemd-gpt-auto-generator stacks on /boot has idled out before
# staging. Fedora still ships 2026.4, so take ostree from the CoreOS
# continuous copr, and only ostree: the copr also carries bootc.
# xref https://github.com/bootc-dev/bootc/issues/2622
# xref https://github.com/ostreedev/ostree/pull/3690
# TODO: Remove this block once Fedora ships ostree >= 2026.7
ostree_older_than() {
    test "$(rpm --eval "%{lua:print(rpm.vercmp('$(rpm -q --qf '%{VERSION}' ostree)', '$1'))}")" = -1
}
case "${ID}" in
    fedora)
        if ostree_older_than 2026.7; then
            copr=https://download.copr.fedorainfracloud.org/results/@CoreOS/continuous
            dnf -y \
                --repofrompath="coreos-continuous,${copr}/fedora-\$releasever-\$basearch/" \
                --setopt=coreos-continuous.gpgcheck=1 \
                --setopt=coreos-continuous.gpgkey="${copr}/pubkey.gpg" \
                --setopt=coreos-continuous.includepkgs='ostree,ostree-libs,ostree-grub2' \
                upgrade ostree ostree-libs
            if ostree_older_than 2026.7; then
                echo "error: ostree is still older than 2026.7" 1>&2
                exit 1
            fi
        fi
        ;;
esac

dnf clean all
# Clean logs and caches
rm /var/log/* /var/cache /var/lib/{dnf,rpm-state,rhsm} -rf
