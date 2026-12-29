# The default entrypoint to working on this project.
# Run `just --list` to see available targets organized by group.
#
# See also `Makefile` and `xtask.rs`. Commands which end in `-local`
# skip containerization or virtualization (and typically just proxy `make`).
#
# By default the layering is:
# Github Actions -> Justfile -> podman -> make -> rustc
#                            -> podman -> package manager
#                            -> cargo xtask
# --------------------------------------------------------------------

mod bcvk 'bcvk.just'

# Configuration variables (override via environment or command line)
# Example: BOOTC_base=quay.io/fedora/fedora-bootc:42 just build
#
# Composefs backend quick-start (use env vars so settings persist across targets):
#   export BOOTC_variant=composefs
#   export BOOTC_bootloader=systemd           # needed for UKI
#   just build && just test-tmt readonly      # both use composefs+systemd
#
#   just build-sealed                         # shortcut: sealed UKI image
#   just test-composefs systemd ext4 uki sealed
#
# Constraints:
#   sealed  → requires boot_type=uki and filesystem with fsverity (ext4/btrfs)
#   uki     → requires bootloader=systemd

# Output image name (override with BOOTC_image to isolate worktree images)
base_img := env("BOOTC_image", "localhost/bootc")
# Synthetic upgrade image for testing
upgrade_img := base_img + "-upgrade"
# Base image with tmt dependencies added, used as the boot source for upgrade tests
upgrade_source_img := base_img + "-upgrade-source"
ukiboot_img := base_img + "-ukiboot"

# Build variant: ostree (default) or composefs
variant := env("BOOTC_variant", "ostree")
bootloader := env("BOOTC_bootloader", "grub")
# Root filesystem for composefs test installs. Exported as BOOTC_filesystem,
# it also applies to ostree test installs, which otherwise use the image's default.
filesystem := env("BOOTC_filesystem", "ext4")
# Only used for composefs tests
boot_type := env("BOOTC_boot_type", "bls")
# Only used for composefs tests
seal_state := env("BOOTC_seal_state", "unsealed")
# Only used for composefs UKI tests: "v1" or "v2"
erofs_version := env("BOOTC_erofs_version", "v1")
# Baseconfigs to inject into the image for testing (e.g. "etc-transient" or "root-transient")
baseconfigs := env("BOOTC_baseconfigs", "")
# Set to 1 to replace bootc in the image with a build that bundles libostree
# (WITH_BUNDLED_LIBOSTREE in the Makefile). Only for variant=composefs.
# Needs `git submodule update --init --recursive`.
_bundled_libostree_from_env := env("BOOTC_bundled_libostree", "")
bundled_libostree := if _bundled_libostree_from_env == "1" { "1" } \
    else if _bundled_libostree_from_env =~ '^0?$' { "0" } \
    else { error("BOOTC_bundled_libostree must be 0 or 1") }
# Base container image to build from
_default_base := "quay.io/centos-bootc/centos-bootc:stream10"
base := env("BOOTC_base", _default_base)
# Buildroot base image
buildroot_base := env("BOOTC_buildroot_base", "quay.io/centos/centos:stream10")
# Optional: path to extra source (e.g. composefs-rs) for local development
# DEPRECATED: Use [patch] sections in Cargo.toml instead, which are auto-detected
extra_src := env("BOOTC_extra_src", "")
# Set to "1" to disable auto-detection of local Rust dependencies
no_auto_local_deps := env("BOOTC_no_auto_local_deps", "")

# Internal variables
nocache := env("BOOTC_nocache", "")
_nocache_arg := if nocache != "" { "--no-cache" } else { "" }
_baseconfigs_env := if baseconfigs != "" { "--env=BOOTC_baseconfigs=" + baseconfigs } else { "" }
_bundled_libostree_env := if bundled_libostree == "1" { "--env=BOOTC_bundled_libostree=1" } else { "" }
_libostree_context := if bundled_libostree == "1" { "--build-context=libostree-src=third_party/ostree" } else { "" }
# Build settings as `just` command line overrides, for forwarding to nested
# `just` invocations. Command line overrides only apply to a single
# invocation, so recipes which nest other recipes must pass
# the current settings along themselves. Exported BOOTC_* environment
# variables reach nested invocations on their own, so CI does not depend on
# this. Recipes which force a setting (e.g. variant=composefs) pass it after
# these, and the last override wins.
# https://just.systems/man/en/dependencies.html#running-recipes-in-the-middle-of-a-recipe
_forward_settings := "base_img=" + base_img + \
    " base=" + base + \
    " variant=" + variant + \
    " bootloader=" + bootloader + \
    " filesystem=" + filesystem + \
    " boot_type=" + boot_type + \
    " seal_state=" + seal_state + \
    ' baseconfigs="' + baseconfigs + '"' + \
    " bundled_libostree=" + bundled_libostree + \
    " erofs_version=" + erofs_version
testimage_label := "bootc.testimage=1"
# Pinned to ubi9/podman 9.8-1793032728: the 9.8-1793203936 build that
# replaced it has no sigstore signature for the registry.access.redhat.com
# :latest tag, so the default sigstoreSigned policy rejects pulling it by tag.
# Keep in sync with hack/lbi.
lbi_images := "quay.io/curl/curl:latest quay.io/curl/curl-base:latest registry.access.redhat.com/ubi9/podman:9.8-1793032728"
# Distribution to build the release binaries on. They need at least the glibc
# version that they are built with, so this is the oldest one that we build on.
release_buildroot := "centos-9"
# Distributions that don't package bootc, to test the release binaries on
release_test_images := "docker.io/library/debian:13 docker.io/library/ubuntu:24.04 docker.io/library/ubuntu:26.04 registry.opensuse.org/opensuse/tumbleweed:latest"
fedora-coreos := "quay.io/fedora/fedora-coreos:testing-devel"
generic_buildargs := ""
_extra_src_args := if extra_src != "" { "-v " + extra_src + ":/run/extra-src:ro --security-opt=label=disable" } else { "" }
# filesystem arg: required for bootc container ukify to allow missing fsverity
# CARGO_INCREMENTAL is passed through as-is (CI sets it to 0); empty is a no-op,
# leaving cargo's own profile defaults in effect in the Dockerfile.
base_buildargs := generic_buildargs + " " + _extra_src_args \
                  + " --build-arg=CARGO_INCREMENTAL=" + env("CARGO_INCREMENTAL", "") \
                  + " --build-arg=base=" + base \
                  + " --build-arg=variant=" + variant \
                  + " --build-arg=bootloader=" + bootloader \
                  + " --build-arg=boot_type=" + boot_type \
                  + " --build-arg=seal_state=" + seal_state \
                  + " --build-arg=filesystem=" + filesystem \
                  + " --build-arg=erofs_version=" + erofs_version \
                  + " --build-arg=baseconfigs=" + baseconfigs \
                  + " --build-arg=bundled_libostree=" + bundled_libostree
buildargs := base_buildargs + " " + _libostree_context \
             + " --cap-add=all --security-opt=label=type:container_runtime_t --device /dev/fuse" \
             + " --secret=id=secureboot_key,src=target/test-secureboot/db.key --secret=id=secureboot_cert,src=target/test-secureboot/db.crt" \
             + " --build-context=secureboot=target/test-secureboot"

# ============================================================================
# Core workflows - the main targets most developers will use
# ============================================================================

# Build container image from current sources (default target)
[group('core')]
build: _check-bundled-libostree package _keygen && _pull-lbi-images
    #!/bin/bash
    set -xeuo pipefail
    test -d target/packages
    pkg_path=$(realpath target/packages)
    eval $(just _git-build-vars)
    podman build {{_nocache_arg}} --build-arg=image_version=${VERSION} --build-context "packages=${pkg_path}" -t {{base_img}} {{buildargs}} .

# Fetch all external dependencies with a retry loop.
#
# This runs `podman build --target=fetch` for both the main image and the
# upgrade-source image, retrying on transient network failures (Koji 503s,
# Copr outages, quay.io blips, etc.).  In CI this runs as its own step
# before `just build` / `just test-upgrade` so that flakes don't require
# re-queueing the entire PR.
#
# The retry parameters can be overridden via environment variables:
#   BOOTC_CI_RETRIES=10 BOOTC_CI_DELAY=60 just build-fetch
[group('core')]
build-fetch: _keygen package
    #!/bin/bash
    set -euo pipefail
    retries=${BOOTC_CI_RETRIES:-3}
    delay=${BOOTC_CI_DELAY:-30}
    retry() {
        local attempt
        for attempt in $(seq 1 "$retries"); do
            echo "--- Attempt ${attempt}/${retries}: $*"
            if "$@"; then
                return 0
            fi
            if [ "$attempt" -lt "$retries" ]; then
                echo "--- Attempt ${attempt} failed, retrying in ${delay}s..."
                sleep "$delay"
            fi
        done
        echo "--- All ${retries} attempts failed: $*" >&2
        return 1
    }
    # Pull the base images explicitly so failures are retried cleanly
    # before we even start the container build.
    retry podman pull -q {{base}}
    retry podman pull -q {{buildroot_base}}
    # Pull LBI images (also fetched later by _pull-lbi-images, but doing it
    # here means a failure is retried rather than aborting the full build).
    for img in {{lbi_images}}; do
        retry podman pull -q "$img"
    done

    pkg_path=$(realpath target/packages)

    # Build the network-heavy fetch stage of the main image.  If this
    # succeeds, `just build` will get a cache hit on the fetch layer and
    # run entirely offline.
    # Note: buildargs (not base_buildargs) is needed here because the
    # target-base stage requires --cap-add/--security-opt for bwrap.
    retry podman build {{_nocache_arg}} --build-context "packages=${pkg_path}" --target=fetch {{buildargs}} .
    # The bundled libostree build also needs the buildroot stage, which
    # downloads the build dependencies and crates.
    if [[ "{{bundled_libostree}}" == 1 ]]; then
        retry podman build {{_nocache_arg}} --target=buildroot {{buildargs}} .
    fi
    # Same for the upgrade-source image used by test-upgrade.
    retry podman build {{_nocache_arg}} --build-arg=base={{base}} \
        --target=fetch -f tmt/tests/Dockerfile.upgrade-source .

# Show available build variants and current configuration
[group('core')]
list-variants:
    #!/bin/bash
    cat <<'EOF'
    Build Variants (set via BOOTC_variant= or variant=)
    ====================================================

    ostree (default)
        Standard bootc image using ostree backend.
        This is the traditional, production-ready configuration.

    composefs (bootloader, filesystem, boot_type, seal_state)
        Build Composefs image with:
        - The specified bootloader (grub/systemd)
        - The specified filesystem (ext4,btrfs,xfs)
        - The specified boot type (BLS/UKI)
        - The specified seal state (sealed/unsealed) determining whether we sign the UKI and
          use secure boot or not

    Use `just build-sealed` as shortcut to build a sealed composefs image with systemd-boot as the bootloader

    BOOTC_bundled_libostree=1 (composefs only)
        Replace bootc in the image with a `make install WITH_BUNDLED_LIBOSTREE=1`
        build, linked to the libostree from the git submodule. Needs
        `git submodule update --init --recursive`.

    Current Configuration
    =====================
    EOF
    echo "    BOOTC_variant={{variant}}"
    echo "    BOOTC_base={{base}}"
    echo "    BOOTC_extra_src={{extra_src}}"
    echo "    BOOTC_bundled_libostree={{bundled_libostree}}"
    echo ""

# Build a sealed composefs image (alias for variant=composefs-sealeduki-sdboot)
[group('core')]
build-sealed:
    @just --justfile {{justfile()}} {{_forward_settings}} variant=composefs bootloader=systemd boot_type=uki seal_state=sealed build

# Run tmt integration tests in VMs (e.g. `just test-tmt readonly`)
[group('core')]
test-tmt *ARGS: build
    # Nested invocations do not inherit command line overrides, so the
    # current settings are passed along explicitly (see _forward_settings).
    @just {{_forward_settings}} _build-upgrade-image
    @just {{_forward_settings}} test-tmt-nobuild {{ARGS}}

[group('testing')]
build-ukiboot-test-image: build
    podman build {{_nocache_arg}} --build-arg=base={{base_img}} -f tmt/tests/Dockerfile.ukiboot -t {{ukiboot_img}}:v1 .

[group('testing')]
build-ukiboot-update-test-image: build-ukiboot-test-image
    podman build {{_nocache_arg}} --build-arg=base={{base_img}} --build-arg=TEST_VERSION=2 -f tmt/tests/Dockerfile.ukiboot -t {{ukiboot_img}}:v2 .

[group('testing')]
test-ukiboot: build-ukiboot-update-test-image
    cargo xtask run-tmt --env=BOOTC_variant=composefs {{_bundled_libostree_env}} --filesystem=ext4 --boot-type=aboot --seal-state=unsealed --upgrade-image={{ukiboot_img}}:v2 {{ukiboot_img}}:v1 aboot

# Run the package-mode migration plan against the current checkout image.
# The VM cannot share controller Podman storage, so transfer it as an OCI archive.
[group('testing')]
test-tmt-package-mode image="centos-stream-10":
    #!/bin/bash
    set -euo pipefail
    source_tree=$(git rev-parse --show-toplevel)
    lbi_images="{{lbi_images}}"
    case "{{image}}" in
        fedora-44)
            image_base=quay.io/fedora/fedora-bootc:44
            ;;
        centos-stream-10)
            image_base=quay.io/centos-bootc/centos-bootc:stream10
            ;;
        *)
            echo "Unsupported package-mode test image: {{image}}" >&2
            exit 1
            ;;
    esac
    # Respect an explicit base override from the caller, while keeping the
    # image-specific default selected above (e.g. Fedora for fedora-44).
    if [[ "{{base}}" != "{{_default_base}}" ]]; then
        image_base="{{base}}"
    fi
    test_tree=
    cleanup() {
        local status=$?
        trap - EXIT
        if [[ -n "$test_tree" ]]; then
            rm -rf -- "$test_tree" || true
        fi
        exit "$status"
    }
    trap cleanup EXIT
    build_status=0
    BOOTC_base="$image_base" just {{_forward_settings}} base="$image_base" variant=ostree build || build_status=$?
    if [[ "$build_status" -ne 0 ]]; then
        exit "$build_status"
    fi

    # TMT 1.69 copies the whole git root during fmf discovery. Use a small
    # snapshot so ignored build outputs and local worktrees are never copied.
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    test_tree=$(mktemp -d -- "${TMPDIR:-/tmp}/bootc-tmt-package-mode.XXXXXX")
    # Podman-generated build secrets use shared temp paths; leave cleanup to Podman.
    # Stale artifacts are not deleted here, only excluded from the test snapshot.
    rsync -a --delete \
        --exclude='/.git' \
        --exclude='/target' \
        --exclude='/.worktrees' \
        --exclude='/podman-build-secret-*' \
        --exclude='.package-mode-local.*' \
        "$source_tree/" "$test_tree/"
    git -C "$test_tree" init -q

    archive_dir=$(mktemp -d -- "$test_tree/tmt/plans/.package-mode-local.XXXXXX")
    archive_path="$archive_dir/bootc.oci"
    archive_relative="${archive_dir#"$test_tree/"}/bootc.oci"
    environment_file="$archive_dir/package-mode.env"
    if [[ -e "$archive_path" ]]; then
        echo "Refusing to overwrite existing archive: $archive_path" >&2
        exit 1
    fi
    podman save --format oci-archive --output "$archive_path" {{base_img}}
    # Keep TMT's lexical controller path under HOME without sudo or symlinks.
    # The guest test stages its full /home run directory into preserved /var/home.
    workdir_root="$HOME/.cache/bootc-tmt-workdirs"
    mkdir -p -- "$workdir_root"
    # The test consumes comma-separated refs, and tmt 1.69 supports these in
    # a dotenv environment file without splitting the value on whitespace.
    printf 'PACKAGE_MODE_LBI_IMAGES=%s\n' "${lbi_images// /,}" > "$environment_file"
    tmt --root "$test_tree" \
        --context=running_env=packit \
        --context=package_source=local \
        --context="test_disk_image={{image}}" \
        run --workdir-root "$workdir_root" \
        --environment-file "$environment_file" \
        --environment "PACKAGE_MODE_IMAGE_NAME={{base_img}}" \
        --environment "PACKAGE_MODE_IMAGE_ARCHIVE=$archive_relative" \
        --environment "PACKAGE_MODE_TMT_WORKDIR_ROOT=$workdir_root" \
        plans --name '^/tmt/plans/package-mode$'

# Check that a composefs caller still gets an OSTree package-mode test image,
# without losing its configured base image or image tag.
[group('testing')]
test-tmt-package-mode-dry-run:
    #!/usr/bin/env bash
    set -euo pipefail
    output=$(BOOTC_variant=composefs BOOTC_image=localhost/package-mode-test:latest just --dry-run base=localhost/package-mode-base:latest test-tmt-package-mode 2>&1)
    build_command=$(grep 'just .* variant=ostree build' <<< "$output")
    if [[ ! "$build_command" =~ base=localhost/package-mode-base:latest.*variant=composefs.*variant=ostree\ build ]]; then
        echo "package-mode dry-run did not force OSTree while preserving settings:" >&2
        echo "$build_command" >&2
        exit 1
    fi
    grep -Fq 'podman save --format oci-archive --output "$archive_path" localhost/package-mode-test:latest' <<< "$output"
    grep -Fq -- "--exclude='/podman-build-secret-*'" <<< "$output"
    grep -Fq 'trap cleanup EXIT' <<< "$output"

# Split out from `test-container` because, unlike the container integration tests,
# unit tests don't depend on variant/filesystem/bootloader/boot_type/seal_state, so
# CI runs this once per OS (in the `package` job) instead of once per test-integration
# matrix leg.
# Run the unit test suite in a container (needs e.g. ostree/composefs shared libs)
[group('core')]
unit-tests: build-units
    podman run --rm --read-only localhost/bootc-units /usr/bin/bootc-units

# Used by CI's test-integration matrix, where unit tests already ran once per OS.
# Run the container integration tests only (no unit tests)
[group('core')]
test-container-integration: build
    podman run --rm --env=BOOTC_variant={{variant}} --env=BOOTC_base={{base}} --env=BOOTC_boot_type={{boot_type}} --mount=type=image,source={{base_img}},target=/run/target {{base_img}} bootc-integration-tests container

# Run containerized unit and integration tests
[group('core')]
test-container: unit-tests test-container-integration

[group('core')]
test-composefs bootloader filesystem boot_type seal_state *ARGS:
    @if [ "{{seal_state}}" = "sealed" ] && [ "{{filesystem}}" = "xfs" ]; then \
        echo "Invalid combination: sealed requires filesystem that supports fs-verity (ext4, btrfs)"; \
        exit 1; \
    fi

    @if [ "{{seal_state}}" = "sealed" ] && [ "{{boot_type}}" != "uki" ]; then \
        echo "Invalid combination: sealed requires boot_type=uki"; \
        exit 1; \
    fi

    just {{_forward_settings}} variant=composefs \
        bootloader={{bootloader}} \
        filesystem={{filesystem}} \
        boot_type={{boot_type}} \
        seal_state={{seal_state}} \
            test-tmt \
                --filesystem={{filesystem}} \
                --seal-state={{seal_state}} \
                --boot-type={{boot_type}} \
                {{ARGS}} \
                $(if [ "{{boot_type}}" = "uki" ] && [ "{{seal_state}}" = "sealed" ]; then echo "readonly image-upgrade-reboot"; else echo "integration"; fi)

# Run upgrade test: boot VM from published base image (with tmt deps added),
# upgrade to locally-built image, reboot, then run readonly tests to verify.
# The --upgrade-image flag triggers --bind-storage-ro in bcvk, making the
# locally-built image available inside the VM via containers-storage transport.
[group('core')]
test-upgrade *ARGS: build _build-upgrade-source-image
    #!/bin/bash
    set -xeuo pipefail
    composefs_args=()
    if [[ "{{variant}}" = composefs ]]; then
        # Unlike the composefs test images, the published base image doesn't
        # select the composefs backend itself, and its bootc may predate that.
        composefs_args=(--composefs-backend \
            --bootloader={{bootloader}} \
            --filesystem={{filesystem}} \
            --seal-state={{seal_state}} \
            --boot-type={{boot_type}} \
            --karg=enforcing=0)
    fi
    cargo xtask run-tmt --env=BOOTC_variant={{variant}} \
        --env=BOOTC_erofs_version={{erofs_version}} \
        --env=BOOTC_test_upgrade_image={{base_img}} \
        {{_bundled_libostree_env}} \
        --upgrade-image={{base_img}} \
        "${composefs_args[@]}" \
        {{upgrade_source_img}} {{ARGS}} readonly

# Run all validation checks: tmt plan staleness (local), then fmt/clippy/man/schema (container)
[group('core')]
validate:
    cargo xtask update-generated direct --check
    podman build {{base_buildargs}} --target validate-post-build .

# Test container export via Anaconda liveimg install in a QEMU VM
[group('testing')]
test-container-export: build
    #!/bin/bash
    set -xeuo pipefail
    iso=target/anaconda-test/boot.iso
    if [ ! -f "$iso" ]; then
        # Determine the ISO download URL from the base image's os-release
        eval $(podman run --rm {{base_img}} bash -c '. /etc/os-release && echo "ID=$ID VERSION_ID=$VERSION_ID"')
        case "${ID}-${VERSION_ID}" in
            centos-10)
                url="https://mirror.stream.centos.org/10-stream/BaseOS/x86_64/iso/CentOS-Stream-10-latest-x86_64-boot.iso" ;;
            fedora-*)
                url="https://download.fedoraproject.org/pub/fedora/linux/releases/${VERSION_ID}/Everything/x86_64/iso/Fedora-Everything-netinst-x86_64-${VERSION_ID}-1.1.iso" ;;
            *)
                echo "Unsupported OS: ${ID}-${VERSION_ID}" >&2; exit 1 ;;
        esac
        mkdir -p target/anaconda-test
        curl -L --retry 3 --progress-bar -o "$iso" "$url"
    fi
    cargo run -p tests-integration -- anaconda-test --iso "$iso" {{base_img}}

# ============================================================================
# Testing variants and utilities
# ============================================================================

# Run tmt tests without rebuilding (for fast iteration)
[group('testing')]
test-tmt-nobuild *ARGS:
    cargo xtask run-tmt --env=BOOTC_variant={{variant}} --env=BOOTC_erofs_version={{erofs_version}} {{_baseconfigs_env}} {{_bundled_libostree_env}} --upgrade-image={{upgrade_img}} {{base_img}} {{ARGS}}

# Run readonly tests with a baseconfig baked into the image at build time.
# Requires composefs variant. Example: just test-tmt-baseconfig root-transient
[group('testing')]
test-tmt-baseconfig baseconfig *ARGS:
    just {{_forward_settings}} variant=composefs baseconfigs={{baseconfig}} build
    just {{_forward_settings}} variant=composefs baseconfigs={{baseconfig}} _build-upgrade-image
    cargo xtask run-tmt \
        --env=BOOTC_variant=composefs \
        --env=BOOTC_erofs_version={{erofs_version}} \
        --env=BOOTC_baseconfigs={{baseconfig}} \
        {{_bundled_libostree_env}} \
        --upgrade-image={{upgrade_img}} \
        --filesystem={{filesystem}} \
        --boot-type={{boot_type}} \
        --seal-state={{seal_state}} \
        {{base_img}} readonly {{ARGS}}

# Run readonly tests for all standard baseconfigs
[group('testing')]
test-baseconfigs *ARGS:
    just {{_forward_settings}} test-tmt-baseconfig etc-transient {{ARGS}}
    just {{_forward_settings}} test-tmt-baseconfig root-transient {{ARGS}}
    just {{_forward_settings}} test-tmt-baseconfig var-volatile {{ARGS}}

# Run tmt tests on Fedora CoreOS
[group('testing')]
test-tmt-on-coreos *ARGS:
    cargo xtask run-tmt --env=BOOTC_variant={{variant}} {{_bundled_libostree_env}} --env=BOOTC_target={{base_img}}-coreos:latest {{fedora-coreos}} {{ARGS}}

# Run external container tests against localhost/bootc
[group('testing')]
run-container-external-tests:
   ./tests/container/run {{base_img}}

# Remove all test VMs created by tmt tests
[group('testing')]
tmt-vm-cleanup:
    bcvk libvirt rm-all --stop --force --label bootc.test=1

# Build test image for Fedora CoreOS testing
[group('testing')]
build-testimage-coreos PATH: _keygen
    #!/bin/bash
    set -xeuo pipefail
    pkg_path=$(realpath "{{PATH}}")
    podman build --build-context "packages=${pkg_path}" \
        --build-arg SKIP_CONFIGS=1 \
        -t {{base_img}}-coreos {{buildargs}} .

# Build test image for install tests (used by CI)
[group('testing')]
build-install-test-image: build
    cd hack && podman build {{base_buildargs}} -t {{base_img}}-install -f Containerfile.drop-lbis

# ============================================================================
# Documentation
# ============================================================================

# Serve docs locally (prints URL)
[group('docs')]
mdbook-serve: build-mdbook
    #!/bin/bash
    set -xeuo pipefail
    podman run --init --replace -d --name bootc-mdbook --rm --publish 127.0.0.1::8000 localhost/bootc-mdbook
    echo http://$(podman port bootc-mdbook 8000/tcp)

# Build the documentation (mdbook)
[group('docs')]
build-mdbook:
    #!/bin/bash
    set -xeuo pipefail
    secret_arg=""
    if test -n "${GH_TOKEN:-}"; then
        secret_arg="--secret=id=GH_TOKEN,env=GH_TOKEN"
    fi
    podman build {{generic_buildargs}} ${secret_arg} -t localhost/bootc-mdbook -f docs/Dockerfile.mdbook .

# Build docs and extract to DIR
[group('docs')]
build-mdbook-to DIR: build-mdbook
    #!/bin/bash
    set -xeuo pipefail
    container_id=$(podman create localhost/bootc-mdbook)
    podman cp ${container_id}:/src/docs/book {{DIR}}
    podman rm -f ${container_id}

# ============================================================================
# Debugging and validation
# ============================================================================

# Validate composefs digests match between build and install views
[group('debugging')]
validate-composefs-digest:
    cargo xtask validate-composefs-digest {{base_img}}

# Verify reproducible builds (runs package twice, compares output)
[group('debugging')]
check-buildsys:
    cargo run -p xtask check-buildsys

# Get container image pullspec for a given OS (e.g. `pullspec-for-os base fedora-42`)
[group('debugging')]
pullspec-for-os TYPE NAME:
    @jq -r --arg v "{{NAME}}" '."{{TYPE}}"[$v]' < hack/os-image-map.json

# ============================================================================
# Maintenance
# ============================================================================

# Update generated files (man pages, JSON schemas)
# tmt plans are updated directly; man pages + JSON schemas are regenerated
# inside a container (so ostree is available) and written back via --output.
[group('maintenance')]
update-generated:
    cargo xtask update-generated direct
    podman build {{base_buildargs}} --target update-generated-from-code-output --output type=local,dest=. .

# Remove all locally-built test container images
[group('maintenance')]
clean-local-images:
    podman images --filter "label={{testimage_label}}"
    podman images --filter "label={{testimage_label}}" --format "{{{{.ID}}" | xargs -r podman rmi -f
    podman image prune -f
    podman rmi {{fedora-coreos}} -f


# Build packages (RPM) into target/packages/
[group('maintenance')]
package:
    #!/bin/bash
    set -xeuo pipefail
    packages=target/packages
    if test -n "${BOOTC_SKIP_PACKAGE:-}"; then
        if test '!' -d "${packages}"; then
            echo "BOOTC_SKIP_PACKAGE is set, but missing ${packages}" 1>&2; exit 1
        fi
        exit 0
    fi
    eval $(just _git-build-vars)
    echo "Building RPM with version: ${VERSION}"
    # Auto-detect local Rust path dependencies (e.g., from [patch] sections)
    local_deps_args=""
    if [[ -z "{{no_auto_local_deps}}" ]]; then
        local_deps_args=$(cargo xtask local-rust-deps)
    fi
    # Pull the base image up front with more retries than `podman build` defaults to
    podman pull -q --retry 5 --retry-delay 5s {{base}}
    podman build {{base_buildargs}} --build-arg=SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} --build-arg=pkgversion=${VERSION} -t localhost/bootc-pkg --target=build $local_deps_args .
    mkdir -p "${packages}"
    rm -vf "${packages}"/*.rpm
    podman run --rm localhost/bootc-pkg tar -C /out/ -cf - . | tar -C "${packages}"/ -xvf -
    chmod a+rx target "${packages}"
    chmod a+r "${packages}"/*.rpm

# Build binaries that bundle libostree into a tarball in target/release-binaries/
#
# Needs `git submodule update --init --recursive`.
[group('maintenance')]
build-release-binaries:
    #!/bin/bash
    set -xeuo pipefail
    eval $(just _git-build-vars)
    base=$(just pullspec-for-os buildroot-base {{release_buildroot}})
    image=localhost/bootc-release-binaries
    podman pull -q --retry 5 --retry-delay 5s "${base}"
    # By default, the Makefile enables features for the distribution it runs on
    podman build {{generic_buildargs}} {{_nocache_arg}} \
        --build-arg=CARGO_INCREMENTAL={{env("CARGO_INCREMENTAL", "")}} \
        --build-arg=base="${base}" --build-arg=make_args=CARGO_FEATURES= \
        --build-context=libostree-src=third_party/ostree \
        --target=make-install -t "${image}" .
    arch=$(podman run --rm --network=none "${image}" uname -m)
    outdir=target/release-binaries
    mkdir -p "${outdir}"
    rm -vf "${outdir}"/*.tar.zst
    podman run --rm --network=none -e SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH}" "${image}" \
        contrib/packaging/pack-release-binaries /out |
        zstd -q -19 -T0 -o "${outdir}/bootc-${VERSION}-${arch}.tar.zst"
    ls -l "${outdir}"
    cargo xtask check-release-binaries "${outdir}/bootc-${VERSION}-${arch}.tar.zst"

# Run the binaries from build-release-binaries on other distributions
[group('testing')]
test-release-binaries: build-release-binaries
    #!/bin/bash
    set -euo pipefail
    for image in {{release_test_images}}; do
        echo "--- ${image}"
        podman pull -q --retry 5 --retry-delay 5s "${image}"
        podman build {{generic_buildargs}} {{_nocache_arg}} --build-arg=base="${image}" \
            -t "localhost/bootc-release-binaries/${image##*/}" \
            -f hack/Containerfile.release-binaries target/release-binaries
    done

# Build unit tests into a container image
[group('maintenance')]
build-units:
    #!/bin/bash
    set -xeuo pipefail
    eval $(just _git-build-vars)
    podman build {{base_buildargs}} --build-arg=SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} --build-arg=pkgversion=${VERSION} --target units -t localhost/bootc-units .

# ============================================================================
# Development VM workflow (sysext-based)
# ============================================================================

# Build a systemd-sysext via the container build (binary only, for fast iteration)
[group('dev')]
sysext:
    contrib/packaging/build-container-stage sysext target/sysext \
        {{base_buildargs}} $(just _local-deps-args)

# ============================================================================
# Internal helpers (prefixed with _)
# ============================================================================

_pull-lbi-images:
    podman pull -q --retry 5 --retry-delay 5s {{lbi_images}}

_git-build-vars:
    #!/bin/bash
    set -euo pipefail
    SOURCE_DATE_EPOCH=$(git log -1 --pretty=%ct)
    if VERSION=$(git describe --tags --exact-match 2>/dev/null); then
        VERSION="${VERSION#v}"
        VERSION="${VERSION//-/.}"
    else
        COMMIT=$(git rev-parse HEAD | cut -c1-10)
        COMMIT_TS=$(git show -s --format=%ct)
        TIMESTAMP=$(date -u -d @${COMMIT_TS} +%Y%m%d%H%M)
        VERSION="${TIMESTAMP}.g${COMMIT}"
    fi
    echo "SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH}"
    echo "VERSION=${VERSION}"

_local-deps-args:
    #!/bin/bash
    set -euo pipefail
    if [[ -z "{{no_auto_local_deps}}" ]]; then
        cargo xtask local-rust-deps
    fi

_keygen:
    ./hack/generate-secureboot-keys

# Fail before building anything if bundled_libostree is set wrong
_check-bundled-libostree:
    #!/bin/bash
    case "{{bundled_libostree}}:{{variant}}" in
        0:*|1:composefs*) ;;
        1:*) echo "bundled_libostree=1 only supports variant=composefs" >&2; exit 1 ;;
        *) echo "bundled_libostree must be 0 or 1" >&2; exit 1 ;;
    esac

_build-upgrade-image:
    #!/bin/bash
    set -xeuo pipefail
    # Secrets are always available (test-tmt depends on build which runs _keygen).
    # Extra capabilities are only needed for UKI builds (composefs + fuse).
    extra_args=()
    if [ "{{boot_type}}" = "uki" ]; then
        extra_args+=(--cap-add=all --security-opt=label=type:container_runtime_t --device /dev/fuse)
    fi
    podman build \
        --build-arg "boot_type={{boot_type}}" \
        --build-arg "seal_state={{seal_state}}" \
        --build-arg "filesystem={{filesystem}}" \
        --build-arg "base={{base_img}}" \
        --build-arg "erofs_version={{erofs_version}}" \
        --secret=id=secureboot_key,src=target/test-secureboot/db.key \
        --secret=id=secureboot_cert,src=target/test-secureboot/db.crt \
        --build-context=secureboot=target/test-secureboot \
        "${extra_args[@]}" \
        -t {{upgrade_img}} \
        -f tmt/tests/Dockerfile.upgrade \
        .

# Build the upgrade source image: base image + tmt dependencies (rsync, nu, cloud-init)
_build-upgrade-source-image:
    podman build --build-arg=base={{base}} --build-arg=variant={{variant}} -t {{upgrade_source_img}} -f tmt/tests/Dockerfile.upgrade-source .

# Copy an image from user podman storage to root's podman storage
# This allows building as regular user then running privileged tests
[group('testing')]
copy-to-rootful $image:
    #!/bin/bash
    set -euxo pipefail

    # If already running as root, nothing to do
    if [[ "${UID}" -eq "0" ]]; then
        echo "Already root, no need to copy image"
        exit 0
    fi

    # Check if the image exists in user storage
    if ! podman image exists "${image}"; then
        echo "Image ${image} not found in user podman storage" >&2
        exit 1
    fi

    # Get the image ID from user storage
    USER_IMG_ID=$(podman images --filter reference="${image}" --format '{{{{.ID}}')

    # Check if the same image ID exists in root storage
    ROOT_IMG_ID=$(sudo podman images --filter reference="${image}" --format '{{{{.ID}}' 2>/dev/null || true)

    if [[ "${USER_IMG_ID}" == "${ROOT_IMG_ID}" ]] && [[ -n "${ROOT_IMG_ID}" ]]; then
        echo "Image ${image} already exists in root storage with same ID"
        exit 0
    fi

    # Copy the image from user to root storage
    # Use podman save/load via pipe (works on systems without machinectl)
    podman save "${image}" | sudo podman load
    echo "Copied ${image} to root podman storage"

# Copy all LBI (bound) images to root's podman storage
[group('testing')]
copy-lbi-to-rootful:
    #!/bin/bash
    set -euxo pipefail
    for img in {{lbi_images}}; do
        just copy-to-rootful "$img"
    done
