# Understanding Makefile vs Justfile:
#
# This file should primarily *only* involve
# invoking tools which *do not* have side effects outside
# of the current working directory. In particular, this file MUST NOT:
# - Spawn podman or virtualization tools
# - Invoke `sudo`
#
# Stated positively, the code invoked from here is only expected to
# operate as part of "a build" that results in a bootc binary
# plus data files. The two key operations are `make`
# and `make install`. As this is Rust, the generated binaries are in
# the current directory under `target/` by default. Some rules may place
# other generated files there.
#
# We expect code run from here is (or can be) inside a container with low
# privileges - running as a nonzero UID even.
#
# Understanding Makefile vs xtask.rs: Basically use xtask.rs if what
# you're doing would turn into a mess of bash code, whether inline here
# or externally in e.g. ./ci/somebashmess.sh etc.
#
# In particular, the Justfile contains rules for things like integration
# tests which might spawn VMs, etc.

prefix ?= /usr

# Enable rhsm if we detect the build environment is RHEL-like.
# We may in the future also want to include Fedora+derivatives as
# the code is really tiny.
# (Note we should also make installation of the units conditional on the rhsm feature)
#
# Enable the rhel9 feature on RHEL/CentOS Stream 9, which runs kernel 5.14.
# That kernel cannot mount an erofs image directly from a file descriptor;
# composefs-ctl's rhel9 feature activates a loopback-device fallback instead.
CARGO_FEATURES_DEFAULT ?= $(shell . /usr/lib/os-release; \
  features=""; \
  if echo "$$ID_LIKE" | grep -qF rhel; then features="$$features rhsm"; fi; \
  if echo "$$ID_LIKE" | grep -qF rhel && [ "$$VERSION_ID" = "9" ]; then features="$$features rhel9"; fi; \
  echo $$features)
# You can set this to override all cargo features, including the defaults
CARGO_FEATURES ?= $(CARGO_FEATURES_DEFAULT)
# The cargo options for building bootc, used by both `bin` and `manpages`.
# Override it for more control; for example, to build without the default
# `selinux` feature (which links libselinux):
#   make bin CARGO_OPTIONS='--no-default-features --features "install-to-disk pre-6.15"'
# Note --no-default-features applies to every crate in the workspace, so it
# also drops e.g. the initramfs crate's default `pre-6.15` unless it is listed
# again. The unit test targets (install-unit-tests) don't use this and always
# build with the default features.
CARGO_OPTIONS ?= --features "$(CARGO_FEATURES)"
# Set to 1 to skip generating and installing man pages, e.g. for source
# builds into images that exclude documentation:
#   make install DISABLE_DOCS=1
# This doesn't affect $(prefix)/share/doc/bootc/baseimage, which holds base
# image configuration rather than documentation.
DISABLE_DOCS ?=

# Set to 1 to install already-built binaries and man pages without invoking
# cargo, e.g. from an RPM %install after the binaries were built in %build:
#   make install SKIP_BUILD=1
SKIP_BUILD ?=

# Cargo profile used to build xtask (e.g. for man pages). RPM builds set this
# to `rpm` so xtask shares the %cargo_build profile instead of clobbering its
# state through the target/release -> target/rpm symlink from %cargo_prep.
XTASK_PROFILE ?= release

# The cargo command used by the build targets. RPM builds set this to
# %{__cargo} so the environment (e.g. RUSTC_BOOTSTRAP) matches the
# %cargo_* macros; otherwise build scripts that depend on it re-run and
# invalidate the shared build state.
CARGO ?= cargo

# Set to 1 to build libostree from the git submodule and link bootc to that,
# instead of to the system's libostree. `install` then also installs this
# private copy, which bootc finds through its rpath. Such a build only supports
# the composefs backend. Set it for both:
#   make bin WITH_BUNDLED_LIBOSTREE=1
#   make install WITH_BUNDLED_LIBOSTREE=1
WITH_BUNDLED_LIBOSTREE ?=

# Build all binaries
.PHONY: bin
# The man pages are built first so that the production binary below
# overwrites the docgen-featured one in target/release.
ifneq ($(DISABLE_DOCS),1)
bin: manpages
endif
bin:
	$(CARGO) build --release $(CARGO_OPTIONS) --bins

# The docgen feature this adds implies install-to-disk, so the man pages
# document the full CLI regardless of CARGO_OPTIONS.
.PHONY: manpages
manpages:
	$(CARGO) run --profile $(XTASK_PROFILE) --package xtask -- manpages -- $(CARGO_OPTIONS)

# Convert the man page markdown in docs/src/man without building bootc to
# sync its generated CLI sections; CI ensures those are already up to date.
.PHONY: manpages-no-sync
manpages-no-sync:
	$(CARGO) run --profile $(XTASK_PROFILE) --package xtask -- manpages --no-sync

.PHONY: completion
ifneq ($(SKIP_BUILD),1)
completion: bin
endif
completion:
	mkdir -p target/completion
	for shell in bash elvish fish powershell zsh; do \
		target/release/bootc completion $$shell > target/completion/bootc.$$shell; \
	done

ifeq ($(WITH_BUNDLED_LIBOSTREE),1)
libostree_src := third_party/ostree
libostree_build := $(CURDIR)/target/libostree
libostree_installdir := $(prefix)/lib/bootc/lib

# Read by the system-deps crate: link to the library in the build directory.
export SYSTEM_DEPS_OSTREE_1_NO_PKG_CONFIG := 1
export SYSTEM_DEPS_OSTREE_1_LIB := ostree-1
export SYSTEM_DEPS_OSTREE_1_SEARCH_NATIVE := $(libostree_build)/.libs
# Like any RUSTFLAGS, this replaces the rustflags in cargo's config files.
override RUSTFLAGS += -Clink-arg=-Wl,-rpath,$(libostree_installdir)
export RUSTFLAGS
# The build runs bootc, e.g. for `completion`, before its libostree is installed.
export LD_LIBRARY_PATH := $(libostree_build)/.libs$(if $(LD_LIBRARY_PATH),:$(LD_LIBRARY_PATH))

ifneq ($(SKIP_BUILD),1)
bin manpages: libostree
endif

# libglnx and bsdiff are submodules of ostree, so this also catches a missing
# --recursive. ostree's autogen.sh needs both.
libostree_submodules := $(libostree_src)/libglnx/README.md $(libostree_src)/bsdiff/README.md
$(libostree_submodules):
	$(error $(libostree_src) is incomplete, run: git submodule update --init --recursive)

# autogen.sh writes to the source directory, so build in a copy. `cp -a` keeps
# the timestamps, so libostree's own make only rebuilds what changed.
.PHONY: libostree
libostree: $(libostree_build)/config.status
	cp -a $(libostree_src)/. $(libostree_build)
	$(MAKE) -C $(libostree_build)

# This only runs once: to change the options, delete $(libostree_build). The
# composefs backend doesn't use the disabled features; the ostree backend needs
# some of them. Checksums use glib, because with the headers of OpenSSL 3.4 or
# later, libostree needs symbols that older distributions don't have.
$(libostree_build)/config.status: | $(libostree_submodules)
	mkdir -p $(libostree_build)
	cp -a $(libostree_src)/. $(libostree_build)
	cd $(libostree_build) && NOCONFIGURE=1 ./autogen.sh
	cd $(libostree_build) && ./configure --prefix=$(prefix) --sysconfdir=/etc \
		--with-selinux --with-libmount --with-crypto=glib \
		--without-curl --without-soup --without-soup3 --without-gpgme --without-avahi \
		--without-libarchive --without-composefs --without-libsystemd \
		--disable-rofiles-fuse --disable-man

.PHONY: install-bundled-libostree
install: install-bundled-libostree
install-bundled-libostree: completion
	install -D -m 0755 -t $(DESTDIR)$(libostree_installdir) $(libostree_build)/.libs/libostree-1.so.1
endif

STORAGE_RELATIVE_PATH ?= $(shell realpath -m -s --relative-to="$(prefix)/lib/bootc/storage" /sysroot/ostree/bootc/storage)
install: completion
	install -D -m 0755 -t $(DESTDIR)$(prefix)/bin target/release/bootc
	install -D -m 0755 -t $(DESTDIR)$(prefix)/bin target/release/system-reinstall-bootc
	install -d -m 0755 $(DESTDIR)$(prefix)/lib/bootc/bound-images.d
	install -d -m 0755 $(DESTDIR)$(prefix)/lib/bootc/kargs.d
	ln -s "$(STORAGE_RELATIVE_PATH)" "$(DESTDIR)$(prefix)/lib/bootc/storage"
	install -D -m 0755 crates/cli/bootc-generator-stub $(DESTDIR)$(prefix)/lib/systemd/system-generators/bootc-systemd-generator 
	install -d $(DESTDIR)$(prefix)/lib/bootc/install
ifneq ($(DISABLE_DOCS),1)
	install -D -m 0644 -t $(DESTDIR)$(prefix)/share/man/man5 target/man/*.5
	install -D -m 0644 -t $(DESTDIR)$(prefix)/share/man/man7 target/man/*.7
	install -D -m 0644 -t $(DESTDIR)$(prefix)/share/man/man8 target/man/*.8
endif
	install -D -m 0644 target/completion/bootc.bash $(DESTDIR)$(prefix)/share/bash-completion/completions/bootc
	install -D -m 0644 target/completion/bootc.elvish $(DESTDIR)$(prefix)/share/elvish/lib/bootc.elv
	install -D -m 0644 target/completion/bootc.fish $(DESTDIR)$(prefix)/share/fish/vendor_completions.d/bootc.fish
	install -D -m 0644 target/completion/bootc.powershell $(DESTDIR)$(prefix)/share/powershell/Modules/Bootc/Bootc.psm1
	install -D -m 0644 target/completion/bootc.zsh $(DESTDIR)$(prefix)/share/zsh/site-functions/_bootc
	install -D -m 0644 -t $(DESTDIR)/$(prefix)/lib/systemd/system systemd/*.service systemd/*.timer systemd/*.path systemd/*.target
	install -D -m 0644 -t $(DESTDIR)/$(prefix)/share/doc/bootc/baseimage/base/usr/lib/ostree/ baseimage/base/usr/lib/ostree/prepare-root.conf
	install -d -m 755 $(DESTDIR)/$(prefix)/share/doc/bootc/baseimage/base/sysroot
	cp -PfT baseimage/base/ostree $(DESTDIR)/$(prefix)/share/doc/bootc/baseimage/base/ostree 
	# Ensure we've cleaned out any possibly older files
	rm -vrf $(DESTDIR)$(prefix)/share/doc/bootc/baseimage/dracut
	rm -vrf $(DESTDIR)$(prefix)/share/doc/bootc/baseimage/systemd
	# Copy dracut and systemd config files
	cp -Prf baseimage/dracut $(DESTDIR)$(prefix)/share/doc/bootc/baseimage/dracut
	cp -Prf baseimage/systemd $(DESTDIR)$(prefix)/share/doc/bootc/baseimage/systemd
	# Install fedora-bootc-destructive-cleanup in fedora derivatives
	case "$$(. /usr/lib/os-release && echo "$$ID $$ID_LIKE")" in *fedora*) \
	install -D -m 0755 -t $(DESTDIR)/$(prefix)/lib/bootc contrib/scripts/fedora-bootc-destructive-cleanup;; \
	esac
	install -D -m 0644 -t $(DESTDIR)/usr/lib/systemd/system crates/initramfs/*.service
	install -D -m 0755 target/release/bootc-initramfs-setup $(DESTDIR)/usr/lib/bootc/initramfs-setup
	install -D -m 0755 -t $(DESTDIR)/usr/lib/dracut/modules.d/51bootc crates/initramfs/dracut/module-setup.sh

# Run this to also take over the functionality of `ostree container` for example.
# Only needed for OS/distros that have callers invoking `ostree container` and not bootc.
install-ostree-hooks:
	install -d $(DESTDIR)$(prefix)/libexec/libostree/ext
	for x in ostree-container ostree-ima-sign ostree-provisional-repair; do \
	  ln -sf ../../../bin/bootc $(DESTDIR)$(prefix)/libexec/libostree/ext/$$x; \
	done

# Install the main binary, the ostree hooks, and the integration test suite.
install-all: install install-ostree-hooks
	install -D -m 0755 target/release/tests-integration $(DESTDIR)$(prefix)/bin/bootc-integration-tests

build-unit-tests:
	cargo t --no-run

# We separate the build of the unit tests from actually running them in some cases
install-unit-tests: build-unit-tests
	cargo t --no-run --frozen
	install -D -m 0755 -t $(DESTDIR)/usr/lib/bootc/units/ $$(cargo t --no-run --message-format=json | jq -r 'select(.profile.test == true and .executable != null) | .executable')
	install -d -m 0755 /usr/bin/
	echo -e '#!/bin/bash\nset -xeuo pipefail\nfor f in /usr/lib/bootc/units/*; do echo $$f && $$f; done' > $(DESTDIR)/usr/bin/bootc-units && chmod a+x $(DESTDIR)/usr/bin/bootc-units

test-bin-archive: all
	$(MAKE) install-all DESTDIR=tmp-install && $(TAR_REPRODUCIBLE) --zstd -C tmp-install -cf target/bootc.tar.zst . && rm tmp-install -rf

# This gates CI by default. Note that for clippy, we gate on
# only the clippy correctness and suspicious lints, plus a select
# set of default rustc warnings.
# We intentionally don't gate on this for local builds in cargo.toml
# because it impedes iteration speed.
CLIPPY_CONFIG = -A clippy::all -D clippy::correctness -D clippy::suspicious -D clippy::disallowed-methods -Dunused_imports -Ddead_code
validate:
	cargo fmt -- --check -l
	cargo test --no-run
	(cd crates/ostree-ext && cargo check --no-default-features)
	(cd crates/lib && cargo check --no-default-features)
	(cd crates/cli && cargo check --no-default-features)
	cargo test -p bootc-lib --no-default-features --no-run
	cargo clippy -- $(CLIPPY_CONFIG)
	env RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --document-private-items
.PHONY: validate
fix-rust:
	cargo clippy --fix --allow-dirty -- $(CLIPPY_CONFIG)
.PHONY: fix-rust


vendor:
	cargo xtask $@
.PHONY: vendor

package-rpm:
	cargo xtask $@
.PHONY: package-rpm
