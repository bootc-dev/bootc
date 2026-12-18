use cap_std_ext::cap_std::ambient_authority;
use cap_std_ext::cap_std::fs::Dir;
use indoc::indoc;
use scopeguard::defer;
use serde::Deserialize;
use std::process::{Command, Stdio};
use std::sync::RwLock;
use std::{fs, path::Path};

use anyhow::{Context, Result};
use camino::Utf8Path;
use fn_error_context::context;
use libtest_mimic::Trial;
use xshell::{Shell, cmd};

fn new_test(description: &'static str, f: fn() -> anyhow::Result<()>) -> libtest_mimic::Trial {
    Trial::test(description, move || f().map_err(Into::into))
}

pub(crate) fn test_bootc_status() -> Result<()> {
    let sh = Shell::new()?;
    let host: serde_json::Value = serde_json::from_str(&cmd!(sh, "bootc status --json").read()?)?;
    assert!(host.get("status").unwrap().get("ty").is_none());
    Ok(())
}

pub(crate) fn test_bootc_container_inspect() -> Result<()> {
    let sh = Shell::new()?;
    let inspect: serde_json::Value =
        serde_json::from_str(&cmd!(sh, "bootc container inspect --json").read()?)?;

    // check kargs processing
    let kargs = inspect.get("kargs").unwrap().as_array().unwrap();
    assert!(kargs.iter().any(|arg| arg == "kargsd-test=1"));
    assert!(kargs.iter().any(|arg| arg == "kargsd-othertest=2"));
    assert!(kargs.iter().any(|arg| arg == "testing-kargsd=3"));

    // check kernel field
    let kernel = inspect
        .get("kernel")
        .expect("kernel field should be present")
        .as_object()
        .expect("kernel should be an object");
    let version = kernel
        .get("version")
        .expect("kernel.version should be present")
        .as_str()
        .expect("kernel.version should be a string");
    // Verify version is non-empty (for traditional kernels it's uname-style, for UKI it's the filename)
    assert!(!version.is_empty(), "kernel.version should not be empty");
    let unified = kernel
        .get("unified")
        .expect("kernel.unified should be present")
        .as_bool()
        .expect("kernel.unified should be a boolean");

    let boot_type = std::env::var("BOOTC_boot_type").unwrap_or_default();
    let is_uki = boot_type == "uki";

    if let Some(variant) = std::env::var("BOOTC_variant").ok() {
        match (variant.as_str(), is_uki) {
            ("composefs", _) if boot_type == "aboot" => {
                assert!(unified, "Expected unified=true for aboot variant");
            }
            (v @ "ostree", _) | (v @ "composefs", false) => {
                assert!(!unified, "Expected unified=false for variant {v}");
                // For traditional kernels, version should look like a uname (contains digits)
                assert!(
                    version.chars().any(|c| c.is_ascii_digit()),
                    "version should contain version numbers for traditional kernel: {version}"
                );
            }
            ("composefs", true) => {
                assert!(unified, "Expected unified=true for UKI variant");
                // For UKI, version is the filename without .efi extension (should not end with .efi)
                assert!(
                    !version.ends_with(".efi"),
                    "version should not include .efi extension: {version}"
                );
                // Version should be non-empty after stripping extension
                assert!(!version.is_empty(), "version should not be empty for UKI");

                let target_root = Dir::open_ambient_dir(TARGET, ambient_authority())
                    .with_context(|| format!("{TARGET} not found"))?;

                // For UKI make sure vmlinuz + initrd don't exist
                let usr_lib_mod = Path::new("usr/lib/modules").join(version);
                assert!(
                    target_root.exists(&usr_lib_mod),
                    "'{usr_lib_mod:?}' does not exist"
                );
                assert!(
                    !target_root.exists(usr_lib_mod.join("vmlinuz")),
                    "vmlinuz should not exist for UKI"
                );
                assert!(
                    !target_root.exists(usr_lib_mod.join("initramfs.img")),
                    "initramfs should not exist for UKI"
                );
            }
            o => eprintln!("notice: Unhandled variant for kernel check: {o:?}"),
        }
    }

    Ok(())
}

pub(crate) fn test_bootc_upgrade() -> Result<()> {
    for c in ["upgrade", "update"] {
        let o = Command::new("bootc").arg(c).output()?;
        let st = o.status;
        assert!(!st.success());
        let stderr = String::from_utf8(o.stderr)?;
        assert!(
            stderr.contains("this command requires a booted host system"),
            "stderr: {stderr}",
        );
    }
    Ok(())
}

/// libtest runs the tests as threads of this one process, concurrently. Tests
/// that change the install config (under /run/bootc/install) take this for
/// writing and those that read it take it for reading, so no reader can see
/// a fragment being written or removed.
static INSTALL_CONFIG_LOCK: RwLock<()> = RwLock::new(());

pub(crate) fn test_bootc_install_config() -> Result<()> {
    let _guard = INSTALL_CONFIG_LOCK
        .read()
        .unwrap_or_else(|e| e.into_inner());
    let sh = &xshell::Shell::new()?;
    let config = cmd!(sh, "bootc install print-configuration").read()?;
    let config: serde_json::Value =
        serde_json::from_str(&config).context("Parsing install config")?;
    // check that it parses okay, but also ensure kargs is not available here (only via --all)
    assert!(config.get("kargs").is_none());
    Ok(())
}

pub(crate) fn test_bootc_install_config_all() -> Result<()> {
    #[derive(Deserialize)]
    #[serde(rename_all = "kebab-case")]
    struct TestOstreeConfig {
        bls_append_except_default: Option<String>,
    }

    #[derive(Deserialize)]
    struct TestInstallConfig {
        kargs: Vec<String>,
        ostree: Option<TestOstreeConfig>,
    }

    let _guard = INSTALL_CONFIG_LOCK
        .write()
        .unwrap_or_else(|e| e.into_inner());
    let config_d = std::path::Path::new("/run/bootc/install/");
    let test_toml_path = config_d.join("10-test.toml");
    std::fs::create_dir_all(&config_d)?;
    let content = indoc! {r#"
        [install]
        kargs = ["karg1=1", "karg2=2"]
        [install.ostree]
        bls-append-except-default = "grub_users=\"\""
    "#};
    std::fs::write(&test_toml_path, content)?;
    defer! {
    fs::remove_file(test_toml_path).expect("cannot remove tempfile");
    }

    let sh = &xshell::Shell::new()?;
    let config = cmd!(sh, "bootc install print-configuration --all").read()?;
    let config: TestInstallConfig =
        serde_json::from_str(&config).context("Parsing install config")?;
    assert_eq! {config.kargs, vec!["karg1=1".to_string(), "karg2=2".to_string(), "localtestkarg=somevalue".to_string(), "otherlocalkarg=42".to_string()]};
    assert_eq!(
        config
            .ostree
            .as_ref()
            .and_then(|o| o.bls_append_except_default.as_deref()),
        Some("grub_users=\"\"")
    );
    Ok(())
}

/// Previously system-reinstall-bootc bombed out when run as non-root even if passing --help
fn test_system_reinstall_help() -> Result<()> {
    let o = Command::new("runuser")
        .args(["-u", "bin", "system-reinstall-bootc", "--help"])
        .output()?;
    assert!(o.status.success());
    Ok(())
}

/// Verify that the values of `variant` and `base` from Justfile actually applied
/// to this container image.
fn test_variant_base_crosscheck() -> Result<()> {
    let is_uki = std::env::var("BOOTC_boot_type").is_ok_and(|var| var == "uki");

    if let Some(variant) = std::env::var("BOOTC_variant").ok() {
        // TODO add this to `bootc status` or so?
        let boot_efi = Utf8Path::new("/boot/EFI");
        match (variant.as_str(), is_uki) {
            ("composefs", false) | ("ostree", _) => {
                assert!(!boot_efi.try_exists()?);
            }
            ("composefs", true) => {
                assert!(boot_efi.try_exists()?);
            }
            o => panic!("Unhandled variant: {o:?}"),
        }
    }
    if let Some(base) = std::env::var("BOOTC_base").ok() {
        // Hackily reverse back from container pull spec to ID-VERSION_ID
        // TODO: move the OsReleaseInfo into an internal crate we use
        let osrelease = std::fs::read_to_string("/usr/lib/os-release")?;
        if base.contains("centos-bootc") {
            assert!(osrelease.contains(r#"ID="centos""#))
        } else if base.contains("fedora-bootc") {
            assert!(osrelease.contains(r#"ID=fedora"#));
        } else {
            eprintln!("notice: Unhandled base {base}")
        }
    }
    Ok(())
}

const TARGET: &str = "/run/target";

/// Verify exported tar has correct size/mode/content vs source.
/// Checks all critical paths (kernel, boot) plus ~10% random sample.
pub(crate) fn test_container_export_tar() -> Result<()> {
    use rand::{RngExt, SeedableRng};
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;

    const CRITICAL: &[&str] = &["usr/lib/modules/", "usr/lib/ostree-boot/", "boot/"];

    anyhow::ensure!(
        std::path::Path::new(TARGET).exists(),
        "Test requires image mounted at {TARGET}"
    );

    let td = tempfile::tempdir()?;
    let tar_path = td.path().join("export.tar");
    let tar_str = tar_path.to_str().unwrap();

    let sh = Shell::new()?;
    cmd!(
        sh,
        "bootc container export --format=tar -o {tar_str} {TARGET}"
    )
    .run()?;

    // Collect tar entries: path -> (size, mode, first 4KB content)
    let mut entries: Vec<(String, u64, u32, Vec<u8>)> = Vec::new();
    for entry in tar::Archive::new(fs::File::open(&tar_path)?).entries()? {
        let mut entry = entry?;
        let header = entry.header();
        if header.entry_type() != tar::EntryType::Regular {
            continue;
        }
        let path = entry.path()?.to_string_lossy().into_owned();
        let size: u64 = header.size()?;
        let mode = header.mode()?;
        let sample_len = usize::try_from(size).unwrap_or(usize::MAX).min(4096);
        let mut sample = vec![0u8; sample_len];
        entry.read_exact(&mut sample)?;
        entries.push((path, size, mode, sample));
    }
    assert!(entries.len() > 100, "too few files: {}", entries.len());

    let mut rng = rand::rngs::StdRng::seed_from_u64(42);
    let (mut verified, mut critical_count) = (0, 0);

    for (path, tar_size, tar_mode, tar_sample) in &entries {
        let is_critical = CRITICAL.iter().any(|p| path.contains(p));
        if !is_critical && !rng.random_bool(0.1) {
            continue;
        }

        let src = std::path::Path::new(TARGET).join(path);
        let Ok(meta) = src.symlink_metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }

        assert_eq!(*tar_size, meta.len(), "{path}: size mismatch");
        assert_eq!(
            tar_mode & 0o7777,
            meta.mode() & 0o7777,
            "{path}: mode mismatch"
        );

        let mut src_sample = vec![0u8; tar_sample.len()];
        fs::File::open(&src)?.read_exact(&mut src_sample)?;
        assert_eq!(tar_sample, &src_sample, "{path}: content mismatch");

        verified += 1;
        if is_critical {
            critical_count += 1;
        }
    }

    assert!(verified >= 50, "only verified {verified} files");
    assert!(critical_count >= 5, "only {critical_count} critical files");
    eprintln!(
        "Verified {verified}/{} files ({critical_count} critical)",
        entries.len()
    );
    Ok(())
}

/// Test that compute-composefs-digest works on a directory
pub(crate) fn test_compute_composefs_digest() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    // Create temp directory with test filesystem structure
    let td = tempfile::tempdir()?;
    let root = td.path();

    // Create directories required by transform_for_boot
    fs::create_dir_all(root.join("boot"))?;
    fs::create_dir_all(root.join("sysroot"))?;

    // Create usr/bin/hello (executable)
    let usr_bin = root.join("usr/bin");
    fs::create_dir_all(&usr_bin)?;
    let hello_path = usr_bin.join("hello");
    fs::write(&hello_path, "test\n")?;
    fs::set_permissions(&hello_path, fs::Permissions::from_mode(0o755))?;

    // Create etc/config (regular file)
    let etc = root.join("etc");
    fs::create_dir_all(&etc)?;
    let config_path = etc.join("config");
    fs::write(&config_path, "test\n")?;
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o644))?;

    // Run bootc container compute-composefs-digest
    let sh = Shell::new()?;
    let path_str = root.to_str().unwrap();
    let digest = cmd!(sh, "bootc container compute-composefs-digest {path_str}").read()?;
    let digest = digest.trim();

    // Verify it's a valid hex string of expected length (SHA-512 = 128 hex chars)
    assert_eq!(
        digest.as_bytes().len(),
        128,
        "Expected 512-bit hex digest, got length {}",
        digest.as_bytes().len()
    );
    assert!(
        digest.chars().all(|c| c.is_ascii_hexdigit()),
        "Digest contains non-hex characters: {digest}"
    );

    // Verify consistency - running the command twice produces the same result
    let digest2 = cmd!(sh, "bootc container compute-composefs-digest {path_str}").read()?;
    assert_eq!(
        digest,
        digest2.trim(),
        "Digest should be consistent across multiple invocations"
    );

    Ok(())
}

/// Test that `bootc container ukify --erofs-version` is plumbed correctly.
///
/// Verifies that:
/// - `compute-composefs-digest --erofs-version=v1` and `=v2` produce distinct,
///   valid 128-char SHA-512 hex digests (different EROFS layouts → different IDs).
/// - the default producer passes both V1 and V2 composefs kargs to ukify.
/// - V1-only passes the V1 digest without a V2 fallback.
/// - the aboot producer also supports V1-only and validates the generated image.
/// - explicit V2 selection passes only the V2 karg, including for an old-style
///   initramfs artifact.
pub(crate) fn test_container_ukify_erofs_versions() -> Result<()> {
    use std::{io::Write, os::unix::fs::PermissionsExt};

    fn write_old_cpio_initramfs(path: &Path) -> Result<()> {
        let source = tempfile::tempdir()?;
        fs::create_dir_all(source.path().join("etc"))?;
        fs::write(source.path().join("etc/legacy"), b"legacy\n")?;
        let filenames = b"etc/legacy\0";
        let mut cpio = Command::new("cpio");
        cpio.current_dir(source.path())
            .args(["--create", "--format=newc", "--null"])
            .stdin(Stdio::piped())
            .stdout(fs::File::create(path)?);
        let mut child = cpio.spawn().context("Creating CPIO initramfs fixture")?;
        child
            .stdin
            .take()
            .expect("stdin was requested")
            .write_all(&filenames[..])?;
        anyhow::ensure!(
            child.wait()?.success(),
            "Creating CPIO initramfs fixture failed"
        );
        Ok(())
    }

    // Build a minimal rootfs that satisfies find_kernel() and build_ukify()'s
    // existence checks.  The files don't need to be real ELF/CPIO — bootc only
    // stat-checks them before handing them off to ukify.
    let td = tempfile::tempdir()?;
    let root = td.path();

    fs::create_dir_all(root.join("boot"))?;
    fs::create_dir_all(root.join("sysroot"))?;

    let usr_bin = root.join("usr/bin");
    fs::create_dir_all(&usr_bin)?;
    let hello = usr_bin.join("hello");
    fs::write(&hello, b"#!/bin/sh\necho hello\n")?;
    fs::set_permissions(&hello, fs::Permissions::from_mode(0o755))?;

    // Kernel layout that find_kernel() expects
    let kver = "6.1.0-test";
    let mod_dir = root.join("usr/lib/modules").join(kver);
    fs::create_dir_all(&mod_dir)?;
    fs::write(mod_dir.join("vmlinuz"), b"fake-vmlinuz")?;
    let initramfs = mod_dir.join("initramfs.img");
    write_old_cpio_initramfs(&initramfs)?;

    // ukify reads --os-release @usr/lib/os-release relative to the rootfs cwd
    let os_release_dir = root.join("usr/lib");
    fs::create_dir_all(&os_release_dir)?;
    fs::write(
        os_release_dir.join("os-release"),
        b"ID=test\nNAME=Test\nVERSION_ID=1\n",
    )?;

    let root_str = root.to_str().unwrap();

    // ── Part 1: compare V1 vs V2 digest via compute-composefs-digest ──────────
    let sh = Shell::new()?;

    let digest_v2 = cmd!(
        sh,
        "bootc container compute-composefs-digest {root_str} --erofs-version=v2"
    )
    .read()?;
    let digest_v1 = cmd!(
        sh,
        "bootc container compute-composefs-digest {root_str} --erofs-version=v1"
    )
    .read()?;

    let digest_v2 = digest_v2.trim();
    let digest_v1 = digest_v1.trim();

    assert_eq!(
        digest_v2.as_bytes().len(),
        128,
        "V2 digest must be 128 hex chars"
    );
    assert_eq!(
        digest_v1.as_bytes().len(),
        128,
        "V1 digest must be 128 hex chars"
    );
    assert!(
        digest_v2.chars().all(|c| c.is_ascii_hexdigit()),
        "V2 digest contains non-hex chars: {digest_v2}"
    );
    assert!(
        digest_v1.chars().all(|c| c.is_ascii_hexdigit()),
        "V1 digest contains non-hex chars: {digest_v1}"
    );
    assert_ne!(
        digest_v1, digest_v2,
        "V1 and V2 EROFS digests must differ (they use different on-disk layouts)"
    );

    let tools_dir = tempfile::tempdir()?;
    let fake_bin = tools_dir.path().join("fake-bin");
    fs::create_dir(&fake_bin)?;
    let fake_ukify = fake_bin.join("ukify");
    fs::write(
        &fake_ukify,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$UKIFY_ARGS\"\n",
    )?;
    fs::set_permissions(&fake_ukify, fs::Permissions::from_mode(0o755))?;
    let ukify_args = tools_dir.path().join("ukify-args");
    let path_with_fake_ukify = format!("{}:{}", fake_bin.display(), std::env::var("PATH")?);

    // The default producer emits both kargs without probing the initramfs.
    // This checks producer output only; it does not assert that either karg
    // identifies an image booted with a particular initramfs.
    let default_auto = Command::new("bootc")
        .env("PATH", &path_with_fake_ukify)
        .env("UKIFY_ARGS", &ukify_args)
        .args(["container", "ukify", "--rootfs", root_str])
        .output()?;
    assert!(
        default_auto.status.success(),
        "default producer failed: {}",
        String::from_utf8_lossy(&default_auto.stderr)
    );
    let args = fs::read_to_string(&ukify_args)?;
    let cmdline = args
        .lines()
        .skip_while(|arg| *arg != "--cmdline")
        .nth(1)
        .context("fake ukify did not receive --cmdline")?;
    let v1 = cmdline.find("composefs.digest=v1-sha512-12:").unwrap();
    let v2 = cmdline.find("composefs=").unwrap();
    assert!(v1 < v2, "expected ordered V1 then V2 kargs: {cmdline}");

    let v1_only = Command::new("bootc")
        .env("PATH", &path_with_fake_ukify)
        .env("UKIFY_ARGS", &ukify_args)
        .args([
            "container",
            "ukify",
            "--rootfs",
            root_str,
            "--erofs-version=v1-only",
        ])
        .output()?;
    assert!(
        v1_only.status.success(),
        "V1-only producer failed: {}",
        String::from_utf8_lossy(&v1_only.stderr)
    );
    let args = fs::read_to_string(&ukify_args)?;
    let cmdline = args
        .lines()
        .skip_while(|arg| *arg != "--cmdline")
        .nth(1)
        .context("fake ukify did not receive --cmdline for V1-only")?;
    assert_eq!(
        cmdline,
        format!("composefs.digest=v1-sha512-12:{digest_v1}")
    );

    // Supply a minimal Android v2 image so aboot's output validation also runs.
    let mut image = vec![0; 4097];
    image[..8].copy_from_slice(b"ANDROID!");
    for (offset, value) in [(8, 1u32), (16, 1), (36, 2048), (40, 2), (1644, 1660)] {
        image[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    image[64..64 + cmdline.as_bytes().len()].copy_from_slice(cmdline.as_bytes());
    let aboot_image = tools_dir.path().join("android.img");
    fs::write(&aboot_image, image)?;
    let fake_aboot = fake_bin.join("aboot-update");
    fs::write(
        &fake_aboot,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$ABOOT_ARGS\"\ncp \"$ABOOT_IMAGE\" \"$ABOOT_OUTPUT\"\n",
    )?;
    fs::set_permissions(&fake_aboot, fs::Permissions::from_mode(0o755))?;
    let aboot_args = tools_dir.path().join("aboot-args");
    let aboot_output = tools_dir.path().join(format!("aboot-{kver}.img"));
    let aboot_v1_only = Command::new("bootc")
        .env("PATH", &path_with_fake_ukify)
        .env("ABOOT_ARGS", &aboot_args)
        .env("ABOOT_IMAGE", &aboot_image)
        .env("ABOOT_OUTPUT", &aboot_output)
        .args([
            "container",
            "aboot",
            "--rootfs",
            root_str,
            "--erofs-version=v1-only",
            "--out",
            tools_dir.path().to_str().unwrap(),
        ])
        .output()?;
    assert!(
        aboot_v1_only.status.success(),
        "V1-only aboot producer failed: {}",
        String::from_utf8_lossy(&aboot_v1_only.stderr)
    );
    let args = fs::read_to_string(&aboot_args)?;
    let aboot_cmdline = args
        .lines()
        .skip_while(|arg| *arg != "--cmdline")
        .nth(1)
        .context("fake aboot-update did not receive --cmdline for V1-only")?;
    assert_eq!(aboot_cmdline, cmdline);

    // An old initramfs has no composefs capability marker. Explicit V2 is
    // still usable because selecting V2 does not depend on that artifact.
    let explicit_v2 = Command::new("bootc")
        .env("PATH", &path_with_fake_ukify)
        .env("UKIFY_ARGS", &ukify_args)
        .args([
            "container",
            "ukify",
            "--rootfs",
            root_str,
            "--erofs-version=v2",
        ])
        .output()?;
    assert!(
        explicit_v2.status.success(),
        "explicit V2 failed for an old initramfs: {}",
        String::from_utf8_lossy(&explicit_v2.stderr)
    );
    let args = fs::read_to_string(&ukify_args)?;
    let cmdline = args
        .lines()
        .skip_while(|arg| *arg != "--cmdline")
        .nth(1)
        .context("fake ukify did not receive --cmdline for explicit V2")?;
    assert!(
        cmdline.contains("composefs=") && !cmdline.contains("composefs.digest=v1-sha512-12:"),
        "explicit V2 should pass only the V2 karg: {cmdline}"
    );

    Ok(())
}

/// Run `bootc internals initialize-var-mounts` on the root `root` below
/// `dir`, in a private user and mount namespace where each of `volumes`
/// (`DIR:MOUNTPOINT`, relative to `dir` and to the root's /var) is bind
/// mounted, in order, with `args` before the root. A bind mount stands in
/// for a filesystem: after the namespace is gone, what was copied onto each
/// one is in its directory.
fn initialize_var_mounts(
    dir: &Path,
    root: &str,
    volumes: &[&str],
    args: &[&str],
) -> Result<String> {
    const SCRIPT: &str = indoc! {r#"
        set -eu
        root=$1; shift
        mount --bind "$root" "$root"
        while [ "$1" != -- ]; do
            mkdir -p "$root/var/${1#*:}"
            mount --bind "${1%%:*}" "$root/var/${1#*:}"
            shift
        done
        shift
        exec bootc internals initialize-var-mounts "$@" "$root"
    "#};
    let out = Command::new("unshare")
        .args(["-Urm", "sh", "-c", SCRIPT, "sh", root])
        .args(volumes)
        .arg("--")
        .args(args)
        .current_dir(dir)
        .output()?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    anyhow::ensure!(
        out.status.success(),
        "initialize-var-mounts failed: {}\n{stdout}{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(stdout)
}

/// `bootc install to-filesystem --initialize-var-mounts` fills each empty
/// filesystem mounted at the target's /var or below with its part of the
/// image's /var, and leaves those holding data alone. With `--defer-var`
/// and no filesystem on /var, the stateroot var gets the rest. `bootc state
/// initialize-var` fills only block-device filesystems, around other mounts.
fn test_initialize_var_mounts() -> Result<()> {
    use cap_std_ext::cap_std::fs::{MetadataExt, Permissions, PermissionsExt};
    let td = tempfile::tempdir()?;
    let d = Dir::open_ambient_dir(td.path(), ambient_authority())?;
    let mode = |p: &str| -> Result<u32> { Ok(d.symlink_metadata(p)?.mode() & 0o7777) };
    let ino = |p: &str| -> Result<u64> { Ok(d.symlink_metadata(p)?.ino()) };
    let entries = |p: &str| -> Result<Vec<String>> {
        let mut names = d
            .read_dir(p)?
            .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
            .collect::<Result<Vec<_>>>()?;
        names.sort();
        Ok(names)
    };
    // The image's /var: a file in /var/opt/app hardlinked within it and
    // from /var, a symlink, and content for a nested /var/opt/app/data
    d.create_dir_all("image/var/opt/app/data")?;
    d.write("image/var/opt/app/seed", "seed")?;
    d.set_permissions("image/var/opt/app/seed", Permissions::from_mode(0o640))?;
    d.set_permissions("image/var/opt/app", Permissions::from_mode(0o750))?;
    let abs = |p: &str| td.path().join(p);
    rustix::fs::lsetxattr(
        abs("image/var/opt/app"),
        c"user.test",
        b"image",
        rustix::fs::XattrFlags::empty(),
    )?;
    d.hard_link("image/var/opt/app/seed", &d, "image/var/parent-link")?;
    d.hard_link(
        "image/var/opt/app/seed",
        &d,
        "image/var/opt/app/same-volume-link",
    )?;
    d.symlink("seed", "image/var/opt/app/symlink")?;
    d.write("image/var/opt/app/data/db", "image db")?;
    d.write("image/var/opt/top", "top")?;
    let image_var = td.path().join("image/var");
    let image_var = image_var.to_str().unwrap();
    // Volumes for /var, /var/opt/app and /var/opt/app/data, the last one
    // with data
    for v in ["var", "app", "data", "root"] {
        d.create_dir(v)?;
    }
    d.write("data/existing", "existing state")?;
    d.set_permissions("data", Permissions::from_mode(0o700))?;
    let volumes = ["var:", "app:opt/app", "data:opt/app/data"];
    let args = ["--image-var", image_var, "--hardlinks"];

    // Nothing mounted, nothing to do
    let out = initialize_var_mounts(td.path(), "root", &[], &args)?;
    assert!(!out.contains("Initializing"), "{out}");
    assert!(entries("root")?.is_empty());

    let out = initialize_var_mounts(td.path(), "root", &volumes, &args)?;
    for line in [
        "Initializing /var from the image",
        "Initializing /var/opt/app from the image",
        "Not initializing /var/opt/app/data (",
    ] {
        assert!(out.contains(line), "{line:?} is missing from:\n{out}");
    }
    // Each file is on the filesystem that holds it at boot: the copy for
    // /var left out what is below /var/opt/app, and didn't touch the
    // mountpoint of /var/opt/app/data. Hardlinks are kept within one
    // filesystem, and become separate files across them.
    assert_eq!(entries("var")?, ["opt", "parent-link"]);
    assert_eq!(entries("var/opt")?, ["app", "top"]);
    assert!(entries("var/opt/app")?.is_empty());
    assert_eq!(
        entries("app")?,
        ["data", "same-volume-link", "seed", "symlink"]
    );
    assert!(entries("app/data")?.is_empty());
    for file in ["var/parent-link", "app/seed", "app/same-volume-link"] {
        assert_eq!(d.read_to_string(file)?, "seed", "{file}");
        assert_eq!(mode(file)?, 0o640, "{file}");
    }
    assert_eq!(ino("app/seed")?, ino("app/same-volume-link")?);
    assert_ne!(ino("app/seed")?, ino("var/parent-link")?);
    assert_eq!(d.read_link_contents("app/symlink")?, Path::new("seed"));
    assert_eq!(mode("app")?, 0o750);
    // The filesystem with data is left alone
    assert_eq!(entries("data")?, ["existing"]);
    assert_eq!(mode("data")?, 0o700);

    // Once it is empty, only it is filled
    d.remove_file("data/existing")?;
    d.write("app/seed", "existing state")?;
    let out = initialize_var_mounts(td.path(), "root", &volumes, &args)?;
    assert!(
        out.contains("Initializing /var/opt/app/data from the image")
            && !out.contains("Initializing /var from")
            && !out.contains("Initializing /var/opt/app from"),
        "{out}"
    );
    assert_eq!(d.read_to_string("data/db")?, "image db");
    assert_eq!(d.read_to_string("app/seed")?, "existing state");

    // No /var filesystem, and a stateroot var that --defer-var marked: it
    // gets everything but what the filesystem on /var/opt/app holds, which
    // goes only there.
    d.create_dir_all("root2/state/var")?;
    d.write("root2/state/var/.bootc-defer-var", "")?;
    d.create_dir("app2")?;
    let out = initialize_var_mounts(
        td.path(),
        "root2",
        &["app2:opt/app"],
        &[&args[..], &["--stateroot-var", "state/var"]].concat(),
    )?;
    for line in [
        "Initializing /var from the image",
        "Initializing /var/opt/app from the image",
    ] {
        assert!(out.contains(line), "{line:?} is missing from:\n{out}");
    }
    assert_eq!(
        entries("root2/state/var")?,
        [".bootc-defer-var", "opt", "parent-link"]
    );
    assert_eq!(entries("root2/state/var/opt")?, ["app", "top"]);
    assert_eq!(d.read_to_string("root2/state/var/parent-link")?, "seed");
    assert_eq!(d.read_to_string("app2/seed")?, "seed");
    // Only the mountpoint, with the metadata of the image's directory
    assert!(entries("root2/state/var/opt/app")?.is_empty());
    assert_eq!(mode("root2/state/var/opt/app")?, 0o750);
    let mut value = [0u8; 16];
    let len = rustix::fs::lgetxattr(abs("root2/state/var/opt/app"), c"user.test", &mut value[..])?;
    assert_eq!(&value[..len], b"image");

    // Day two: an empty volume with a mount below it that isn't filled
    // (on a booted system, a tmpfs, say) is filled around that mount, which
    // is left alone.
    d.create_dir_all("image/var/srv/vol/cache")?;
    d.write("image/var/srv/vol/seed", "vol seed")?;
    d.write("image/var/srv/vol/cache/x", "image cache")?;
    for v in ["root3", "vol", "cache"] {
        d.create_dir(v)?;
    }
    d.write("cache/own", "foreign")?;
    let out = initialize_var_mounts(
        td.path(),
        "root3",
        &["vol:srv/vol", "cache:srv/vol/cache"],
        &[&args[..], &["--fill", "srv/vol"]].concat(),
    )?;
    assert!(
        out.contains("Initializing /var/srv/vol from the image")
            && !out.contains("/var/srv/vol/cache"),
        "{out}"
    );
    assert_eq!(d.read_to_string("vol/seed")?, "vol seed");
    assert!(entries("vol/cache")?.is_empty());
    assert_eq!(entries("cache")?, ["own"]);
    Ok(())
}

/// Tests that should be run in a default container image.
#[context("Container tests")]
pub(crate) fn run(testargs: libtest_mimic::Arguments) -> Result<()> {
    let tests = [
        new_test("variant-base-crosscheck", test_variant_base_crosscheck),
        new_test("bootc upgrade", test_bootc_upgrade),
        new_test("install config", test_bootc_install_config),
        new_test("printconfig --all", test_bootc_install_config_all),
        new_test("status", test_bootc_status),
        new_test("container inspect", test_bootc_container_inspect),
        new_test("system-reinstall --help", test_system_reinstall_help),
        new_test("container export tar", test_container_export_tar),
        new_test("compute-composefs-digest", test_compute_composefs_digest),
        new_test(
            "container-ukify-erofs-versions",
            test_container_ukify_erofs_versions,
        ),
        new_test("initialize-var-mounts", test_initialize_var_mounts),
    ];

    libtest_mimic::run(&testargs, tests.into()).exit()
}
