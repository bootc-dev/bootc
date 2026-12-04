// number: 70
// tmt:
//   summary: Merge a systemd-sysext and a systemd-confext on a host whose separate /var starts out empty
//   duration: 30m
//   enabled: false
//   adjust:
//     - when: distro == centos-9, centos-10 and running_env == image_mode
//       enabled: true
//       because: extensions on the RHEL 9 long tail and on RHEL 10 are the cases to cover, in one matrix cell each
// extra:
//   fixme_skip_if_composefs: scope choice, not a bug; the CentOS Stream 9 cell is ostree, and one cell per distribution is enough
//
//! A system extension (sysext, over /usr) and a configuration extension
//! (confext, over /etc) stacked on the bootc image, on the disk layout such
//! hosts use: /var is its own partition, which holds nothing when the host
//! first boots from it, and holds the extensions. fs-verity and the SELinux
//! labels of the extensions' own content are out of scope, and so are bootc
//! upgrades and switches with extensions merged. It runs on the ostree
//! backend only (see fixme_skip_if_composefs above); there /etc is a plain
//! directory, so a confext is the only overlay on it.
//!
//! - Boot 0: booting a disk installed inside the VM isn't possible here, and
//!   root takes the rest of the VM's disk, so like test-composefs-xbootldr.nu
//!   this shrinks the ESP (CentOS Stream's is 512M, with about 8M on it) and
//!   puts a /var partition in the space that frees, mounted on /var through
//!   /etc/fstab. Of the old /var, only tmt's own files are copied over (this
//!   plan's directory and tmt's scripts), so that tmt can resume the test
//!   after the reboot. This depends on tmt not needing what it writes there
//!   after the copy (such as tmt-reboot's request, which it reads before
//!   rebooting); true of tmt 1.81, which CI pins.
//! - Boot 1: check the layout, then for each of the sysext in
//!   /var/lib/extensions and the confext in /var/lib/confexts: merge and
//!   unmerge it from a shell, merge it again and refresh it after replacing
//!   it with a new version, then merge it with its service. systemd-confext
//!   only exists from systemd 254 on, so CentOS Stream 9 (systemd 252) covers
//!   the sysext only; on newer systemd a missing systemd-confext fails.
//! - Boot 2: check that the services merged both at boot, from the separate
//!   /var, that no unit failed once that boot settled, and unmerge them.
//!
//! Every failure starts with the component that broke: `[layout]` for the
//! partition and /var mount, `[bootc]` for bootc on that layout,
//! `[systemd-sysext]` or `[systemd-confext]` for an extension, and
//! `[test harness]` for tmt's files that the test moves and the test's own
//! state.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use bootc_blockdev::{Device, dps, list_dev_by_dir};
use camino::{Utf8Path, Utf8PathBuf};
use cap_std_ext::cap_std::{self, fs::Dir};
use fn_error_context::context;
use rustix::fs::{FlockOperation, flock};
use xshell::{Cmd, Shell, cmd};

use super::{host_status, reboot_count, tap_begin, tap_ok};

// The components a failure is reported against, besides the extension tools
const LAYOUT: &str = "layout";
const BOOTC: &str = "bootc";
const SYSTEMD: &str = "systemd";
const HARNESS: &str = "test harness";

const VAR_LABEL: &str = "bootc-var";
const VAR_PARTLABEL: &str = "bootc-test-var";
/// The unit of lsblk's START and of sysfs sizes. sfdisk counts in logical
/// sectors, so the disk's must be the same size.
const SECTOR_SIZE: u64 = 512;
const MIB: u64 = 1024 * 1024;
/// What the ESP keeps; the rest of it becomes /var
const ESP_MIB: u64 = 128;
/// mkfs.xfs needs 300M
const VAR_MIN_MIB: u64 = 300;
/// The most partitions a GPT holds by default
const MAX_PARTITIONS: u32 = 128;
const ESP_MNT: &str = "/run/bootc-test-esp";
const ESP_BACKUP: &str = "/run/bootc-test-esp-backup";
const VAR_MNT: &str = "/run/bootc-test-var";
/// Written to the original /var only; it must not show up on the new one
const OLD_VAR_MARKER: &str = "/var/bootc-test-old-var";
/// The SELinux labels of /usr and /etc before any merge, kept across reboots
const LABELS_FILE: &str = "/var/lib/bootc-test-labels.json";
/// Where an extension goes when it is replaced under a live overlay, outside
/// the tools' search paths
const REPLACED_DIR: &str = "/var/lib/bootc-test-replaced";
/// systemd-confext is part of systemd from this version on
const CONFEXT_SINCE: u32 = 254;
/// How long the last boot may take to settle before failed units are checked
const BOOT_WAIT_SECS: u32 = 300;

const EXT_NAME: &str = "bootc-test";

/// A kind of extension, and the one file the test's extension carries under
/// its hierarchy. Its tool's name is also the component it is reported as.
#[derive(Debug, PartialEq, Eq)]
struct Ext {
    tool: &'static str,
    hierarchy: &'static str,
    dir: &'static str,
    release_dir: &'static str,
    file: &'static str,
    /// The file's content, with `{version}` for the extension's version
    content: &'static str,
}

static SYSEXT: Ext = Ext {
    tool: "systemd-sysext",
    hierarchy: "/usr",
    dir: "/var/lib/extensions/bootc-test",
    release_dir: "usr/lib/extension-release.d",
    file: "/usr/bin/bootc-test-sysext",
    content: "#!/bin/sh\necho 'hello from the bootc-test sysext {version}'\n",
};

static CONFEXT: Ext = Ext {
    tool: "systemd-confext",
    hierarchy: "/etc",
    dir: "/var/lib/confexts/bootc-test",
    release_dir: "etc/extension-release.d",
    file: "/etc/bootc-test-confext.conf",
    content: "hello from the bootc-test confext {version}\n",
};

/// Before this version, merging gives the hierarchy the label of the
/// temporary directory it was merged from
/// (<https://github.com/systemd/systemd/issues/34387>, fixed by
/// <https://github.com/systemd/systemd/pull/35132>): user_tmp_t when merged
/// from a shell, tmpfs_t when merged by the service.
// TODO: a RHEL/CentOS Stream backport of systemd#35132 would keep the version
// at 252, so this gate can't tell; drop the exception once CentOS Stream 9
// ships the fix, and the test then checks the label like on newer systemd.
const KEEPS_LABEL_SINCE: u32 = 257;
const SHELL_MERGE_BUG_TYPE: &str = "user_tmp_t";
const SERVICE_MERGE_BUG_TYPE: &str = "tmpfs_t";

/// Fail, reporting the error against `component`, the part that broke.
macro_rules! fail_in {
    ($component:expr, $($fmt:tt)+) => {
        return Err(anyhow!("[{}] {}", $component, format_args!($($fmt)+)))
    };
}

impl Ext {
    fn content(&self, version: &str) -> String {
        self.content.replace("{version}", version)
    }

    fn service(&self) -> String {
        format!("{}.service", self.tool)
    }

    fn is_installed(&self) -> bool {
        std::env::var_os("PATH").is_some_and(|path| {
            std::env::split_paths(&path).any(|dir| dir.join(self.tool).is_file())
        })
    }
}

pub(crate) fn run(sh: &Shell) -> Result<()> {
    let r = match reboot_count().with_context(|| format!("[{HARNESS}] Reading the boot"))? {
        0 => first_boot(sh),
        1 => second_boot(sh),
        2 => third_boot(sh),
        n => Err(anyhow!("[{HARNESS}] Invalid TMT_REBOOT_COUNT {n}")),
    };
    if r.is_err() {
        // A /usr merged from a shell can lock tmt out (see check_label), so
        // unmerge before failing: tmt has to log in again to collect the
        // results. Not `extensions`, which can fail itself.
        for ext in [&SYSEXT, &CONFEXT].into_iter().filter(|e| e.is_installed()) {
            let tool = ext.tool;
            let err = match cmd!(sh, "{tool} unmerge").quiet().ignore_status().output() {
                Ok(o) if o.status.success() => continue,
                Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_owned(),
                Err(e) => e.to_string(),
            };
            println!(
                "{tool} unmerge after the failure failed too, tmt may not be able to log in: {err}"
            );
        }
    }
    r
}

/// Run a command, printing it and its output; on failure, report it against
/// `component`. Returns its stdout.
fn run_in(component: &str, cmd: Cmd<'_>) -> Result<String> {
    let shown = cmd.to_string();
    println!("$ {shown}");
    let out = cmd
        .quiet()
        .ignore_status()
        .output()
        .with_context(|| format!("[{component}] Running `{shown}`"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    for o in [stdout.trim_end(), stderr.trim_end()] {
        if !o.is_empty() {
            println!("{o}");
        }
    }
    let (status, stderr) = (out.status, stderr.trim());
    if !status.success() {
        fail_in!(component, "`{shown}` failed with {status}: {stderr}");
    }
    Ok(stdout)
}

/// The trimmed stdout of a command whose exit status doesn't matter.
fn output_of(cmd: Cmd<'_>) -> Result<String> {
    let out = cmd.quiet().ignore_status().output()?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The first column of each line, such as the unit names of `systemctl
/// list-units --plain --no-legend`.
fn first_column(s: &str) -> Vec<&str> {
    s.lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect()
}

/// The value of `key` in os-release(5) content.
fn os_release_value(content: &str, key: &str) -> Option<String> {
    content.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        (k == key).then(|| v.trim().trim_matches(['"', '\'']).to_owned())
    })
}

/// The version from the first line of `systemctl --version`.
fn parse_systemd_version(s: &str) -> Result<u32> {
    let mut words = s.split_whitespace();
    let (Some("systemd"), Some(version)) = (words.next(), words.next()) else {
        anyhow::bail!("Unexpected `systemctl --version` output: {s}");
    };
    version
        .parse()
        .with_context(|| format!("Parsing systemd version {version}"))
}

fn systemd_version(sh: &Shell) -> Result<u32> {
    parse_systemd_version(&cmd!(sh, "systemctl --version").quiet().read()?)
}

fn label_of(sh: &Shell, path: &str) -> Result<String> {
    Ok(cmd!(sh, "stat -c %C {path}").quiet().read()?)
}

/// The SELinux label of `hierarchy` before any merge.
#[context("[{HARNESS}] Reading the label of {hierarchy} from {LABELS_FILE}")]
fn saved_label(hierarchy: &str) -> Result<String> {
    let labels = fs::read_to_string(LABELS_FILE)?;
    let mut labels: HashMap<String, String> = serde_json::from_str(&labels)?;
    labels.remove(hierarchy).context("Missing")
}

/// The extensions to test: both, except on systemd older than CONFEXT_SINCE,
/// which has no systemd-confext. A missing tool is a failure otherwise.
fn extensions(sh: &Shell) -> Result<Vec<&'static Ext>> {
    if !SYSEXT.is_installed() {
        fail_in!(SYSEXT.tool, "systemd-sysext is not installed");
    }
    if CONFEXT.is_installed() {
        return Ok(vec![&SYSEXT, &CONFEXT]);
    }
    let version = systemd_version(sh)?;
    if version >= CONFEXT_SINCE {
        fail_in!(
            CONFEXT.tool,
            "systemd {version} should have systemd-confext (part of systemd since {CONFEXT_SINCE}), but it is not installed"
        );
    }
    Ok(vec![&SYSEXT])
}

fn diagnostics(sh: &Shell, ext: &Ext) {
    let (tool, service, hierarchy) = (ext.tool, ext.service(), ext.hierarchy);
    for cmd in [
        cmd!(sh, "{tool} status"),
        cmd!(sh, "systemctl status --no-pager {service}"),
        cmd!(sh, "journalctl -b --no-pager -u {service}"),
        cmd!(sh, "findmnt {hierarchy}"),
    ] {
        println!("--- {cmd}");
        match cmd.quiet().ignore_status().output() {
            Ok(o) => println!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            ),
            Err(e) => println!("{e}"),
        }
    }
}

/// A directory extension carrying one file, with `version` in its content.
/// The extension-release file must match the host's os-release for the tool
/// to take it.
#[context("[{}] Writing the {version} {EXT_NAME} extension to {}", ext.tool, ext.dir)]
fn make_extension(ext: &Ext, version: &str) -> Result<()> {
    let os_release = fs::read_to_string("/usr/lib/os-release")?;
    let [id, version_id] = ["ID", "VERSION_ID"].map(|k| os_release_value(&os_release, k));
    let (Some(id), Some(version_id)) = (id, version_id) else {
        anyhow::bail!("No ID or VERSION_ID in /usr/lib/os-release");
    };
    let dir = Path::new(ext.dir);
    let release_dir = dir.join(ext.release_dir);
    let file = dir.join(ext.file.trim_start_matches('/'));
    fs::create_dir_all(&release_dir)?;
    fs::create_dir_all(file.parent().expect("an absolute path"))?;
    fs::write(&file, ext.content(version))?;
    fs::set_permissions(&file, fs::Permissions::from_mode(0o755))?;
    fs::write(
        release_dir.join(format!("extension-release.{EXT_NAME}")),
        format!("ID={id}\nVERSION_ID={version_id}\n"),
    )?;
    Ok(())
}

/// Merging must leave the SELinux label of the hierarchy alone: confined
/// services can't use a /usr or /etc labeled as a temporary directory. On
/// CentOS Stream 9, a sysext merged from a shell labels /usr user_tmp_t, and
/// sshd then refuses logins ("chroot(/usr/share/empty.sshd): Permission
/// denied"). Known on systemd releases without the fix, as long as the label
/// is the one that bug gives for how the extension was merged
/// (`known_bug_type`); a failure otherwise. tmt and the harness have no
/// result that warns and still passes (a warn fails the plan), so a known
/// issue is only in the test's output.
fn check_label(sh: &Shell, ext: &Ext, known_bug_type: &str) -> Result<()> {
    let expected = saved_label(ext.hierarchy)?;
    let actual = label_of(sh, ext.hierarchy)?;
    if actual == expected {
        return Ok(());
    }
    let version = systemd_version(sh)?;
    let actual_type = actual.split(':').nth(2);
    let msg = format!(
        "merging relabeled {} from {expected} to {actual}, see https://github.com/systemd/systemd/issues/34387",
        ext.hierarchy
    );
    if version < KEEPS_LABEL_SINCE && actual_type == Some(known_bug_type) {
        let tool = ext.tool;
        println!("KNOWN ISSUE in systemd {version} (fixed in {KEEPS_LABEL_SINCE}): [{tool}] {msg}");
        Ok(())
    } else {
        fail_in!(ext.tool, "{msg}");
    }
}

/// Check that the `version` of the extension is merged. `known_bug_type`:
/// see check_label
fn check_merged(sh: &Shell, ext: &Ext, version: &str, known_bug_type: &str) -> Result<()> {
    let (tool, hierarchy, file) = (ext.tool, ext.hierarchy, ext.file);
    if !Path::new(file).exists() {
        diagnostics(sh, ext);
        fail_in!(
            tool,
            "{file} from the {EXT_NAME} extension is not visible under {hierarchy}; see the diagnostics above"
        );
    }
    let content = fs::read_to_string(file).with_context(|| format!("[{tool}] Reading {file}"))?;
    let (content, expected) = (content.trim(), ext.content(version));
    let expected = expected.trim();
    if content != expected {
        fail_in!(tool, "{file} holds '{content}', expected '{expected}'");
    }
    if ext == &SYSEXT {
        run_in(tool, cmd!(sh, "{file}"))?;
    }
    // The topmost mount, which findmnt lists last: on ostree /etc is a bind
    // mount, which the confext overlay goes on top of
    let fstypes = run_in(tool, cmd!(sh, "findmnt -n -o FSTYPE {hierarchy}"))?;
    let fstype = fstypes.lines().last().unwrap_or_default().trim();
    if fstype != "overlay" {
        fail_in!(tool, "{hierarchy} is {fstype}, expected the {tool} overlay");
    }
    check_label(sh, ext, known_bug_type)
}

fn check_unmerged(sh: &Shell, ext: &Ext) -> Result<()> {
    let (tool, hierarchy, file) = (ext.tool, ext.hierarchy, ext.file);
    if Path::new(file).exists() {
        diagnostics(sh, ext);
        fail_in!(
            tool,
            "{file} is still visible under {hierarchy} after unmerge"
        );
    }
    let expected = saved_label(hierarchy)?;
    let actual = label_of(sh, hierarchy)?;
    if actual != expected {
        fail_in!(
            tool,
            "{hierarchy} is labeled {actual} after unmerge, was {expected}"
        );
    }
    Ok(())
}

fn open_dir(path: &str) -> Result<Dir> {
    Dir::open_ambient_dir(path, cap_std::ambient_authority())
        .with_context(|| format!("Opening {path}"))
}

/// The root filesystem's partition, and the disk that holds it with its
/// partitions.
fn root_disk() -> Result<(Device, Device)> {
    let root = list_dev_by_dir(&open_dir("/sysroot")?)?;
    let disk = root.require_single_root()?;
    Ok((root, disk))
}

/// The `major:minor` of the filesystem `path` is on, as lsblk shows devices.
#[context("[{LAYOUT}] Inspecting {path}")]
fn dev_of(path: &str) -> Result<String> {
    let dev = fs::metadata(path)?.dev();
    let (major, minor) = (rustix::fs::major(dev), rustix::fs::minor(dev));
    Ok(format!("{major}:{minor}"))
}

/// /var must be the test's partition, by its type, name and label.
fn check_layout() -> Result<()> {
    let (_, disk) = root_disk().with_context(|| format!("[{LAYOUT}] Finding the root disk"))?;
    let Some(var) = disk.find_partition_of_type(dps::VAR) else {
        fail_in!(LAYOUT, "{} has no /var partition", disk.path());
    };
    let var_dev = dev_of("/var")?;
    let var_path = var.path();
    let partlabel = var.partlabel.as_deref().unwrap_or("none");
    let label = var.label.as_deref().unwrap_or("none");
    let maj_min = var.maj_min.as_deref().unwrap_or("?");
    println!(
        "/var is on {var_dev}; the /var partition is {var_path} ({maj_min}), name {partlabel}, label {label}"
    );
    if maj_min != var_dev {
        fail_in!(
            LAYOUT,
            "/var is on {var_dev}, not the {VAR_LABEL} partition {var_path}; is it listed in /etc/fstab?"
        );
    }
    if partlabel != VAR_PARTLABEL || label != VAR_LABEL {
        fail_in!(
            LAYOUT,
            "{var_path} is named {partlabel} and labeled {label}, expected {VAR_PARTLABEL} and {VAR_LABEL}"
        );
    }
    Ok(())
}

fn check_bootc(sh: &Shell) -> Result<()> {
    let st = host_status(sh).with_context(|| format!("[{BOOTC}] Reading bootc status"))?;
    if st.pointer("/status/booted").is_none_or(|v| v.is_null()) {
        fail_in!(BOOTC, "bootc status shows no booted deployment");
    }
    Ok(())
}

/// The directory of a tmt plan, which holds both its tree and its data.
fn plan_dir(tree: &Utf8Path, data: &Utf8Path) -> Utf8PathBuf {
    tree.components()
        .zip(data.components())
        .take_while(|(t, d)| t == d)
        .map(|(t, _)| t)
        .collect()
}

/// `dir` as an rsync source relative to /var, if it is under /var.
fn var_source(dir: &Utf8Path) -> Option<String> {
    let rel = dir.strip_prefix("/var").ok()?;
    (!rel.as_str().is_empty()).then(|| format!("/var/./{rel}"))
}

/// What tmt needs on the guest after a reboot, as rsync sources relative to
/// /var: this plan's directory, which holds the test tree, the plan's data
/// and the tests' own directories, and tmt's helper scripts
/// (TMT_SCRIPTS_DIR, which xtask sets).
fn tmt_sources() -> Result<Vec<String>> {
    let vars = ["TMT_TREE", "TMT_PLAN_DATA", "TMT_SCRIPTS_DIR"].map(|v| (v, std::env::var(v)));
    let missing: Vec<_> = vars
        .iter()
        .filter(|(_, r)| r.is_err())
        .map(|(v, _)| *v)
        .collect();
    let [(_, Ok(tree)), (_, Ok(data)), (_, Ok(scripts))] = vars else {
        fail_in!(
            HARNESS,
            "{} not set; run this test through `cargo xtask run-tmt`",
            missing.join(", ")
        );
    };
    let dirs = [plan_dir(tree.as_ref(), data.as_ref()), scripts.into()];
    println!("tmt's files: {dirs:?}");
    dirs.iter()
        .map(|d| match var_source(d) {
            Some(src) if d.is_dir() => Ok(src),
            _ => fail_in!(
                HARNESS,
                "{d} from tmt's environment is not a directory under /var, where the test expects tmt's files"
            ),
        })
        .collect()
}

/// Like test-composefs-xbootldr.nu, stop what could mount the ESP again while
/// it is rewritten, then unmount it. Only units that mount the ESP itself: on
/// ostree, boot.mount is a bind mount of the root filesystem's /boot, which
/// must stay.
fn release_esp(sh: &Shell, esp: &str) -> Result<()> {
    let esp_real = fs::canonicalize(esp).with_context(|| format!("[{LAYOUT}] Resolving {esp}"))?;
    let automounts = cmd!(
        sh,
        "systemctl list-units --all --type=automount --plain --no-legend --full"
    )
    .read()
    .with_context(|| format!("[{LAYOUT}] Listing automounts"))?;
    for automount in first_column(&automounts) {
        // Units listed but not loaded have no Where
        let target = output_of(cmd!(sh, "systemctl show -P Where {automount}"))?;
        if target.is_empty() {
            continue;
        }
        let mount = cmd!(sh, "systemd-escape -p --suffix=mount {target}")
            .read()
            .with_context(|| format!("[{LAYOUT}] Escaping {target}"))?;
        let what = output_of(cmd!(sh, "systemctl show -P What -- {mount}"))?;
        if !what.is_empty() && fs::canonicalize(&what).is_ok_and(|w| w == esp_real) {
            run_in(LAYOUT, cmd!(sh, "systemctl stop {automount} {mount}"))?;
        }
    }
    let targets = output_of(cmd!(sh, "findmnt -rn -o TARGET -S {esp}"))?;
    for target in targets.lines() {
        run_in(LAYOUT, cmd!(sh, "umount {target}"))?;
    }
    Ok(())
}

/// Where the shrunk ESP and the new /var partition go, in sectors.
#[derive(Debug, PartialEq, Eq)]
struct Repartition {
    esp_nr: u32,
    esp_start: u64,
    esp_sectors: u64,
    var_nr: u32,
    var_start: u64,
    var_sectors: u64,
}

/// Shrink the ESP to ESP_MIB and put the /var partition after it, in the rest
/// of its space, under the first partition number not in `used`.
fn plan_repartition(esp: &Device, used: &[u32]) -> Result<Repartition> {
    let Some(esp_nr) = esp.partn else {
        fail_in!(LAYOUT, "the ESP {} has no partition number", esp.path());
    };
    let Some(esp_start) = esp.start else {
        fail_in!(LAYOUT, "the ESP {} has no start sector", esp.path());
    };
    let esp_sectors = ESP_MIB * MIB / SECTOR_SIZE;
    let size = esp.size / SECTOR_SIZE;
    let Some(var_sectors) = size
        .checked_sub(esp_sectors)
        .filter(|s| s * SECTOR_SIZE >= VAR_MIN_MIB * MIB)
    else {
        fail_in!(
            LAYOUT,
            "the ESP {} has {size} sectors, too few to make a {VAR_MIN_MIB}M /var out of",
            esp.path()
        );
    };
    let Some(var_nr) = (1..=MAX_PARTITIONS).find(|n| !used.contains(n)) else {
        fail_in!(LAYOUT, "no free partition number for /var");
    };
    Ok(Repartition {
        esp_nr,
        esp_start,
        esp_sectors,
        var_nr,
        var_start: esp_start + esp_sectors,
        var_sectors,
    })
}

/// The repartitioning counts in SECTOR_SIZE units, which sfdisk only takes
/// if they are the disk's logical sectors.
fn check_sector_size(disk: &Device) -> Result<()> {
    let path = format!("/sys/class/block/{}/queue/logical_block_size", disk.name);
    let size = fs::read_to_string(&path).with_context(|| format!("[{LAYOUT}] Reading {path}"))?;
    let size: u64 = size
        .trim()
        .parse()
        .with_context(|| format!("[{LAYOUT}] Parsing {path}"))?;
    if size != SECTOR_SIZE {
        fail_in!(
            LAYOUT,
            "{} has {size}-byte logical sectors, the test only handles {SECTOR_SIZE}",
            disk.path()
        );
    }
    Ok(())
}

/// Hold the disk's lock against systemd-udevd, like `udevadm lock`: udev
/// doesn't probe a disk while someone else holds it.
#[context("[{LAYOUT}] Locking {disk}")]
fn lock_disk(disk: &str) -> Result<File> {
    let f = File::open(disk)?;
    flock(&f, FlockOperation::LockExclusive)?;
    Ok(f)
}

/// Shrink the ESP and put an empty /var partition after it, in the rest of
/// its space. Returns the new partition's device.
fn make_var_partition(sh: &Shell, disk: &mut Device) -> Result<String> {
    let disk_path = disk.path();
    check_sector_size(disk)?;
    let esp = disk
        .find_partition_of_esp()
        .with_context(|| format!("[{LAYOUT}] Finding the ESP"))?
        .clone();
    let esp_path = esp.path();
    let (Some(esp_uuid), Some(esp_partuuid)) = (esp.uuid.as_deref(), esp.partuuid.as_deref())
    else {
        fail_in!(
            LAYOUT,
            "the ESP {esp_path} has no filesystem UUID or PARTUUID"
        );
    };
    let used: Vec<u32> = disk
        .children
        .iter()
        .flatten()
        .filter_map(|p| p.partn)
        .collect();
    let r = plan_repartition(&esp, &used)?;
    println!("Shrinking the ESP {esp_path} to {ESP_MIB}M for a /var partition after it: {r:?}");

    release_esp(sh, &esp_path)?;
    fs::create_dir_all(ESP_MNT).with_context(|| format!("[{LAYOUT}] Creating {ESP_MNT}"))?;
    run_in(LAYOUT, cmd!(sh, "mount {esp_path} {ESP_MNT}"))?;
    run_in(LAYOUT, cmd!(sh, "cp -a -T {ESP_MNT} {ESP_BACKUP}"))?;
    run_in(LAYOUT, cmd!(sh, "umount {ESP_MNT}"))?;

    let (esp_type, var_type) = (dps::ESP, dps::VAR);
    let esp_spec = format!(
        "start={}, size={}, type={esp_type}",
        r.esp_start, r.esp_sectors
    );
    let var_spec = format!(
        "start={}, size={}, type={var_type}, name={VAR_PARTLABEL}",
        r.var_start, r.var_sectors
    );
    {
        // As in test-composefs-xbootldr.nu: root is mounted, so update the
        // kernel's partitions one at a time, under the disk's lock.
        let _lock = lock_disk(&disk_path)?;
        let (esp_nr, var_nr) = (r.esp_nr.to_string(), r.var_nr.to_string());
        let sfdisk = |nr: &str, spec: &str| {
            let c = cmd!(sh, "sfdisk --lock=no --no-reread -N {nr} {disk_path}");
            run_in(LAYOUT, c.stdin(spec))
        };
        sfdisk(&esp_nr, &esp_spec)?;
        sfdisk(&var_nr, &var_spec)?;
        run_in(LAYOUT, cmd!(sh, "partx -u --nr {esp_nr} {disk_path}"))?;
        run_in(LAYOUT, cmd!(sh, "partx -a --nr {var_nr} {disk_path}"))?;
    }
    run_in(LAYOUT, cmd!(sh, "udevadm settle"))?;

    disk.refresh()
        .with_context(|| format!("[{LAYOUT}] Listing {disk_path} after repartitioning"))?;
    for (nr, start, sectors) in [
        (r.esp_nr, r.esp_start, r.esp_sectors),
        (r.var_nr, r.var_start, r.var_sectors),
    ] {
        let Ok(p) = disk.find_device_by_partno(nr) else {
            fail_in!(
                LAYOUT,
                "the kernel doesn't know partition {nr} of {disk_path} after repartitioning"
            );
        };
        let (path, actual_start, actual) = (p.path(), p.start, p.size / SECTOR_SIZE);
        if actual_start != Some(start) || actual != sectors {
            fail_in!(
                LAYOUT,
                "the kernel has {path} at start {actual_start:?}, {actual} sectors, expected {start} and {sectors}"
            );
        }
    }
    let partuuid = disk.find_device_by_partno(r.esp_nr)?.partuuid.as_deref();
    if partuuid != Some(esp_partuuid) {
        fail_in!(
            LAYOUT,
            "the ESP's PARTUUID changed from {esp_partuuid} to {partuuid:?}"
        );
    }
    let var = disk.find_device_by_partno(r.var_nr)?;
    let var_path = var.path();
    let actual_type = var.parttype.as_deref().unwrap_or_default();
    if !actual_type.eq_ignore_ascii_case(var_type) {
        fail_in!(
            LAYOUT,
            "{var_path} has the type {actual_type}, not the /var partition type {var_type}"
        );
    }

    // Keep the ESP's filesystem UUID, in case something refers to it.
    let volume_id = esp_uuid.replace('-', "");
    run_in(
        LAYOUT,
        cmd!(
            sh,
            "mkfs.vfat -F 32 -n EFI-SYSTEM -i {volume_id} {esp_path}"
        ),
    )?;
    run_in(LAYOUT, cmd!(sh, "udevadm settle"))?;
    run_in(LAYOUT, cmd!(sh, "mount {esp_path} {ESP_MNT}"))?;
    run_in(LAYOUT, cmd!(sh, "cp -r -T {ESP_BACKUP} {ESP_MNT}"))?;
    run_in(LAYOUT, cmd!(sh, "umount {ESP_MNT}"))?;
    fs::remove_dir_all(ESP_BACKUP).with_context(|| format!("[{LAYOUT}] Removing {ESP_BACKUP}"))?;

    run_in(LAYOUT, cmd!(sh, "mkfs.xfs -q -L {VAR_LABEL} {var_path}"))?;
    run_in(LAYOUT, cmd!(sh, "sfdisk -l {disk_path}"))?;
    Ok(var_path)
}

fn first_boot(sh: &Shell) -> Result<()> {
    tap_begin("systemd-sysext and systemd-confext on a separate, initially empty /var");

    let (root, mut disk) =
        root_disk().with_context(|| format!("[{LAYOUT}] Finding the root disk"))?;
    println!("Root is {} on {}", root.path(), disk.path());
    let var_dev = make_var_partition(sh, &mut disk)?;

    // Carry over tmt's files and nothing else, with their SELinux labels.
    let srcs = tmt_sources()?;
    fs::create_dir_all(VAR_MNT).with_context(|| format!("[{LAYOUT}] Creating {VAR_MNT}"))?;
    run_in(LAYOUT, cmd!(sh, "mount {var_dev} {VAR_MNT}"))?;
    let selinux = cmd!(sh, "selinuxenabled")
        .quiet()
        .ignore_status()
        .output()
        .with_context(|| format!("[{LAYOUT}] Running selinuxenabled"))?;
    if selinux.status.success() {
        run_in(LAYOUT, cmd!(sh, "chcon --reference=/var {VAR_MNT}"))?;
    }
    let dest = format!("{VAR_MNT}/");
    run_in(HARNESS, cmd!(sh, "rsync -aRX {srcs...} {dest}"))?;
    run_in(LAYOUT, cmd!(sh, "umount {VAR_MNT}"))?;

    fs::write(OLD_VAR_MARKER, "")
        .with_context(|| format!("[{LAYOUT}] Writing {OLD_VAR_MARKER}"))?;
    // No nofail: it doesn't help, boot still waits for /var's device
    // without a time limit, and tmt times out on the reboot.
    OpenOptions::new()
        .create(true)
        .append(true)
        .open("/etc/fstab")
        .and_then(|mut f| writeln!(f, "LABEL={VAR_LABEL} /var xfs defaults 0 0"))
        .and_then(|()| fs::read_to_string("/etc/fstab"))
        .map(|fstab| println!("{fstab}"))
        .with_context(|| format!("[{LAYOUT}] Adding /var to /etc/fstab"))?;

    cmd!(sh, "tmt-reboot")
        .run()
        .with_context(|| format!("[{HARNESS}] Requesting a reboot"))?;
    Ok(())
}

fn second_boot(sh: &Shell) -> Result<()> {
    check_layout()?;
    if Path::new(OLD_VAR_MARKER).exists() {
        fail_in!(
            LAYOUT,
            "{OLD_VAR_MARKER} is on the new /var, so it is not the empty partition"
        );
    }
    for ext in [&SYSEXT, &CONFEXT] {
        let parent = Path::new(ext.dir).parent().expect("an absolute path");
        if parent.exists() {
            fail_in!(
                LAYOUT,
                "{} already exists on the new /var",
                parent.display()
            );
        }
    }
    check_bootc(sh)?;

    let labels: HashMap<&str, String> = ["/usr", "/etc"]
        .into_iter()
        .map(|h| Ok((h, label_of(sh, h)?)))
        .collect::<Result<_>>()?;
    let labels = serde_json::to_string(&labels)?;
    fs::write(LABELS_FILE, &labels)
        .with_context(|| format!("[{HARNESS}] Writing {LABELS_FILE}"))?;
    let version = systemd_version(sh)?;
    println!("systemd {version}, labels before merging: {labels}");
    let exts = extensions(sh)?;
    if !exts.contains(&&CONFEXT) {
        println!(
            "SKIP [systemd-confext] systemd {version} has no systemd-confext (part of systemd since {CONFEXT_SINCE}); testing the sysext only"
        );
    }

    for ext in &exts {
        let tool = ext.tool;
        make_extension(ext, "v1")?;
        run_in(tool, cmd!(sh, "{tool} merge"))?;
        check_merged(sh, ext, "v1", SHELL_MERGE_BUG_TYPE)?;
        // bootc still works with the hierarchy overlaid
        check_bootc(sh)?;

        run_in(tool, cmd!(sh, "{tool} unmerge"))?;
        check_unmerged(sh, ext)?;

        // Refresh a live overlay: replace the merged extension with a new
        // version, which only a refresh makes visible.
        run_in(tool, cmd!(sh, "{tool} merge"))?;
        check_merged(sh, ext, "v1", SHELL_MERGE_BUG_TYPE)?;
        let replaced = Path::new(REPLACED_DIR).join(tool);
        fs::create_dir_all(REPLACED_DIR)
            .and_then(|()| fs::rename(ext.dir, &replaced))
            .with_context(|| format!("[{tool}] Moving {} to {REPLACED_DIR}", ext.dir))?;
        make_extension(ext, "v2")?;
        run_in(tool, cmd!(sh, "{tool} refresh"))?;
        check_merged(sh, ext, "v2", SHELL_MERGE_BUG_TYPE)?;
        fs::remove_dir_all(&replaced)
            .with_context(|| format!("[{tool}] Removing {}", replaced.display()))?;
        // Unmerge again before tmt logs in for the reboot (see check_label),
        // and leave merging to the service from here on.
        run_in(tool, cmd!(sh, "{tool} unmerge"))?;
        check_unmerged(sh, ext)?;
    }

    // Enable both services before either merges: a merged confext makes /etc
    // read-only.
    let services: Vec<_> = exts.iter().map(|e| e.service()).collect();
    run_in(SYSTEMD, cmd!(sh, "systemctl enable {services...}"))?;
    for ext in &exts {
        let service = ext.service();
        run_in(ext.tool, cmd!(sh, "systemctl start {service}"))?;
        check_merged(sh, ext, "v2", SERVICE_MERGE_BUG_TYPE)?;
    }

    cmd!(sh, "tmt-reboot")
        .run()
        .with_context(|| format!("[{HARNESS}] Requesting a reboot"))?;
    Ok(())
}

/// No unit may fail in a boot with the extensions merged. If only bootc's own
/// failed, that is reported as `[bootc]`, otherwise against the extension
/// most likely to have caused it: the confext, which makes /etc read-only, if
/// there is one.
fn check_failed_units(sh: &Shell) -> Result<()> {
    let exts = extensions(sh)?;
    let blamed = exts.last().expect("at least the sysext").tool;
    // Units still starting can fail later, so wait for the boot to settle
    // first; degraded means some failed, which is checked below.
    let wait = BOOT_WAIT_SECS.to_string();
    let state = output_of(cmd!(
        sh,
        "timeout {wait} systemctl is-system-running --wait"
    ))?;
    if !matches!(state.as_str(), "running" | "degraded") {
        let jobs = output_of(cmd!(sh, "systemctl list-jobs --no-pager"))?;
        fail_in!(
            blamed,
            "the boot with the extensions merged didn't settle within {BOOT_WAIT_SECS}s, systemd is '{state}':\n{jobs}"
        );
    }
    let failed = cmd!(
        sh,
        "systemctl list-units --failed --plain --no-legend --full"
    )
    .read()
    .with_context(|| format!("[{SYSTEMD}] Listing failed units"))?;
    let failed = first_column(&failed);
    if failed.is_empty() {
        return Ok(());
    }
    let mut logs = Vec::new();
    for unit in &failed {
        let log = output_of(cmd!(sh, "journalctl -b --no-pager -n 5 -u {unit}"))?;
        logs.push(format!("--- {unit}\n{log}"));
    }
    let component = if failed.iter().all(|u| u.starts_with("bootc")) {
        BOOTC
    } else {
        blamed
    };
    let merged: Vec<_> = exts.iter().map(|e| e.tool).collect();
    fail_in!(
        component,
        "{} failed in a boot with {} merged:\n{}",
        failed.join(", "),
        merged.join(" and "),
        logs.join("\n")
    );
}

fn third_boot(sh: &Shell) -> Result<()> {
    check_layout()?;
    let exts = extensions(sh)?;
    for ext in &exts {
        let service = ext.service();
        let state = output_of(cmd!(sh, "systemctl is-active {service}"))?;
        if state != "active" {
            diagnostics(sh, ext);
            fail_in!(ext.tool, "{service} is {state} after boot, not active");
        }
        check_merged(sh, ext, "v2", SERVICE_MERGE_BUG_TYPE)?;
    }
    check_bootc(sh)?;
    check_failed_units(sh)?;

    for ext in &exts {
        let service = ext.service();
        run_in(ext.tool, cmd!(sh, "systemctl stop {service}"))?;
        check_unmerged(sh, ext)?;
    }

    tap_ok();
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn test_os_release_value() {
        let content = "NAME=\"CentOS Stream\"\nID=\"centos\"\nVERSION_ID='10'\nID_LIKE=rhel\n";
        let cases = [
            ("ID", Some("centos")),
            ("VERSION_ID", Some("10")),
            ("ID_LIKE", Some("rhel")),
            ("VERSION", None),
        ];
        for (key, expected) in cases {
            assert_eq!(os_release_value(content, key).as_deref(), expected, "{key}");
        }
    }

    #[test]
    fn test_parse_systemd_version() {
        let cases = [
            ("systemd 252 (252-51.el9)", Some(252)),
            ("systemd 257 (257-9.el10)\n+PAM +AUDIT", Some(257)),
            ("udev 252", None),
            ("systemd", None),
            ("systemd 25x", None),
        ];
        for (s, expected) in cases {
            assert_eq!(parse_systemd_version(s).ok(), expected, "{s}");
        }
    }

    #[test]
    fn test_plan_dir() {
        let cases = [
            (
                "/var/ARTIFACTS/run/plans/x/tree",
                "/var/ARTIFACTS/run/plans/x/data",
                "/var/ARTIFACTS/run/plans/x",
            ),
            ("/var/a/b", "/var/a/b", "/var/a/b"),
            ("/var/a", "/run/b", "/"),
        ];
        for (tree, data, expected) in cases {
            assert_eq!(
                plan_dir(tree.into(), data.into()),
                expected,
                "{tree} {data}"
            );
        }
    }

    #[test]
    fn test_var_source() {
        let cases = [
            ("/var/tmp/tmt/plan", Some("/var/./tmp/tmt/plan")),
            ("/var/lib/tmt/scripts", Some("/var/./lib/tmt/scripts")),
            ("/var", None),
            ("/var/", None),
            ("/variable/x", None),
            ("/run/tmt", None),
        ];
        for (dir, expected) in cases {
            assert_eq!(var_source(dir.into()).as_deref(), expected, "{dir}");
        }
    }

    #[test]
    fn test_first_column() {
        let out = "a.automount loaded active\n\nb.service  loaded failed\n";
        assert_eq!(first_column(out), ["a.automount", "b.service"]);
    }

    fn esp(size_mib: u64) -> Device {
        serde_json::from_value(json!({
            "name": "vda2",
            "partn": 2,
            "start": 4096,
            "size": size_mib * MIB,
        }))
        .unwrap()
    }

    #[test]
    fn test_plan_repartition() {
        let r = plan_repartition(&esp(512), &[1, 2, 3]).unwrap();
        let esp_sectors = 128 * 2048;
        assert_eq!(
            r,
            Repartition {
                esp_nr: 2,
                esp_start: 4096,
                esp_sectors,
                var_nr: 4,
                var_start: 4096 + esp_sectors,
                var_sectors: 384 * 2048,
            }
        );
        // The first free number, not the next one
        assert_eq!(plan_repartition(&esp(512), &[1, 2, 4]).unwrap().var_nr, 3);
        // Too small for /var once the ESP keeps its share
        let e = plan_repartition(&esp(ESP_MIB + VAR_MIN_MIB - 1), &[2]).unwrap_err();
        assert!(e.to_string().starts_with("[layout] "), "{e}");
        assert!(plan_repartition(&esp(ESP_MIB + VAR_MIN_MIB), &[2]).is_ok());
        let all: Vec<u32> = (1..=MAX_PARTITIONS).collect();
        assert!(plan_repartition(&esp(512), &all).is_err());
    }
}
