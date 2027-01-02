//! # Implementation of container build lints
//!
//! This module implements `bootc container lint`.

// Unfortunately needed here to work with linkme
#![allow(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env::consts::ARCH;
use std::fmt::{Display, Write as WriteFmt};
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::{Context as _, Result};
use bootc_utils::PathQuotedDisplay;
use camino::{Utf8Path, Utf8PathBuf};
use cap_std::fs::Dir;
use cap_std_ext::cap_std;
use cap_std_ext::cap_std::fs::MetadataExt;
use cap_std_ext::dirext::WalkConfiguration;
use cap_std_ext::dirext::{CapStdExtDirExt as _, WalkComponent};
use fn_error_context::context;
use indoc::indoc;
use linkme::distributed_slice;
use ostree_ext::ostree_prepareroot;
use serde::Serialize;

use crate::bootc_composefs::boot::EFI_LINUX;
use crate::bootc_composefs::image::{defaults_to_composefs_backend, is_composefs_native};

/// Create a default WalkConfiguration with noxdev enabled.
///
/// This ensures we skip directory mount points when walking,
/// which is important to avoid descending into bind mounts, tmpfs, etc.
/// Note that non-directory mount points (e.g. bind-mounted regular files)
/// will still be visited.
fn walk_configuration() -> WalkConfiguration<'static> {
    WalkConfiguration::default().noxdev()
}

/// Reference to embedded default baseimage content that should exist.
const BASEIMAGE_REF: &str = "usr/share/doc/bootc/baseimage/base";
// https://systemd.io/API_FILE_SYSTEMS/ with /var added for us
const API_DIRS: &[&str] = &["dev", "proc", "sys", "run", "tmp", "var"];

/// Where `bootc install` looks for an ostree repository embedded in the image.
const EMBEDDED_OSTREE_REPO: &str = "ostree/repo";

/// Only output this many items by default
const DEFAULT_TRUNCATED_OUTPUT: NonZeroUsize = const { NonZeroUsize::new(5).unwrap() };

/// A lint check has failed.
#[derive(thiserror::Error, Debug)]
struct LintError(String);

/// The outer error is for unexpected fatal runtime problems; the
/// inner error is for the lint failing in an expected way.
type LintResult = Result<std::result::Result<(), LintError>>;

/// Everything is OK - we didn't encounter a runtime error, and
/// the targeted check passed.
fn lint_ok() -> LintResult {
    Ok(Ok(()))
}

/// We successfully found a lint failure.
fn lint_err(msg: impl AsRef<str>) -> LintResult {
    Ok(Err(LintError::new(msg)))
}

impl std::fmt::Display for LintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl LintError {
    fn new(msg: impl AsRef<str>) -> Self {
        Self(msg.as_ref().to_owned())
    }
}

#[derive(Debug, Default)]
struct LintExecutionConfig {
    no_truncate: bool,
}

type LintFn = fn(&Dir, config: &LintExecutionConfig) -> LintResult;
type LintRecursiveResult = LintResult;
type LintRecursiveFn = fn(&WalkComponent, config: &LintExecutionConfig) -> LintRecursiveResult;
/// A lint can either operate as it pleases on a target root, or it
/// can be recursive.
#[derive(Debug)]
enum LintFnTy {
    /// A lint that doesn't traverse the whole filesystem
    Regular(LintFn),
    /// A recursive lint
    Recursive(LintRecursiveFn),
}
#[distributed_slice]
pub(crate) static LINTS: [Lint];

/// The classification of a lint type.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
enum LintType {
    /// If this fails, it is known to be fatal - the system will not install or
    /// is effectively guaranteed to fail at runtime.
    Fatal,
    /// This is not a fatal problem, but something you likely want to fix.
    Warning,
}

#[derive(Debug, Copy, Clone)]
pub(crate) enum WarningDisposition {
    AllowWarnings,
    FatalWarnings,
}

#[derive(Debug, Copy, Clone, Serialize, PartialEq, Eq)]
pub(crate) enum RootType {
    Running,
    Alternative,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
struct Lint {
    name: &'static str,
    #[serde(rename = "type")]
    ty: LintType,
    #[serde(skip)]
    f: LintFnTy,
    description: &'static str,
    // Set if this only applies to a specific root type.
    #[serde(skip_serializing_if = "Option::is_none")]
    root_type: Option<RootType>,
}

// We require lint names to be unique, so we can just compare based on those.
impl PartialEq for Lint {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
    }
}
impl Eq for Lint {}

impl std::hash::Hash for Lint {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.name.hash(state);
    }
}

impl PartialOrd for Lint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Lint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.name.cmp(other.name)
    }
}

impl Lint {
    pub(crate) const fn new_fatal(
        name: &'static str,
        description: &'static str,
        f: LintFn,
    ) -> Self {
        Lint {
            name,
            ty: LintType::Fatal,
            f: LintFnTy::Regular(f),
            description,
            root_type: None,
        }
    }

    pub(crate) const fn new_warning(
        name: &'static str,
        description: &'static str,
        f: LintFn,
    ) -> Self {
        Lint {
            name,
            ty: LintType::Warning,
            f: LintFnTy::Regular(f),
            description,
            root_type: None,
        }
    }

    const fn set_root_type(mut self, v: RootType) -> Self {
        self.root_type = Some(v);
        self
    }
}

pub(crate) fn lint_list(output: impl std::io::Write) -> Result<()> {
    // Dump in yaml format by default, it's readable enough
    serde_yaml::to_writer(output, &*LINTS)?;
    Ok(())
}

#[derive(Debug)]
struct LintExecutionResult {
    warnings: usize,
    passed: usize,
    skipped: usize,
    fatal: usize,
}

// Helper function to format items with optional truncation
fn format_items<T>(
    config: &LintExecutionConfig,
    header: &str,
    items: impl Iterator<Item = T>,
    o: &mut String,
) -> Result<()>
where
    T: Display,
{
    let mut items = items.into_iter();
    if config.no_truncate {
        let Some(first) = items.next() else {
            return Ok(());
        };
        writeln!(o, "{header}:")?;
        writeln!(o, "  {first}")?;
        for item in items {
            writeln!(o, "  {item}")?;
        }
        return Ok(());
    } else {
        let Some((samples, rest)) = bootc_utils::collect_until(items, DEFAULT_TRUNCATED_OUTPUT)
        else {
            return Ok(());
        };
        writeln!(o, "{header}:")?;
        for item in samples {
            writeln!(o, "  {item}")?;
        }
        if rest > 0 {
            writeln!(o, "  ...and {rest} more")?;
        }
    }
    Ok(())
}

// Helper to build a lint error message from multiple sections.
// The closure `build_message_fn` is responsible for calling `format_items`
// to populate the message buffer.
fn format_lint_err_from_items<T>(
    config: &LintExecutionConfig,
    header: &str,
    items: impl Iterator<Item = T>,
) -> LintResult
where
    T: Display,
{
    let mut msg = String::new();
    // SAFETY: Writing to a string can't fail
    format_items(config, header, items, &mut msg).unwrap();
    lint_err(msg)
}

fn lint_inner<'skip>(
    root: &Dir,
    root_type: RootType,
    config: &LintExecutionConfig,
    skip: impl IntoIterator<Item = &'skip str>,
    mut output: impl std::io::Write,
) -> Result<LintExecutionResult> {
    let mut fatal = 0usize;
    let mut warnings = 0usize;
    let mut passed = 0usize;
    let skip: std::collections::HashSet<_> = skip.into_iter().collect();
    let (mut applicable_lints, skipped_lints): (Vec<_>, Vec<_>) = LINTS.iter().partition(|lint| {
        if skip.contains(lint.name) {
            return false;
        }
        if let Some(lint_root_type) = lint.root_type {
            if lint_root_type != root_type {
                return false;
            }
        }
        true
    });
    // SAFETY: Length must be smaller.
    let skipped = skipped_lints.len();
    // Default to predictablility here
    applicable_lints.sort_by(|a, b| a.name.cmp(b.name));
    // Split the lints by type
    let (nonrec_lints, recursive_lints): (Vec<_>, Vec<_>) = applicable_lints
        .into_iter()
        .partition(|lint| matches!(lint.f, LintFnTy::Regular(_)));
    let mut results = Vec::new();
    for lint in nonrec_lints {
        let f = match lint.f {
            LintFnTy::Regular(f) => f,
            LintFnTy::Recursive(_) => unreachable!(),
        };
        results.push((lint, f(&root, &config)));
    }

    let mut recursive_lints = BTreeSet::from_iter(recursive_lints);
    let mut recursive_errors = BTreeMap::new();
    root.walk(
        &walk_configuration().path_base(Path::new("/")),
        |e| -> std::io::Result<_> {
            // If there's no recursive lints, we're done!
            if recursive_lints.is_empty() {
                return Ok(ControlFlow::Break(()));
            }
            // Keep track of any errors we caught while iterating over
            // the recursive lints.
            let mut this_iteration_errors = Vec::new();
            // Call each recursive lint on this directory entry.
            for &lint in recursive_lints.iter() {
                let f = match &lint.f {
                    // SAFETY: We know this set only holds recursive lints
                    LintFnTy::Regular(_) => unreachable!(),
                    LintFnTy::Recursive(f) => f,
                };
                // Keep track of the error if we found one
                match f(e, &config) {
                    Ok(Ok(())) => {}
                    o => this_iteration_errors.push((lint, o)),
                }
            }
            // For each recursive lint that errored, remove it from
            // the set that we will continue running.
            for (lint, err) in this_iteration_errors {
                recursive_lints.remove(lint);
                recursive_errors.insert(lint, err);
            }
            Ok(ControlFlow::Continue(()))
        },
    )?;
    // Extend our overall result set with the recursive-lint errors.
    results.extend(recursive_errors);
    // Any recursive lint still in this list succeeded.
    results.extend(recursive_lints.into_iter().map(|lint| (lint, lint_ok())));
    for (lint, r) in results {
        let name = lint.name;
        let r = match r {
            Ok(r) => r,
            Err(e) => {
                return Err(e.context(format!("Unexpected runtime error running lint {name}")));
            }
        };

        if let Err(e) = r {
            match lint.ty {
                LintType::Fatal => {
                    writeln!(output, "Failed lint: {name}: {e}")?;
                    fatal += 1;
                }
                LintType::Warning => {
                    writeln!(output, "Lint warning: {name}: {e}")?;
                    warnings += 1;
                }
            }
        } else {
            // We'll be quiet for now
            tracing::debug!("OK {name} (type={:?})", lint.ty);
            passed += 1;
        }
    }

    Ok(LintExecutionResult {
        passed,
        skipped,
        warnings,
        fatal,
    })
}

#[context("Linting")]
pub(crate) fn lint<'skip>(
    root: &Dir,
    warning_disposition: WarningDisposition,
    root_type: RootType,
    skip: impl IntoIterator<Item = &'skip str>,
    mut output: impl std::io::Write,
    no_truncate: bool,
) -> Result<()> {
    let config = LintExecutionConfig { no_truncate };
    let r = lint_inner(root, root_type, &config, skip, &mut output)?;
    writeln!(output, "Checks passed: {}", r.passed)?;
    if r.skipped > 0 {
        writeln!(output, "Checks skipped: {}", r.skipped)?;
    }
    let fatal = if matches!(warning_disposition, WarningDisposition::FatalWarnings) {
        r.fatal + r.warnings
    } else {
        r.fatal
    };
    if r.warnings > 0 {
        writeln!(output, "Warnings: {}", r.warnings)?;
    }
    if fatal > 0 {
        anyhow::bail!("Checks failed: {}", fatal)
    }
    Ok(())
}

/// check for the existence of the /var/run directory
/// if it exists we need to check that it links to /run if not error
#[distributed_slice(LINTS)]
static LINT_VAR_RUN: Lint = Lint::new_fatal(
    "var-run",
    "Check for /var/run being a physical directory; this is always a bug.",
    check_var_run,
);
fn check_var_run(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    if let Some(meta) = root.symlink_metadata_optional("var/run")? {
        if !meta.is_symlink() {
            return lint_err("Not a symlink: var/run");
        }
    }
    lint_ok()
}

#[distributed_slice(LINTS)]
static LINT_BUILDAH_INJECTED: Lint = Lint::new_warning(
    "buildah-injected",
    indoc::indoc! { "
        Check for an invalid /etc/hostname or /etc/resolv.conf that may have been injected by
        a container build system." },
    check_buildah_injected,
)
// This one doesn't make sense to run looking at the running root,
// because we do expect /etc/hostname to be injected as
.set_root_type(RootType::Alternative);
fn check_buildah_injected(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    const RUNTIME_INJECTED: &[&str] = &["etc/hostname", "etc/resolv.conf"];
    for ent in RUNTIME_INJECTED {
        if let Some(meta) = root.symlink_metadata_optional(ent)? {
            if meta.is_file() && meta.size() == 0 {
                return lint_err(format!(
                    "/{ent} is an empty file; this may have been synthesized by a container runtime."
                ));
            }
        }
    }
    lint_ok()
}

#[distributed_slice(LINTS)]
static LINT_MACHINE_ID: Lint = Lint::new_warning(
    "machine-id",
    indoc! { r#"
Check that the image does not contain a machine ID. The ID must be unique per
system, but every system installed from the image would share it.

/etc/machine-id should be missing, empty, or contain `uninitialized`. In all
three cases systemd generates an ID at boot. Only a missing file or
`uninitialized` counts as a first boot for `ConditionFirstBoot=`. See
machine-id(5).

/var/lib/dbus/machine-id should be missing, empty, or a symlink, because systemd
copies the D-Bus machine ID when /etc/machine-id has none.
"# },
    check_machine_id,
);
/// Look up `path` without following a symlink in any component.
///
/// Returns `None` when the path or any of its parents is missing or is a
/// symlink, or when a parent is not a directory. The per-machine state lints
/// use this because they assume a symlinked path points at runtime state,
/// and because cap-std refuses to resolve absolute symlinks, which would
/// otherwise abort the lint run. A parent that is not a directory would
/// abort it too, with ENOTDIR.
fn symlink_metadata_no_symlinks(
    root: &Dir,
    path: &Utf8Path,
) -> Result<Option<cap_std::fs::Metadata>> {
    let mut prefix = Utf8PathBuf::new();
    let mut meta: Option<cap_std::fs::Metadata> = None;
    for component in path.components() {
        if meta.as_ref().is_some_and(|m| !m.is_dir()) {
            return Ok(None);
        }
        prefix.push(component);
        match root.symlink_metadata_optional(&prefix)? {
            Some(m) if !m.is_symlink() => meta = Some(m),
            _ => return Ok(None),
        }
    }
    Ok(meta)
}

/// Whether machine-id file contents leave the ID for systemd to generate.
/// These are the only unset states systemd's reader accepts: a zero-length
/// file, or `uninitialized` with or without its newline. Anything else,
/// whitespace included, is either an ID or invalid content.
fn machine_id_is_unset(contents: &[u8]) -> bool {
    matches!(contents, b"" | b"uninitialized" | b"uninitialized\n")
}
fn check_machine_id(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    const PATHS: &[&str] = &["etc/machine-id", "var/lib/dbus/machine-id"];
    let mut found = Vec::new();
    for path in PATHS {
        // Symlinks are assumed to point at runtime state (for example
        // /run, or /etc/machine-id for the D-Bus path), so only regular
        // files reached without a symlink are checked.
        let Some(meta) = symlink_metadata_no_symlinks(root, Utf8Path::new(path))? else {
            continue;
        };
        if meta.is_file() && !machine_id_is_unset(&root.read(path)?) {
            found.push(format!("/{path}"));
        }
    }
    if found.is_empty() {
        return lint_ok();
    }
    let header = "Found a machine ID (or invalid content) that every system installed from this image \
                  would share; remove these files, or write `uninitialized` to /etc/machine-id";
    format_lint_err_from_items(config, header, found.iter())
}

#[distributed_slice(LINTS)]
static LINT_SSH_HOST_KEYS: Lint = Lint::new_warning(
    "ssh-host-keys",
    indoc! { r#"
Check for SSH host private keys in /etc/ssh. Every system installed from the
image would share them, so clients could not tell the systems apart, and anyone
holding the image could impersonate any of them. Remove the keys (and their .pub
files) from the image, and generate them on each system's first boot instead,
for example with the distribution's sshd-keygen service or `ssh-keygen -A`.
"# },
    check_ssh_host_keys,
);
fn check_ssh_host_keys(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    const SSH_DIR: &str = "etc/ssh";
    // As for machine-id, a symlinked /etc or /etc/ssh is skipped.
    match symlink_metadata_no_symlinks(root, Utf8Path::new(SSH_DIR))? {
        Some(m) if m.is_dir() => {}
        _ => return lint_ok(),
    }
    let d = root.open_dir(SSH_DIR)?;
    let mut keys = BTreeSet::new();
    for ent in d.entries()? {
        let ent = ent?;
        let name = ent.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        // Private keys are named ssh_host_<type>_key; the public halves
        // add a .pub suffix and are not a problem on their own.
        if !(name.starts_with("ssh_host_") && name.ends_with("_key")) {
            continue;
        }
        // Symlinks are assumed to point at runtime state, and an empty
        // file holds no key to share.
        if ent.file_type()?.is_file() && ent.metadata()?.len() > 0 {
            keys.insert(format!("/etc/ssh/{name}"));
        }
    }
    if keys.is_empty() {
        return lint_ok();
    }
    let header = "Found SSH host private keys that every system installed from this image would \
                  share; remove them and their .pub files, and generate keys at first boot instead";
    format_lint_err_from_items(config, header, keys.iter())
}

#[distributed_slice(LINTS)]
static LINT_SYSTEMD_SECRETS: Lint = Lint::new_warning(
    "systemd-secrets",
    indoc! { r#"
Check for systemd's per-machine secrets in /var/lib/systemd. Every system
installed from the image would share them.

/var/lib/systemd/credential.secret is the host key systemd-creds uses to
encrypt credentials: alone when no TPM2 is available, as during a container
build, and combined with the TPM2 otherwise. Anyone holding the image holds
the key, so credentials encrypted with it alone at build time are not
confidential. Every system could also decrypt the host-key credentials of
every other one. Remove the key; systemd-creds creates a new one on first use.
Credentials encrypted with the old key can then no longer be decrypted, so
deliver them to each system at install or boot instead (see
systemd.system-credentials(7)), or encrypt them on each system.

/var/lib/systemd/random-seed matters less: by default systemd does not credit
the seed to the kernel's entropy pool, and it writes a new seed at boot.
Removing it still keeps systems from starting from the same seed, and makes
the image more reproducible.
"# },
    check_systemd_secrets,
);
fn check_systemd_secrets(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    const CREDENTIAL_SECRET: &str = "var/lib/systemd/credential.secret";
    const PATHS: &[&str] = &[CREDENTIAL_SECRET, "var/lib/systemd/random-seed"];
    let mut found = Vec::new();
    for &path in PATHS {
        // As for machine-id, a path with a symlink in any component is
        // skipped.
        let Some(meta) = symlink_metadata_no_symlinks(root, Utf8Path::new(path))? else {
            continue;
        };
        // An empty file holds no secret to share.
        if meta.is_file() && meta.len() > 0 {
            found.push(path);
        }
    }
    if found.is_empty() {
        return lint_ok();
    }
    let mut header = String::from(
        "Found systemd secrets that every system installed from this image would share; \
         remove them so that systemd generates them on each system",
    );
    if found.contains(&CREDENTIAL_SECRET) {
        header.push_str(
            ", and deliver credentials encrypted with the old key at install or boot instead",
        );
    }
    format_lint_err_from_items(config, &header, found.iter().map(|p| format!("/{p}")))
}

#[distributed_slice(LINTS)]
static LINT_ETC_USRUSETC: Lint = Lint::new_fatal(
    "etc-usretc",
    indoc! { r#"
Verify that only one of /etc or /usr/etc exist. You should only have /etc
in a container image. It will cause undefined behavior to have both /etc
and /usr/etc.
"# },
    check_usretc,
);
fn check_usretc(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    let etc_exists = root.symlink_metadata_optional("etc")?.is_some();
    // For compatibility/conservatism don't bomb out if there's no /etc.
    if !etc_exists {
        return lint_ok();
    }
    // But having both /etc and /usr/etc is not something we want to support.
    if root.symlink_metadata_optional("usr/etc")?.is_some() {
        return lint_err(
            "Found /usr/etc - this is a bootc implementation detail and not supported to use in containers",
        );
    }
    lint_ok()
}

/// Validate that we can parse the /usr/lib/bootc/kargs.d files.
#[distributed_slice(LINTS)]
static LINT_KARGS: Lint = Lint::new_fatal(
    "bootc-kargs",
    "Verify syntax of /usr/lib/bootc/kargs.d.",
    check_parse_kargs,
);
fn check_parse_kargs(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    let args = crate::bootc_kargs::get_kargs_in_root(root, ARCH)?;
    tracing::debug!("found kargs: {args:?}");
    lint_ok()
}

#[distributed_slice(LINTS)]
static LINT_KERNEL: Lint = Lint::new_fatal(
    "kernel",
    indoc! { r#"
             Check for multiple kernels, i.e. multiple directories of the form /usr/lib/modules/$kver.
             Only one kernel is supported in an image.
     "# },
    check_kernel,
);
fn check_kernel(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    let result = ostree_ext::bootabletree::find_kernel_dir_fs(&root)?;
    tracing::debug!("Found kernel: {:?}", result);
    lint_ok()
}

// This one can be lifted in the future, see https://github.com/bootc-dev/bootc/issues/975
#[distributed_slice(LINTS)]
static LINT_UTF8: Lint = Lint {
    name: "utf8",
    description: indoc! { r#"
Check for non-UTF8 filenames. Currently, the ostree backend of bootc only supports
UTF-8 filenames. Non-UTF8 filenames will cause a fatal error.
"#},
    ty: LintType::Fatal,
    root_type: None,
    f: LintFnTy::Recursive(check_utf8),
};
fn check_utf8(e: &WalkComponent, _config: &LintExecutionConfig) -> LintRecursiveResult {
    let path = e.path;
    let filename = e.filename;
    let dirname = path.parent().unwrap_or(Path::new("/"));
    if filename.to_str().is_none() {
        // This escapes like "abc\xFFdéf"
        return lint_err(format!(
            "{}: Found non-utf8 filename {filename:?}",
            PathQuotedDisplay::new(&dirname)
        ));
    };

    if e.file_type.is_symlink() {
        let target = e.dir.read_link_contents(filename)?;
        if target.to_str().is_none() {
            return lint_err(format!(
                "{}: Found non-utf8 symlink target",
                PathQuotedDisplay::new(&path)
            ));
        }
    }
    lint_ok()
}

fn check_prepareroot_composefs_norecurse(dir: &Dir) -> LintResult {
    let path = ostree_ext::ostree_prepareroot::CONF_PATH;
    let Some(config) = ostree_prepareroot::load_config_from_root(dir)? else {
        return lint_err(format!("{path} is not present to enable composefs"));
    };
    if !ostree_prepareroot::overlayfs_enabled_in_config(&config)? {
        return lint_err(format!("{path} does not have composefs enabled"));
    }
    lint_ok()
}

#[distributed_slice(LINTS)]
static LINT_API_DIRS: Lint = Lint::new_fatal(
    "api-base-directories",
    indoc! { r#"
Verify that expected base API directories exist. For more information
on these, see <https://systemd.io/API_FILE_SYSTEMS/>.

Note that in addition, bootc requires that `/var` exist as a directory.
"#},
    check_api_dirs,
);
fn check_api_dirs(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    for d in API_DIRS {
        let Some(meta) = root.symlink_metadata_optional(d)? else {
            return lint_err(format!("Missing API filesystem base directory: /{d}"));
        };
        if !meta.is_dir() {
            return lint_err(format!(
                "Expected directory for API filesystem base directory: /{d}"
            ));
        }
    }
    lint_ok()
}

#[distributed_slice(LINTS)]
static LINT_COMPOSEFS: Lint = Lint::new_warning(
    "baseimage-composefs",
    indoc! { r#"
Check that composefs is enabled for ostree. Skipped for composefs-native
images, i.e. those that ship /usr/lib/composefs/setup-root-conf.toml. More in
<https://ostreedev.github.io/ostree/composefs/>.
"#},
    check_composefs,
);
fn check_composefs(dir: &Dir, _config: &LintExecutionConfig) -> LintResult {
    // ostree's prepare-root.conf is irrelevant for composefs-native images.
    if is_composefs_native(dir)? {
        return lint_ok();
    }
    if let Err(e) = check_prepareroot_composefs_norecurse(dir)? {
        return Ok(Err(e));
    }
    // If we have our own documentation with the expected root contents
    // embedded, then check that too! Mostly just because recursion is fun.
    if let Some(dir) = dir.open_dir_optional(BASEIMAGE_REF)? {
        if let Err(e) = check_prepareroot_composefs_norecurse(&dir)? {
            return Ok(Err(e));
        }
    }
    lint_ok()
}

/// Check for a few files and directories we expect in the base image.
fn check_baseimage_root_norecurse(dir: &Dir, _config: &LintExecutionConfig) -> LintResult {
    // Check /sysroot
    let meta = dir.symlink_metadata_optional("sysroot")?;
    match meta {
        Some(meta) if !meta.is_dir() => return lint_err("Expected a directory for /sysroot"),
        None => return lint_err("Missing /sysroot"),
        _ => {}
    }

    // Check /ostree -> sysroot/ostree
    let Some(meta) = dir.symlink_metadata_optional("ostree")? else {
        // Composefs-native images don't use ostree, so they don't need it.
        if is_composefs_native(dir)? {
            return lint_ok();
        }
        return lint_err("Missing ostree -> sysroot/ostree link");
    };
    if !meta.is_symlink() {
        return lint_err("/ostree should be a symlink");
    }
    let link = dir.read_link_contents("ostree")?;
    let expected = "sysroot/ostree";
    if link.as_os_str().as_bytes() != expected.as_bytes() {
        return lint_err(format!("Expected /ostree -> {expected}, not {link:?}"));
    }

    lint_ok()
}

/// Check ostree-related base image content.
#[distributed_slice(LINTS)]
static LINT_BASEIMAGE_ROOT: Lint = Lint::new_fatal(
    "baseimage-root",
    indoc! { r#"
Check that expected files are present in the root of the filesystem; such
as /sysroot and a composefs configuration for ostree. The /ostree symlink
is not required for composefs-native images, i.e. those that ship
/usr/lib/composefs/setup-root-conf.toml. More in
<https://bootc.dev/bootc/bootc-images.html#standard-image-content>.
"#},
    check_baseimage_root,
);
fn check_baseimage_root(dir: &Dir, config: &LintExecutionConfig) -> LintResult {
    if let Err(e) = check_baseimage_root_norecurse(dir, config)? {
        return Ok(Err(e));
    }
    // If we have our own documentation with the expected root contents
    // embedded, then check that too! Mostly just because recursion is fun.
    if let Some(dir) = dir.open_dir_optional(BASEIMAGE_REF)? {
        if let Err(e) = check_baseimage_root_norecurse(&dir, config)? {
            return Ok(Err(e));
        }
    }
    lint_ok()
}

fn collect_nonempty_regfiles(
    root: &Dir,
    path: &Utf8Path,
    out: &mut BTreeSet<Utf8PathBuf>,
) -> Result<()> {
    for entry in root.entries_utf8()? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let path = path.join(entry.file_name()?);
        if ty.is_file() {
            let meta = entry.metadata()?;
            if meta.size() > 0 {
                out.insert(path);
            }
        } else if ty.is_dir() {
            let d = entry.open_dir()?;
            collect_nonempty_regfiles(d.as_cap_std(), &path, out)?;
        }
    }
    Ok(())
}

#[distributed_slice(LINTS)]
static LINT_VARLOG: Lint = Lint::new_warning(
    "var-log",
    indoc! { r#"
Check for non-empty regular files in `/var/log`. It is often undesired
to ship log files in container images. Log files in general are usually
per-machine state in `/var`. Additionally, log files often include
timestamps, causing unreproducible container images, and may contain
sensitive build system information.
"#},
    check_varlog,
);
fn check_varlog(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    let Some(d) = root.open_dir_optional("var/log")? else {
        return lint_ok();
    };
    let mut nonempty_regfiles = BTreeSet::new();
    collect_nonempty_regfiles(&d, "/var/log".into(), &mut nonempty_regfiles)?;

    if nonempty_regfiles.is_empty() {
        return lint_ok();
    }

    let header = "Found non-empty logfiles";
    let items = nonempty_regfiles.iter().map(PathQuotedDisplay::new);
    format_lint_err_from_items(config, header, items)
}

#[distributed_slice(LINTS)]
static LINT_VAR_CACHE: Lint = Lint::new_warning(
    "var-cache",
    indoc! { r#"
Check for non-empty regular files in `/var/cache`. Content in `/var` is only applied from the
initial image; it is not replaced across updates or `bootc switch`, so cached data
baked into the image grows stale against the new image contents and can break tools
at runtime. A known case is `/var/cache/ldconfig/aux-cache`, which can make `ldconfig`
fail after switching between images with different library versions.

Cached data is by definition regenerable: remove it as part of the image build
(e.g. `dnf clean all`), and let tools recreate their caches at runtime.
"#},
    check_var_cache,
);
fn check_var_cache(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    let Some(d) = root.open_dir_optional("var/cache")? else {
        return lint_ok();
    };
    let mut nonempty_regfiles = BTreeSet::new();
    collect_nonempty_regfiles(&d, "/var/cache".into(), &mut nonempty_regfiles)?;

    if nonempty_regfiles.is_empty() {
        return lint_ok();
    }

    let header =
        "Found cached data in /var/cache that will persist across upgrades and can go stale";
    let items = nonempty_regfiles.iter().map(PathQuotedDisplay::new);
    format_lint_err_from_items(config, header, items)
}

#[distributed_slice(LINTS)]
static LINT_VAR_TMPFILES: Lint = Lint::new_warning(
    "var-tmpfiles",
    indoc! { r#"
Check for content in /var that does not have corresponding systemd tmpfiles.d entries.
Content in /var from the container image is only applied on initial provisioning and
is ignored on updates, so paths added or changed in /var in newer images will not take
effect on existing systems.

Instead, keep /var effectively empty in the container image and use systemd tmpfiles.d
(or StateDirectory= in systemd units) to generate directories and compatibility symbolic
links on each boot across updates. For other files in /var, remove them, move static
files to /usr, or create them at runtime.
"#},
    check_var_tmpfiles,
)
.set_root_type(RootType::Running);

fn check_var_tmpfiles(_root: &Dir, config: &LintExecutionConfig) -> LintResult {
    let r = bootc_tmpfiles::find_missing_tmpfiles_current_root()?;
    format_var_tmpfiles_result(&r, config)
}

fn format_var_tmpfiles_result(
    r: &bootc_tmpfiles::TmpfilesResult,
    config: &LintExecutionConfig,
) -> LintResult {
    if r.tmpfiles.is_empty() && r.unsupported.is_empty() {
        return lint_ok();
    }
    let mut msg = String::from(
        "Content in /var from the container image is only applied on initial provisioning \
         and is ignored on updates.\n",
    );
    let header = "Found content in /var missing systemd tmpfiles.d entries; \
                  use tmpfiles.d so systemd creates these paths on boot across updates";
    format_items(config, header, r.tmpfiles.iter(), &mut msg)?;
    let header = "Found non-directory/non-symlink files in /var; \
                  remove them, move static files to /usr, or create them at runtime";
    let items = r.unsupported.iter().map(PathQuotedDisplay::new);
    format_items(config, header, items, &mut msg)?;
    lint_err(msg)
}

#[distributed_slice(LINTS)]
static LINT_SYSUSERS: Lint = Lint::new_warning(
    "sysusers",
    indoc! { r#"
Check for users in /etc/passwd and groups in /etc/group that do not have corresponding
systemd sysusers.d entries in /usr/lib/sysusers.d.
This can cause a problem across upgrades because if /etc is not transient and is locally
modified (commonly due to local user additions), then the contents of /etc/passwd in the new container
image may not be visible.

Using systemd-sysusers to allocate users and groups will ensure that these are allocated
on system startup alongside other users.

More on this topic in <https://bootc.dev/bootc/building/users-and-groups.html>
"# },
    check_sysusers,
);
fn check_sysusers(rootfs: &Dir, config: &LintExecutionConfig) -> LintResult {
    let r = bootc_sysusers::analyze(rootfs)?;
    if r.is_empty() {
        return lint_ok();
    }
    let mut msg = String::new();
    let header = "Found /etc/passwd entry without corresponding systemd sysusers.d";
    let items = r.missing_users.iter().map(|v| v as &dyn std::fmt::Display);
    format_items(config, header, items, &mut msg)?;
    let header = "Found /etc/group entry without corresponding systemd sysusers.d";
    format_items(config, header, r.missing_groups.into_iter(), &mut msg)?;
    lint_err(msg)
}

#[distributed_slice(LINTS)]
static LINT_NONEMPTY_BOOT: Lint = Lint::new_warning(
    "nonempty-boot",
    indoc! { r#"
The `/boot` directory should be present, but empty. The kernel
content should be in /usr/lib/modules instead in the container image.
Any content here in the container image will be masked at runtime.
"#},
    check_boot,
);
fn check_boot(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    let Some(d) = root.open_dir_optional(crate::install::BOOT)? else {
        return lint_err("Missing /boot directory");
    };

    // First collect all entries to determine if the directory is empty
    let entries: Result<BTreeSet<_>, _> = d
        .entries()?
        .into_iter()
        .map(|v| {
            let v = v?;
            anyhow::Ok(v.file_name())
        })
        .collect();
    let mut entries = entries?;
    {
        // Work around https://github.com/containers/composefs-rs/issues/131
        let efidir = Utf8Path::new(EFI_LINUX)
            .parent()
            .map(|b| b.as_std_path())
            .unwrap();
        entries.remove(efidir.as_os_str());
    }
    if entries.is_empty() {
        return lint_ok();
    }

    let header = "Found non-empty /boot";
    let items = entries.iter().map(PathQuotedDisplay::new);
    format_lint_err_from_items(config, header, items)
}

/// Directories that should be empty in container images.
/// These are tmpfs at runtime and any content is build-time artifacts.
const RUNTIME_ONLY_DIRS: &[&str] = &["run", "tmp"];

/// Files injected by container runtimes (podman/buildah) that should be
/// ignored when linting. Podman bind-mounts stub-resolv.conf for DNS
/// resolution, creating parent directories as a side effect.
/// As of only recently, buildah will clean this up.
/// See <https://github.com/containers/buildah/pull/6233>
/// See <https://github.com/bootc-dev/bootc/issues/2050>
const CONTAINER_RUNTIME_FILES: &[&str] = &["/run/systemd/resolve/stub-resolv.conf"];

#[distributed_slice(LINTS)]
static LINT_RUNTIME_ONLY_DIRS: Lint = Lint::new_warning(
    "nonempty-run-tmp",
    indoc! { r#"
The `/run` and `/tmp` directories should be empty in container images.
These directories are normally mounted as `tmpfs` at runtime
(masking any content in the underlying image) and any content here is typically build-time
artifacts that serve no purpose in the final image.
"#},
    check_runtime_only_dirs,
);

fn check_runtime_only_dirs(root: &Dir, config: &LintExecutionConfig) -> LintResult {
    let mut found_content = BTreeSet::new();

    for dirname in RUNTIME_ONLY_DIRS {
        // A missing path or a non-directory (e.g. a symlink) has no content
        // to check here; the api-base-directories lint reports it.
        if !root
            .symlink_metadata_optional(dirname)?
            .is_some_and(|m| m.is_dir())
        {
            continue;
        }
        // Use open_dir_noxdev so that if the directory is a mount point
        // (e.g. the user passed --mount=type=tmpfs,target=/run) we skip
        // it — content on a different filesystem is ephemeral and won't
        // end up in the image.
        let Some(d) = root.open_dir_noxdev(dirname)? else {
            continue;
        };

        d.walk(
            &walk_configuration().path_base(Path::new(dirname)),
            |entry| -> std::io::Result<_> {
                // Skip mount points (bind mounts, tmpfs, etc.) - these are
                // container-runtime injected content like .containerenv
                if entry.dir.is_mountpoint(entry.filename)? == Some(true) {
                    return Ok(ControlFlow::Continue(()));
                }

                let full_path = Utf8Path::new("/").join(entry.path.to_string_lossy().as_ref());
                found_content.insert(full_path);

                Ok(ControlFlow::Continue(()))
            },
        )?;
    }

    // Remove known container-runtime injected paths under /run
    // (e.g. stub-resolv.conf and its parent directories if they have
    // no other children).
    prune_known_run_paths(&mut found_content);

    if found_content.is_empty() {
        return lint_ok();
    }

    let header = "Found content in runtime-only directories (/run, /tmp)";
    let items = found_content.iter().map(PathQuotedDisplay::new);
    format_lint_err_from_items(config, header, items)
}

/// Remove known container-runtime injected paths from `/run`.
///
/// Podman/buildah inject files like `/run/systemd/resolve/stub-resolv.conf`
/// for DNS resolution, creating the parent directory tree as a side effect.
/// The file itself is usually already filtered out (it's a bind mount detected
/// by `is_mountpoint()`), but the parent directories `/run/systemd` and
/// `/run/systemd/resolve` remain.
///
/// Remove the known file if present, then walk up removing each parent
/// under `/run` that has no remaining children in the set.
fn prune_known_run_paths(paths: &mut BTreeSet<Utf8PathBuf>) {
    let run_prefix = Utf8Path::new("/run");
    for known in CONTAINER_RUNTIME_FILES {
        let known = Utf8Path::new(known);
        paths.remove(known);
        // Walk up the parent directories, removing each one only if
        // nothing else in the set is underneath it.
        let mut dir = known.parent();
        while let Some(d) = dir {
            if !d.starts_with(run_prefix) || d == run_prefix {
                break;
            }
            let has_other_children = paths.iter().any(|p| p != d && p.starts_with(d));
            if has_other_children {
                break;
            }
            paths.remove(d);
            dir = d.parent();
        }
    }
}

/// List sourced from [workspace.metadata.binary-dependencies] in the workspace
/// Cargo.toml via build.rs.
const BINARY_DEPS: &str = env!("BOOTC_BINARY_DEPS");

/// Return the resolved set of required runtime binaries.
///
/// Entries that match the default podman/skopeo names are replaced with the
/// values from `bootc_utils::{podman,skopeo}_bin()` so that
/// `BOOTC_EXP_EXTERNAL_CONTAINER_TOOL` overrides are honoured.
fn resolve_runtime_bins<'a>(podman: &'a str, skopeo: &'a str) -> Vec<&'a str> {
    let mut bins: Vec<&str> = BINARY_DEPS
        .split(',')
        .map(|b| match b {
            "podman" => podman,
            "skopeo" => skopeo,
            other => other,
        })
        .collect();
    bins.sort_unstable();
    bins.dedup();
    bins
}

#[distributed_slice(LINTS)]
static LINT_RUNTIME_DEPS: Lint = Lint::new_warning(
    "runtime-deps",
    indoc! { r#"
Check that required runtime dependencies are present in the image. The ostree
command is not required for images that ship
/usr/lib/composefs/setup-root-conf.toml and no ostree prepare-root.conf, unless
they embed an ostree repository. The podman command is required only for images
with logically bound images.
"#},
    check_runtime_deps,
);

/// Whether bootc may run the `ostree` command on this image. The composefs
/// backend never does. But `bootc install` queries an ostree repository
/// embedded in the image before it picks a backend.
fn requires_ostree_command(root: &Dir) -> Result<bool> {
    let has_prepareroot = ostree_prepareroot::load_config_from_root(root)
        .context("Loading ostree's prepare-root.conf")?
        .is_some();
    if !defaults_to_composefs_backend(root, has_prepareroot)? {
        return Ok(true);
    }
    root.try_exists(EMBEDDED_OSTREE_REPO)
        .with_context(|| format!("Checking whether {EMBEDDED_OSTREE_REPO} exists"))
}

fn check_runtime_deps(root: &Dir, _config: &LintExecutionConfig) -> LintResult {
    check_runtime_bins(root, bootc_utils::podman_bin(), bootc_utils::skopeo_bin())
}

/// `podman` and `skopeo` name the executables that bootc runs as those tools.
/// When both name one executable, that executable fetches every image, so the
/// lint requires it for every image.
fn check_runtime_bins(root: &Dir, podman: &str, skopeo: &str) -> LintResult {
    let mut missing = Vec::new();
    for bin in resolve_runtime_bins(podman, skopeo) {
        if crate::utils::have_executable_in_root(root, bin)? {
            continue;
        }
        // A failed lookup must not hide the results of the other lints
        let required = if bin == "ostree" {
            requires_ostree_command(root).unwrap_or_else(|e| {
                tracing::debug!("Assuming that the image needs ostree: {e:#}");
                true
            })
        } else if bin == podman && bin != skopeo {
            crate::boundimage::query_bound_images(root)
                .map(|images| !images.is_empty())
                .unwrap_or_else(|e| {
                    tracing::debug!("Assuming that the image needs podman: {e:#}");
                    true
                })
        } else {
            true
        };
        if !required {
            continue;
        }
        missing.push(bin);
    }
    if missing.is_empty() {
        return lint_ok();
    }
    lint_err(format!(
        "Missing required runtime dependencies: {}",
        missing.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use super::*;
    use crate::bootc_composefs::image::setup_root_conf_path;

    const PREPAREROOT_PATH: &str = "usr/lib/ostree/prepare-root.conf";

    static ALTROOT_LINTS: LazyLock<usize> = LazyLock::new(|| {
        LINTS
            .iter()
            .filter(|lint| lint.root_type != Some(RootType::Running))
            .count()
    });

    fn fixture() -> Result<cap_std_ext::cap_tempfile::TempDir> {
        // Create a new temporary directory for test fixtures.
        let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        Ok(tempdir)
    }

    fn passing_fixture() -> Result<cap_std_ext::cap_tempfile::TempDir> {
        // Create a temporary directory fixture that is expected to pass most lints.
        let root = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        for d in API_DIRS {
            root.create_dir(d)?;
        }
        root.create_dir_all("usr/lib/modules/5.7.2")?;
        root.write("usr/lib/modules/5.7.2/vmlinuz", "vmlinuz")?;

        root.create_dir("boot")?;
        root.create_dir("sysroot")?;
        root.symlink_contents("sysroot/ostree", "ostree")?;

        const PREPAREROOT: &str =
            include_str!("../../../baseimage/base/usr/lib/ostree/prepare-root.conf");
        root.create_dir_all(Utf8Path::new(PREPAREROOT_PATH).parent().unwrap())?;
        root.atomic_write(PREPAREROOT_PATH, PREPAREROOT)?;

        for bin in resolved_runtime_bins() {
            add_runtime_bin(&root, bin)?;
        }

        Ok(root)
    }

    fn resolved_runtime_bins() -> Vec<&'static str> {
        resolve_runtime_bins(bootc_utils::podman_bin(), bootc_utils::skopeo_bin())
    }

    fn add_runtime_bin(root: &Dir, bin: &str) -> Result<()> {
        root.create_dir_all("usr/bin")?;
        root.write(format!("usr/bin/{bin}"), "")?;
        Ok(())
    }

    #[test]
    fn test_var_run() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        // This one should pass
        check_var_run(root, config).unwrap().unwrap();
        root.create_dir_all("var/run/foo")?;
        assert!(check_var_run(root, config).unwrap().is_err());
        root.remove_dir_all("var/run")?;
        // Now we should pass again
        check_var_run(root, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_api() -> Result<()> {
        let root = &passing_fixture()?;
        let config = &LintExecutionConfig::default();
        // This one should pass
        check_api_dirs(root, config).unwrap().unwrap();
        root.remove_dir("var")?;
        assert!(check_api_dirs(root, config).unwrap().is_err());
        root.write("var", "a file for var")?;
        assert!(check_api_dirs(root, config).unwrap().is_err());
        Ok(())
    }

    #[test]
    fn test_lint_main() -> Result<()> {
        let root = &passing_fixture()?;
        let config = &LintExecutionConfig::default();
        let mut out = Vec::new();
        let warnings = WarningDisposition::FatalWarnings;
        let root_type = RootType::Alternative;
        lint(root, warnings, root_type, [], &mut out, config.no_truncate).unwrap();
        root.create_dir_all("var/run/foo")?;
        let mut out = Vec::new();
        assert!(lint(root, warnings, root_type, [], &mut out, config.no_truncate).is_err());
        Ok(())
    }

    #[test]
    fn test_lint_inner() -> Result<()> {
        let root = &passing_fixture()?;
        let config = &LintExecutionConfig::default();

        // Verify that all lints run
        let mut out = Vec::new();
        let root_type = RootType::Alternative;
        let r = lint_inner(root, root_type, config, [], &mut out).unwrap();
        let running_only_lints = LINTS.len().checked_sub(*ALTROOT_LINTS).unwrap();
        assert_eq!(r.warnings, 0);
        assert_eq!(r.fatal, 0);
        assert_eq!(r.skipped, running_only_lints);
        assert_eq!(r.passed, *ALTROOT_LINTS);

        let r = lint_inner(root, root_type, config, ["var-log"], &mut out).unwrap();
        // Trigger a failure in var-log by creating a non-empty log file.
        root.create_dir_all("var/log/dnf")?;
        root.write("var/log/dnf/dnf.log", b"dummy dnf log")?;
        assert_eq!(r.passed, ALTROOT_LINTS.checked_sub(1).unwrap());
        assert_eq!(r.fatal, 0);
        assert_eq!(r.skipped, running_only_lints + 1);
        assert_eq!(r.warnings, 0);

        // But verify that not skipping it results in a warning
        let mut out = Vec::new();
        let r = lint_inner(root, root_type, config, [], &mut out).unwrap();
        assert_eq!(r.passed, ALTROOT_LINTS.checked_sub(1).unwrap());
        assert_eq!(r.fatal, 0);
        assert_eq!(r.skipped, running_only_lints);
        assert_eq!(r.warnings, 1);
        Ok(())
    }

    #[test]
    fn test_kernel_lint() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        // This one should pass
        check_kernel(root, config).unwrap().unwrap();
        root.create_dir_all("usr/lib/modules/5.7.2")?;
        root.write("usr/lib/modules/5.7.2/vmlinuz", "old vmlinuz")?;
        root.create_dir_all("usr/lib/modules/6.3.1")?;
        root.write("usr/lib/modules/6.3.1/vmlinuz", "new vmlinuz")?;
        assert!(check_kernel(root, config).is_err());
        root.remove_dir_all("usr/lib/modules/5.7.2")?;
        // Now we should pass again
        check_kernel(root, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_kargs() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        check_parse_kargs(root, config).unwrap().unwrap();
        root.create_dir_all("usr/lib/bootc")?;
        root.write("usr/lib/bootc/kargs.d", "not a directory")?;
        assert!(check_parse_kargs(root, config).is_err());
        Ok(())
    }

    #[test]
    fn test_usr_etc() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        // This one should pass
        check_usretc(root, config).unwrap().unwrap();
        root.create_dir_all("etc")?;
        root.create_dir_all("usr/etc")?;
        assert!(check_usretc(root, config).unwrap().is_err());
        root.remove_dir_all("etc")?;
        // Now we should pass again
        check_usretc(root, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_varlog() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        check_varlog(root, config).unwrap().unwrap();
        root.create_dir_all("var/log")?;
        check_varlog(root, config).unwrap().unwrap();
        root.symlink_contents("../../usr/share/doc/systemd/README.logs", "var/log/README")?;
        check_varlog(root, config).unwrap().unwrap();

        root.atomic_write("var/log/somefile.log", "log contents")?;
        let Err(e) = check_varlog(root, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            "Found non-empty logfiles:\n  /var/log/somefile.log\n"
        );
        root.create_dir_all("var/log/someproject")?;
        root.atomic_write("var/log/someproject/audit.log", "audit log")?;
        root.atomic_write("var/log/someproject/info.log", "info")?;
        let Err(e) = check_varlog(root, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Found non-empty logfiles:
                  /var/log/somefile.log
                  /var/log/someproject/audit.log
                  /var/log/someproject/info.log
                "# }
        );

        Ok(())
    }

    #[test]
    fn test_var_cache() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        // No /var/cache at all, then an empty one: both pass.
        check_var_cache(root, config).unwrap().unwrap();
        root.create_dir_all("var/cache")?;
        check_var_cache(root, config).unwrap().unwrap();

        // Empty files and directories hold no cached data.
        root.create_dir_all("var/cache/ldconfig")?;
        root.write("var/cache/ldconfig/aux-cache", b"")?;
        check_var_cache(root, config).unwrap().unwrap();

        // Symlinks are skipped too.
        root.symlink_contents("../run/cache", "var/cache/runtime")?;
        check_var_cache(root, config).unwrap().unwrap();

        // The motivating case (BIFROST-1539): a non-empty ldconfig aux cache.
        root.atomic_write("var/cache/ldconfig/aux-cache", "aux cache data")?;
        let Err(e) = check_var_cache(root, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Found cached data in /var/cache that will persist across upgrades and can go stale:
                  /var/cache/ldconfig/aux-cache
                "# }
        );

        // All findings are reported together, sorted by path.
        root.create_dir_all("var/cache/dnf")?;
        root.atomic_write("var/cache/dnf/packages.solv", "solv data")?;
        let Err(e) = check_var_cache(root, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Found cached data in /var/cache that will persist across upgrades and can go stale:
                  /var/cache/dnf/packages.solv
                  /var/cache/ldconfig/aux-cache
                "# }
        );

        Ok(())
    }

    #[test]
    fn test_var_tmpfiles() -> Result<()> {
        use std::path::PathBuf;

        let config = &LintExecutionConfig::default();

        // Empty result passes.
        let empty = bootc_tmpfiles::TmpfilesResult {
            tmpfiles: BTreeSet::new(),
            unsupported: Vec::new(),
        };
        format_var_tmpfiles_result(&empty, config).unwrap().unwrap();

        // Missing tmpfiles.d entries only.
        let tmpfiles_only = bootc_tmpfiles::TmpfilesResult {
            tmpfiles: BTreeSet::from(["d /var/lib/myapp 0755 root root - -".to_string()]),
            unsupported: Vec::new(),
        };
        let Err(e) = format_var_tmpfiles_result(&tmpfiles_only, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Content in /var from the container image is only applied on initial provisioning and is ignored on updates.
                Found content in /var missing systemd tmpfiles.d entries; use tmpfiles.d so systemd creates these paths on boot across updates:
                  d /var/lib/myapp 0755 root root - -
                "# }
        );

        // Unsupported non-directory/non-symlink files only.
        let unsupported_only = bootc_tmpfiles::TmpfilesResult {
            tmpfiles: BTreeSet::new(),
            unsupported: vec![PathBuf::from("var/lib/myapp/config")],
        };
        let Err(e) = format_var_tmpfiles_result(&unsupported_only, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Content in /var from the container image is only applied on initial provisioning and is ignored on updates.
                Found non-directory/non-symlink files in /var; remove them, move static files to /usr, or create them at runtime:
                  var/lib/myapp/config
                "# }
        );

        // Both sections together share a single preamble.
        let both = bootc_tmpfiles::TmpfilesResult {
            tmpfiles: BTreeSet::from(["d /var/lib/myapp 0755 root root - -".to_string()]),
            unsupported: vec![PathBuf::from("var/lib/myapp/config")],
        };
        let Err(e) = format_var_tmpfiles_result(&both, config).unwrap() else {
            unreachable!()
        };
        similar_asserts::assert_eq!(
            e.to_string(),
            indoc! { r#"
                Content in /var from the container image is only applied on initial provisioning and is ignored on updates.
                Found content in /var missing systemd tmpfiles.d entries; use tmpfiles.d so systemd creates these paths on boot across updates:
                  d /var/lib/myapp 0755 root root - -
                Found non-directory/non-symlink files in /var; remove them, move static files to /usr, or create them at runtime:
                  var/lib/myapp/config
                "# }
        );

        Ok(())
    }

    #[test]
    fn test_boot() -> Result<()> {
        let root = &passing_fixture()?;
        let config = &LintExecutionConfig::default();
        check_boot(&root, config).unwrap().unwrap();

        // Verify creating EFI doesn't error
        root.create_dir_all("EFI/Linux")?;
        root.write("EFI/Linux/foo.efi", b"some dummy efi")?;
        check_boot(&root, config).unwrap().unwrap();

        root.create_dir("boot/somesubdir")?;
        let Err(e) = check_boot(&root, config).unwrap() else {
            unreachable!()
        };
        assert!(e.to_string().contains("somesubdir"));

        Ok(())
    }

    #[test]
    fn test_runtime_only_dirs() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();

        root.create_dir_all("run")?;
        root.create_dir_all("tmp")?;

        // Simulate the exact scenario from https://github.com/bootc-dev/bootc/issues/2050:
        // podman creates /run/systemd/resolve/stub-resolv.conf as a bind mount
        // for DNS, leaving the directory tree behind. When /run/systemd/resolve
        // only contains the known runtime file (or is empty because the file is
        // a mount point that was filtered), the whole tree should be pruned.
        root.create_dir_all("run/systemd/resolve")?;
        check_runtime_only_dirs(root, config).unwrap().unwrap();

        // Same but with the stub-resolv.conf file actually present
        root.write("run/systemd/resolve/stub-resolv.conf", "data")?;
        check_runtime_only_dirs(root, config).unwrap().unwrap();
        root.remove_file("run/systemd/resolve/stub-resolv.conf")?;

        // If there's *other* content under /run/systemd, we should still warn
        // about it (the pruning only removes dirs that are solely parents of
        // known runtime files).
        root.write("run/systemd/resolve/something-else", "data")?;
        let Err(e) = check_runtime_only_dirs(root, config).unwrap() else {
            unreachable!("expected warning for unknown file under /run/systemd")
        };
        let msg = e.to_string();
        assert!(
            msg.contains("/run/systemd/resolve/something-else"),
            "should warn about the unknown file: {msg}"
        );
        // The parent dirs should still appear since they have real children
        assert!(
            msg.contains("/run/systemd"),
            "parent dirs with real children should appear: {msg}"
        );
        root.remove_file("run/systemd/resolve/something-else")?;

        // Unknown directories should still warn
        root.create_dir("run/dnf")?;
        let Err(e) = check_runtime_only_dirs(root, config).unwrap() else {
            unreachable!("expected warning for /run/dnf")
        };
        let msg = e.to_string();
        assert!(
            msg.contains("/run/dnf"),
            "should warn about /run/dnf: {msg}"
        );
        assert!(
            !msg.contains("/run/systemd"),
            "should not mention /run/systemd: {msg}"
        );
        root.remove_dir("run/dnf")?;

        // Files in /run should warn
        root.write("run/leaked-file", "data")?;
        let Err(e) = check_runtime_only_dirs(root, config).unwrap() else {
            unreachable!("expected warning for /run/leaked-file")
        };
        assert!(e.to_string().contains("/run/leaked-file"));
        root.remove_file("run/leaked-file")?;

        // Files in /tmp should warn
        root.write("tmp/build-artifact", "some data")?;
        let Err(e) = check_runtime_only_dirs(root, config).unwrap() else {
            unreachable!("expected warning for /tmp/build-artifact")
        };
        assert!(e.to_string().contains("/tmp/build-artifact"));
        root.remove_file("tmp/build-artifact")?;

        // Clean state should pass
        check_runtime_only_dirs(root, config).unwrap().unwrap();

        Ok(())
    }

    #[test]
    fn test_runtime_only_dirs_not_dirs() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();

        // Neither /run nor /tmp exist
        check_runtime_only_dirs(root, config).unwrap().unwrap();

        // /run is a regular file and /tmp is a symlink to a directory with
        // content: neither is walked
        root.write("run", "not a directory")?;
        root.create_dir_all("var/tmp")?;
        root.write("var/tmp/build-artifact", "some data")?;
        root.symlink_contents("var/tmp", "tmp")?;
        check_runtime_only_dirs(root, config).unwrap().unwrap();

        // A real /tmp next to the non-directory /run is still checked
        root.remove_file("tmp")?;
        root.create_dir("tmp")?;
        root.write("tmp/build-artifact", "some data")?;
        let Err(e) = check_runtime_only_dirs(root, config).unwrap() else {
            unreachable!("expected warning for /tmp/build-artifact")
        };
        assert!(e.to_string().contains("/tmp/build-artifact"));

        Ok(())
    }

    fn run_recursive_lint(
        root: &Dir,
        f: LintRecursiveFn,
        config: &LintExecutionConfig,
    ) -> LintResult {
        // Helper function to execute a recursive lint function over a directory.
        let mut result = lint_ok();
        root.walk(
            &walk_configuration().path_base(Path::new("/")),
            |e| -> Result<_> {
                let r = f(e, config)?;
                match r {
                    Ok(()) => Ok(ControlFlow::Continue(())),
                    Err(e) => {
                        result = Ok(Err(e));
                        Ok(ControlFlow::Break(()))
                    }
                }
            },
        )?;
        result
    }

    #[test]
    fn test_non_utf8() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        let root = &fixture().unwrap();
        let config = &LintExecutionConfig::default();

        // Try to create some adversarial symlink situations to ensure the walk doesn't crash
        root.create_dir("subdir").unwrap();
        // Self-referential symlinks
        root.symlink("self", "self").unwrap();
        // Infinitely looping dir symlinks
        root.symlink("..", "subdir/parent").unwrap();
        // Broken symlinks
        root.symlink("does-not-exist", "broken").unwrap();
        // Out-of-scope symlinks
        root.symlink("../../x", "escape").unwrap();
        // Should be fine
        run_recursive_lint(root, check_utf8, config)
            .unwrap()
            .unwrap();

        // But this will cause an issue
        let baddir = OsStr::from_bytes(b"subdir/2/bad\xffdir");
        root.create_dir("subdir/2").unwrap();
        root.create_dir(baddir).unwrap();
        let Err(err) = run_recursive_lint(root, check_utf8, config).unwrap() else {
            unreachable!("Didn't fail");
        };
        assert_eq!(
            err.to_string(),
            r#"/subdir/2: Found non-utf8 filename "bad\xFFdir""#
        );
        root.remove_dir(baddir).unwrap(); // Get rid of the problem
        run_recursive_lint(root, check_utf8, config)
            .unwrap()
            .unwrap(); // Check it

        // Create a new problem in the form of a regular file
        let badfile = OsStr::from_bytes(b"regular\xff");
        root.write(badfile, b"Hello, world!\n").unwrap();
        let Err(err) = run_recursive_lint(root, check_utf8, config).unwrap() else {
            unreachable!("Didn't fail");
        };
        assert_eq!(
            err.to_string(),
            r#"/: Found non-utf8 filename "regular\xFF""#
        );
        root.remove_file(badfile).unwrap(); // Get rid of the problem
        run_recursive_lint(root, check_utf8, config)
            .unwrap()
            .unwrap(); // Check it

        // And now test invalid symlink targets
        root.symlink(badfile, "subdir/good-name").unwrap();
        let Err(err) = run_recursive_lint(root, check_utf8, config).unwrap() else {
            unreachable!("Didn't fail");
        };
        assert_eq!(
            err.to_string(),
            r#"/subdir/good-name: Found non-utf8 symlink target"#
        );
        root.remove_file("subdir/good-name").unwrap(); // Get rid of the problem
        run_recursive_lint(root, check_utf8, config)
            .unwrap()
            .unwrap(); // Check it

        // Finally, test a self-referential symlink with an invalid name.
        // We should spot the invalid name before we check the target.
        root.symlink(badfile, badfile).unwrap();
        let Err(err) = run_recursive_lint(root, check_utf8, config).unwrap() else {
            unreachable!("Didn't fail");
        };
        assert_eq!(
            err.to_string(),
            r#"/: Found non-utf8 filename "regular\xFF""#
        );
        root.remove_file(badfile).unwrap(); // Get rid of the problem
        run_recursive_lint(root, check_utf8, config)
            .unwrap()
            .unwrap(); // Check it
    }

    #[test]
    fn test_baseimage_root() -> Result<()> {
        let td = fixture()?;
        let config = &LintExecutionConfig::default();

        // An empty root should fail our test
        assert!(check_baseimage_root(&td, config).unwrap().is_err());

        drop(td);
        let td = passing_fixture()?;
        check_baseimage_root(&td, config).unwrap().unwrap();

        // Composefs-native images don't need /ostree...
        td.remove_file("ostree")?;
        assert!(check_baseimage_root(&td, config).unwrap().is_err());
        let conf = Utf8Path::new(setup_root_conf_path());
        td.create_dir_all(conf.parent().unwrap())?;
        td.write(conf, "")?;
        check_baseimage_root(&td, config).unwrap().unwrap();
        // ...but if they have it, it must still be correct
        td.create_dir("ostree")?;
        assert!(check_baseimage_root(&td, config).unwrap().is_err());
        td.remove_dir("ostree")?;
        // ...and they still need /sysroot
        td.remove_dir("sysroot")?;
        assert!(check_baseimage_root(&td, config).unwrap().is_err());
        Ok(())
    }

    #[test]
    fn test_composefs() -> Result<()> {
        let td = fixture()?;
        let config = &LintExecutionConfig::default();

        // An empty root should fail our test
        assert!(check_composefs(&td, config).unwrap().is_err());

        drop(td);
        let td = passing_fixture()?;
        // This should pass as the fixture includes a valid composefs config.
        check_composefs(&td, config).unwrap().unwrap();

        td.write(PREPAREROOT_PATH, b"[composefs]\nenabled = false")?;
        // Now it should fail because composefs is explicitly disabled.
        assert!(check_composefs(&td, config).unwrap().is_err());

        // ...unless the image is composefs-native, where ostree's
        // configuration doesn't matter.
        let conf = Utf8Path::new(setup_root_conf_path());
        td.create_dir_all(conf.parent().unwrap())?;
        td.write(conf, "")?;
        check_composefs(&td, config).unwrap().unwrap();

        Ok(())
    }

    #[test]
    fn test_buildah_injected() -> Result<()> {
        let td = fixture()?;
        let config = &LintExecutionConfig::default();
        td.create_dir("etc")?;
        assert!(check_buildah_injected(&td, config).unwrap().is_ok());
        td.write("etc/hostname", b"")?;
        assert!(check_buildah_injected(&td, config).unwrap().is_err());
        td.write("etc/hostname", b"some static hostname")?;
        assert!(check_buildah_injected(&td, config).unwrap().is_ok());
        Ok(())
    }

    #[test]
    fn test_machine_id_is_unset() {
        // The states machine-id(5) defines for an image.
        for unset in ["", "uninitialized", "uninitialized\n"] {
            assert!(machine_id_is_unset(unset.as_bytes()), "{unset:?}");
        }
        // A real ID, with or without a trailing newline, and invalid
        // content, which systemd does not treat as empty.
        for set in [
            "b08dfa6083e7567a1921a715000001fb\n",
            "b08dfa6083e7567a1921a715000001fb",
            "\n",
            " uninitialized\n",
            "uninitialized\n\n",
            "garbage",
            "uninitialized-but-not-really",
        ] {
            assert!(!machine_id_is_unset(set.as_bytes()), "{set:?}");
        }
    }

    #[test]
    fn test_machine_id() -> Result<()> {
        const ID: &str = "b08dfa6083e7567a1921a715000001fb\n";
        let td = fixture()?;
        let config = &LintExecutionConfig::default();
        let err = |td: &Dir| {
            check_machine_id(td, config)
                .unwrap()
                .unwrap_err()
                .to_string()
        };
        // No /etc at all, then an /etc without machine-id.
        check_machine_id(&td, config).unwrap().unwrap();
        td.create_dir("etc")?;
        check_machine_id(&td, config).unwrap().unwrap();
        td.write("etc/machine-id", "uninitialized\n")?;
        check_machine_id(&td, config).unwrap().unwrap();

        td.write("etc/machine-id", ID)?;
        let msg = err(&td);
        assert!(msg.contains("  /etc/machine-id\n"), "{msg}");
        assert!(!msg.contains("dbus"), "{msg}");
        assert!(msg.contains("write `uninitialized`"), "{msg}");

        // A symlink is not checked, even if its target holds an ID.
        td.remove_file("etc/machine-id")?;
        td.symlink("../run/machine-id", "etc/machine-id")?;
        check_machine_id(&td, config).unwrap().unwrap();

        // systemd copies the D-Bus machine ID, so a fixed one there fails
        // even when /etc/machine-id is unset.
        td.create_dir_all("var/lib/dbus")?;
        td.write("var/lib/dbus/machine-id", ID)?;
        let msg = err(&td);
        assert!(msg.contains("  /var/lib/dbus/machine-id\n"), "{msg}");
        assert!(!msg.contains("  /etc/machine-id\n"), "{msg}");

        // Both paths are reported together.
        td.remove_file("etc/machine-id")?;
        td.write("etc/machine-id", ID)?;
        let msg = err(&td);
        assert!(msg.contains("  /etc/machine-id\n"), "{msg}");
        assert!(msg.contains("  /var/lib/dbus/machine-id\n"), "{msg}");

        // The D-Bus path is usually a symlink to /etc/machine-id.
        td.write("etc/machine-id", "")?;
        td.remove_file("var/lib/dbus/machine-id")?;
        td.symlink("../../../etc/machine-id", "var/lib/dbus/machine-id")?;
        check_machine_id(&td, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_per_machine_state_symlinked_parents() -> Result<()> {
        let config = &LintExecutionConfig::default();
        const ID: &str = "b08dfa6083e7567a1921a715000001fb\n";

        // cap-std refuses to resolve absolute symlinks, so these must not
        // turn into runtime errors that abort the whole lint run.
        let td = fixture()?;
        td.create_dir_all("var/lib")?;
        td.create_dir("etc")?;
        td.symlink_contents("/run/dbus", "var/lib/dbus")?;
        td.symlink_contents("/usr/share/ssh", "etc/ssh")?;
        td.symlink_contents("/run/systemd", "var/lib/systemd")?;
        check_machine_id(&td, config).unwrap().unwrap();
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // The same for a symlinked top-level directory.
        let td = fixture()?;
        td.symlink_contents("/usr/etc", "etc")?;
        td.symlink_contents("/sysroot/var", "var")?;
        check_machine_id(&td, config).unwrap().unwrap();
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // Relative parent symlinks are skipped too, even when they lead
        // to state inside the image: symlinked state directories are
        // assumed to point at runtime state.
        let td = fixture()?;
        td.create_dir_all("usr/share/ssh")?;
        td.write("usr/share/ssh/ssh_host_ed25519_key", "private")?;
        td.create_dir("etc")?;
        td.symlink("../usr/share/ssh", "etc/ssh")?;
        td.create_dir_all("usr/share/dbus")?;
        td.write("usr/share/dbus/machine-id", ID)?;
        td.create_dir_all("var/lib")?;
        td.symlink("../../usr/share/dbus", "var/lib/dbus")?;
        td.create_dir_all("usr/share/systemd")?;
        td.write("usr/share/systemd/credential.secret", "secret")?;
        td.write("usr/share/systemd/random-seed", "seed")?;
        td.symlink("../../usr/share/systemd", "var/lib/systemd")?;
        check_machine_id(&td, config).unwrap().unwrap();
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        check_systemd_secrets(&td, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_per_machine_state_nondir_parents() -> Result<()> {
        let config = &LintExecutionConfig::default();

        // A parent that is a regular file means the state path can't
        // exist; it must not turn into ENOTDIR and abort the lint run.
        let td = fixture()?;
        td.write("etc", "not a directory")?;
        td.create_dir("var")?;
        td.write("var/lib", "not a directory")?;
        check_machine_id(&td, config).unwrap().unwrap();
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // The same one level deeper.
        let td = fixture()?;
        td.create_dir_all("etc")?;
        td.write("etc/ssh", "not a directory")?;
        td.create_dir_all("var/lib")?;
        td.write("var/lib/dbus", "not a directory")?;
        td.write("var/lib/systemd", "not a directory")?;
        check_machine_id(&td, config).unwrap().unwrap();
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        check_systemd_secrets(&td, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_systemd_secrets() -> Result<()> {
        const KEY: &str = "  /var/lib/systemd/credential.secret\n";
        const SEED: &str = "  /var/lib/systemd/random-seed\n";
        let td = fixture()?;
        let config = &LintExecutionConfig::default();
        let err = |td: &Dir| {
            check_systemd_secrets(td, config)
                .unwrap()
                .unwrap_err()
                .to_string()
        };
        // No /var/lib/systemd at all, then an empty one.
        check_systemd_secrets(&td, config).unwrap().unwrap();
        td.create_dir_all("var/lib/systemd")?;
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // An empty file holds no secret to share.
        td.write("var/lib/systemd/credential.secret", "")?;
        td.write("var/lib/systemd/random-seed", "")?;
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // Each file fails on its own.
        td.write("var/lib/systemd/credential.secret", "secret")?;
        let msg = err(&td);
        assert!(msg.contains(KEY), "{msg}");
        assert!(!msg.contains(SEED), "{msg}");
        assert!(
            msg.contains("systemd generates them on each system"),
            "{msg}"
        );
        assert!(msg.contains("encrypted with the old key"), "{msg}");
        td.write("var/lib/systemd/credential.secret", "")?;
        td.write("var/lib/systemd/random-seed", "seed")?;
        let msg = err(&td);
        assert!(!msg.contains(KEY), "{msg}");
        assert!(msg.contains(SEED), "{msg}");
        // The credentials advice only applies to the host key.
        assert!(!msg.contains("old key"), "{msg}");

        // Both are reported together.
        td.write("var/lib/systemd/credential.secret", "secret")?;
        let msg = err(&td);
        assert!(msg.contains(KEY), "{msg}");
        assert!(msg.contains(SEED), "{msg}");

        // A symlink is not checked, even if its target holds a secret.
        td.create_dir_all("usr/share/systemd")?;
        td.write("usr/share/systemd/credential.secret", "secret")?;
        td.remove_file("var/lib/systemd/credential.secret")?;
        td.symlink(
            "../../../usr/share/systemd/credential.secret",
            "var/lib/systemd/credential.secret",
        )?;
        td.remove_file("var/lib/systemd/random-seed")?;
        td.symlink_contents("/run/random-seed", "var/lib/systemd/random-seed")?;
        check_systemd_secrets(&td, config).unwrap().unwrap();

        // Nor is anything that is not a regular file.
        td.remove_file("var/lib/systemd/credential.secret")?;
        td.remove_file("var/lib/systemd/random-seed")?;
        td.create_dir("var/lib/systemd/credential.secret")?;
        td.create_dir("var/lib/systemd/random-seed")?;
        check_systemd_secrets(&td, config).unwrap().unwrap();
        Ok(())
    }

    #[test]
    fn test_ssh_host_keys() -> Result<()> {
        let td = fixture()?;
        let config = &LintExecutionConfig::default();
        // No /etc/ssh, then an /etc/ssh with only configuration.
        check_ssh_host_keys(&td, config).unwrap().unwrap();
        td.create_dir_all("etc/ssh/sshd_config.d")?;
        td.write("etc/ssh/sshd_config", "")?;
        td.write("etc/ssh/ssh_config", "")?;
        td.write("etc/ssh/moduli", "")?;
        check_ssh_host_keys(&td, config).unwrap().unwrap();

        // Public keys on their own are fine.
        td.write("etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAA")?;
        check_ssh_host_keys(&td, config).unwrap().unwrap();

        // A symlink named like a key is not a key baked into the image.
        td.symlink_contents("/run/ssh_host_rsa_key", "etc/ssh/ssh_host_rsa_key")?;
        check_ssh_host_keys(&td, config).unwrap().unwrap();

        // An empty file holds no key to share.
        td.write("etc/ssh/ssh_host_dsa_key", "")?;
        check_ssh_host_keys(&td, config).unwrap().unwrap();

        // Private keys fail, and each one is listed.
        td.write("etc/ssh/ssh_host_ed25519_key", "private")?;
        td.write("etc/ssh/ssh_host_ecdsa_key", "private")?;
        let e = check_ssh_host_keys(&td, config).unwrap().unwrap_err();
        let msg = e.to_string();
        assert!(msg.contains("  /etc/ssh/ssh_host_ecdsa_key\n"), "{msg}");
        assert!(msg.contains("  /etc/ssh/ssh_host_ed25519_key\n"), "{msg}");
        assert!(!msg.contains("ssh_host_ed25519_key.pub"), "{msg}");
        assert!(!msg.contains("ssh_host_rsa_key"), "{msg}");
        assert!(!msg.contains("ssh_host_dsa_key"), "{msg}");
        assert!(msg.contains("generate keys at first boot"), "{msg}");
        Ok(())
    }

    #[test]
    fn test_list() {
        let mut r = Vec::new();
        lint_list(&mut r).unwrap();
        let lints: Vec<serde_yaml::Value> = serde_yaml::from_slice(&r).unwrap();
        assert_eq!(lints.len(), LINTS.len());
    }

    #[test]
    fn test_format_items_no_truncate() -> Result<()> {
        let config = LintExecutionConfig { no_truncate: true };
        let header = "Test Header";
        let mut output_str = String::new();

        // Test case 1: Empty iterator
        let items_empty: Vec<String> = vec![];
        format_items(&config, header, items_empty.iter(), &mut output_str)?;
        assert_eq!(output_str, "");
        output_str.clear();

        // Test case 2: Iterator with one item
        let items_one = ["item1"];
        format_items(&config, header, items_one.iter(), &mut output_str)?;
        assert_eq!(output_str, "Test Header:\n  item1\n");
        output_str.clear();

        // Test case 3: Iterator with multiple items
        let items_multiple = (1..=3).map(|v| format!("item{v}")).collect::<Vec<_>>();
        format_items(&config, header, items_multiple.iter(), &mut output_str)?;
        assert_eq!(output_str, "Test Header:\n  item1\n  item2\n  item3\n");
        output_str.clear();

        // Test case 4: Iterator with items > DEFAULT_TRUNCATED_OUTPUT
        let items_multiple = (1..=8).map(|v| format!("item{v}")).collect::<Vec<_>>();
        format_items(&config, header, items_multiple.iter(), &mut output_str)?;
        assert_eq!(
            output_str,
            "Test Header:\n  item1\n  item2\n  item3\n  item4\n  item5\n  item6\n  item7\n  item8\n"
        );
        output_str.clear();

        Ok(())
    }

    #[test]
    fn test_format_items_truncate() -> Result<()> {
        let config = LintExecutionConfig::default();
        let header = "Test Header";
        let mut output_str = String::new();

        // Test case 1: Empty iterator
        let items_empty: Vec<String> = vec![];
        format_items(&config, header, items_empty.iter(), &mut output_str)?;
        assert_eq!(output_str, "");
        output_str.clear();

        // Test case 2: Iterator with fewer items than DEFAULT_TRUNCATED_OUTPUT
        let items_few = ["item1", "item2"];
        format_items(&config, header, items_few.iter(), &mut output_str)?;
        assert_eq!(output_str, "Test Header:\n  item1\n  item2\n");
        output_str.clear();

        // Test case 3: Iterator with exactly DEFAULT_TRUNCATED_OUTPUT items
        let items_exact: Vec<_> = (0..DEFAULT_TRUNCATED_OUTPUT.get())
            .map(|i| format!("item{}", i + 1))
            .collect();
        format_items(&config, header, items_exact.iter(), &mut output_str)?;
        let mut expected_output = String::from("Test Header:\n");
        for i in 0..DEFAULT_TRUNCATED_OUTPUT.get() {
            writeln!(expected_output, "  item{}", i + 1)?;
        }
        assert_eq!(output_str, expected_output);
        output_str.clear();

        // Test case 4: Iterator with more items than DEFAULT_TRUNCATED_OUTPUT
        let items_many: Vec<_> = (0..(DEFAULT_TRUNCATED_OUTPUT.get() + 2))
            .map(|i| format!("item{}", i + 1))
            .collect();
        format_items(&config, header, items_many.iter(), &mut output_str)?;
        let mut expected_output = String::from("Test Header:\n");
        for i in 0..DEFAULT_TRUNCATED_OUTPUT.get() {
            writeln!(expected_output, "  item{}", i + 1)?;
        }
        writeln!(expected_output, "  ...and 2 more")?;
        assert_eq!(output_str, expected_output);
        output_str.clear();

        // Test case 5: Iterator with one more item than DEFAULT_TRUNCATED_OUTPUT
        let items_one_more: Vec<_> = (0..(DEFAULT_TRUNCATED_OUTPUT.get() + 1))
            .map(|i| format!("item{}", i + 1))
            .collect();
        format_items(&config, header, items_one_more.iter(), &mut output_str)?;
        let mut expected_output = String::from("Test Header:\n");
        for i in 0..DEFAULT_TRUNCATED_OUTPUT.get() {
            writeln!(expected_output, "  item{}", i + 1)?;
        }
        writeln!(expected_output, "  ...and 1 more")?;
        assert_eq!(output_str, expected_output);
        output_str.clear();

        Ok(())
    }

    #[test]
    fn test_format_items_display_impl() -> Result<()> {
        let config = LintExecutionConfig::default();
        let header = "Numbers";
        let mut output_str = String::new();

        let items_numbers = [1, 2, 3];
        format_items(&config, header, items_numbers.iter(), &mut output_str)?;
        similar_asserts::assert_eq!(output_str, "Numbers:\n  1\n  2\n  3\n");

        Ok(())
    }

    #[test]
    fn test_runtime_deps() -> Result<()> {
        let root = &fixture()?;
        let config = &LintExecutionConfig::default();
        let bound_image = format!("{}/foo.image", crate::boundimage::BOUND_IMAGE_DIR);
        root.create_dir_all(crate::boundimage::BOUND_IMAGE_DIR)?;
        root.create_dir_all("usr/share/containers/systemd")?;
        root.write(
            "usr/share/containers/systemd/foo.image",
            "[Image]\nImage=quay.io/example/foo:latest\n",
        )?;
        root.symlink_contents("/usr/share/containers/systemd/foo.image", &bound_image)?;

        let bins = resolved_runtime_bins();
        let err = check_runtime_deps(root, config)?.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("Missing required runtime dependencies: {}", bins.join(", "))
        );

        for bin in &bins {
            add_runtime_bin(root, bin)?;
        }
        check_runtime_deps(root, config)??;

        let podman = bootc_utils::podman_bin();
        root.remove_file(format!("usr/bin/{podman}"))?;
        let err = check_runtime_deps(root, config)?.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("Missing required runtime dependencies: {podman}")
        );

        // Without bound images, bootc never runs podman
        root.remove_file(&bound_image)?;
        check_runtime_deps(root, config)??;

        // One executable that serves as both podman and skopeo stays required
        let err = check_runtime_bins(root, "dtool", "dtool")?.unwrap_err();
        assert_eq!(
            err.to_string(),
            "Missing required runtime dependencies: dtool"
        );

        assert_eq!(
            resolve_runtime_bins("dtool", "dtool"),
            ["chcon", "dtool", "ostree", "setpriv", "systemctl", "zstd"]
        );
        Ok(())
    }

    #[test]
    fn test_runtime_deps_composefs() -> Result<()> {
        let config = &LintExecutionConfig::default();
        let setup_root = setup_root_conf_path();
        let repo_config = &format!("{EMBEDDED_OSTREE_REPO}/config");
        // (files present in the image, missing binary) => reported as missing
        let cases: &[(&[&str], &str, bool)] = &[
            (&[setup_root], "ostree", false),
            (&[setup_root], "setpriv", true),
            // Without a setup-root configuration, or with both, ostree is the default
            (&[], "ostree", true),
            (&[PREPAREROOT_PATH], "ostree", true),
            (&[setup_root, PREPAREROOT_PATH], "ostree", true),
            (&[setup_root, repo_config], "ostree", true),
        ];
        let fixture_without = |files: &[&str], missing: &str| -> Result<_> {
            let root = fixture()?;
            for f in files {
                root.create_dir_all(Utf8Path::new(f).parent().unwrap())?;
                root.write(f, "")?;
            }
            for bin in resolved_runtime_bins() {
                if bin != missing {
                    add_runtime_bin(&root, bin)?;
                }
            }
            Ok(root)
        };
        for &(files, missing, reported) in cases {
            let root = &fixture_without(files, missing)?;
            let err = check_runtime_deps(root, config)?.err();
            let expected =
                reported.then(|| format!("Missing required runtime dependencies: {missing}"));
            assert_eq!(err.map(|e| e.to_string()), expected, "{files:?}");
        }

        // A configuration that can't be read is a warning, not a runtime error
        let root = &fixture_without(&[setup_root], "ostree")?;
        root.create_dir_all("etc/ostree")?;
        root.symlink_contents("/dev/null", "etc/ostree/prepare-root.conf")?;
        let err = check_runtime_deps(root, config)?.unwrap_err();
        assert_eq!(
            err.to_string(),
            "Missing required runtime dependencies: ostree"
        );
        Ok(())
    }

    #[test]
    fn test_runtime_deps_escape() -> Result<()> {
        let root = &fixture()?;
        root.create_dir("usr")?;
        // Same shape as /usr/local -> ../../var/usrlocal, on the directory
        // runtime dependency lookup actually searches.
        root.symlink_contents("../../var/usrbin", "usr/bin")?;

        let config = &LintExecutionConfig::default();
        let mut out = Vec::new();
        let err = lint_inner(
            root,
            RootType::Alternative,
            config,
            LINTS
                .iter()
                .filter(|lint| lint.name != "runtime-deps")
                .map(|lint| lint.name),
            &mut out,
        )
        .expect_err("lookup failure must remain a runtime error");

        let bin = resolved_runtime_bins()
            .into_iter()
            .next()
            .expect("runtime dependency");
        let attempted = format!("usr/bin/{bin}");
        assert_eq!(
            err.to_string(),
            "Unexpected runtime error running lint runtime-deps"
        );
        assert!(
            err.chain()
                .any(|source| source.to_string().contains(&attempted)),
            "{err:?}"
        );
        assert!(
            err.chain().any(|source| {
                source
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io_err| {
                        io_err
                            .to_string()
                            .contains("a path led outside of the filesystem")
                    })
            }),
            "{err:?}"
        );
        Ok(())
    }
}
