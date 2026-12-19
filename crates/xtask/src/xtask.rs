//! See <https://github.com/matklad/cargo-xtask>
//! This project now has a Justfile and a Makefile.
//! Commands here are not always intended to be run directly
//! by the user - add commands here which otherwise might
//! end up as a lot of nontrivial bash code.

use std::borrow::Cow;
use std::fmt::Display;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::process::{ChildStdout, Command, Stdio};

use anyhow::{Context, Result};
use camino::{Utf8Path, Utf8PathBuf};
use clap::{Args, Parser, Subcommand, ValueEnum};
use fn_error_context::context;
use xshell::{Shell, cmd};

mod bcvk;
mod buildsys;
mod man;
mod release_binaries;
mod sysext;
mod tmt;

const NAME: &str = "bootc";
/// JSON schemas generated from the bootc CLI: (schema-name, output-path) pairs.
/// All output paths must be under `docs/src/` and match the `*.schema.json` naming
/// convention so the Dockerfile glob picks them up automatically.
const JSON_SCHEMAS: &[(&str, &str)] = &[
    ("host", "docs/src/host-v1.schema.json"),
    ("progress", "docs/src/progress-v0.schema.json"),
];
/// File used to identify the bootc source tree toplevel.
const TOPLEVEL_MARKER: &str = "ADOPTERS.md";
/// Directory prefix of the vendored crates in the vendor archive.
const VENDOR_DIR: &str = "vendor";
/// Files that must not appear in the vendor archive, as (crate, file extensions).
/// These crates link against system libraries, so their bundled C sources are
/// excluded via `exclude-crate-paths` in the toplevel Cargo.toml; this catches
/// a crate update that moves them somewhere the exclusion no longer covers.
const VENDOR_DENYLIST: &[(&str, &[&str])] = &[("pcre2-sys", &["c", "h"])];
/// Maximum number of denied files to list in the error message.
const VENDOR_DENIED_SHOWN: usize = 10;
const TAR_REPRODUCIBLE_OPTS: &[&str] = &[
    "--sort=name",
    "--owner=0",
    "--group=0",
    "--numeric-owner",
    "--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime",
];

/// Helper function to write out out-of-sync error messages for manpages, tmt tests
fn out_of_sync_error(message: &str) -> Result<()> {
    anyhow::bail!("{}; run `just update-generated` to update it", message)
}

/// Parse a `0`/`1` boolean from a CLI/env value so the flag can be driven from
/// the Justfile (e.g. `BOOTC_skip_bind_storage=1`).
fn parse_cli_bool(s: &str) -> std::result::Result<bool, String> {
    match s {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        other => Err(format!(
            "invalid value '{other}' (expected 0, 1, true, or false)"
        )),
    }
}

/// Build tasks for bootc
#[derive(Debug, Parser)]
#[command(name = "xtask")]
#[command(about = "Build tasks for bootc", long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Generate man pages
    Manpages {
        /// Only convert the markdown in docs/src/man, without first building
        /// bootc to sync its generated CLI sections. CI verifies those are up
        /// to date, so this is suitable for packaging a release.
        #[arg(long, conflicts_with = "cargo_options")]
        no_sync: bool,
        /// Extra options for cargo when building bootc, after `--`
        /// (e.g. `-- --no-default-features --features install-to-disk`)
        #[arg(last = true)]
        cargo_options: Vec<String>,
    },
    /// Generate section 7 guide man pages without building the bootc CLI
    GuideManpages,
    /// Check website and installed manual coverage without building the bootc CLI
    CheckDocs,
    /// Update or check generated files
    UpdateGenerated {
        #[command(subcommand)]
        command: UpdateGeneratedCommands,
    },
    /// Package the source code
    Package,
    /// Package source RPM
    PackageSrpm,
    /// Generate spec file
    Spec,
    /// Run TMT tests using bcvk
    RunTmt(RunTmtArgs),
    /// Provision a VM for manual TMT testing
    TmtProvision(TmtProvisionArgs),
    /// Check build system properties (e.g., reproducible builds)
    CheckBuildsys,
    /// Check that the binaries from `just build-release-binaries` can run on the
    /// distributions that we support
    CheckReleaseBinaries {
        /// The tarball to check
        path: Utf8PathBuf,
    },
    /// Validate composefs digests match between build-time and install-time views
    ValidateComposefsDigest(ValidateComposefsDigestArgs),
    /// Print podman bind mount arguments for local path dependencies
    LocalRustDeps(LocalRustDepsArgs),
    /// Development VM management via bcvk + systemd-sysext
    Bcvk {
        #[command(subcommand)]
        command: BcvkCommands,
    },
}

/// Subcommands for `update-generated`
#[derive(Debug, Subcommand)]
enum UpdateGeneratedCommands {
    /// Update/check files derived directly from source (tmt plans).
    /// No binary build required; safe to run in any environment with the full source tree.
    Direct {
        /// Check that files are up to date instead of updating them.
        /// Exits non-zero if any file needs regeneration, similar to `cargo fmt --check`.
        #[arg(long)]
        check: bool,
    },
    /// Update/check files derived from the built binary (man pages, JSON schemas).
    /// Requires `cargo run --features=docgen` to extract the current CLI structure.
    FromCode {
        /// Check that files are up to date instead of updating them.
        /// Exits non-zero if any file needs regeneration, similar to `cargo fmt --check`.
        #[arg(long)]
        check: bool,
    },
}

/// Subcommands for development VM management
#[derive(Debug, Subcommand)]
enum BcvkCommands {
    /// Launch or sync persistent development VM with sysext
    Vm,
    /// Sync sysext to running development VM
    Sync,
    /// Stop and remove development VM
    Down,
    /// SSH into development VM (interactive shell if no command given)
    Ssh {
        /// Command to run in the VM (omit for interactive shell)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Show development VM status
    Status,
    /// Watch development VM logs
    Logs,
    /// Clean all development resources
    Clean,
}

/// Arguments for validate-composefs-digest command
#[derive(Debug, Args)]
pub(crate) struct ValidateComposefsDigestArgs {
    /// Container image to validate (e.g., "localhost/bootc" or "quay.io/centos-bootc/centos-bootc:stream10")
    pub(crate) image: String,
}

/// Arguments for local-rust-deps command
#[derive(Debug, Args)]
pub(crate) struct LocalRustDepsArgs {
    /// Output format: "podman" for -v arguments, "json" for structured data
    #[arg(long, default_value = "podman")]
    pub(crate) format: String,
}

/// Bootloader passed as --bootloader param for composefs builds
// TODO: Find a better way to share this Enum between this and crates/lib
#[derive(Debug, Clone, ValueEnum, PartialEq, Eq)]
pub enum Bootloader {
    /// grub as bootloader
    Grub,
    /// grub cc as bootloader
    GrubCC,
    /// systemd-boot as bootloader
    Systemd,
}

impl Display for Bootloader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Bootloader::Grub => f.write_str("grub"),
            Bootloader::GrubCC => f.write_str("grub-cc"),
            Bootloader::Systemd => f.write_str("systemd"),
        }
    }
}

/// The boot type for composefs backend
#[derive(Debug, Default, Clone, ValueEnum, PartialEq, Eq)]
pub enum BootType {
    /// Type1 (BLS) boot
    #[default]
    Bls,
    /// UKI boot
    Uki,
    /// Aboot boot
    Aboot,
}

impl Display for BootType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BootType::Bls => f.write_str("bls"),
            BootType::Uki => f.write_str("uki"),
            BootType::Aboot => f.write_str("aboot"),
        }
    }
}

/// Whether the image is sealed or not
#[derive(Debug, Default, Clone, ValueEnum, PartialEq, Eq)]
pub enum SealState {
    /// The image is sealed
    Sealed,
    /// The image is unsealed
    #[default]
    Unsealed,
}

impl Display for SealState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealState::Sealed => f.write_str("sealed"),
            SealState::Unsealed => f.write_str("unsealed"),
        }
    }
}

/// Arguments for run-tmt command.
///
/// The composefs-related fields can be set via CLI flags or via the standard
/// `BOOTC_*` environment variables used by the Justfile.  `BOOTC_variant=composefs`
/// selects the composefs plans, but doesn't pass `--composefs-backend` to bcvk:
/// those test images select the composefs backend themselves.
#[derive(Debug, Args)]
pub(crate) struct RunTmtArgs {
    /// Image name (e.g., "localhost/bootc")
    pub(crate) image: String,

    /// Test plan filters (e.g., "readonly")
    #[arg(value_name = "FILTER")]
    pub(crate) filters: Vec<String>,

    /// Include additional context values
    #[clap(long)]
    pub(crate) context: Vec<String>,

    /// Set environment variables in the test
    #[clap(long)]
    pub(crate) env: Vec<String>,

    /// Upgrade image to use when bind-storage-ro is available (e.g., localhost/bootc-upgrade)
    #[clap(long)]
    pub(crate) upgrade_image: Option<String>,

    /// Bridge image to use when bind-storage-ro is available
    #[clap(long)]
    pub(crate) bridge_image: Option<String>,

    /// Skip the `--bind-storage-ro` host container-storage virtiofs mount even for
    /// plans that request it.  Useful where libvirt-managed virtiofsd cannot run
    /// (nested user namespaces, cloud/non-qemu).  Plans that depend on a locally
    /// built upgrade image being available in-VM via bind-storage will not be able
    /// to perform the upgrade/switch step.
    ///
    /// Takes `0`/`1`/`true`/`false` so it can be driven from the Justfile via
    /// `BOOTC_skip_bind_storage=1`.  A bare `--skip-bind-storage` means `1`.
    #[arg(
        long,
        env = "BOOTC_skip_bind_storage",
        num_args = 0..=1,
        default_value_t = false,
        default_missing_value = "1",
        value_parser = parse_cli_bool,
    )]
    pub(crate) skip_bind_storage: bool,

    /// Preserve VMs after test completion (useful for debugging)
    #[arg(long)]
    pub(crate) preserve_vm: bool,

    /// Install with `--composefs-backend` (and `--bootloader`), for images that
    /// don't select the composefs backend themselves.
    #[arg(long)]
    pub(crate) composefs_backend: bool,

    /// Whether the image is installed with the composefs backend: set by
    /// `--composefs-backend` or `BOOTC_variant=composefs`.
    #[arg(skip)]
    pub(crate) composefs: bool,

    /// Only passed to bcvk with `--composefs-backend`; composefs test images
    /// configure it themselves.
    #[arg(long, env = "BOOTC_bootloader")]
    pub(crate) bootloader: Option<Bootloader>,

    #[arg(long, env = "BOOTC_filesystem")]
    pub(crate) filesystem: Option<String>,

    /// Required to switch between secure/insecure firmware options
    #[arg(long, env = "BOOTC_seal_state")]
    pub(crate) seal_state: Option<SealState>,

    /// Boot entry type (bls, uki, or aboot)
    #[arg(long, env = "BOOTC_boot_type", default_value_t)]
    pub(crate) boot_type: BootType,

    /// Additional kernel arguments to pass to bcvk
    #[arg(long)]
    pub(crate) karg: Vec<String>,

    /// Base directory for VM log files (journal + console).
    /// Defaults to $TMT_LOG_DIR if set, otherwise /var/tmp/tmt.
    /// Each VM gets its own subdirectory: `<log-dir>/<vm-name>/`
    #[arg(long)]
    pub(crate) log_dir: Option<camino::Utf8PathBuf>,
}

impl RunTmtArgs {
    /// Derive `composefs` from `--composefs-backend` and BOOTC_variant, from
    /// the environment or passed to the tests with `--env` (as the Justfile does).
    pub(crate) fn resolve_composefs(&mut self) {
        const COMPOSEFS_VARIANT: &str = "BOOTC_variant=composefs";
        self.composefs = self.composefs_backend
            || std::env::var("BOOTC_variant").is_ok_and(|v| v == "composefs")
            || self.env.iter().any(|e| e == COMPOSEFS_VARIANT);
    }
}

/// Arguments for tmt-provision command
#[derive(Debug, Args)]
pub(crate) struct TmtProvisionArgs {
    /// Image name (e.g., "localhost/bootc")
    pub(crate) image: String,

    /// VM name (defaults to "bootc-tmt-manual-`<timestamp>`")
    #[arg(value_name = "VM_NAME")]
    pub(crate) vm_name: Option<String>,
}

fn main() {
    use std::io::Write as _;

    use owo_colors::OwoColorize;
    if let Err(e) = try_main() {
        let mut stderr = anstream::stderr();
        // Don't panic if writing fails.
        let _ = writeln!(stderr, "{}{:#}", "error: ".red(), e);
        std::process::exit(1);
    }
}

/// Check if we're in a bootc source tree by looking for [`TOPLEVEL_MARKER`].
fn in_bootc_source_tree() -> Result<bool> {
    Utf8Path::new(TOPLEVEL_MARKER)
        .try_exists()
        .context("Checking for toplevel")
}

fn try_main() -> Result<()> {
    // Ensure our working directory is the bootc source toplevel.
    // First check if we're already there (e.g. when invoked from extracted
    // tarball during RPM build). Only try git if we're not already in the
    // right place - this avoids issues when building inside a different
    // git repository.
    if !in_bootc_source_tree()? {
        if let Ok(toplevel_path) = Command::new("git")
            .args(["rev-parse", "--show-toplevel"])
            .output()
        {
            if toplevel_path.status.success() {
                let path = String::from_utf8(toplevel_path.stdout)?;
                std::env::set_current_dir(path.trim()).context("Changing to toplevel")?;
            }
        }
        // Verify we're now in the toplevel
        if !in_bootc_source_tree()? {
            anyhow::bail!("Not in toplevel (no {TOPLEVEL_MARKER} found)")
        }
    }

    let cli = Cli::parse();
    let sh = xshell::Shell::new()?;

    match cli.command {
        Commands::Manpages {
            no_sync,
            cargo_options,
        } => {
            if no_sync {
                man::generate_man_pages_no_sync(&sh)
            } else {
                man::generate_man_pages(&sh, &cargo_options)
            }
        }
        Commands::GuideManpages => man::generate_guide_man_pages(&sh),
        Commands::CheckDocs => man::check_docs(),
        Commands::UpdateGenerated { command } => match command {
            UpdateGeneratedCommands::Direct { check } => {
                if check {
                    tmt::check_integration()
                } else {
                    tmt::update_integration()
                }
            }
            UpdateGeneratedCommands::FromCode { check } => {
                if check {
                    man::check_manpages(&sh)?;
                    check_json_schemas(&sh)
                } else {
                    man::update_manpages(&sh)?;
                    update_json_schemas(&sh)
                }
            }
        },
        Commands::Package => package(&sh),
        Commands::PackageSrpm => package_srpm(&sh),
        Commands::Spec => spec(&sh),
        Commands::RunTmt(mut args) => {
            args.resolve_composefs();
            tmt::run_tmt(&sh, &args)
        }
        Commands::TmtProvision(args) => tmt::tmt_provision(&sh, &args),
        Commands::CheckBuildsys => buildsys::check_buildsys(&sh, "Dockerfile".into()),
        Commands::CheckReleaseBinaries { path } => release_binaries::check(&path),
        Commands::ValidateComposefsDigest(args) => validate_composefs_digest(&sh, &args),
        Commands::LocalRustDeps(args) => local_rust_deps(&sh, &args),
        Commands::Bcvk { command } => match command {
            BcvkCommands::Vm => sysext::bcvk_vm(&sh),
            BcvkCommands::Sync => sysext::bcvk_vm_sync(&sh),
            BcvkCommands::Down => sysext::bcvk_vm_down(&sh),
            BcvkCommands::Ssh { args } => sysext::bcvk_vm_ssh(&sh, &args),
            BcvkCommands::Status => sysext::bcvk_vm_status(&sh),
            BcvkCommands::Logs => sysext::bcvk_vm_logs(&sh),
            BcvkCommands::Clean => sysext::bcvk_vm_clean(&sh),
        },
    }
}

fn gitrev_to_version(v: &str) -> String {
    let v = v.trim().trim_start_matches('v');
    v.replace('-', ".")
}

#[context("Finding gitrev")]
fn gitrev(sh: &Shell) -> Result<String> {
    if let Ok(rev) = cmd!(sh, "git describe --tags --exact-match")
        .ignore_stderr()
        .read()
    {
        Ok(gitrev_to_version(&rev))
    } else {
        // Grab the abbreviated commit
        let abbrev_commit = cmd!(sh, "git rev-parse HEAD")
            .read()?
            .chars()
            .take(10)
            .collect::<String>();
        let timestamp = git_timestamp(sh)?;
        // We always inject the timestamp first to ensure that newer is better.
        Ok(format!("{timestamp}.g{abbrev_commit}"))
    }
}

/// Return a string formatted version of the git commit timestamp, up to the minute
/// but not second because, well, we're not going to build more than once a second.
#[context("Finding git timestamp")]
fn git_timestamp(sh: &Shell) -> Result<String> {
    let ts = cmd!(sh, "git show -s --format=%ct").read()?;
    let ts = ts.trim().parse::<i64>()?;
    let ts = chrono::DateTime::from_timestamp(ts, 0)
        .ok_or_else(|| anyhow::anyhow!("Failed to parse timestamp"))?;
    Ok(ts.format("%Y%m%d%H%M").to_string())
}

struct Package {
    version: String,
    srcpath: Utf8PathBuf,
    vendorpath: Utf8PathBuf,
}

/// Return the timestamp of the latest git commit in seconds since the Unix epoch.
fn git_source_date_epoch(dir: &Utf8Path) -> Result<u64> {
    let o = Command::new("git")
        .args(["log", "-1", "--pretty=%ct"])
        .current_dir(dir)
        .output()?;
    if !o.status.success() {
        anyhow::bail!("git exited with an error: {:?}", o);
    }
    let buf = String::from_utf8(o.stdout).context("Failed to parse git log output")?;
    let r = buf.trim().parse()?;
    Ok(r)
}

/// When using cargo-vendor-filterer --format=tar, the config generated has a bogus source
/// directory. This edits it to refer to vendor/ as a stable relative reference.
#[context("Editing vendor config")]
fn edit_vendor_config(config: &str) -> Result<String> {
    let mut config: toml::Value = toml::from_str(config)?;
    let config = config.as_table_mut().unwrap();
    let source_table = config.get_mut("source").unwrap();
    let source_table = source_table.as_table_mut().unwrap();
    let vendored_sources = source_table.get_mut("vendored-sources").unwrap();
    let vendored_sources = vendored_sources.as_table_mut().unwrap();
    let previous =
        vendored_sources.insert("directory".into(), toml::Value::String("vendor".into()));
    assert!(previous.is_some());

    Ok(config.to_string())
}

/// If `path` (relative to the vendor directory) matches [`VENDOR_DENYLIST`],
/// return the name of the crate it belongs to.
fn vendor_denied_crate(path: &Utf8Path) -> Option<&'static str> {
    let crate_dir = path.components().next()?.as_str();
    let ext = path.extension()?;
    VENDOR_DENYLIST.iter().find_map(|&(name, exts)| {
        // cargo vendor uses `<name>-<version>` when several versions are vendored
        let is_crate = crate_dir == name
            || crate_dir
                .strip_prefix(name)
                .and_then(|v| v.strip_prefix('-'))
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit()));
        (is_crate && exts.contains(&ext)).then_some(name)
    })
}

/// List the entries of the (uncompressed) vendor tar stream that match
/// [`VENDOR_DENYLIST`].
fn vendor_denied_entries(archive: impl std::io::Read) -> Result<Vec<String>> {
    let mut denied = Vec::new();
    let mut archive = tar::Archive::new(archive);
    for entry in archive.entries()? {
        let entry = entry?;
        let path = entry.path()?;
        let path = path.to_string_lossy();
        let path = Utf8Path::new(&*path);
        let relpath = path.strip_prefix(VENDOR_DIR).unwrap_or(path);
        if let Some(name) = vendor_denied_crate(relpath) {
            denied.push(format!("{path} (from {name})"));
        }
    }
    // Drain trailing padding after the end-of-archive marker so the
    // writer (zstd) doesn't get SIGPIPE.
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
    Ok(denied)
}

/// Decompress a file with zstd, and pass its content to `f`.
fn read_zstd<T>(path: &Utf8Path, f: impl FnOnce(ChildStdout) -> Result<T>) -> Result<T> {
    let mut child = Command::new("zstd")
        .args(["-dc", "--"])
        .arg(path)
        .stdout(Stdio::piped())
        .spawn()
        .context("Spawning zstd")?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let r = f(stdout);
    // Wait for zstd even if reading failed, so its error is not lost
    let status = child.wait().context("Waiting for zstd")?;
    let r = r?;
    if !status.success() {
        anyhow::bail!("zstd failed: {status}");
    }
    Ok(r)
}

/// Verify that the vendor archive contains no files from [`VENDOR_DENYLIST`].
#[context("Checking vendor archive {vendorpath}")]
fn check_vendor_archive(vendorpath: &Utf8Path) -> Result<()> {
    let denied = read_zstd(vendorpath, |archive| {
        vendor_denied_entries(archive).context("Reading tar entries")
    })?;
    if !denied.is_empty() {
        let n = denied.len();
        let shown = denied[..n.min(VENDOR_DENIED_SHOWN)].join("\n  ");
        let more = n.saturating_sub(VENDOR_DENIED_SHOWN);
        let more = if more > 0 {
            format!("\n  ... and {more} more")
        } else {
            String::new()
        };
        anyhow::bail!(
            "Found {n} denylisted files; update exclude-crate-paths in Cargo.toml:\n  {shown}{more}"
        );
    }
    Ok(())
}

#[context("Packaging")]
fn impl_package(sh: &Shell) -> Result<Package> {
    let source_date_epoch = git_source_date_epoch(".".into())?;
    let v = gitrev(sh)?;

    let namev = format!("{NAME}-{v}");
    let p = Utf8Path::new("target").join(format!("{namev}.tar"));
    let prefix = format!("{namev}/");
    cmd!(sh, "git archive --format=tar --prefix={prefix} -o {p} HEAD").run()?;
    // Generate the vendor directory now, as we want to embed the generated config to use
    // it in our source.
    let vendorpath = Utf8Path::new("target").join(format!("{namev}-vendor.tar.zstd"));
    let vendor_config = cmd!(
        sh,
        "cargo vendor-filterer --prefix={VENDOR_DIR} --format=tar.zstd {vendorpath}"
    )
    .read()?;
    check_vendor_archive(&vendorpath)?;
    let vendor_config = edit_vendor_config(&vendor_config)?;
    // Append .cargo/vendor-config.toml (a made up filename) into the tar archive.
    {
        let tmpdir = tempfile::tempdir_in("target")?;
        let tmpdir_path = tmpdir.path();
        let path = tmpdir_path.join("vendor-config.toml");
        std::fs::write(&path, vendor_config)?;
        let source_date_epoch = format!("{source_date_epoch}");
        cmd!(
            sh,
            "tar -r -C {tmpdir_path} {TAR_REPRODUCIBLE_OPTS...} --mtime=@{source_date_epoch} --transform=s,^,{prefix}.cargo/, -f {p} vendor-config.toml"
        )
        .run()?;
    }
    // Compress with zstd
    let srcpath: Utf8PathBuf = format!("{p}.zstd").into();
    cmd!(sh, "zstd --rm -f {p} -o {srcpath}").run()?;

    Ok(Package {
        version: v,
        srcpath,
        vendorpath,
    })
}

fn package(sh: &Shell) -> Result<()> {
    let p = impl_package(sh)?.srcpath;
    println!("Generated: {p}");
    Ok(())
}

fn update_spec(sh: &Shell) -> Result<Utf8PathBuf> {
    let p = Utf8Path::new("target");
    let pkg = impl_package(sh)?;
    let srcpath = pkg.srcpath.file_name().unwrap();
    let v = pkg.version;
    let src_vendorpath = pkg.vendorpath.file_name().unwrap();
    {
        let specin = File::open(format!("contrib/packaging/{NAME}.spec"))
            .map(BufReader::new)
            .context("Opening spec")?;
        let mut o = File::create(p.join(format!("{NAME}.spec"))).map(BufWriter::new)?;
        for line in specin.lines() {
            let line = line?;
            if line.starts_with("Version:") {
                writeln!(o, "# Replaced by cargo xtask spec")?;
                writeln!(o, "Version: {v}")?;
            } else if line.starts_with("Source0") {
                writeln!(o, "Source0: {srcpath}")?;
            } else if line.starts_with("Source1") {
                writeln!(o, "Source1: {src_vendorpath}")?;
            } else {
                writeln!(o, "{line}")?;
            }
        }
    }
    let spec_path = p.join(format!("{NAME}.spec"));
    Ok(spec_path)
}

fn spec(sh: &Shell) -> Result<()> {
    let s = update_spec(sh)?;
    println!("Generated: {s}");
    Ok(())
}
fn impl_srpm(sh: &Shell) -> Result<Utf8PathBuf> {
    {
        let _g = sh.push_dir("target");
        for name in sh.read_dir(".")? {
            if let Some(name) = name.to_str() {
                if name.ends_with(".src.rpm") {
                    sh.remove_path(name)?;
                }
            }
        }
    }
    let pkg = impl_package(sh)?;
    let td = tempfile::tempdir_in("target").context("Allocating tmpdir")?;
    let td = td.keep();
    let td: &Utf8Path = td.as_path().try_into().unwrap();
    let srcpath = &pkg.srcpath;
    cmd!(sh, "mv {srcpath} {td}").run()?;
    let v = pkg.version;
    let src_vendorpath = &pkg.vendorpath;
    cmd!(sh, "mv {src_vendorpath} {td}").run()?;
    {
        let specin = File::open(format!("contrib/packaging/{NAME}.spec"))
            .map(BufReader::new)
            .context("Opening spec")?;
        let mut o = File::create(td.join(format!("{NAME}.spec"))).map(BufWriter::new)?;
        for line in specin.lines() {
            let line = line?;
            if line.starts_with("Version:") {
                writeln!(o, "# Replaced by cargo xtask package-srpm")?;
                writeln!(o, "Version: {v}")?;
            } else {
                writeln!(o, "{line}")?;
            }
        }
    }
    let d = sh.push_dir(td);
    let mut cmd = cmd!(sh, "rpmbuild");
    for k in [
        "_sourcedir",
        "_specdir",
        "_builddir",
        "_srcrpmdir",
        "_rpmdir",
    ] {
        cmd = cmd.arg("--define");
        cmd = cmd.arg(format!("{k} {td}"));
    }
    cmd.arg("--define")
        .arg(format!("_buildrootdir {td}/.build"))
        .args(["-bs", "bootc.spec"])
        .run()?;
    drop(d);
    let mut srpm = None;
    for e in std::fs::read_dir(td)? {
        let e = e?;
        let n = e.file_name();
        let Some(n) = n.to_str() else {
            continue;
        };
        if n.ends_with(".src.rpm") {
            srpm = Some(td.join(n));
            break;
        }
    }
    let srpm = srpm.ok_or_else(|| anyhow::anyhow!("Failed to find generated .src.rpm"))?;
    let dest = Utf8Path::new("target").join(srpm.file_name().unwrap());
    std::fs::rename(&srpm, &dest)?;
    Ok(dest)
}

fn package_srpm(sh: &Shell) -> Result<()> {
    let srpm = impl_srpm(sh)?;
    println!("Generated: {srpm}");
    Ok(())
}

/// Generate and normalize a JSON schema from the binary.
/// Ensures a consistent trailing newline so files are stable across editors.
fn generate_normalized_json_schema(sh: &Shell, of: &str) -> Result<String> {
    let schema = cmd!(sh, "cargo run -q -- internals print-json-schema --of={of}").read()?;
    Ok(if schema.ends_with('\n') {
        schema
    } else {
        format!("{schema}\n")
    })
}

/// Update JSON schema files
#[context("Updating JSON schemas")]
fn update_json_schemas(sh: &Shell) -> Result<()> {
    for (of, target) in JSON_SCHEMAS {
        let schema = generate_normalized_json_schema(sh, of)?;
        std::fs::write(target, &schema)?;
        println!("Updated {target}");
    }
    Ok(())
}

/// Check that JSON schema files are up to date.
/// Fails with an error if any file would change, similar to `cargo fmt --check`.
#[context("Checking JSON schemas")]
fn check_json_schemas(sh: &Shell) -> Result<()> {
    for (of, target) in JSON_SCHEMAS {
        let generated = generate_normalized_json_schema(sh, of)?;
        let on_disk =
            std::fs::read_to_string(target).with_context(|| format!("Reading {target}"))?;
        if generated != on_disk {
            return out_of_sync_error(&format!("{target} is out of date"));
        }
    }
    Ok(())
}

/// Find local path dependencies outside the workspace and output podman bind mount arguments.
///
/// This uses `cargo metadata` to find all packages with no source (i.e., local path deps).
/// For packages outside the workspace root, it computes the minimal set of directories
/// to bind mount into the container.
#[context("Finding local Rust dependencies")]
fn local_rust_deps(_sh: &Shell, args: &LocalRustDepsArgs) -> Result<()> {
    let metadata = cargo_metadata::MetadataCommand::new()
        .exec()
        .context("Running cargo metadata")?;

    let workspace_root = &metadata.workspace_root;

    let mut external_roots: std::collections::BTreeSet<Utf8PathBuf> =
        std::collections::BTreeSet::new();

    for pkg in &metadata.packages {
        // Packages with source are from registries/git, skip them
        if pkg.source.is_some() {
            continue;
        }

        // Get the package directory (parent of Cargo.toml)
        let pkg_dir = pkg
            .manifest_path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("No parent for manifest_path"))?;

        // Skip packages inside the workspace
        if pkg_dir.starts_with(workspace_root) {
            continue;
        }

        // Find the workspace root for this external package by running cargo metadata
        // in the package directory
        let external_metadata = cargo_metadata::MetadataCommand::new()
            .current_dir(pkg_dir)
            .exec()
            .with_context(|| format!("Running cargo metadata in {pkg_dir}"))?;

        external_roots.insert(external_metadata.workspace_root.clone());
    }

    match args.format.as_str() {
        "podman" => {
            // Output podman -v arguments
            let mut args_out = Vec::new();
            for root in &external_roots {
                // Map /home/... -> /var/home/... for the container destination.
                // bootc images have /home as a symlink to /var/home, but /var/home
                // may not exist in the base image. Mounting to /var/home/... creates
                // the directory, and cargo can then access it via /home/... symlink.
                let dest: Cow<'_, str> = if let Some(suffix) = root.as_str().strip_prefix("/home/")
                {
                    format!("/var/home/{suffix}").into()
                } else {
                    root.as_str().into()
                };
                // Mount read-only with SELinux disabled (for cross-context access)
                args_out.push("-v".to_string());
                args_out.push(format!("{}:{}:ro", root, dest));
                args_out.push("--security-opt=label=disable".to_string());
            }
            if !args_out.is_empty() {
                println!("{}", args_out.join(" "));
            }
        }
        "json" => {
            let roots: Vec<&str> = external_roots.iter().map(|p| p.as_str()).collect();
            println!("{}", serde_json::to_string_pretty(&roots)?);
        }
        other => {
            anyhow::bail!("Unknown format: {other}. Use 'podman' or 'json'.");
        }
    }

    Ok(())
}

/// Validate that composefs digests match between build-time and install-time views.
///
/// Compares dumpfiles generated from:
/// 1. The mounted filesystem (what seal-uki sees at build time via --mount=type=image)
/// 2. The OCI tar layers in containers-storage (what bootc upgrade sees)
///
/// This helps debug mtime and metadata discrepancies that cause sealed boot failures.
#[context("Validating composefs digest")]
fn validate_composefs_digest(sh: &Shell, args: &ValidateComposefsDigestArgs) -> Result<()> {
    let image = &args.image;

    // Generate dumpfile from mounted filesystem (build-time view)
    let build_dumpfile = cmd!(
        sh,
        "podman run --rm --mount=type=image,source={image},target=/target {image} bootc container compute-composefs-digest /target"
    )
    .read()?;

    // Generate dumpfile from containers-storage (install-time view)
    let format_arg = "{{.Store.GraphRoot}}";
    let graphroot = cmd!(sh, "podman system info -f {format_arg}").read()?;
    let graphroot = graphroot.trim();
    let storage_vol = format!("{graphroot}:/run/host-container-storage:ro");
    let storage_dumpfile = cmd!(
        sh,
        "podman run --rm --privileged --security-opt=label=disable
            -v {storage_vol}
            -v /sys:/sys:ro
            --tmpfs=/var
            {image}
            bootc container compute-composefs-digest-from-storage"
    )
    .read()?;

    // Compare dumpfiles
    if build_dumpfile == storage_dumpfile {
        println!("OK: Dumpfiles match");
        Ok(())
    } else {
        println!("MISMATCH: Dumpfiles differ:");
        // Use diff via process substitution by writing to temp files
        let tmpdir = tempfile::tempdir()?;
        let build_path = tmpdir.path().join("build.dumpfile");
        let storage_path = tmpdir.path().join("storage.dumpfile");
        std::fs::write(&build_path, &build_dumpfile)?;
        std::fs::write(&storage_path, &storage_dumpfile)?;
        cmd!(sh, "diff -u {build_path} {storage_path}")
            .ignore_status()
            .run()?;
        anyhow::bail!("Composefs digest mismatch");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cli_bool() {
        assert_eq!(parse_cli_bool("1"), Ok(true));
        assert_eq!(parse_cli_bool("true"), Ok(true));
        assert_eq!(parse_cli_bool("0"), Ok(false));
        assert_eq!(parse_cli_bool("false"), Ok(false));
        assert!(parse_cli_bool("").is_err());
        assert!(parse_cli_bool("maybe").is_err());
    }

    #[test]
    fn test_vendor_denied_crate() {
        let cases = [
            ("pcre2-sys/upstream/src/pcre2_compile.c", Some("pcre2-sys")),
            ("pcre2-sys/upstream/src/pcre2_internal.h", Some("pcre2-sys")),
            ("pcre2-sys/pcre2.h", Some("pcre2-sys")),
            (
                "pcre2-sys-0.2.9/upstream/src/pcre2_compile.c",
                Some("pcre2-sys"),
            ),
            ("pcre2-sys/src/lib.rs", None),
            ("pcre2-sys/upstream/src/pcre2.h.generic", None),
            ("pcre2-sys", None),
            ("pcre2/src/ffi.c", None),
            ("pcre2-sysx/foo.c", None),
            ("pcre2-sys-extra/foo.c", None),
            ("libz-sys/src/zlib/adler32.c", None),
        ];
        for (path, expected) in cases {
            assert_eq!(vendor_denied_crate(Utf8Path::new(path)), expected, "{path}");
        }
    }

    #[test]
    fn test_vendor_denied_entries() -> Result<()> {
        let mut builder = tar::Builder::new(Vec::new());
        for path in [
            "vendor/pcre2-sys/src/lib.rs",
            "vendor/pcre2-sys/upstream/src/pcre2_compile.c",
            "vendor/libz-sys/src/zlib/adler32.c",
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(0);
            builder.append_data(&mut header, path, std::io::empty())?;
        }
        let archive = builder.into_inner()?;
        assert_eq!(
            vendor_denied_entries(archive.as_slice())?,
            ["vendor/pcre2-sys/upstream/src/pcre2_compile.c (from pcre2-sys)"]
        );
        Ok(())
    }
}
