use std::borrow::Cow;
#[cfg(feature = "selinux")]
use std::ffi::CString;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result};
use bootc_utils::CommandRunExt;
use camino::{Utf8Path, Utf8PathBuf};
use cap_std::fs::Dir;
use cap_std::fs::{DirBuilder, OpenOptions};
use cap_std::io_lifetimes::AsFilelike;
use cap_std_ext::cap_std;
use cap_std_ext::cap_std::fs::{Metadata, MetadataExt};
use cap_std_ext::dirext::CapStdExtDirExt;
use fn_error_context::context;
use ostree_ext::gio;
use ostree_ext::ostree;
use rustix::fd::AsFd;

/// The mount path for selinux
const SELINUXFS: &str = "/sys/fs/selinux";
/// The SELinux xattr
const SELINUX_XATTR: &[u8] = b"security.selinux\0";
/// The kernel initial SID used for objects without a label.
#[cfg(feature = "selinux")]
const SELINUX_INITIAL_SID_UNLABELED: &str = "unlabeled";
const SELF_CURRENT: &str = "/proc/self/attr/current";
/// Journal `MESSAGE_ID` for a failure to enter `install_t`.
pub(crate) const INSTALL_T_JOURNAL_ID: &str = "6ef49a449e1140d8835ada26ce80e0b9";

/// Whether SELinux is enabled for the current process.
///
/// libselinux caches this state process-wide, so mounting selinuxfs requires a
/// re-exec before this result can change.
#[cfg(feature = "selinux")]
pub(crate) fn selinux_enabled() -> bool {
    selinux::kernel_support() != selinux::KernelSupport::Unsupported
}

/// Without the `selinux` feature, bootc treats SELinux as disabled.
#[cfg(not(feature = "selinux"))]
pub(crate) fn selinux_enabled() -> bool {
    false
}

/// Whether SELinux is enabled on the host, as observed from PID 1's mount namespace.
///
/// This bypasses libselinux's process-cached state and is only appropriate while
/// bootstrapping the selinuxfs mount before re-exec.
#[cfg(feature = "selinux")]
#[context("Querying host SELinux availability")]
pub(crate) fn host_selinux_enabled() -> Result<bool> {
    Path::new("/proc/1/root/sys/fs/selinux/enforce")
        .try_exists()
        .map_err(Into::into)
}

/// Without the `selinux` feature, bootc treats SELinux as disabled.
#[cfg(not(feature = "selinux"))]
pub(crate) fn host_selinux_enabled() -> Result<bool> {
    Ok(false)
}

/// Get the current process SELinux security context
fn get_current_security_context() -> Result<String> {
    std::fs::read_to_string(SELF_CURRENT).with_context(|| format!("Reading {SELF_CURRENT}"))
}

/// Check if the current process has the capability to write SELinux security
/// contexts unknown to the current policy. In SELinux terms this capability is
/// gated under `mac_admin` (admin control over SELinux state), and in the Fedora
/// policy at least it's part of `install_t`.
#[context("Testing install_t")]
fn test_install_t() -> Result<bool> {
    let tmpf = tempfile::NamedTempFile::new()?;
    // Our implementation here writes a label which is always unknown to the current policy
    // to verify that we have the capability to do so.
    let st = Command::new("chcon")
        .args(["-t", "invalid_bootcinstall_testlabel_t"])
        .arg(tmpf.path())
        .stderr(std::process::Stdio::null())
        .status()?;
    Ok(st.success())
}

/// Ensure that the current process has the capability to write SELinux security
/// contexts unknown to the current policy.
///
/// See [`test_install_t`] above for how we check for that capability.
///
/// In the general case of both upgrade or install, we may e.g. jump major versions
/// or even operating systems, and we need the ability to write arbitrary labels.
/// If the current process doesn't already have `mac_admin/install_t` then we
/// make a new temporary copy of our binary, and give it the same label as /usr/bin/ostree,
/// which in Fedora derivatives at least was already historically labeled with
/// the correct install_t label.
///
/// However, if you maintain a bootc operating system with SELinux, you should from
/// the start ensure that /usr/bin/bootc has the correct capabilities.
#[context("Ensuring selinux install_t type")]
pub(crate) fn selinux_ensure_install(reexec_env: &[(&str, &str)]) -> Result<bool> {
    let guardenv = "_bootc_selinuxfs_mounted";
    let current = get_current_security_context()?;
    tracing::debug!("Current security context is {current}");
    if let Some(p) = std::env::var_os(guardenv) {
        let p = Path::new(&p);
        if p.exists() {
            tracing::debug!("Removing temporary file");
            std::fs::remove_file(p).context("Removing {p:?}")?;
        } else {
            tracing::debug!("Assuming we now have a privileged (e.g. install_t) label");
        }
        return test_install_t();
    }
    if test_install_t()? {
        tracing::debug!("We have install_t");
        return Ok(true);
    }
    tracing::debug!("Lacking install_t capabilities; copying self to temporary file for re-exec");
    // OK now, we always copy our binary to a tempfile, set its security context
    // to match that of /usr/bin/ostree, and then re-exec.  This is really a gross
    // hack; we can't always rely on https://github.com/fedora-selinux/selinux-policy/pull/1500/commits/67eb283c46d35a722636d749e5b339615fe5e7f5
    let mut tmpf = tempfile::NamedTempFile::new()?;
    let srcpath = std::env::current_exe()?;
    let mut src = std::fs::File::open(&srcpath)?;
    let meta = src.metadata()?;
    std::io::copy(&mut src, &mut tmpf).context("Copying self to tempfile for selinux re-exec")?;
    tmpf.as_file_mut()
        .set_permissions(meta.permissions())
        .context("Setting permissions of tempfile")?;
    let container_root = Dir::open_ambient_dir("/", cap_std::ambient_authority())?;
    let policy = ostree::SePolicy::new_at(container_root.as_raw_fd(), gio::Cancellable::NONE)?;
    let label = require_label(&policy, "/usr/bin/ostree".into(), libc::S_IFREG | 0o755)?;
    set_security_selinux(tmpf.as_fd(), label.as_bytes())?;
    let tmpf: Utf8PathBuf = tmpf.keep()?.1.try_into().unwrap();
    tracing::debug!("Created {tmpf:?}");

    let mut cmd = Command::new(&tmpf);
    cmd.env(guardenv, &tmpf);
    cmd.env(bootc_utils::reexec::ORIG, srcpath);
    bootc_utils::reexec::prepare_reexec(&mut cmd, reexec_env);
    cmd.log_debug();
    let err = cmd.exec();
    let current = current.trim_end_matches(['\0', '\n']);
    let msg = format!(
        "bootc is running as {current} without install_t, and executing its relabeled copy \
         {tmpf} failed (execve: {err}). This usually means a systemd unit started bootc from a \
         script or shell. Run bootc directly from ExecStart=, or add a transition to install_t \
         as in https://github.com/fedora-selinux/selinux-policy/pull/3327"
    );
    crate::journal::journal_send(
        libsystemd::logging::Priority::Error,
        &msg,
        [
            ("MESSAGE_ID", INSTALL_T_JOURNAL_ID),
            ("SYSLOG_IDENTIFIER", "bootc"),
            ("BOOTC_SELINUX_CONTEXT", current),
        ]
        .into_iter(),
    );
    Err(anyhow::Error::msg(msg))
}

/// Query whether SELinux is apparently enabled in the target root
pub(crate) fn have_selinux_policy(root: &Dir) -> Result<bool> {
    // TODO use ostree::SePolicy and query policy name
    root.try_exists("etc/selinux/config").map_err(Into::into)
}

/// A type which will reset SELinux back to enforcing mode when dropped.
/// This is a workaround for the deep difficulties in trying to reliably
/// gain the `mac_admin` permission (install_t).
#[must_use]
#[derive(Debug)]
#[allow(dead_code)]
pub(crate) struct SetEnforceGuard(Option<()>);

impl SetEnforceGuard {
    pub(crate) fn new() -> Self {
        SetEnforceGuard(Some(()))
    }

    #[allow(dead_code)]
    pub(crate) fn consume(mut self) -> Result<()> {
        // SAFETY: The option cannot have been consumed until now
        self.0.take().unwrap();
        // This returns errors
        selinux_set_permissive(false)
    }
}

impl Drop for SetEnforceGuard {
    fn drop(&mut self) {
        // A best-effort attempt to re-enable enforcement on drop (installation failure)
        if let Some(()) = self.0.take() {
            let _ = selinux_set_permissive(false);
        }
    }
}

/// Try to enter the install_t domain, but if we can't do that, then
/// just setenforce 0.
#[context("Ensuring selinux install_t type")]
pub(crate) fn selinux_ensure_install_or_setenforce(
    reexec_env: &[(&str, &str)],
) -> Result<Option<SetEnforceGuard>> {
    // If the process already has install_t, exit early
    // Note that this may re-exec the entire process
    if selinux_ensure_install(reexec_env)? {
        return Ok(None);
    }
    let g = if std::env::var_os("BOOTC_SETENFORCE0_FALLBACK").is_some() {
        tracing::warn!("Failed to enter install_t; temporarily setting permissive mode");
        selinux_set_permissive(true)?;
        Some(SetEnforceGuard::new())
    } else {
        let current = get_current_security_context()?;
        anyhow::bail!(
            "Failed to enter install_t (running as {current}) - use BOOTC_SETENFORCE0_FALLBACK=1 to override"
        );
    };
    Ok(g)
}

/// A thin wrapper for loading a SELinux policy that maps "policy nonexistent" to None.
pub(crate) fn new_sepolicy_at(fd: impl AsFd) -> Result<Option<ostree::SePolicy>> {
    let fd = fd.as_fd();
    let cancellable = gio::Cancellable::NONE;
    let sepolicy = ostree::SePolicy::new_at(fd.as_raw_fd(), cancellable)?;
    let r = if sepolicy.csum().is_none() {
        None
    } else {
        Some(sepolicy)
    };
    Ok(r)
}

#[context("Setting SELinux permissive mode")]
#[allow(dead_code)]
pub(crate) fn selinux_set_permissive(permissive: bool) -> Result<()> {
    let enforce_path = &Utf8Path::new(SELINUXFS).join("enforce");
    if !enforce_path.exists() {
        return Ok(());
    }
    let mut f = std::fs::File::options().write(true).open(enforce_path)?;
    f.write_all(if permissive { b"0" } else { b"1" })?;
    tracing::debug!(
        "Set SELinux mode: {}",
        if permissive {
            "permissive"
        } else {
            "enforcing"
        }
    );
    Ok(())
}

/// Check if the ostree-formatted extended attributes include a security.selinux value.
pub(crate) fn xattrs_have_selinux(xattrs: &ostree::glib::Variant) -> bool {
    let n = xattrs.n_children();
    for i in 0..n {
        let child = xattrs.child_value(i);
        let key = child.child_value(0);
        let key = key.data_as_bytes();
        if key == SELINUX_XATTR {
            return true;
        }
    }
    false
}

/// Look up the label for a path in a policy, and error if one is not found.
pub(crate) fn require_label(
    policy: &ostree::SePolicy,
    destname: &Utf8Path,
    mode: u32,
) -> Result<ostree::glib::GString> {
    policy
        .label(destname.as_str(), mode, ostree::gio::Cancellable::NONE)?
        .ok_or_else(|| {
            anyhow::anyhow!(
                "No label found in policy '{:?}' for {destname})",
                policy.csum()
            )
        })
}

/// Look up the label for a path in a policy, returning None if no match is found.
pub(crate) fn optional_label(
    policy: &ostree::SePolicy,
    destname: &Utf8Path,
    mode: u32,
) -> Result<Option<ostree::glib::GString>> {
    policy
        .label(destname.as_str(), mode, ostree::gio::Cancellable::NONE)
        .map_err(Into::into)
}

/// Look up a policy label for a Unix path without requiring the path to be
/// UTF-8. OSTree's safe wrapper accepts `&str`, while the underlying API takes
/// a NUL-terminated byte string. This narrowly-scoped FFI call owns both
/// returned GLib allocations before returning, including the label on the
/// unusual case where OSTree sets both outputs.
#[allow(unsafe_code)]
pub(crate) fn optional_label_os(
    policy: &ostree::SePolicy,
    path: &Path,
    mode: u32,
) -> Result<Option<Vec<u8>>> {
    use ostree::glib::translate::{ToGlibPtr, from_glib_full};

    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .context("SELinux policy path contains an interior NUL")?;
    let mut out_label = std::ptr::null_mut();
    let mut error = std::ptr::null_mut();
    // SAFETY: `path` is NUL-terminated and lives through the call; `policy`
    // keeps the instance alive; all output pointers are initialized and their
    // GLib-owned values are immediately converted with `from_glib_full` below.
    let succeeded = unsafe {
        ostree::ffi::ostree_sepolicy_get_label(
            policy.to_glib_none().0,
            path.as_ptr(),
            mode,
            &mut out_label,
            std::ptr::null_mut(),
            &mut error,
        )
    };
    // Convert both outputs so even an unexpected label on error is freed.
    let label: Option<ostree::glib::GString> = unsafe { from_glib_full(out_label) };
    let error: Option<ostree::glib::Error> = unsafe { from_glib_full(error) };
    debug_assert_eq!(succeeded == ostree::glib::ffi::GFALSE, error.is_some());
    if let Some(error) = error {
        return Err(error.into());
    }
    Ok(label.map(|label| label.as_bytes().to_vec()))
}

/// A thin wrapper for invoking fsetxattr(security.selinux)
pub(crate) fn set_security_selinux(fd: std::os::fd::BorrowedFd, label: &[u8]) -> Result<()> {
    rustix::fs::fsetxattr(
        fd,
        "security.selinux",
        label,
        rustix::fs::XattrFlags::empty(),
    )
    .context("fsetxattr(security.selinux)")
}

/// The labeling state; "unsupported" is distinct as we need to handle
/// cases like the ESP which don't support labeling.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SELinuxLabelState {
    Unlabeled,
    Unsupported,
    Labeled,
}

/// The type of the kernel's `unlabeled` initial context. Files with it (e.g.
/// created while SELinux was disabled) need relabeling just like files without
/// any label.
#[cfg(feature = "selinux")]
#[derive(Debug)]
struct UnlabeledType(CString);

/// Without the `selinux` feature, bootc never parses SELinux contexts, so this
/// can't be constructed and only files without any label count as unlabeled.
#[cfg(not(feature = "selinux"))]
#[derive(Debug)]
enum UnlabeledType {}

impl UnlabeledType {
    /// Look up the unlabeled type if SELinux is enabled for this process.
    #[cfg(feature = "selinux")]
    fn query() -> Result<Option<Self>> {
        if !selinux_enabled() {
            return Ok(None);
        }
        let context = selinux::SecurityContext::of_initial_kernel_context(
            SELINUX_INITIAL_SID_UNLABELED,
            true,
        )
        .context("Querying the SELinux unlabeled initial context")?;
        context_type(context.as_bytes()).map(|t| Some(Self(t)))
    }

    #[cfg(not(feature = "selinux"))]
    fn query() -> Result<Option<Self>> {
        Ok(None)
    }

    /// Whether a `security.selinux` value has this type.
    #[cfg(feature = "selinux")]
    fn matches(&self, context: &[u8]) -> Result<bool> {
        Ok(context_type(context)?.as_c_str() == self.0.as_c_str())
    }

    #[cfg(not(feature = "selinux"))]
    fn matches(&self, _context: &[u8]) -> Result<bool> {
        match *self {}
    }
}

#[cfg(feature = "selinux")]
fn context_type(context: &[u8]) -> Result<CString> {
    // security.selinux xattrs may include a trailing NUL terminator.
    let context = context.strip_suffix(b"\0").unwrap_or(context);
    let context = CString::new(context).context("SELinux context contains an interior NUL")?;
    context
        .to_str()
        .context("SELinux context is not valid UTF-8")?;
    selinux::OpaqueSecurityContext::from_c_str(&context)
        .context("Parsing SELinux context")?
        .the_type()
        .context("Reading SELinux context type")
}

/// Query the SELinux labeling for a particular path
#[cfg(feature = "selinux")]
pub(crate) fn has_security_selinux(root: &Dir, path: &Utf8Path) -> Result<SELinuxLabelState> {
    let unlabeled_type = UnlabeledType::query()?.context("SELinux is not enabled")?;
    has_security_selinux_inner(root, path, Some(&unlabeled_type))
}

fn has_security_selinux_inner(
    root: &Dir,
    path: &Utf8Path,
    unlabeled_type: Option<&UnlabeledType>,
) -> Result<SELinuxLabelState> {
    // TODO: avoid hardcoding a max size here
    let mut buf = [0u8; 2048];
    let fdpath = format!("/proc/self/fd/{}/{path}", root.as_raw_fd());
    match rustix::fs::lgetxattr(fdpath, "security.selinux", &mut buf) {
        Ok(len) => {
            // Installation can relabel a target while its host has SELinux disabled.
            // In that case, retain the conservative xattr-presence behavior.
            let Some(unlabeled_type) = unlabeled_type else {
                return Ok(SELinuxLabelState::Labeled);
            };
            let unlabeled = unlabeled_type
                .matches(&buf[..len])
                .with_context(|| format!("Parsing SELinux context for {path:?}"))?;
            if unlabeled {
                Ok(SELinuxLabelState::Unlabeled)
            } else {
                Ok(SELinuxLabelState::Labeled)
            }
        }
        Err(rustix::io::Errno::OPNOTSUPP) => Ok(SELinuxLabelState::Unsupported),
        Err(rustix::io::Errno::NODATA) => Ok(SELinuxLabelState::Unlabeled),
        Err(e) => Err(e).with_context(|| format!("Failed to look up context for {path:?}")),
    }
}

/// Directly set the `security.selinux` extended attribute on the target
/// path. Symbolic links are not followed for the target.
///
/// Note that this API will work even if SELinux is disabled.
pub(crate) fn set_security_selinux_path(root: &Dir, path: &Utf8Path, label: &[u8]) -> Result<()> {
    let fdpath = format!("/proc/self/fd/{}/", root.as_raw_fd());
    let fdpath = &Path::new(&fdpath).join(path);
    rustix::fs::lsetxattr(
        fdpath,
        "security.selinux",
        label,
        rustix::fs::XattrFlags::empty(),
    )?;
    Ok(())
}

fn ensure_labeled_inner(
    root: &Dir,
    path: &Utf8Path,
    metadata: &Metadata,
    policy: &ostree::SePolicy,
    unlabeled_type: Option<&UnlabeledType>,
) -> Result<SELinuxLabelState> {
    let r = has_security_selinux_inner(root, path, unlabeled_type)?;
    if matches!(r, SELinuxLabelState::Unlabeled) {
        relabel(root, metadata, path, None, policy)?;
    }
    Ok(r)
}

/// Given the policy, relabel the target file or directory.
/// Optionally, an override for the path can be provided
/// to set the label as if the target has that filename.
pub(crate) fn relabel(
    root: &Dir,
    metadata: &Metadata,
    path: &Utf8Path,
    as_path: Option<&Utf8Path>,
    policy: &ostree::SePolicy,
) -> Result<()> {
    assert!(!path.starts_with("/"));
    let as_path = as_path
        .map(Cow::Borrowed)
        .unwrap_or_else(|| Utf8Path::new("/").join(path).into());
    let label = require_label(policy, &as_path, metadata.mode())?;
    tracing::trace!("Setting label for {path} to {label}");
    set_security_selinux_path(root, &path, label.as_bytes())
}

pub(crate) fn relabel_recurse_inner(
    root: &Dir,
    path: &mut Utf8PathBuf,
    mut as_path: Option<&mut Utf8PathBuf>,
    policy: &ostree::SePolicy,
) -> Result<()> {
    // Relabel this directory
    let self_meta = root.dir_metadata()?;
    relabel(
        root,
        &self_meta,
        path,
        as_path.as_ref().map(|p| p.as_path()),
        policy,
    )?;

    // Relabel all children
    for ent in root.read_dir(&path)? {
        let ent = ent?;
        let metadata = ent.metadata()?;
        let name = ent.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid non-UTF-8 filename: {name:?}"))?;
        // Extend both copies of the path
        path.push(name);
        if let Some(p) = as_path.as_mut() {
            p.push(name);
        }

        if metadata.is_dir() {
            let as_path = as_path.as_deref_mut();
            relabel_recurse_inner(root, path, as_path, policy)?;
        } else {
            let as_path = as_path.as_ref().map(|p| p.as_path());
            relabel(root, &metadata, &path, as_path, policy)?
        }
        // Trim what we added to the path
        let r = path.pop();
        assert!(r);
        if let Some(p) = as_path.as_mut() {
            let r = p.pop();
            assert!(r);
        }
    }

    Ok(())
}

/// Recursively relabel the target directory.
pub(crate) fn relabel_recurse(
    root: &Dir,
    path: impl AsRef<Utf8Path>,
    as_path: Option<&Utf8Path>,
    policy: &ostree::SePolicy,
) -> Result<()> {
    let mut path = path.as_ref().to_owned();
    // This path must be relative, as we access via cap-std
    assert!(!path.starts_with("/"));
    let mut as_path = as_path.map(|v| v.to_owned());
    // But the as_path must be absolute, if provided
    if let Some(as_path) = as_path.as_deref() {
        assert!(as_path.starts_with("/"));
    }
    relabel_recurse_inner(root, &mut path, as_path.as_mut(), policy)
}

/// Recursively ensure all files under a directory have SELinux labels.
/// Uses the `walk` API with `noxdev` and `skip_mountpoints` to avoid crossing
/// mount point boundaries
/// (e.g. into sysfs, procfs, etc.).
/// The provided `skip` parameter is a device/inode pair that we will ignore
/// (and not traverse into).
pub(crate) fn ensure_dir_labeled_recurse(
    root: &Dir,
    path: &mut Utf8PathBuf,
    policy: &ostree::SePolicy,
    skip: Option<(libc::dev_t, libc::ino64_t)>,
) -> Result<()> {
    use cap_std_ext::dirext::WalkConfiguration;
    use std::ops::ControlFlow;

    // When SELinux is unavailable to this process, retain the conservative
    // xattr-presence behavior in `has_security_selinux_inner`.
    let unlabeled_type = UnlabeledType::query()?;
    // Juggle the cap-std requirement for relative paths vs the libselinux
    // requirement for absolute paths by special casing the empty string "" as "."
    // just for the initial directory enumeration.
    let path_for_read = if path.as_str().is_empty() {
        Utf8Path::new(".")
    } else {
        &*path
    };

    let mut n = 0u64;

    // Label the starting directory itself; the walk API only visits children.
    let metadata = root.symlink_metadata(path_for_read)?;
    match ensure_labeled_inner(root, path, &metadata, policy, unlabeled_type.as_ref())? {
        SELinuxLabelState::Unlabeled => {
            n += 1;
        }
        SELinuxLabelState::Unsupported => return Ok(()),
        SELinuxLabelState::Labeled => {}
    }
    let config = WalkConfiguration::default()
        .noxdev()
        .skip_mountpoints()
        .path_base(path_for_read.as_std_path());

    root.open_dir(path_for_read)?
        .walk::<_, anyhow::Error>(&config, |component| {
            let metadata = component.entry.metadata()?;

            // Check if this entry should be skipped
            if let Some((skip_dev, skip_ino)) = skip {
                if (metadata.dev(), metadata.ino()) == (skip_dev, skip_ino) {
                    tracing::debug!("Skipping dev={skip_dev} inode={skip_ino}");
                    // For directories, Break skips traversal into the directory
                    // but continues with the next sibling. For non-directories,
                    // Break would skip all remaining siblings, so use Continue
                    // to skip only this entry.
                    if component.file_type.is_dir() {
                        return Ok(ControlFlow::Break(()));
                    } else {
                        return Ok(ControlFlow::Continue(()));
                    }
                }
            }

            let path = Utf8Path::from_path(component.path)
                .ok_or_else(|| anyhow::anyhow!("Invalid non-UTF-8 path: {:?}", component.path))?;

            match ensure_labeled_inner(root, path, &metadata, policy, unlabeled_type.as_ref())? {
                SELinuxLabelState::Unlabeled => {
                    n += 1;
                }
                // We check for Unsupported on the starting directory above,
                // and the walk uses noxdev + skip_mountpoints to stay on
                // the same filesystem, so hitting Unsupported here is
                // unexpected.
                SELinuxLabelState::Unsupported => {
                    anyhow::bail!(
                        "Unexpected SELinuxLabelState::Unsupported during walk at {path}"
                    );
                }
                SELinuxLabelState::Labeled => {}
            }

            Ok(ControlFlow::Continue(()))
        })?;

    if n > 0 {
        tracing::debug!("Relabeled {n} objects in {path}");
    }
    Ok(())
}

/// A wrapper for creating a directory, also optionally setting a SELinux label.
pub(crate) fn ensure_dir_labeled(
    root: &Dir,
    destname: impl AsRef<Utf8Path>,
    as_path: Option<&Utf8Path>,
    mode: rustix::fs::Mode,
    policy: Option<&ostree::SePolicy>,
) -> Result<()> {
    use std::borrow::Cow;

    let destname = destname.as_ref();
    // Special case the empty string
    let local_destname = if destname.as_str().is_empty() {
        ".".into()
    } else {
        destname
    };
    tracing::debug!("Labeling {local_destname}");
    let label = policy
        .map(|policy| {
            let as_path = as_path
                .map(Cow::Borrowed)
                .unwrap_or_else(|| Utf8Path::new("/").join(destname).into());
            require_label(policy, &as_path, libc::S_IFDIR | mode.as_raw_mode())
        })
        .transpose()
        .with_context(|| format!("Labeling {local_destname}"))?;
    tracing::trace!("Label for {local_destname} is {label:?}");

    root.ensure_dir_with(local_destname, &DirBuilder::new())
        .with_context(|| format!("Opening {local_destname}"))?;
    let dirfd = cap_std_ext::cap_primitives::fs::open(
        &root.as_filelike_view(),
        local_destname.as_std_path(),
        OpenOptions::new().read(true),
    )
    .context("opendir")?;
    let dirfd = dirfd.as_fd();
    rustix::fs::fchmod(dirfd, mode).context("fchmod")?;
    if let Some(label) = label {
        set_security_selinux(dirfd, label.as_bytes())?;
    }

    Ok(())
}

/// A wrapper for atomically writing a file, also optionally setting a SELinux label.
/// The label is looked up for `destname` as if `root` were `/`, so pass the
/// directory that stands for the target's root, never a subdirectory of it.
pub(crate) fn atomic_replace_labeled<F>(
    root: &Dir,
    destname: impl AsRef<Utf8Path>,
    mode: rustix::fs::Mode,
    policy: Option<&ostree::SePolicy>,
    f: F,
) -> Result<()>
where
    F: FnOnce(&mut std::io::BufWriter<cap_std_ext::cap_tempfile::TempFile>) -> Result<()>,
{
    let destname = destname.as_ref();
    let label = policy
        .map(|policy| {
            let abs_destname = Utf8Path::new("/").join(destname);
            require_label(policy, &abs_destname, libc::S_IFREG | mode.as_raw_mode())
        })
        .transpose()?;

    root.atomic_replace_with(destname, |w| {
        // Peel through the bufwriter to get the fd
        let fd = w.get_mut();
        let fd = fd.as_file_mut();
        let fd = fd.as_fd();
        // Apply the target mode bits
        rustix::fs::fchmod(fd, mode).context("fchmod")?;
        // If we have a label, apply it
        if let Some(label) = label {
            tracing::debug!("Setting label for {destname} to {label}");
            set_security_selinux(fd, label.as_bytes())?;
        } else {
            tracing::debug!("No label for {destname}");
        }
        // Finally call the underlying writer function
        f(w)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use gio::glib::Variant;

    #[test]
    fn test_selinux_xattr() {
        let notfound: &[&[(&[u8], &[u8])]] = &[&[], &[(b"foo", b"bar")]];
        for case in notfound {
            assert!(!xattrs_have_selinux(&Variant::from(case)));
        }
        let found: &[(&[u8], &[u8])] = &[(b"foo", b"bar"), (SELINUX_XATTR, b"foo_t")];
        assert!(xattrs_have_selinux(&Variant::from(found)));
    }

    #[test]
    #[cfg(feature = "selinux")]
    fn test_unlabeled_type() {
        // Only meaningful where SELinux is enabled
        let Some(unlabeled_type) = UnlabeledType::query().unwrap() else {
            eprintln!("SKIP: SELinux kernel support is unavailable in this test environment");
            return;
        };
        assert!(
            unlabeled_type
                .matches(b"system_u:object_r:unlabeled_t:s0\0")
                .unwrap()
        );
        assert!(
            !unlabeled_type
                .matches(b"system_u:object_r:var_t:s0")
                .unwrap()
        );
    }

    #[test]
    #[cfg(feature = "selinux")]
    fn test_context_type() {
        let cases: &[(&[u8], Option<&str>)] = &[
            (b"system_u:object_r:unlabeled_t:s0", Some("unlabeled_t")),
            (b"system_u:object_r:unlabeled_t:s0\0", Some("unlabeled_t")),
            (
                b"system_u:object_r:unlabeled_t:s0:c0.c1023",
                Some("unlabeled_t"),
            ),
            (b"system_u:object_r:var_t:s0", Some("var_t")),
            (b"system_u:object_r", None),
            (b"system_u:object_r:var_t:s0\0\0", None),
            (b"system_u:object_r:var_t\0:s0", None),
            (b"system_u:object_r:unlabeled_t:\xff", None),
        ];

        for (context, expected_type) in cases {
            assert_eq!(
                context_type(context)
                    .ok()
                    .and_then(|context_type| context_type.into_string().ok())
                    .as_deref(),
                *expected_type
            );
        }
    }
}
