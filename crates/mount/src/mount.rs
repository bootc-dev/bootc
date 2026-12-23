//! Helpers for interacting with mountpoints

use std::{
    fs,
    mem::MaybeUninit,
    os::fd::{AsFd, OwnedFd},
    process::Command,
};

use anyhow::{Context, Result, anyhow};
use bootc_utils::CommandRunExt;
use camino::Utf8Path;
use cap_std_ext::{cap_std::fs::Dir, cmdext::CapStdExtCommandExt};
use fn_error_context::context;
use rustix::{
    mount::{MoveMountFlags, OpenTreeFlags},
    net::{
        AddressFamily, RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags,
        SocketFlags, SocketType,
    },
    process::WaitOptions,
    thread::Pid,
};
use serde::Deserialize;

/// Parsing of `/proc/self/mountinfo`.
pub mod mountinfo;
/// Temporary mount management with automatic cleanup.
pub mod tempmount;

/// Well known identifier for pid 1
pub const PID1: Pid = const {
    match Pid::from_raw(1) {
        Some(v) => v,
        None => panic!("Expected to parse pid1"),
    }
};

/// Deserialized information about a mounted filesystem from `findmnt`.
#[derive(Deserialize, Debug)]
#[serde(rename_all = "kebab-case")]
#[allow(dead_code)]
pub struct Filesystem {
    // Note if you add an entry to this list, you need to change the --output invocation below too
    /// The source device or path.
    pub source: String,
    /// The mount target path.
    pub target: String,
    /// Major:minor device numbers.
    #[serde(rename = "maj:min")]
    pub maj_min: String,
    /// The filesystem type (e.g. ext4, xfs).
    pub fstype: String,
    /// Mount options.
    pub options: String,
    /// The filesystem UUID, if available.
    pub uuid: Option<String>,
    /// Child filesystems, if any.
    pub children: Option<Vec<Filesystem>>,
}

/// Deserialized output of `findmnt --json`.
#[derive(Deserialize, Debug, Default)]
pub struct Findmnt {
    /// The list of mounted filesystems.
    pub filesystems: Vec<Filesystem>,
}

/// Run `findmnt` with JSON output and parse the result.
pub fn run_findmnt(args: &[&str], cwd: Option<&Dir>, path: Option<&str>) -> Result<Findmnt> {
    let mut cmd = Command::new("findmnt");
    if let Some(cwd) = cwd {
        cmd.cwd_dir(cwd.try_clone()?);
    }
    cmd.args([
        "-J",
        "-v",
        // If you change this you probably also want to change the Filesystem struct above
        "--output=SOURCE,TARGET,MAJ:MIN,FSTYPE,OPTIONS,UUID",
    ])
    .args(args)
    .args(path);
    let o: Findmnt = cmd.log_debug().run_and_parse_json()?;
    Ok(o)
}

// Retrieve a mounted filesystem from a device given a matching path
fn findmnt_filesystem(args: &[&str], cwd: Option<&Dir>, path: &str) -> Result<Filesystem> {
    let o = run_findmnt(args, cwd, Some(path))?;
    o.filesystems
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("findmnt returned no data for {path}"))
}

#[context("Inspecting filesystem {path}")]
/// Inspect a target which must be a mountpoint root - it is an error
/// if the target is not the mount root.
pub fn inspect_filesystem(path: &Utf8Path) -> Result<Filesystem> {
    findmnt_filesystem(&["--mountpoint"], None, path.as_str())
}

#[context("Inspecting filesystem")]
/// Inspect a target which must be a mountpoint root - it is an error
/// if the target is not the mount root.
pub fn inspect_filesystem_of_dir(d: &Dir) -> Result<Filesystem> {
    findmnt_filesystem(&["--mountpoint"], Some(d), ".")
}

#[context("Inspecting filesystem by UUID {uuid}")]
/// Inspect a filesystem by partition UUID
pub fn inspect_filesystem_by_uuid(uuid: &str) -> Result<Filesystem> {
    findmnt_filesystem(&["--source"], None, &(format!("UUID={uuid}")))
}

/// Return the list of mounts visible in pid 1's mount namespace, as reported by findmnt.
fn pid1_mounts() -> Result<Findmnt> {
    run_findmnt(&["-N"], None, Some("1"))
}

/// Check if a specified device contains an already mounted filesystem
/// in the root mount namespace.
pub fn is_mounted_in_pid1_mountns(path: &str) -> Result<bool> {
    let o = pid1_mounts()?;

    let mounted = o.filesystems.iter().any(|fs| is_source_mounted(path, fs));

    Ok(mounted)
}

/// Find the mount target of a given source device in the *current* mount
/// namespace. Returns `Ok(None)` if the device is not mounted.
///
/// Used by callers that want to gracefully handle the case where a
/// device they intended to mount is already mounted somewhere else
/// (which would cause a fresh `mount(2)` to return `EBUSY`). Note this
/// intentionally queries the caller's own mount namespace, not pid 1's
/// (unlike `is_mounted_in_pid1_mountns`, which exists to answer a
/// different question: whether the *host* already has something
/// mounted before bootc unshares its own namespace). Callers of this
/// function are expected to have already unshared their own mount
/// namespace and are looking up a mount they intend to operate on
/// directly (e.g. remount) in that same namespace.
pub fn find_mount_target_by_source(dev: &str) -> Result<Option<camino::Utf8PathBuf>> {
    let o = run_findmnt(&[], None, None)?;
    let found = find_source_mount_target(dev, &o.filesystems);
    if found.is_none() {
        tracing::debug!(
            "find_mount_target_by_source: no mount found for source {dev}; \
             note that findmnt may report by-uuid or by-partuuid paths instead \
             of the block device path in some environments"
        );
    }
    Ok(found)
}

fn find_source_mount_target(dev: &str, mounts: &[Filesystem]) -> Option<camino::Utf8PathBuf> {
    for m in mounts {
        if m.source == dev {
            return Some(camino::Utf8PathBuf::from(&m.target));
        }
        if let Some(children) = &m.children {
            if let Some(t) = find_source_mount_target(dev, children) {
                return Some(t);
            }
        }
    }
    None
}

/// Recursively check a given filesystem to see if it contains an already mounted source.
pub fn is_source_mounted(path: &str, mounted_fs: &Filesystem) -> bool {
    if mounted_fs.source.contains(path) {
        return true;
    }

    if let Some(ref children) = mounted_fs.children {
        for child in children {
            if is_source_mounted(path, child) {
                return true;
            }
        }
    }

    false
}

/// Mount a device to the target path.
pub fn mount(dev: &str, target: &Utf8Path) -> Result<()> {
    Command::new("mount")
        .args([dev, target.as_str()])
        .run_inherited_with_cmd_context()
}

/// Mount a device with an explicit filesystem type.
///
/// This avoids relying on the `mount` utility's blkid auto-detection,
/// which can fail in certain container environments (e.g. when the
/// required filesystem kernel module is not yet loaded and the blkid
/// probe doesn't work, causing mount to fall back to iterating
/// `/etc/filesystems` and `/proc/filesystems`).
pub fn mount_typed(dev: &str, fstype: &str, target: &Utf8Path) -> Result<()> {
    Command::new("mount")
        .args(["-t", fstype, dev, target.as_str()])
        .run_inherited_with_cmd_context()
}

/// Recursively unmount a tree assembled by a caller-owned operation.
pub fn unmount_recursive(target: &Utf8Path) -> Result<()> {
    Command::new("umount")
        .args(["--recursive", target.as_str()])
        .run_inherited_with_cmd_context()
}

/// If the fsid of the passed path matches the fsid of the same path rooted
/// at /proc/1/root, it is assumed that these are indeed the same mounted
/// filesystem between container and host.
/// Path should be absolute.
#[context("Comparing filesystems at {path} and /proc/1/root/{path}")]
pub fn is_same_as_host(path: &Utf8Path) -> Result<bool> {
    // Add a leading '/' in case a relative path is passed
    let path = Utf8Path::new("/").join(path);

    // Using statvfs instead of fs, since rustix will translate the fsid field
    // for us.
    let devstat = rustix::fs::statvfs(path.as_std_path())?;
    let hostpath = Utf8Path::new("/proc/1/root").join(path.strip_prefix("/")?);
    let hostdevstat = rustix::fs::statvfs(hostpath.as_std_path())?;
    tracing::trace!(
        "base mount id {:?}, host mount id {:?}",
        devstat.f_fsid,
        hostdevstat.f_fsid
    );
    Ok(devstat.f_fsid == hostdevstat.f_fsid)
}

/// Given a pid, enter its mount namespace and acquire a file descriptor
/// for a mount from that namespace.
#[allow(unsafe_code)]
#[context("Opening mount tree from pid")]
pub fn open_tree_from_pidns(
    pid: rustix::process::Pid,
    path: &Utf8Path,
    recursive: bool,
) -> Result<OwnedFd> {
    // Allocate a socket pair to use for sending file descriptors.
    let (sock_parent, sock_child) = rustix::net::socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .context("socketpair")?;
    const DUMMY_DATA: &[u8] = b"!";
    match unsafe { libc::fork() } {
        0 => {
            // We're in the child. At this point we know we don't have multiple threads, so we
            // can safely `setns`.

            drop(sock_parent);

            // Open up the namespace of the target process as a file descriptor, and enter it.
            let pidlink = fs::File::open(format!("/proc/{}/ns/mnt", pid.as_raw_nonzero()))?;
            rustix::thread::move_into_link_name_space(
                pidlink.as_fd(),
                Some(rustix::thread::LinkNameSpaceType::Mount),
            )
            .context("setns")?;

            // Open the target mount path as a file descriptor.
            let recursive = if recursive {
                OpenTreeFlags::AT_RECURSIVE
            } else {
                OpenTreeFlags::empty()
            };
            let fd = rustix::mount::open_tree(
                rustix::fs::CWD,
                path.as_std_path(),
                OpenTreeFlags::OPEN_TREE_CLOEXEC | OpenTreeFlags::OPEN_TREE_CLONE | recursive,
            )
            .context("open_tree")?;

            // And send that file descriptor via fd passing over the socketpair.
            let fd = fd.as_fd();
            let fds = [fd];
            let mut buffer = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut control = SendAncillaryBuffer::new(&mut buffer);
            let pushed = control.push(SendAncillaryMessage::ScmRights(&fds));
            assert!(pushed);
            let ios = std::io::IoSlice::new(DUMMY_DATA);
            rustix::net::sendmsg(sock_child, &[ios], &mut control, SendFlags::empty())?;
            // Then we're done.
            std::process::exit(0)
        }
        -1 => {
            // fork failed
            let e = std::io::Error::last_os_error();
            anyhow::bail!("failed to fork: {e}");
        }
        n => {
            // We're in the parent; create a pid (checking that n > 0).
            let pid = rustix::process::Pid::from_raw(n).unwrap();
            drop(sock_child);
            // Receive the mount file descriptor from the child
            let mut cmsg_space = vec![MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut cmsg_buffer = rustix::net::RecvAncillaryBuffer::new(&mut cmsg_space);
            let mut buf = [0u8; DUMMY_DATA.len()];
            let iov = std::io::IoSliceMut::new(buf.as_mut());
            let mut iov = [iov];
            let nread = rustix::net::recvmsg(
                sock_parent,
                &mut iov,
                &mut cmsg_buffer,
                RecvFlags::CMSG_CLOEXEC,
            )
            .context("recvmsg")?
            .bytes;
            anyhow::ensure!(nread == DUMMY_DATA.len());
            assert_eq!(buf, DUMMY_DATA);
            // And extract the file descriptor
            let r = cmsg_buffer
                .drain()
                .filter_map(|m| match m {
                    rustix::net::RecvAncillaryMessage::ScmRights(f) => Some(f),
                    _ => None,
                })
                .flatten()
                .next()
                .ok_or_else(|| anyhow::anyhow!("Did not receive a file descriptor"))?;
            // SAFETY: Since we're not setting WNOHANG, this will always return Some().
            let st = rustix::process::waitpid(Some(pid), WaitOptions::empty())?
                .expect("Wait status")
                .1;
            if let Some(0) = st.exit_status() {
                Ok(r)
            } else {
                anyhow::bail!("forked helper failed: {st:?}");
            }
        }
    }
}

/// Create a bind mount from the mount namespace of the target pid
/// into our mount namespace.
pub fn bind_mount_from_pidns(
    pid: Pid,
    src: &Utf8Path,
    target: &Utf8Path,
    recursive: bool,
) -> Result<()> {
    let src = open_tree_from_pidns(pid, src, recursive)?;
    rustix::mount::move_mount(
        src.as_fd(),
        "",
        rustix::fs::CWD,
        target.as_std_path(),
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
    .context("Moving mount")?;
    Ok(())
}

/// If the target path is not already mirrored from the host (e.g. via `-v /dev:/dev`)
/// then recursively mount it.
pub fn ensure_mirrored_host_mount(path: impl AsRef<Utf8Path>) -> Result<()> {
    let path = path.as_ref();
    // If we didn't have this in our filesystem already (e.g. for /var/lib/containers)
    // then create it now.
    std::fs::create_dir_all(path)?;
    if is_same_as_host(path)? {
        tracing::debug!("Already mounted from host: {path}");
        return Ok(());
    }
    tracing::debug!("Propagating host mount: {path}");
    bind_mount_from_pidns(PID1, path, path, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use camino::Utf8PathBuf;

    fn mk_fs(source: &str, target: &str, children: Vec<Filesystem>) -> Filesystem {
        Filesystem {
            source: source.into(),
            target: target.into(),
            maj_min: "0:0".into(),
            fstype: "ext4".into(),
            options: "rw".into(),
            uuid: None,
            children: if children.is_empty() {
                None
            } else {
                Some(children)
            },
        }
    }

    #[test]
    fn find_source_mount_target_cases() {
        let top_level = vec![
            mk_fs("/dev/vda2", "/sysroot", vec![]),
            mk_fs("/dev/vda1", "/boot", vec![]),
        ];
        // /boot as a child mount nested under /sysroot — the shape findmnt -J
        // returns when /boot is under sysroot.
        let nested = vec![mk_fs(
            "/dev/vda2",
            "/sysroot",
            vec![mk_fs("/dev/vda1", "/sysroot/boot", vec![])],
        )];
        // A real composefs + LUKS-/var shape: /dev/vda2 appears twice (as
        // sysroot and as its /var overlay parent), and /dev/mapper/var is
        // nested a further level down. Guards against a naive walk that
        // would stop at the first /dev/vda2 match instead of recursing.
        let deep = vec![mk_fs(
            "/dev/vda2",
            "/sysroot",
            vec![mk_fs(
                "/dev/vda2",
                "/var",
                vec![mk_fs("/dev/mapper/var", "/var", vec![])],
            )],
        )];

        let cases: &[(&str, &str, &[Filesystem], Option<&str>)] = &[
            ("top-level match", "/dev/vda1", &top_level, Some("/boot")),
            ("nested match", "/dev/vda1", &nested, Some("/sysroot/boot")),
            ("not found", "/dev/vda1", &top_level[..1], None),
            ("empty tree", "/dev/vda1", &[], None),
            ("deep nesting", "/dev/mapper/var", &deep, Some("/var")),
        ];

        for (name, dev, tree, expected) in cases {
            let got = find_source_mount_target(dev, tree);
            let want = expected.map(Utf8PathBuf::from);
            assert_eq!(got, want, "case: {name}");
        }
    }
}
