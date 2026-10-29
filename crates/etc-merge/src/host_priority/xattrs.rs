use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use anyhow::Context;
use cap_std_ext::cap_std::fs::Dir as CapStdDir;
use fn_error_context::context;
use rustix::fs::{lgetxattr, llistxattr};

use crate::Xattrs;

/// Collect an entry's xattrs until two consecutive snapshots match.
#[context("Collecting host-priority xattrs")]
pub(super) fn collect_host_priority_xattrs(
    etc_fd: &CapStdDir,
    rel_path: impl AsRef<Path>,
) -> anyhow::Result<Xattrs> {
    let rel_path = rel_path.as_ref();
    let link = format!("/proc/self/fd/{}", etc_fd.as_fd().as_raw_fd());
    let path = Path::new(&link).join(rel_path);

    const INITIAL_SIZE: usize = 256;
    // Eight doublings from 256 bytes reach Linux's 64 KiB xattr buffer limit.
    const MAX_READ_RETRIES: usize = 8;

    collect_host_priority_xattrs_consistently(rel_path, || {
        collect_host_priority_xattrs_once(&path, INITIAL_SIZE, MAX_READ_RETRIES)
    })
}

const MAX_XATTR_BUFFER_SIZE: usize = 64 * 1024;
const MAX_XATTR_COLLECTION_ATTEMPTS: usize = 4;

/// Grow an xattr buffer without exceeding Linux's 64 KiB limit.
fn next_xattr_buffer_size(
    current_size: usize,
    queried_size: usize,
    description: &str,
) -> anyhow::Result<usize> {
    anyhow::ensure!(
        queried_size <= MAX_XATTR_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    let geometric_size = current_size
        .checked_mul(2)
        .with_context(|| format!("{description} buffer size overflow"))?;
    let next_size = queried_size.max(geometric_size);
    anyhow::ensure!(
        next_size <= MAX_XATTR_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    anyhow::ensure!(next_size > current_size, "{description} is too large");
    Ok(next_size)
}

/// Retry collection until two consecutive xattr maps match.
fn collect_host_priority_xattrs_consistently(
    rel_path: &Path,
    mut collect_once: impl FnMut() -> anyhow::Result<Xattrs>,
) -> anyhow::Result<Xattrs> {
    // Two matching passes detect changes observed between reads, but cannot
    // provide an atomic snapshot against a concurrent writer.
    for _ in 0..MAX_XATTR_COLLECTION_ATTEMPTS {
        let first = match collect_once() {
            Ok(xattrs) => xattrs,
            Err(error) if is_xattr_missing(&error) => continue,
            Err(error) => return Err(xattr_collection_error(error)),
        };
        let second = match collect_once() {
            Ok(xattrs) => xattrs,
            Err(error) if is_xattr_missing(&error) => continue,
            Err(error) => return Err(xattr_collection_error(error)),
        };
        if first == second {
            return Ok(first);
        }
    }

    anyhow::bail!("Xattrs for {rel_path:?} changed repeatedly during collection")
}

/// Return whether an xattr read failed because the attribute was missing.
fn is_xattr_missing(error: &anyhow::Error) -> bool {
    error.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NODATA)
}

/// Add context when the filesystem does not support required xattrs.
fn xattr_collection_error(error: anyhow::Error) -> anyhow::Error {
    if error.chain().any(|cause| {
        cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::OPNOTSUPP)
    }) {
        error.context(
            "Filesystem does not support xattrs; xattrs are required for /etc reconciliation",
        )
    } else {
        error
    }
}

/// Read one xattr map, resizing buffers when the kernel reports insufficient space.
fn collect_host_priority_xattrs_once(
    path: &Path,
    initial_size: usize,
    max_read_retries: usize,
) -> anyhow::Result<Xattrs> {
    anyhow::ensure!(
        initial_size <= MAX_XATTR_BUFFER_SIZE,
        "Xattr buffer exceeds Linux's 64 KiB limit"
    );
    let mut names = vec![0; initial_size];
    let mut name_retries = 0;
    let name_size = loop {
        match llistxattr(path, &mut names) {
            Ok(size) => break size,
            Err(rustix::io::Errno::RANGE) => {
                name_retries += 1;
                anyhow::ensure!(
                    name_retries <= max_read_retries,
                    "Xattr name list changed repeatedly"
                );
                let mut empty: [u8; 0] = [];
                let queried_size = match llistxattr(path, &mut empty[..]) {
                    Ok(size) => size,
                    Err(rustix::io::Errno::RANGE) => names.len(),
                    Err(error) => return Err(error).context("llistxattr size query"),
                };
                let next_size =
                    next_xattr_buffer_size(names.len(), queried_size, "Xattr name list")?;
                names.resize(next_size, 0);
            }
            Err(error) => return Err(error).context("llistxattr"),
        }
    };
    anyhow::ensure!(
        name_size <= names.len(),
        "Xattr name list changed during read"
    );

    let mut xattrs = BTreeMap::new();
    for name_buf in names[..name_size]
        .split(|&byte| byte == 0)
        .filter(|name| !name.is_empty())
    {
        let name = OsStr::from_bytes(name_buf);
        anyhow::ensure!(
            initial_size <= MAX_XATTR_BUFFER_SIZE,
            "Xattr buffer exceeds Linux's 64 KiB limit"
        );
        let mut value = vec![0; initial_size];
        let mut value_retries = 0;
        let value_size = loop {
            match lgetxattr(path, name_buf, &mut value) {
                Ok(size) => break size,
                Err(rustix::io::Errno::RANGE) => {
                    value_retries += 1;
                    anyhow::ensure!(
                        value_retries <= max_read_retries,
                        "Xattr value changed repeatedly"
                    );
                    let mut empty: [u8; 0] = [];
                    let queried_size = match lgetxattr(path, name_buf, &mut empty[..]) {
                        Ok(size) => size,
                        Err(rustix::io::Errno::RANGE) => value.len(),
                        Err(error) => return Err(error).context("lgetxattr size query"),
                    };
                    let next_size =
                        next_xattr_buffer_size(value.len(), queried_size, "Xattr value")?;
                    value.resize(next_size, 0);
                }
                Err(error) => return Err(error).context("lgetxattr"),
            }
        };
        anyhow::ensure!(value_size <= value.len(), "Xattr value changed during read");
        xattrs.insert(
            Box::<OsStr>::from(name),
            Box::<[u8]>::from(&value[..value_size]),
        );
    }

    Ok(xattrs)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::ffi::OsStr;
    use std::path::Path;

    use anyhow::Context;

    use super::*;

    fn test_xattrs(name: &str, value: &[u8]) -> Xattrs {
        BTreeMap::from([(
            Box::<OsStr>::from(OsStr::new(name)),
            Box::<[u8]>::from(value),
        )])
    }

    #[test]
    fn host_priority_xattr_collection_explains_unsupported_filesystem_support() {
        let mut calls = 0;
        let error = collect_host_priority_xattrs_consistently(Path::new("settings"), || {
            calls += 1;
            Err(rustix::io::Errno::OPNOTSUPP).context("llistxattr")
        })
        .expect_err("unsupported xattrs must fail collection");

        let message = format!("{error:#}");
        assert_eq!(calls, 1, "unsupported xattrs must not trigger a retry");
        assert!(message.contains("xattrs are required for /etc reconciliation"));
        assert!(message.contains("llistxattr"));
        assert!(error.chain().any(|cause| {
            cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::OPNOTSUPP)
        }));
    }

    #[test]
    fn host_priority_xattr_collection_fails_with_only_the_path_after_persistent_churn() {
        let mut calls = 0;
        let error =
            collect_host_priority_xattrs_consistently(Path::new("private/settings"), || {
                calls += 1;
                Ok(test_xattrs(
                    "user.private-name",
                    if calls % 2 == 0 {
                        b"private-value"
                    } else {
                        b"other-value"
                    },
                ))
            })
            .expect_err("persistent xattr churn should fail");

        assert_eq!(calls, MAX_XATTR_COLLECTION_ATTEMPTS * 2);
        let message = format!("{error:#}");
        assert!(message.contains("private/settings"));
        assert!(!message.contains("user.private-name"));
        assert!(!message.contains("private-value"));
        assert!(!message.contains("other-value"));
    }

    #[test]
    fn host_priority_xattr_collection_retries_when_attribute_names_change() -> anyhow::Result<()> {
        let stable = test_xattrs("user.stable", b"value");
        let mut reads = VecDeque::from([
            Ok(test_xattrs("user.old", b"value")),
            Ok(test_xattrs("user.new", b"value")),
            Ok(stable.clone()),
            Ok(stable.clone()),
        ]);
        let mut calls = 0;

        let collected = collect_host_priority_xattrs_consistently(Path::new("settings"), || {
            calls += 1;
            reads.pop_front().expect("expected injected xattr read")
        })?;

        assert_eq!(collected, stable);
        assert_eq!(calls, 4);
        Ok(())
    }

    #[test]
    fn host_priority_xattr_collection_retries_when_attribute_values_change() -> anyhow::Result<()> {
        let stable = test_xattrs("user.setting", b"stable");
        let mut reads = VecDeque::from([
            Ok(test_xattrs("user.setting", b"before")),
            Ok(test_xattrs("user.setting", b"during")),
            Ok(stable.clone()),
            Ok(stable.clone()),
        ]);
        let mut calls = 0;

        let collected = collect_host_priority_xattrs_consistently(Path::new("settings"), || {
            calls += 1;
            reads.pop_front().expect("expected injected xattr read")
        })?;

        assert_eq!(collected, stable);
        assert_eq!(calls, 4);
        Ok(())
    }

    #[test]
    fn host_priority_xattr_collection_retries_enodata_until_two_passes_match() -> anyhow::Result<()>
    {
        let stable = test_xattrs("user.setting", b"stable");
        let mut reads = VecDeque::from([
            Err(rustix::io::Errno::NODATA.into()),
            Ok(stable.clone()),
            Ok(stable.clone()),
        ]);
        let mut calls = 0;

        let collected = collect_host_priority_xattrs_consistently(Path::new("settings"), || {
            calls += 1;
            reads.pop_front().expect("expected injected xattr read")
        })?;

        assert_eq!(collected, stable);
        assert_eq!(calls, 3);
        Ok(())
    }

    #[test]
    fn host_priority_xattr_buffer_growth_obeys_linux_limit() -> anyhow::Result<()> {
        let cases = [
            (256, 300, Some(512)),
            (32 * 1024, 40 * 1024, Some(MAX_XATTR_BUFFER_SIZE)),
            (256, MAX_XATTR_BUFFER_SIZE + 1, None),
            (MAX_XATTR_BUFFER_SIZE, MAX_XATTR_BUFFER_SIZE, None),
            (usize::MAX / 2 + 1, 1, None),
        ];

        for (current_size, queried_size, expected) in cases {
            let result = next_xattr_buffer_size(current_size, queried_size, "Xattr value");
            match expected {
                Some(size) => assert_eq!(result?, size),
                None => assert!(result.is_err()),
            }
        }
        Ok(())
    }
}
