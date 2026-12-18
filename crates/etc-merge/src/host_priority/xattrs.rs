use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use anyhow::Context;
use cap_std_ext::cap_std::fs::Dir as CapStdDir;
use fn_error_context::context;
use rustix::fs::{lgetxattr, llistxattr};

use crate::Xattrs;

const INITIAL_BUFFER_SIZE: usize = 256;
const MAX_XATTR_BUFFER_SIZE: usize = 64 * 1024;
const FD_MAX_READ_RETRIES: usize = 16;
const HOST_PRIORITY_MAX_READ_RETRIES: usize = 8;
const MAX_COLLECTION_ATTEMPTS: usize = 4;

/// Read xattrs using injected list/get operations.
///
/// This preserves the migration reader's single-snapshot behavior and retry
/// limits. Missing attributes restart collection, since the list may have
/// changed while it was being read.
pub fn collect_xattrs_with(
    list: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    get: impl FnMut(&OsStr, &mut [u8]) -> rustix::io::Result<usize>,
) -> anyhow::Result<BTreeMap<OsString, Vec<u8>>> {
    collect_xattrs_with_policy(
        list,
        get,
        CollectionPolicy {
            max_read_retries: FD_MAX_READ_RETRIES,
            matching_passes: false,
            list_context: None,
            list_size_query_context: None,
            get_context: None,
            get_size_query_context: None,
            churn_error: "Xattrs changed repeatedly during collection".to_string(),
        },
    )
}

/// Read xattrs until two consecutive path-based snapshots match.
///
/// The path is used only in the final churn diagnostic. The injected
/// operations make this collector usable for both path-based and fd-based
/// reads while sharing buffer growth, retry, and consistency handling.
pub fn collect_xattrs_consistently_with(
    path: &Path,
    list: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    get: impl FnMut(&OsStr, &mut [u8]) -> rustix::io::Result<usize>,
) -> anyhow::Result<BTreeMap<OsString, Vec<u8>>> {
    collect_xattrs_with_policy(
        list,
        get,
        CollectionPolicy {
            max_read_retries: HOST_PRIORITY_MAX_READ_RETRIES,
            matching_passes: true,
            list_context: Some("llistxattr"),
            list_size_query_context: Some("llistxattr size query"),
            get_context: Some("lgetxattr"),
            get_size_query_context: Some("lgetxattr size query"),
            churn_error: format!("Xattrs for {path:?} changed repeatedly during collection"),
        },
    )
}

struct CollectionPolicy {
    max_read_retries: usize,
    matching_passes: bool,
    list_context: Option<&'static str>,
    list_size_query_context: Option<&'static str>,
    get_context: Option<&'static str>,
    get_size_query_context: Option<&'static str>,
    churn_error: String,
}

fn collect_xattrs_with_policy(
    mut list: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    mut get: impl FnMut(&OsStr, &mut [u8]) -> rustix::io::Result<usize>,
    policy: CollectionPolicy,
) -> anyhow::Result<BTreeMap<OsString, Vec<u8>>> {
    for _ in 0..MAX_COLLECTION_ATTEMPTS {
        let first = match collect_xattrs_once(
            &mut list,
            &mut get,
            policy.max_read_retries,
            policy.list_context,
            policy.list_size_query_context,
            policy.get_context,
            policy.get_size_query_context,
        ) {
            Ok(xattrs) => xattrs,
            Err(error) if is_xattr_missing(&error) => continue,
            Err(error) => return Err(xattr_collection_error(error)),
        };

        if !policy.matching_passes {
            return Ok(first);
        }

        let second = match collect_xattrs_once(
            &mut list,
            &mut get,
            policy.max_read_retries,
            policy.list_context,
            policy.list_size_query_context,
            policy.get_context,
            policy.get_size_query_context,
        ) {
            Ok(xattrs) => xattrs,
            Err(error) if is_xattr_missing(&error) => continue,
            Err(error) => return Err(xattr_collection_error(error)),
        };
        if first == second {
            return Ok(first);
        }
    }

    anyhow::bail!("{}", policy.churn_error)
}

fn collect_xattrs_once(
    list: &mut impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    get: &mut impl FnMut(&OsStr, &mut [u8]) -> rustix::io::Result<usize>,
    max_read_retries: usize,
    list_context: Option<&'static str>,
    list_size_query_context: Option<&'static str>,
    get_context: Option<&'static str>,
    get_size_query_context: Option<&'static str>,
) -> anyhow::Result<BTreeMap<OsString, Vec<u8>>> {
    let names = read_xattr_buffer(
        list,
        "Xattr name list",
        max_read_retries,
        list_context,
        list_size_query_context,
    )?;

    let mut xattrs = BTreeMap::new();
    for name in names
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        let os_name = OsStr::from_bytes(name);
        let value = read_xattr_buffer(
            |buffer| get(os_name, buffer),
            "Xattr value",
            max_read_retries,
            get_context,
            get_size_query_context,
        )?;
        xattrs.insert(OsString::from_vec(name.to_vec()), value);
    }
    Ok(xattrs)
}

fn read_xattr_buffer(
    mut read: impl FnMut(&mut [u8]) -> rustix::io::Result<usize>,
    description: &str,
    max_read_retries: usize,
    read_context: Option<&'static str>,
    size_query_context: Option<&'static str>,
) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(
        INITIAL_BUFFER_SIZE <= MAX_XATTR_BUFFER_SIZE,
        "{description} exceeds Linux's 64 KiB limit"
    );
    let mut buffer = vec![0; INITIAL_BUFFER_SIZE];
    let mut retries = 0;
    loop {
        match read(&mut buffer) {
            Ok(size) => {
                anyhow::ensure!(size <= buffer.len(), "{description} changed during read");
                buffer.truncate(size);
                return Ok(buffer);
            }
            Err(rustix::io::Errno::RANGE) => {
                retries += 1;
                anyhow::ensure!(
                    retries <= max_read_retries,
                    "{description} changed repeatedly"
                );
                let mut empty = [];
                let queried_size = match read(&mut empty) {
                    Ok(size) => size,
                    Err(rustix::io::Errno::RANGE) => buffer.len(),
                    Err(error) => return Err(add_context(error.into(), size_query_context)),
                };
                let next_size = next_xattr_buffer_size(buffer.len(), queried_size, description)?;
                buffer.resize(next_size, 0);
            }
            Err(error) => return Err(add_context(error.into(), read_context)),
        }
    }
}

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

fn add_context(error: anyhow::Error, context: Option<&'static str>) -> anyhow::Error {
    match context {
        Some(context) => error.context(context),
        None => error,
    }
}

fn is_xattr_missing(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::NODATA))
}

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

/// Collect an entry's xattrs until two consecutive snapshots match.
#[context("Collecting host-priority xattrs")]
pub(super) fn collect_host_priority_xattrs(
    etc_fd: &CapStdDir,
    rel_path: impl AsRef<Path>,
) -> anyhow::Result<Xattrs> {
    let rel_path = rel_path.as_ref();
    let link = format!("/proc/self/fd/{}", etc_fd.as_fd().as_raw_fd());
    let path = Path::new(&link).join(rel_path);

    let collected = collect_xattrs_consistently_with(
        rel_path,
        |buffer| llistxattr(&path, buffer),
        |name, buffer| lgetxattr(&path, name.as_bytes(), buffer),
    )?;
    Ok(collected
        .into_iter()
        .map(|(name, value)| (Box::<OsStr>::from(name), Box::<[u8]>::from(value)))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::Path;

    use super::*;

    fn write_names(names: &[u8], buffer: &mut [u8]) -> rustix::io::Result<usize> {
        if buffer.is_empty() || buffer.len() < names.len() {
            return Err(rustix::io::Errno::RANGE);
        }
        buffer[..names.len()].copy_from_slice(names);
        Ok(names.len())
    }

    fn write_value(value: &[u8], buffer: &mut [u8]) -> rustix::io::Result<usize> {
        if buffer.is_empty() {
            return Ok(value.len());
        }
        if buffer.len() < value.len() {
            return Err(rustix::io::Errno::RANGE);
        }
        buffer[..value.len()].copy_from_slice(value);
        Ok(value.len())
    }

    #[test]
    fn host_priority_xattr_collection_explains_unsupported_filesystem_support() {
        let mut calls = 0;
        let error = collect_xattrs_consistently_with(
            Path::new("settings"),
            |_| {
                calls += 1;
                Err(rustix::io::Errno::OPNOTSUPP)
            },
            |_, _| unreachable!("the name list read failed"),
        )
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
        let mut value_reads = 0;
        let mut list_reads = 0;
        let error = collect_xattrs_consistently_with(
            Path::new("private/settings"),
            |buffer| {
                list_reads += 1;
                write_names(b"user.private-name\0", buffer)
            },
            |_, buffer| {
                value_reads += 1;
                let value = if value_reads % 2 == 0 {
                    b"private-value".as_slice()
                } else {
                    b"other-value".as_slice()
                };
                write_value(value, buffer)
            },
        )
        .expect_err("persistent xattr churn should fail");

        assert_eq!(list_reads, MAX_COLLECTION_ATTEMPTS * 2);
        assert_eq!(value_reads, MAX_COLLECTION_ATTEMPTS * 2);
        let message = format!("{error:#}");
        assert!(message.contains("private/settings"));
        assert!(!message.contains("user.private-name"));
        assert!(!message.contains("private-value"));
        assert!(!message.contains("other-value"));
    }

    #[test]
    fn host_priority_xattr_collection_retries_when_attribute_names_change() -> anyhow::Result<()> {
        let mut names = VecDeque::from([
            b"user.old\0".to_vec(),
            b"user.new\0".to_vec(),
            b"user.stable\0".to_vec(),
            b"user.stable\0".to_vec(),
        ]);
        let mut calls = 0;

        let collected = collect_xattrs_consistently_with(
            Path::new("settings"),
            |buffer| {
                calls += 1;
                write_names(
                    names
                        .pop_front()
                        .expect("expected injected name list")
                        .as_slice(),
                    buffer,
                )
            },
            |_, buffer| write_value(b"value", buffer),
        )?;

        assert_eq!(
            collected,
            [(OsString::from("user.stable"), b"value".to_vec())].into()
        );
        assert_eq!(calls, 4);
        Ok(())
    }

    #[test]
    fn xattr_name_list_size_mismatch_keeps_typed_context() {
        let error = collect_xattrs_with(
            |buffer| Ok(buffer.len() + 1),
            |_, _| unreachable!("the name list read returned an invalid size"),
        )
        .expect_err("an impossible name-list size must fail");

        assert!(format!("{error:#}").contains("Xattr name list changed during read"));
    }

    #[test]
    fn host_priority_xattr_collection_retries_when_attribute_values_change() -> anyhow::Result<()> {
        let mut value_reads = 0;
        let mut list_reads = 0;
        let collected = collect_xattrs_consistently_with(
            Path::new("settings"),
            |buffer| {
                list_reads += 1;
                write_names(b"user.setting\0", buffer)
            },
            |_, buffer| {
                value_reads += 1;
                let value = match value_reads {
                    1 => b"before".as_slice(),
                    2 => b"during".as_slice(),
                    _ => b"stable".as_slice(),
                };
                write_value(value, buffer)
            },
        )?;

        assert_eq!(
            collected,
            [(OsString::from("user.setting"), b"stable".to_vec())].into()
        );
        assert_eq!(list_reads, 4);
        assert_eq!(value_reads, 4);
        Ok(())
    }

    #[test]
    fn host_priority_xattr_collection_retries_enodata_until_two_passes_match() -> anyhow::Result<()>
    {
        let mut list_reads = 0;
        let mut value_reads = 0;
        let collected = collect_xattrs_consistently_with(
            Path::new("settings"),
            |buffer| {
                list_reads += 1;
                write_names(b"user.setting\0", buffer)
            },
            |_, buffer| {
                value_reads += 1;
                if value_reads == 1 {
                    return Err(rustix::io::Errno::NODATA);
                }
                write_value(b"stable", buffer)
            },
        )?;

        assert_eq!(
            collected,
            [(OsString::from("user.setting"), b"stable".to_vec())].into()
        );
        assert_eq!(list_reads, 3);
        assert_eq!(value_reads, 3);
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
