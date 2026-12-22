//! Parse `/proc/self/mountinfo`.
//!
//! The byte-oriented parser preserves non-UTF-8 Unix paths and decodes kernel
//! escapes. The `procfs` crate requires UTF-8 and leaves escaped mountpoint
//! paths undecoded; `findmnt` output (see [`crate::Filesystem`]) has `String`
//! targets, so neither preserves arbitrary path bytes. There is no
//! standard-library mountinfo API.

use std::{ffi::OsString, os::unix::ffi::OsStringExt, path::PathBuf};

use anyhow::{Context, Result};

/// The mountpoint is the fifth space-separated mountinfo field.
const MOUNTPOINT_FIELD: usize = 4;
/// Ends the optional fields; the filesystem type and source follow it.
const SEPARATOR: &[u8] = b"-";

/// One mount from mountinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    /// Where the filesystem is mounted (field 5).
    pub mountpoint: PathBuf,
    /// The mount source, e.g. a device path; `None` if missing or empty.
    pub source: Option<OsString>,
}

/// Read and parse `/proc/self/mountinfo`.
pub fn read_self() -> Result<Vec<Mount>> {
    let data = std::fs::read("/proc/self/mountinfo").context("Reading /proc/self/mountinfo")?;
    parse(&data)
}

/// Parse mountinfo without requiring UTF-8.
///
/// Only the mountpoint is required; malformed trailing fields leave `source`
/// unset. Literal spaces are the field delimiter, so CR, form-feed, and other
/// path bytes remain intact. Kernel pathname escapes are decoded.
pub fn parse(data: &[u8]) -> Result<Vec<Mount>> {
    let mounts = data
        .split(|byte| *byte == b'\n')
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| {
            let mut fields = line.split(|byte| *byte == b' ');
            let mountpoint = fields.nth(MOUNTPOINT_FIELD).with_context(|| {
                format!("Malformed mountinfo line {}: no mountpoint", index + 1)
            })?;
            let source = fields
                .skip_while(|field| *field != SEPARATOR)
                .nth(2)
                .filter(|field| !field.is_empty());
            Ok(Mount {
                mountpoint: OsString::from_vec(decode_escapes(mountpoint)).into(),
                source: source.map(|s| OsString::from_vec(decode_escapes(s))),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    anyhow::ensure!(!mounts.is_empty(), "Mountinfo contained no records");
    Ok(mounts)
}

/// Decode the kernel's `\ooo` escapes for space, tab, newline, and backslash.
/// Unknown or malformed escape sequences are retained as literal bytes.
fn decode_escapes(value: &[u8]) -> Vec<u8> {
    let mut decoded = Vec::with_capacity(value.len());
    let mut rest = value;
    while let Some((&byte, tail)) = rest.split_first() {
        let escaped = (byte == b'\\')
            .then(|| tail.get(..3))
            .flatten()
            .filter(|digits| digits.iter().all(|digit| (b'0'..=b'7').contains(digit)))
            .and_then(|digits| {
                let value = digits
                    .iter()
                    .fold(0u16, |acc, digit| acc * 8 + u16::from(digit - b'0'));
                u8::try_from(value).ok()
            })
            .filter(|value| matches!(value, b'\t' | b'\n' | b' ' | b'\\'));
        if let Some(escaped) = escaped {
            decoded.push(escaped);
            rest = &tail[3..];
        } else {
            decoded.push(byte);
            rest = tail;
        }
    }
    decoded
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;

    #[test]
    fn test_parse() -> Result<()> {
        let parsed = parse(
            b"22 1 0:21 / / rw - overlay overlay rw\n\
              31 1 0:35 /root /sysroot ro shared:1 master:2 - btrfs /dev/mapper/luks-1 rw\n\
              32 1 0:36 / /mnt/a\\040b rw - ext4 /dev/disk/by-label/a\\040b rw\n\
              33 1 0:37 / /mnt/\xff rw - nfs host:/export rw\n\
              36 1 0:32 / /empty rw,relatime shared:1 - tmpfs  rw\n\
              38 1 0:34 / /unrelated rw - missing-fields\n\
              39 1 0:38 / /noseparator rw tmpfs tmpfs rw\n",
        )?;
        let expected: [(&[u8], Option<&[u8]>); 7] = [
            (b"/", Some(b"overlay")),
            (b"/sysroot", Some(b"/dev/mapper/luks-1")),
            (b"/mnt/a b", Some(b"/dev/disk/by-label/a b")),
            (b"/mnt/\xff", Some(b"host:/export")),
            (b"/empty", None),
            (b"/unrelated", None),
            (b"/noseparator", None),
        ];
        let actual = parsed
            .iter()
            .map(|m| {
                (
                    m.mountpoint.as_os_str().as_bytes(),
                    m.source.as_deref().map(OsStrExt::as_bytes),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(actual, expected);

        for mountinfo in [b"".as_slice(), b"\n", b"36 25 0:32 /\n"] {
            assert!(parse(mountinfo).is_err(), "accepted {mountinfo:?}");
        }
        Ok(())
    }

    #[test]
    fn test_parse_preserves_cr_form_feed_and_decodes_kernel_escapes() -> Result<()> {
        let parsed = parse(
            b"1 0 0:1 / /target/var rw - tmpfs tmpfs rw\n\
              2 1 0:2 / /target/var/a\\040b\\011c\\012d\\134e\r\x0cf rw - x x rw\n",
        )?;
        let mountpoint = parsed[1].mountpoint.as_os_str().as_bytes();
        assert_eq!(mountpoint, b"/target/var/a b\tc\nd\\e\r\x0cf");
        Ok(())
    }
}
