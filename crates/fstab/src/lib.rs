//! A reader for fstab(5) files such as `/etc/fstab`.
//!
//! It finds the mount records the way libmount (and so systemd's
//! fstab-generator) does: a line whose first non-blank character is `#` is a
//! comment, fields are separated by spaces and tabs, and a record needs at
//! least a source, a mountpoint and a filesystem type. Octal escapes such as
//! `\040` are not decoded.
//!
//! Reading never fails. Lines that aren't valid UTF-8 are skipped, as are
//! lines that aren't records (e.g. with fewer than three fields), so that one
//! odd line can't hide the records a caller is looking for.

/// The mount options of a record without any, as libmount reads it.
pub const DEFAULT_OPTIONS: &str = "defaults";

/// A mount record of an fstab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// What to mount, e.g. `UUID=...` or a device path (`fs_spec`)
    pub source: String,
    /// The mountpoint, as written (`fs_file`)
    pub target: String,
    /// The filesystem type (`fs_vfstype`)
    pub fstype: String,
    /// The mount options (`fs_mntops`); [`DEFAULT_OPTIONS`] when the record
    /// has none
    pub options: String,
}

impl MountEntry {
    /// Whether `option` is one of the record's mount options.
    pub fn has_option(&self, option: &str) -> bool {
        self.options.split(',').any(|o| o == option)
    }

    /// Whether the record mounts a filesystem on the absolute `path`. Paths
    /// compare as systemd compares them, ignoring repeated slashes, a
    /// trailing slash and `.` components. Swap records mount nothing.
    pub fn mounts_on(&self, path: &str) -> bool {
        self.fstype != "swap" && same_path(&self.target, path)
    }
}

/// The comments and mount records of an fstab, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fstab {
    comments: Vec<String>,
    entries: Vec<MountEntry>,
}

impl Fstab {
    /// Read an fstab from its contents.
    pub fn parse(contents: &[u8]) -> Self {
        let mut fstab = Self::default();
        for line in contents.split(|&b| b == b'\n') {
            let Ok(line) = std::str::from_utf8(line) else {
                continue;
            };
            let line = line.trim_start_matches([' ', '\t']);
            if line.starts_with('#') {
                fstab.comments.push(line.to_owned());
                continue;
            }
            let mut fields = line.split([' ', '\t']).filter(|f| !f.is_empty());
            if let (Some(source), Some(target), Some(fstype)) =
                (fields.next(), fields.next(), fields.next())
            {
                fstab.entries.push(MountEntry {
                    source: source.to_owned(),
                    target: target.to_owned(),
                    fstype: fstype.to_owned(),
                    options: fields.next().unwrap_or(DEFAULT_OPTIONS).to_owned(),
                });
            }
        }
        fstab
    }

    /// The comment lines, starting with their `#`.
    pub fn comments(&self) -> impl Iterator<Item = &str> {
        self.comments.iter().map(String::as_str)
    }

    /// The mount records.
    pub fn entries(&self) -> &[MountEntry] {
        &self.entries
    }

    /// The first record that mounts a filesystem on the absolute `path` (see
    /// [`MountEntry::mounts_on`]).
    pub fn find_mount(&self, path: &str) -> Option<&MountEntry> {
        self.entries.iter().find(|e| e.mounts_on(path))
    }
}

/// Whether `a` and `b` are the same absolute path, component by component.
fn same_path(a: &str, b: &str) -> bool {
    fn components(p: &str) -> impl Iterator<Item = &str> {
        p.split('/').filter(|c| !c.is_empty() && *c != ".")
    }
    a.starts_with('/') && b.starts_with('/') && components(a).eq(components(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let fstab = Fstab::parse(
            b"# /etc/fstab\n\
              \t # indented comment\n\
              UUID=r / xfs ro,noatime 0 0\n\
              \n\
              UUID=b\t/boot  ext4\tdefaults\t1 2\n\
              UUID=v /var ext4\n\
              UUID=x /x\n\
              # caf\xe9\n\
              UUID=\xff /latin1 ext4 defaults 0 0\n\
              /swapfile none swap defaults 0 0",
        );
        assert_eq!(
            fstab.comments().collect::<Vec<_>>(),
            ["# /etc/fstab", "# indented comment"]
        );
        let entry = |source: &str, target: &str, fstype: &str, options: &str| MountEntry {
            source: source.into(),
            target: target.into(),
            fstype: fstype.into(),
            options: options.into(),
        };
        assert_eq!(
            fstab.entries(),
            [
                entry("UUID=r", "/", "xfs", "ro,noatime"),
                entry("UUID=b", "/boot", "ext4", "defaults"),
                entry("UUID=v", "/var", "ext4", "defaults"),
                entry("/swapfile", "none", "swap", "defaults"),
            ]
        );
        let root = fstab.find_mount("/").unwrap();
        assert!(root.has_option("ro"));
        assert!(root.has_option("noatime"));
        assert!(!root.has_option("rw"));
        let var = fstab.find_mount("/var").unwrap();
        assert!(!var.has_option("ro"));
        assert!(var.has_option(DEFAULT_OPTIONS));
        assert_eq!(fstab.find_mount("/latin1"), None);
        assert_eq!(Fstab::parse(b""), Fstab::default());
    }

    #[test]
    fn find_var() {
        // (fstab, whether it mounts a filesystem on /var)
        let cases: &[(&[u8], bool)] = &[
            (b"", false),
            (b"UUID=abc /var ext4 defaults 0 0", true),
            (b"UUID=abc\t/var/\txfs defaults 0 0\n", true),
            (b"  /dev/vg/var //var ext4 defaults", true),
            (b"UUID=abc /var/. ext4 defaults", true),
            (b"UUID=abc /var ext4", true),
            // Mount options don't matter, as in ostree's fstab_has_mount_entry()
            (b"UUID=abc /var ext4 noauto 0 0", true),
            (b"UUID=abc /var ext4 x-systemd.automount 0 0", true),
            (b"# UUID=abc /var ext4 defaults 0 0", false),
            (b"#UUID=abc /var ext4 defaults 0 0", false),
            (b"  #UUID=abc /var ext4 defaults 0 0", false),
            // Not a mount record: too few fields, or swap
            (b"UUID=abc /var", false),
            (b"/swapfile /var swap defaults 0 0", false),
            // Only spaces and tabs separate fields
            ("UUID=abc\u{2003}/var ext4 defaults 0 0".as_bytes(), false),
            (
                "UUID=abc\u{a0}/var\u{a0}ext4 defaults 0 0".as_bytes(),
                false,
            ),
            (b"UUID=abc /var/log ext4 defaults 0 0", false),
            (b"UUID=abc /variable ext4 defaults 0 0", false),
            (b"UUID=abc var ext4 defaults 0 0", false),
            (b"UUID=abc /var/.. ext4 defaults 0 0", false),
            (
                b"UUID=r / ext4 defaults 0 0\nUUID=b /boot ext4 defaults 0 0",
                false,
            ),
            (
                b"UUID=r / ext4 defaults 0 0\nUUID=v /var ext4 defaults 0 0",
                true,
            ),
            // Lines that aren't UTF-8 are skipped, the others still count
            (b"# caf\xe9\nUUID=v /var ext4 defaults 0 0\n", true),
            (b"UUID=\xff /var ext4 defaults 0 0\n", false),
            (
                b"UUID=\xff /var/log ext4 defaults 0 0\nUUID=v /var ext4 defaults 0 0",
                true,
            ),
        ];
        for (fstab, expected) in cases {
            let fstab_text = String::from_utf8_lossy(fstab);
            assert_eq!(
                Fstab::parse(fstab).find_mount("/var").is_some(),
                *expected,
                "{fstab_text:?}"
            );
        }
    }

    #[test]
    fn find_mount_first() {
        let fstab = Fstab::parse(b"a /var ext4 ro\nb /var xfs rw\n");
        assert_eq!(fstab.find_mount("/var").unwrap().source, "a");
        // The path asked for is compared the same way
        assert_eq!(fstab.find_mount("/var/").unwrap().source, "a");
        assert_eq!(fstab.find_mount("var"), None);
    }
}
