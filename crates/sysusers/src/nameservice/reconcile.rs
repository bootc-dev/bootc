//! Pure reconciliation of account files from an image and the host.
// SPDX-License-Identifier: Apache-2.0 OR MIT

use anyhow::{Result, anyhow};
use std::collections::{HashMap, HashSet};

/// A structured error identifying which account file failed reconciliation.
#[derive(Debug, thiserror::Error)]
#[error("{}: {source}", file.name())]
pub struct AccountFileError {
    pub file: AccountFile,
    #[source]
    source: anyhow::Error,
}

/// An error caused by malformed or conflicting records in an image altfiles
/// database, rather than by the corresponding `/etc` account file.
#[derive(Debug, thiserror::Error)]
#[error("{source}")]
pub struct AltfilesAccountError {
    pub file: AccountFile,
    #[source]
    source: anyhow::Error,
}

impl AltfilesAccountError {
    fn new(file: AccountFile, source: anyhow::Error) -> Self {
        Self { file, source }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountFile {
    Passwd,
    Group,
    Shadow,
    Gshadow,
}

impl AccountFile {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Passwd => "passwd",
            Self::Group => "group",
            Self::Shadow => "shadow",
            Self::Gshadow => "gshadow",
        }
    }
}

fn file_error(kind: FileKind, source: anyhow::Error) -> anyhow::Error {
    AccountFileError {
        file: kind.category(),
        source,
    }
    .into()
}

/// The account files to reconcile. `shadow` and `gshadow` may be absent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountFiles {
    pub passwd: String,
    pub group: String,
    pub shadow: Option<String>,
    pub gshadow: Option<String>,
}

/// Reconcile image account files with host account files without performing I/O.
///
/// Image-only records are retained, host-only records are appended, and a host
/// record replaces an image record with the same name only when the associated
/// UID/GID identity is unchanged. Comments, blank lines, and NSS compatibility
/// lines are copied verbatim from both inputs. Errors deliberately identify only
/// the file and line number; same-name identity conflicts also include the
/// account name and both numeric identities.
pub fn reconcile_account_files(image: &AccountFiles, host: &AccountFiles) -> Result<AccountFiles> {
    reconcile_account_files_with_altfiles(image, host, "", "")
}

/// Reconcile `/etc` account files while checking the optional NSS `altfiles`
/// account databases against the final merged `/etc` records. Altfiles records
/// are validated, but are never included in the returned `/etc` files.
pub fn reconcile_account_files_with_altfiles(
    image: &AccountFiles,
    host: &AccountFiles,
    altfiles_passwd: &str,
    altfiles_group: &str,
) -> Result<AccountFiles> {
    let alt_passwd_lines = parse_altfiles(altfiles_passwd, FileKind::Passwd).map_err(|error| {
        file_error(
            FileKind::Passwd,
            AltfilesAccountError::new(AccountFile::Passwd, error).into(),
        )
    })?;
    let alt_group_lines = parse_altfiles(altfiles_group, FileKind::Group).map_err(|error| {
        file_error(
            FileKind::Group,
            AltfilesAccountError::new(AccountFile::Group, error).into(),
        )
    })?;
    let alt_passwd_names = record_names_from_lines(&alt_passwd_lines);
    let alt_group_names = record_names_from_lines(&alt_group_lines);

    validate_references(
        &image.passwd,
        &image.group,
        image.shadow.as_deref(),
        image.gshadow.as_deref(),
        &alt_passwd_names,
        &alt_group_names,
    )?;
    validate_references(
        &host.passwd,
        &host.group,
        host.shadow.as_deref(),
        host.gshadow.as_deref(),
        &alt_passwd_names,
        &alt_group_names,
    )?;

    let passwd = merge_file(&image.passwd, &host.passwd, FileKind::Passwd)
        .map_err(|error| file_error(FileKind::Passwd, error))?;
    let group = merge_file(&image.group, &host.group, FileKind::Group)
        .map_err(|error| file_error(FileKind::Group, error))?;
    let shadow = merge_optional_file(&image.shadow, &host.shadow, FileKind::Shadow)?;
    let gshadow = merge_optional_file(&image.gshadow, &host.gshadow, FileKind::Gshadow)?;

    validate_references(
        &passwd,
        &group,
        shadow.as_deref(),
        gshadow.as_deref(),
        &alt_passwd_names,
        &alt_group_names,
    )?;
    validate_altfiles_conflicts(&passwd, &alt_passwd_lines, FileKind::Passwd)
        .map_err(|error| file_error(FileKind::Passwd, error))?;
    validate_altfiles_conflicts(&group, &alt_group_lines, FileKind::Group)
        .map_err(|error| file_error(FileKind::Group, error))?;

    Ok(AccountFiles {
        passwd,
        group,
        shadow,
        gshadow,
    })
}

fn merge_optional_file(
    image: &Option<String>,
    host: &Option<String>,
    kind: FileKind,
) -> Result<Option<String>> {
    match (image, host) {
        (Some(image), Some(host)) => merge_file(image, host, kind)
            .map(Some)
            .map_err(|error| file_error(kind, error)),
        (Some(content), None) | (None, Some(content)) => Ok(Some(content.clone())),
        (None, None) => Ok(None),
    }
}

#[derive(Clone, Copy)]
enum FileKind {
    Passwd,
    Group,
    Shadow,
    Gshadow,
}

impl FileKind {
    fn name(self) -> &'static str {
        match self {
            Self::Passwd => "passwd",
            Self::Group => "group",
            Self::Shadow => "shadow",
            Self::Gshadow => "gshadow",
        }
    }

    fn category(self) -> AccountFile {
        match self {
            Self::Passwd => AccountFile::Passwd,
            Self::Group => AccountFile::Group,
            Self::Shadow => AccountFile::Shadow,
            Self::Gshadow => AccountFile::Gshadow,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Identity {
    User { uid: u32, gid: u32 },
    Group { gid: u32 },
    NoNumericIdentity,
}

impl std::fmt::Display for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User { uid, gid } => write!(f, "{uid}:{gid}"),
            Self::Group { gid } => write!(f, "{gid}"),
            Self::NoNumericIdentity => f.write_str("no numeric identity"),
        }
    }
}

#[derive(Debug)]
struct Record {
    name: String,
    identity: Identity,
    line_number: usize,
}

#[derive(Debug)]
struct InputLine {
    raw: String,
    record: Option<Record>,
}

fn merge_file(image: &str, host: &str, kind: FileKind) -> Result<String> {
    let image_lines = parse_file(image, kind)?;
    let host_lines = parse_file(host, kind)?;

    let image_records = record_map(&image_lines, kind)?;
    let host_records = record_map(&host_lines, kind)?;

    for (name, host_record) in &host_records {
        if let Some(image_record) = image_records.get(name)
            && image_record.identity != host_record.identity
        {
            return Err(anyhow!(
                "conflicting {} identity for '{}': host has {}, image has {} at host line {}",
                kind.name(),
                host_record.name,
                host_record.identity,
                image_record.identity,
                host_record.line_number
            ));
        }
    }

    // Validate each input before host overrides can hide invalid image records.
    validate_unique_ids(image_lines.iter(), kind)?;
    validate_unique_ids(host_lines.iter(), kind)?;
    validate_unique_ids(
        image_lines
            .iter()
            .filter(|line| {
                line.record
                    .as_ref()
                    .is_none_or(|record| !host_records.contains_key(record.name.as_str()))
            })
            .chain(host_lines.iter()),
        kind,
    )?;

    let mut output = String::new();
    for line in &image_lines {
        let keep = line
            .record
            .as_ref()
            .is_none_or(|record| !host_records.contains_key(record.name.as_str()));
        if keep {
            append_raw_line(&mut output, &line.raw);
        }
    }
    for line in &host_lines {
        append_raw_line(&mut output, &line.raw);
    }
    Ok(output)
}

fn append_raw_line(output: &mut String, line: &str) {
    if !output.is_empty() && !output.ends_with('\n') && !line.is_empty() {
        output.push('\n');
    }
    output.push_str(line);
}

fn parse_file(content: &str, kind: FileKind) -> Result<Vec<InputLine>> {
    let mut lines = Vec::new();
    let mut names = HashSet::new();

    for (index, raw) in content.split_inclusive('\n').enumerate() {
        let mut line = raw.strip_suffix('\n').unwrap_or(raw);
        line = line.strip_suffix('\r').unwrap_or(line);

        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with('+')
            || line.starts_with('-')
        {
            lines.push(InputLine {
                raw: raw.to_owned(),
                record: None,
            });
            continue;
        }

        let (name, identity) = parse_record(line, kind)
            .ok_or_else(|| anyhow!("malformed {} record at line {}", kind.name(), index + 1))?;
        if !names.insert(name.clone()) {
            return Err(anyhow!(
                "duplicate {} name at line {}",
                kind.name(),
                index + 1
            ));
        }
        lines.push(InputLine {
            raw: raw.to_owned(),
            record: Some(Record {
                name,
                identity,
                line_number: index + 1,
            }),
        });
    }
    Ok(lines)
}

fn parse_record(line: &str, kind: FileKind) -> Option<(String, Identity)> {
    let fields: Vec<_> = line.split(':').collect();
    let name = fields.first()?.to_string();
    if name.is_empty() {
        return None;
    }

    let identity = match kind {
        FileKind::Passwd if fields.len() == 7 => Identity::User {
            uid: fields[2].parse().ok()?,
            gid: fields[3].parse().ok()?,
        },
        FileKind::Group if fields.len() == 4 => Identity::Group {
            gid: fields[2].parse().ok()?,
        },
        FileKind::Shadow if fields.len() == 9 => {
            for field in &fields[2..8] {
                if !field.is_empty() {
                    field.parse::<u32>().ok()?;
                }
            }
            Identity::NoNumericIdentity
        }
        FileKind::Gshadow if fields.len() == 4 => Identity::NoNumericIdentity,
        _ => return None,
    };

    Some((name, identity))
}

fn record_map<'a>(lines: &'a [InputLine], kind: FileKind) -> Result<HashMap<&'a str, &'a Record>> {
    let mut records = HashMap::new();
    for line in lines {
        if let Some(record) = &line.record {
            if records.insert(record.name.as_str(), record).is_some() {
                // parse_file normally catches this; keep the invariant local too.
                return Err(anyhow!("duplicate {} name", kind.name()));
            }
        }
    }
    Ok(records)
}

fn validate_unique_ids<'a>(
    lines: impl Iterator<Item = &'a InputLine>,
    kind: FileKind,
) -> Result<()> {
    let mut ids: HashMap<u32, &str> = HashMap::new();
    for line in lines {
        let Some(record) = &line.record else {
            continue;
        };

        let id = match &record.identity {
            Identity::User { uid, .. } => Some(*uid),
            Identity::Group { gid } => Some(*gid),
            Identity::NoNumericIdentity => None,
        };
        if let Some(id) = id
            && ids
                .insert(id, record.name.as_str())
                .is_some_and(|previous| previous != record.name)
        {
            return Err(anyhow!(
                "{} identifier collision at line {}",
                kind.name(),
                record.line_number
            ));
        }
    }
    Ok(())
}

fn parse_altfiles(content: &str, kind: FileKind) -> Result<Vec<InputLine>> {
    for (index, raw) in content.split_inclusive('\n').enumerate() {
        let line = raw.strip_suffix('\n').unwrap_or(raw);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if !line.is_empty()
            && !line.starts_with('#')
            && (line.starts_with('+') || line.starts_with('-'))
        {
            return Err(anyhow!(
                "malformed {} altfiles record at line {}",
                kind.name(),
                index + 1
            ));
        }
    }
    let lines = parse_file(content, kind).map_err(|error| {
        let message = error.to_string();
        anyhow!("invalid {} altfiles data: {message}", kind.name())
    })?;
    validate_unique_ids(lines.iter(), kind)
        .map_err(|error| anyhow!("invalid {} altfiles data: {error}", kind.name()))?;
    Ok(lines)
}

fn record_names_from_lines(lines: &[InputLine]) -> HashSet<String> {
    lines
        .iter()
        .filter_map(|line| line.record.as_ref().map(|record| record.name.clone()))
        .collect()
}

fn validate_altfiles_conflicts(etc: &str, altfiles: &[InputLine], kind: FileKind) -> Result<()> {
    let etc_lines = parse_file(etc, kind)?;
    let etc_records = record_map(&etc_lines, kind)?;
    let mut etc_ids = HashMap::new();
    for line in &etc_lines {
        let Some(record) = &line.record else {
            continue;
        };
        let id = account_numeric_id(&record.identity);
        if let Some(id) = id {
            etc_ids.insert(id, record.name.as_str());
        }
    }

    for line in altfiles {
        let Some(record) = &line.record else {
            continue;
        };
        if etc_records.contains_key(record.name.as_str()) {
            return Err(AltfilesAccountError::new(
                kind.category(),
                anyhow!(
                    "{} altfiles name collision at line {}",
                    kind.name(),
                    record.line_number
                ),
            )
            .into());
        }
        if let Some(id) = account_numeric_id(&record.identity)
            && etc_ids.contains_key(&id)
        {
            return Err(AltfilesAccountError::new(
                kind.category(),
                anyhow!(
                    "{} altfiles identifier collision at line {}",
                    kind.name(),
                    record.line_number
                ),
            )
            .into());
        }
    }
    Ok(())
}

fn account_numeric_id(identity: &Identity) -> Option<u32> {
    match identity {
        Identity::User { uid, .. } => Some(*uid),
        Identity::Group { gid } => Some(*gid),
        Identity::NoNumericIdentity => None,
    }
}

fn validate_references(
    passwd: &str,
    group: &str,
    shadow: Option<&str>,
    gshadow: Option<&str>,
    alt_passwd_names: &HashSet<String>,
    alt_group_names: &HashSet<String>,
) -> Result<()> {
    let mut passwd_names = record_names(passwd, FileKind::Passwd)
        .map_err(|error| file_error(FileKind::Passwd, error))?;
    passwd_names.extend(alt_passwd_names.iter().cloned());
    let mut group_names =
        record_names(group, FileKind::Group).map_err(|error| file_error(FileKind::Group, error))?;
    group_names.extend(alt_group_names.iter().cloned());
    if let Some(shadow) = shadow {
        validate_reference_file(shadow, FileKind::Shadow, &passwd_names)
            .map_err(|error| file_error(FileKind::Shadow, error))?;
    }
    if let Some(gshadow) = gshadow {
        validate_reference_file(gshadow, FileKind::Gshadow, &group_names)
            .map_err(|error| file_error(FileKind::Gshadow, error))?;
    }
    Ok(())
}

fn record_names(content: &str, kind: FileKind) -> Result<HashSet<String>> {
    Ok(parse_file(content, kind)?
        .into_iter()
        .filter_map(|line| line.record.map(|record| record.name))
        .collect())
}

fn validate_reference_file(
    content: &str,
    kind: FileKind,
    valid_names: &HashSet<String>,
) -> Result<()> {
    for line in parse_file(content, kind)? {
        if let Some(record) = line.record
            && !valid_names.contains(&record.name)
        {
            return Err(anyhow!(
                "{} reference has no matching {} entry at line {}",
                kind.name(),
                match kind {
                    FileKind::Shadow => "passwd",
                    FileKind::Gshadow => "group",
                    _ => unreachable!(),
                },
                record.line_number
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(passwd: &str, group: &str) -> AccountFiles {
        AccountFiles {
            passwd: passwd.to_owned(),
            group: group.to_owned(),
            ..AccountFiles::default()
        }
    }

    #[test]
    fn merge_table() {
        let cases = [
            (
                "retain image-only and append host-only",
                files("image:x:1000:1000::/:/bin/sh\n", "image:x:1000:\n"),
                files("host:x:1001:1001::/:/bin/sh\n", "host:x:1001:\n"),
                "image:x:1000:1000::/:/bin/sh\nhost:x:1001:1001::/:/bin/sh\n",
                "image:x:1000:\nhost:x:1001:\n",
            ),
            (
                "host wins for matching identity",
                files(
                    "user:image:1000:1000:Image:/home/image:/bin/sh\n",
                    "staff:x:1000:\n",
                ),
                files(
                    "user:host:1000:1000:Host:/home/host:/bin/bash\n",
                    "staff:!:1000:admin\n",
                ),
                "user:host:1000:1000:Host:/home/host:/bin/bash\n",
                "staff:!:1000:admin\n",
            ),
        ];

        for (name, image, host, expected_passwd, expected_group) in cases {
            let merged = reconcile_account_files(&image, &host).unwrap_or_else(|error| {
                panic!("{name}: reconciliation unexpectedly failed: {error}")
            });
            assert_eq!(merged.passwd, expected_passwd, "{name}");
            assert_eq!(merged.group, expected_group, "{name}");
        }
    }

    #[test]
    fn shadow_and_gshadow_host_records_win() {
        let mut image = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
        image.shadow = Some("user:image:::::::\n".to_owned());
        image.gshadow = Some("group:image::\n".to_owned());
        let mut host = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
        host.shadow = Some("user:host:::::::\n".to_owned());
        host.gshadow = Some("group:host::\n".to_owned());

        let merged = reconcile_account_files(&image, &host).unwrap();
        assert_eq!(merged.shadow.as_deref(), Some("user:host:::::::\n"));
        assert_eq!(merged.gshadow.as_deref(), Some("group:host::\n"));
    }

    #[test]
    fn identity_conflict_and_collision_table() {
        let cases = [
            (
                "changed uid",
                files("user:x:1000:1000::/:/bin/sh\n", ""),
                files("user:x:2000:1000::/:/bin/sh\n", ""),
            ),
            (
                "changed user gid",
                files("user:x:1000:1000::/:/bin/sh\n", ""),
                files("user:x:1000:2000::/:/bin/sh\n", ""),
            ),
            (
                "changed group gid",
                files("", "group:x:1000:\n"),
                files("", "group:x:2000:\n"),
            ),
            (
                "uid collision across names",
                files("one:x:1000:1000::/:/bin/sh\n", ""),
                files("two:x:1000:1000::/:/bin/sh\n", ""),
            ),
            (
                "gid collision across names",
                files("", "one:x:1000:\n"),
                files("", "two:x:1000:\n"),
            ),
            (
                "image uid collision hidden by host overrides",
                files(
                    "one:x:1000:1000::/:/bin/sh\ntwo:x:1000:1000::/:/bin/sh\n",
                    "",
                ),
                files(
                    "one:x:1000:1000::/:/bin/sh\ntwo:x:1000:1000::/:/bin/sh\n",
                    "",
                ),
            ),
            (
                "host uid collision",
                files("", ""),
                files(
                    "one:x:1000:1000::/:/bin/sh\ntwo:x:1000:1000::/:/bin/sh\n",
                    "",
                ),
            ),
        ];

        for (name, image, host) in cases {
            assert!(
                reconcile_account_files(&image, &host).is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn same_name_identity_conflicts_report_name_both_identities_and_line() {
        let cases = [
            (
                files("dhcpcd:x:993:996::/:/bin/sh\n", ""),
                files("dhcpcd:x:992:995::/:/bin/sh\n", ""),
                "conflicting passwd identity for 'dhcpcd': host has 992:995, image has 993:996 at host line 1",
            ),
            (
                files("", "wheel:x:993:\n"),
                files("", "wheel:x:992:\n"),
                "conflicting group identity for 'wheel': host has 992, image has 993 at host line 1",
            ),
        ];

        for (image, host, expected) in cases {
            let error = reconcile_account_files(&image, &host).unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "expected error to contain {expected:?}, got {error:#}"
            );
        }
    }

    #[test]
    fn image_ids_are_checked_even_when_host_overrides_every_conflicting_name() {
        let image_lines = parse_file(
            "one:x:1000:1000::/:/bin/sh\ntwo:x:1000:1000::/:/bin/sh\n",
            FileKind::Passwd,
        )
        .unwrap();
        let host_lines = parse_file(
            "one:x:1000:1000::/:/bin/sh\ntwo:x:1000:1000::/:/bin/sh\n",
            FileKind::Passwd,
        )
        .unwrap();
        let host_records = record_map(&host_lines, FileKind::Passwd).unwrap();

        assert!(image_lines.iter().all(|line| {
            line.record
                .as_ref()
                .is_none_or(|record| host_records.contains_key(record.name.as_str()))
        }));
        assert!(validate_unique_ids(image_lines.iter(), FileKind::Passwd).is_err());
    }

    #[test]
    fn malformed_and_duplicate_records_table() {
        let cases = [
            ("malformed passwd", files("bad:x:nope:1::/:/bin/sh\n", "")),
            ("malformed group", files("", "bad:x:nope:\n")),
            ("malformed shadow", {
                let mut value = files("", "");
                value.shadow = Some("user:x:not-a-number::::::\n".to_owned());
                value
            }),
            ("malformed gshadow", {
                let mut value = files("", "");
                value.gshadow = Some("group:x:\n".to_owned());
                value
            }),
            (
                "duplicate passwd name",
                files(
                    "user:x:1000:1000::/:/bin/sh\nuser:x:1001:1001::/:/bin/sh\n",
                    "",
                ),
            ),
            (
                "duplicate group name",
                files("", "group:x:1000:\ngroup:x:1001:\n"),
            ),
            ("duplicate shadow name", {
                let mut value = files("", "");
                value.shadow = Some("user:x:1:2:3:4:5:6:7\nuser:x:1:2:3:4:5:6:7\n".to_owned());
                value
            }),
            ("duplicate gshadow name", {
                let mut value = files("", "");
                value.gshadow = Some("group:x::\ngroup:x::\n".to_owned());
                value
            }),
        ];

        for (name, input) in cases {
            let error = reconcile_account_files(&input, &AccountFiles::default())
                .expect_err(name)
                .to_string();
            assert!(
                !error.contains("user:x:"),
                "error exposed record contents: {error}"
            );
            assert!(
                !error.contains("group:x:"),
                "error exposed record contents: {error}"
            );
        }
    }

    #[test]
    fn one_sided_host_shadow_and_gshadow_are_fully_parsed() {
        let cases = [
            (
                "malformed shadow",
                Some("user:x:not-a-number::::::\nuser:x:not-a-number::::::\n"),
                None,
            ),
            (
                "duplicate shadow",
                Some("user:x:1:2:3:4:5:6:7\nuser:x:1:2:3:4:5:6:7\n"),
                None,
            ),
            ("malformed gshadow", None, Some("group:x:\n")),
            ("duplicate gshadow", None, Some("group:x::\ngroup:x::\n")),
        ];

        for (name, shadow, gshadow) in cases {
            let image = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
            let host = AccountFiles {
                shadow: shadow.map(str::to_owned),
                gshadow: gshadow.map(str::to_owned),
                ..AccountFiles::default()
            };
            assert!(
                reconcile_account_files(&image, &host).is_err(),
                "{name} must be rejected"
            );
        }
    }

    #[test]
    fn optional_file_table() {
        let cases = [
            (None, None, None, None, None, None),
            (
                Some("user:x:::::::\n"),
                None,
                None,
                None,
                Some("user:x:::::::\n"),
                None,
            ),
            (
                None,
                Some("user:x:::::::\n"),
                None,
                None,
                Some("user:x:::::::\n"),
                None,
            ),
            (
                None,
                None,
                Some("group:!::\n"),
                None,
                None,
                Some("group:!::\n"),
            ),
            (
                None,
                None,
                None,
                Some("group:!::\n"),
                None,
                Some("group:!::\n"),
            ),
        ];
        for (
            image_shadow,
            host_shadow,
            image_gshadow,
            host_gshadow,
            expected_shadow,
            expected_gshadow,
        ) in cases
        {
            let mut image = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
            image.shadow = image_shadow.map(str::to_owned);
            image.gshadow = image_gshadow.map(str::to_owned);
            let mut host = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
            host.shadow = host_shadow.map(str::to_owned);
            host.gshadow = host_gshadow.map(str::to_owned);
            let merged = reconcile_account_files(&image, &host).unwrap();
            assert_eq!(merged.shadow.as_deref(), expected_shadow);
            assert_eq!(merged.gshadow.as_deref(), expected_gshadow);
        }
    }

    #[test]
    fn raw_line_preservation_table() {
        let cases = [
            (
                "passwd",
                "# image comment\n\n+image\nuser:image:1000:1000::/:/bin/sh\n",
                "# host comment\n-host\nuser:host:1000:1000::/:/bin/bash\n+\n",
                "# image comment\n\n+image\n# host comment\n-host\nuser:host:1000:1000::/:/bin/bash\n+\n",
            ),
            (
                "group",
                "# image group\n\n+image\nimage:x:1000:\n",
                "# host group\n-host\nhost:x:1001:\n",
                "# image group\n\n+image\nimage:x:1000:\n# host group\n-host\nhost:x:1001:\n",
            ),
        ];
        for (kind, image_content, host_content, expected) in cases {
            let (image, host) = if kind == "passwd" {
                (files(image_content, ""), files(host_content, ""))
            } else {
                (files("", image_content), files("", host_content))
            };
            let merged = reconcile_account_files(&image, &host).unwrap();
            let actual = if kind == "passwd" {
                merged.passwd
            } else {
                merged.group
            };
            assert_eq!(actual, expected, "{kind}");
        }
    }

    #[test]
    fn reject_inconsistent_shadow_references() {
        let mut input = files("user:x:1000:1000::/:/bin/sh\n", "group:x:1000:\n");
        input.shadow = Some("missing:x:::::::\n".to_owned());
        assert!(reconcile_account_files(&input, &AccountFiles::default()).is_err());

        input.shadow = None;
        input.gshadow = Some("missing:!::\n".to_owned());
        assert!(reconcile_account_files(&input, &AccountFiles::default()).is_err());
    }

    #[test]
    fn host_override_does_not_hide_image_shadow_orphans() {
        let image = AccountFiles {
            shadow: Some("user:image:::::::\n".to_owned()),
            ..files("", "")
        };
        let host = files("user:host:1000:1000::/:/bin/sh\n", "");
        assert!(reconcile_account_files(&image, &host).is_err());

        let image = AccountFiles {
            gshadow: Some("group:image::\n".to_owned()),
            ..files("", "")
        };
        let host = files("", "group:x:1000:\n");
        assert!(reconcile_account_files(&image, &host).is_err());
    }

    #[test]
    fn altfiles_rejects_name_and_identifier_collisions() {
        let cases = [
            (
                "passwd name",
                files("user:x:1000:1000::/:/bin/sh\n", ""),
                "user:x:2000:2000::/:/bin/sh\n",
                "",
            ),
            (
                "passwd uid",
                files("user:x:1000:1000::/:/bin/sh\n", ""),
                "other:x:1000:2000::/:/bin/sh\n",
                "",
            ),
            (
                "group name",
                files("", "staff:x:1000:\n"),
                "",
                "staff:x:2000:\n",
            ),
            (
                "group gid",
                files("", "staff:x:1000:\n"),
                "",
                "other:x:1000:\n",
            ),
        ];

        for (name, etc, alt_passwd, alt_group) in cases {
            assert!(
                reconcile_account_files_with_altfiles(
                    &etc,
                    &AccountFiles::default(),
                    alt_passwd,
                    alt_group
                )
                .is_err(),
                "{name} collision must be rejected"
            );
        }
    }

    #[test]
    fn altfiles_rejects_malformed_duplicate_and_nis_compatibility_records() {
        for (kind, passwd, group) in [
            ("malformed passwd", "bad:x:not-a-uid:1::/:/bin/sh\n", ""),
            (
                "duplicate passwd name",
                "user:x:1000:1000::/:/bin/sh\nuser:x:1001:1001::/:/bin/sh\n",
                "",
            ),
            (
                "duplicate passwd uid",
                "user:x:1000:1000::/:/bin/sh\nother:x:1000:1001::/:/bin/sh\n",
                "",
            ),
            ("malformed group", "", "bad:x:not-a-gid:\n"),
            ("duplicate group name", "", "staff:x:1000:\nstaff:x:1001:\n"),
            ("duplicate group gid", "", "staff:x:1000:\nother:x:1000:\n"),
            ("compatibility line", "+::::::\n", ""),
        ] {
            let error = reconcile_account_files_with_altfiles(
                &AccountFiles::default(),
                &AccountFiles::default(),
                passwd,
                group,
            )
            .expect_err(kind)
            .to_string();
            assert!(
                !error.contains("user:x:") && !error.contains("staff:x:"),
                "altfiles error exposed account contents: {error}"
            );
        }
    }

    #[test]
    fn altfiles_noncolliding_records_are_not_added_to_etc_output() {
        let image = files("image:x:1000:1000::/:/bin/sh\n", "image:x:1000:\n");
        let host = files("host:x:1001:1001::/:/bin/sh\n", "host:x:1001:\n");
        let merged = reconcile_account_files_with_altfiles(
            &image,
            &host,
            "alt-user:x:2000:2000::/:/bin/sh\n",
            "alt-group:x:2000:\n",
        )
        .unwrap();

        assert_eq!(
            merged.passwd,
            "image:x:1000:1000::/:/bin/sh\nhost:x:1001:1001::/:/bin/sh\n"
        );
        assert_eq!(merged.group, "image:x:1000:\nhost:x:1001:\n");
        assert!(!merged.passwd.contains("alt-user"));
        assert!(!merged.group.contains("alt-group"));
    }

    #[test]
    fn shadow_and_gshadow_may_reference_altfiles_only_records() {
        let mut host = AccountFiles::default();
        host.shadow = Some("alt-user:!:1::::::\n".to_owned());
        host.gshadow = Some("alt-group:!::\n".to_owned());
        let merged = reconcile_account_files_with_altfiles(
            &AccountFiles::default(),
            &host,
            "alt-user:x:2000:2000::/:/bin/sh\n",
            "alt-group:x:2000:\n",
        )
        .unwrap();
        assert_eq!(merged.shadow, host.shadow);
        assert_eq!(merged.gshadow, host.gshadow);
        assert!(merged.passwd.is_empty());
        assert!(merged.group.is_empty());
    }
}
