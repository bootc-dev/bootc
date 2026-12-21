//! See <https://uapi-group.org/specifications/specs/boot_loader_specification/>
//!
//! This module parses the config files for the spec.

use anyhow::{Result, anyhow};
use camino::Utf8PathBuf;
use composefs_boot::bootloader::EFI_EXT;
use composefs_ctl::composefs_boot;
use core::fmt;
use linux_kernel_cmdline::utf8::{Cmdline, CmdlineOwned};
use std::collections::HashMap;
use std::fmt::Display;
use uapi_version::Version;

use crate::bootc_composefs::status::ComposefsCmdline;
use crate::bootloader::systemd_version;
use crate::composefs_consts::{TYPE1_BOOT_DIR_PREFIX, UKI_NAME_PREFIX};
use crate::spec::Bootloader;

/// First systemd release that supports UKI without the `efi` prefix
const SYSTEMD_UKI_MIN_VERSION: u32 = 258;

#[derive(Debug, PartialEq, Eq, Clone)]
pub enum EFIKey {
    /// Relates to 'efi' key in BLSConfig file
    Efi(Utf8PathBuf),
    /// Relates to 'uki' key in BLSConfig file
    Uki(Utf8PathBuf),
}

impl EFIKey {
    /// Create an EFIKey with the appropriate variant based on bootloader and systemd version
    ///
    /// For GrubCC: always use "uki"
    /// For systemd version >= SYSTEMD_UKI_MIN_VERSION use "uki" otherwise uses "efi"
    pub(crate) fn for_bootloader(path: Utf8PathBuf, bootloader: &Bootloader) -> EFIKey {
        if *bootloader == Bootloader::GrubCC {
            // GrubCC doesn't support 'uki' key right now
            // See: https://github.com/bootc-dev/bootc/issues/2268
            EFIKey::Efi(path)
        } else {
            // Check systemd version for non-GrubCC bootloaders
            match systemd_version() {
                Ok(version) if version >= SYSTEMD_UKI_MIN_VERSION => EFIKey::Uki(path),
                _ => EFIKey::Efi(path),
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq, Default, Clone)]
pub enum BLSConfigType {
    EFI {
        /// The path to the EFI binary, usually a UKI
        key: EFIKey,
    },
    NonEFI {
        /// The path to the linux kernel to boot.
        linux: Utf8PathBuf,
        /// The paths to the initrd images.
        initrd: Vec<Utf8PathBuf>,
        /// Kernel command line options.
        options: Option<CmdlineOwned>,
    },
    #[default]
    Unknown,
}

/// Represents a single Boot Loader Specification config file.
///
/// The boot loader should present the available boot menu entries to the user in a sorted list.
/// The list should be sorted by the `sort-key` field, if it exists, otherwise by the `machine-id` field.
/// If multiple entries have the same `sort-key` (or `machine-id`), they should be sorted by the `version` field in descending order.
#[derive(Debug, Eq, PartialEq, Default, Clone)]
#[non_exhaustive]
pub(crate) struct BLSConfig {
    /// The title of the boot entry, to be displayed in the boot menu.
    pub(crate) title: Option<String>,
    /// The version of the boot entry.
    /// See <https://uapi-group.org/specifications/specs/version_format_specification/>
    ///
    /// This is hidden and must be accessed via [`Self::version()`];
    version: String,

    pub(crate) cfg_type: BLSConfigType,

    /// The machine ID of the OS.
    pub(crate) machine_id: Option<String>,
    /// The sort key for the boot menu.
    pub(crate) sort_key: Option<String>,

    /// Any extra fields not defined in the spec.
    pub(crate) extra: HashMap<String, String>,
}

impl PartialOrd for BLSConfig {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BLSConfig {
    /// This implements the sorting logic from the Boot Loader Specification.
    ///
    /// The list should be sorted by the `sort-key` field, if it exists, otherwise by the `machine-id` field.
    /// If multiple entries have the same `sort-key` (or `machine-id`), they should be sorted by the `version` field in descending order.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // If both configs have a sort key, compare them.
        if let (Some(key1), Some(key2)) = (&self.sort_key, &other.sort_key) {
            let ord = key1.cmp(key2);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }

        // If both configs have a machine ID, compare them.
        if let (Some(id1), Some(id2)) = (&self.machine_id, &other.machine_id) {
            let ord = id1.cmp(id2);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }

        // Finally, sort by version in descending order.
        self.version().cmp(&other.version()).reverse()
    }
}

impl Display for BLSConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Some(title) = &self.title {
            writeln!(f, "title {}", title)?;
        }

        writeln!(f, "version {}", self.version)?;

        match &self.cfg_type {
            BLSConfigType::EFI { key } => match key {
                EFIKey::Efi(path) => writeln!(f, "efi {}", path)?,
                EFIKey::Uki(path) => writeln!(f, "uki {}", path)?,
            },

            BLSConfigType::NonEFI {
                linux,
                initrd,
                options,
            } => {
                writeln!(f, "linux {}", linux)?;
                for initrd in initrd.iter() {
                    writeln!(f, "initrd {}", initrd)?;
                }

                if let Some(options) = options.as_deref() {
                    writeln!(f, "options {}", options)?;
                }
            }

            BLSConfigType::Unknown => return Err(fmt::Error),
        }

        if let Some(machine_id) = self.machine_id.as_deref() {
            writeln!(f, "machine-id {}", machine_id)?;
        }
        if let Some(sort_key) = self.sort_key.as_deref() {
            writeln!(f, "sort-key {}", sort_key)?;
        }

        for (key, value) in &self.extra {
            writeln!(f, "{} {}", key, value)?;
        }

        Ok(())
    }
}

impl BLSConfig {
    pub(crate) fn version(&self) -> Version {
        Version::from(&self.version)
    }

    pub(crate) fn with_title(&mut self, new_val: String) -> &mut Self {
        self.title = Some(new_val);
        self
    }
    pub(crate) fn with_version(&mut self, new_val: String) -> &mut Self {
        self.version = new_val;
        self
    }
    pub(crate) fn with_cfg(&mut self, config: BLSConfigType) -> &mut Self {
        self.cfg_type = config;
        self
    }
    #[allow(dead_code)]
    pub(crate) fn with_machine_id(&mut self, new_val: String) -> &mut Self {
        self.machine_id = Some(new_val);
        self
    }
    pub(crate) fn with_sort_key(&mut self, new_val: String) -> &mut Self {
        self.sort_key = Some(new_val);
        self
    }
    #[allow(dead_code)]
    pub(crate) fn with_extra(&mut self, new_val: HashMap<String, String>) -> &mut Self {
        self.extra = new_val;
        self
    }

    /// Get the fs-verity digest from a BLS config
    /// For EFI BLS entries, this returns the name of the UKI
    /// For Non-EFI BLS entries, this returns the fs-verity digest in the "options" field
    pub(crate) fn get_verity(&self) -> Result<String> {
        match &self.cfg_type {
            BLSConfigType::EFI { key } => {
                let path = match key {
                    EFIKey::Efi(path) | EFIKey::Uki(path) => path,
                };
                let name = path
                    .components()
                    .last()
                    .ok_or(anyhow::anyhow!("Empty efi field"))?
                    .to_string()
                    .strip_prefix(UKI_NAME_PREFIX)
                    .ok_or_else(|| anyhow::anyhow!("efi does not start with custom prefix"))?
                    .strip_suffix(EFI_EXT)
                    .ok_or_else(|| anyhow::anyhow!("efi doesn't end with .efi"))?
                    .to_string();

                Ok(name)
            }

            BLSConfigType::NonEFI { options, .. } => {
                let options = options
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("No options"))?;

                let cfs_cmdline = ComposefsCmdline::find_in_cmdline(&Cmdline::from(&options))?
                    .ok_or_else(|| anyhow::anyhow!("No composefs= or composefs.digest= param"))?;

                Ok(cfs_cmdline.digest.to_string())
            }

            BLSConfigType::Unknown => anyhow::bail!("Unknown config type"),
        }
    }

    /// Returns name of UKI in case of EFI config
    /// Returns name of the directory containing Kernel + Initrd in case of Non-EFI config
    ///
    /// The names are stripped of our custom prefix and suffixes, so this returns the
    /// verity digest part of the name
    pub(crate) fn boot_artifact_name(&self) -> Result<&str> {
        Ok(self.boot_artifact_info()?.0)
    }

    /// Returns name of UKI in case of EFI config
    /// Returns name of the directory containing Kernel + Initrd in case of Non-EFI config
    ///
    /// The names are stripped of our custom prefix and suffixes, so this returns the
    /// verity digest part of the name as the first value
    ///
    /// The second value is a boolean indicating whether it found our custom prefix or not
    pub(crate) fn boot_artifact_info(&self) -> Result<(&str, bool)> {
        match &self.cfg_type {
            BLSConfigType::EFI { key } => {
                let path = match key {
                    EFIKey::Efi(path) | EFIKey::Uki(path) => path,
                };
                let file_name = path
                    .file_name()
                    .ok_or_else(|| anyhow::anyhow!("EFI path missing file name: {}", path))?;

                let without_suffix = file_name.strip_suffix(EFI_EXT).ok_or_else(|| {
                    anyhow::anyhow!(
                        "EFI file name missing expected suffix '{}': {}",
                        EFI_EXT,
                        file_name
                    )
                })?;

                // For backwards compatibility, we don't make this prefix mandatory
                match without_suffix.strip_prefix(UKI_NAME_PREFIX) {
                    Some(no_prefix) => Ok((no_prefix, true)),
                    None => Ok((without_suffix, false)),
                }
            }

            BLSConfigType::NonEFI { linux, .. } => {
                let parent_dir = linux.parent().ok_or_else(|| {
                    anyhow::anyhow!("Linux kernel path has no parent directory: {}", linux)
                })?;

                let dir_name = parent_dir.file_name().ok_or_else(|| {
                    anyhow::anyhow!("Parent directory has no file name: {}", parent_dir)
                })?;

                // For backwards compatibility, we don't make this prefix mandatory
                match dir_name.strip_prefix(TYPE1_BOOT_DIR_PREFIX) {
                    Some(dir_name_no_prefix) => Ok((dir_name_no_prefix, true)),
                    None => Ok((dir_name, false)),
                }
            }

            BLSConfigType::Unknown => {
                anyhow::bail!("Cannot extract boot artifact name from unknown config type")
            }
        }
    }

    /// Gets the `options` field from the config
    /// Returns an error if the field doesn't exist
    /// or if the config is of type `EFI`
    pub(crate) fn get_cmdline(&self) -> Result<&Cmdline<'_>> {
        match &self.cfg_type {
            BLSConfigType::NonEFI { options, .. } => {
                let options = options
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("No cmdline found for config"))?;

                Ok(options)
            }

            _ => anyhow::bail!("No cmdline found for config"),
        }
    }

    /// Whether `version` is the deployment's digest rather than a real version.
    ///
    /// We fall back to the digest when os-release has neither `VERSION_ID`
    /// nor `VERSION`.
    pub(crate) fn version_is_digest(&self) -> bool {
        let digest = match &self.cfg_type {
            // The UKI is named after the deployment's digest. Older entries
            // don't have our prefix, so don't require it here.
            BLSConfigType::EFI { .. } => self.boot_artifact_name().ok().map(str::to_owned),
            BLSConfigType::NonEFI { .. } => self.get_verity().ok(),
            BLSConfigType::Unknown => None,
        };

        digest.is_some_and(|d| d == self.version)
    }
}

pub(crate) fn parse_bls_config(input: &str) -> Result<BLSConfig> {
    let mut title = None;
    let mut version = None;
    let mut linux = None;
    let mut efi_key = None;
    let mut initrd = Vec::new();
    let mut options = None;
    let mut machine_id = None;
    let mut sort_key = None;
    let mut extra = HashMap::new();

    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if let Some((key, value)) = line.split_once(' ') {
            let value = value.trim().to_string();
            match key {
                "title" => title = Some(value),
                "version" => version = Some(value),
                "linux" => linux = Some(Utf8PathBuf::from(value)),
                "initrd" => initrd.push(Utf8PathBuf::from(value)),
                "options" => options = Some(CmdlineOwned::from(value)),
                "machine-id" => machine_id = Some(value),
                "sort-key" => sort_key = Some(value),
                "efi" => efi_key = Some(EFIKey::Efi(Utf8PathBuf::from(value))),
                "uki" => efi_key = Some(EFIKey::Uki(Utf8PathBuf::from(value))),
                _ => {
                    extra.insert(key.to_string(), value);
                }
            }
        }
    }

    let version = version.ok_or_else(|| anyhow!("Missing 'version' value"))?;

    let cfg_type = match (linux, efi_key) {
        (None, Some(key)) => BLSConfigType::EFI { key },

        (Some(linux), None) => BLSConfigType::NonEFI {
            linux,
            initrd,
            options,
        },

        // The spec makes no mention of whether both can be present or not
        // For now, for us, we won't have both at the same time
        (Some(_), Some(_)) => anyhow::bail!("'linux' and 'efi'/'uki' values present"),
        (None, None) => anyhow::bail!("Missing 'linux', 'efi', or 'uki' value"),
    };

    Ok(BLSConfig {
        title,
        version,
        cfg_type,
        machine_id,
        sort_key,
        extra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_valid_bls_config() -> Result<()> {
        let input = r#"
            title Fedora 42.20250623.3.1 (CoreOS)
            version 2
            linux /boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/vmlinuz-5.14.10
            initrd /boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/initramfs-5.14.10.img
            options root=UUID=abc123 rw composefs=7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6
            custom1 value1
            custom2 value2
        "#;

        let config = parse_bls_config(input)?;

        let BLSConfigType::NonEFI {
            linux,
            initrd,
            options,
        } = config.cfg_type
        else {
            panic!("Expected non EFI variant");
        };

        assert_eq!(
            config.title,
            Some("Fedora 42.20250623.3.1 (CoreOS)".to_string())
        );
        assert_eq!(config.version, "2");
        assert_eq!(
            linux,
            "/boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/vmlinuz-5.14.10"
        );
        assert_eq!(
            initrd,
            vec![
                "/boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/initramfs-5.14.10.img"
            ]
        );
        assert_eq!(
            &*options.unwrap(),
            "root=UUID=abc123 rw composefs=7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6"
        );
        assert_eq!(config.extra.get("custom1"), Some(&"value1".to_string()));
        assert_eq!(config.extra.get("custom2"), Some(&"value2".to_string()));

        Ok(())
    }

    #[test]
    fn test_parse_multiple_initrd() -> Result<()> {
        let input = r#"
            title Fedora 42.20250623.3.1 (CoreOS)
            version 2
            linux /boot/vmlinuz
            initrd /boot/initramfs-1.img
            initrd /boot/initramfs-2.img
            options root=UUID=abc123 rw
        "#;

        let config = parse_bls_config(input)?;

        let BLSConfigType::NonEFI { initrd, .. } = config.cfg_type else {
            panic!("Expected non EFI variant");
        };

        assert_eq!(
            initrd,
            vec!["/boot/initramfs-1.img", "/boot/initramfs-2.img"]
        );

        Ok(())
    }

    #[test]
    fn test_parse_missing_version() {
        let input = r#"
            title Fedora
            linux /vmlinuz
            initrd /initramfs.img
            options root=UUID=xyz ro quiet
        "#;

        let parsed = parse_bls_config(input);
        assert!(parsed.is_err());
    }

    #[test]
    fn test_parse_missing_linux() {
        let input = r#"
            title Fedora
            version 1
            initrd /initramfs.img
            options root=UUID=xyz ro quiet
        "#;

        let parsed = parse_bls_config(input);
        assert!(parsed.is_err());
    }

    #[test]
    fn test_display_output() -> Result<()> {
        let input = r#"
            title Test OS
            version 10
            linux /boot/vmlinuz
            initrd /boot/initrd.img
            initrd /boot/initrd-extra.img
            options root=UUID=abc composefs=some-uuid
            foo bar
        "#;

        let config = parse_bls_config(input)?;
        let output = format!("{}", config);
        let mut output_lines = output.lines();

        assert_eq!(output_lines.next().unwrap(), "title Test OS");
        assert_eq!(output_lines.next().unwrap(), "version 10");
        assert_eq!(output_lines.next().unwrap(), "linux /boot/vmlinuz");
        assert_eq!(output_lines.next().unwrap(), "initrd /boot/initrd.img");
        assert_eq!(
            output_lines.next().unwrap(),
            "initrd /boot/initrd-extra.img"
        );
        assert_eq!(
            output_lines.next().unwrap(),
            "options root=UUID=abc composefs=some-uuid"
        );
        assert_eq!(output_lines.next().unwrap(), "foo bar");

        Ok(())
    }

    #[test]
    fn test_ordering_by_version() -> Result<()> {
        let config1 = parse_bls_config(
            r#"
            title Entry 1
            version 3
            linux /vmlinuz-3
            initrd /initrd-3
            options opt1
        "#,
        )?;

        let config2 = parse_bls_config(
            r#"
            title Entry 2
            version 5
            linux /vmlinuz-5
            initrd /initrd-5
            options opt2
        "#,
        )?;

        assert!(config1 > config2);
        Ok(())
    }

    #[test]
    fn test_ordering_by_sort_key() -> Result<()> {
        let config1 = parse_bls_config(
            r#"
            title Entry 1
            version 3
            sort-key a
            linux /vmlinuz-3
            initrd /initrd-3
            options opt1
        "#,
        )?;

        let config2 = parse_bls_config(
            r#"
            title Entry 2
            version 5
            sort-key b
            linux /vmlinuz-5
            initrd /initrd-5
            options opt2
        "#,
        )?;

        assert!(config1 < config2);
        Ok(())
    }

    #[test]
    fn test_ordering_by_sort_key_and_version() -> Result<()> {
        let config1 = parse_bls_config(
            r#"
            title Entry 1
            version 3
            sort-key a
            linux /vmlinuz-3
            initrd /initrd-3
            options opt1
        "#,
        )?;

        let config2 = parse_bls_config(
            r#"
            title Entry 2
            version 5
            sort-key a
            linux /vmlinuz-5
            initrd /initrd-5
            options opt2
        "#,
        )?;

        assert!(config1 > config2);
        Ok(())
    }

    #[test]
    fn test_ordering_by_machine_id() -> Result<()> {
        let config1 = parse_bls_config(
            r#"
            title Entry 1
            version 3
            machine-id a
            linux /vmlinuz-3
            initrd /initrd-3
            options opt1
        "#,
        )?;

        let config2 = parse_bls_config(
            r#"
            title Entry 2
            version 5
            machine-id b
            linux /vmlinuz-5
            initrd /initrd-5
            options opt2
        "#,
        )?;

        assert!(config1 < config2);
        Ok(())
    }

    #[test]
    fn test_ordering_by_machine_id_and_version() -> Result<()> {
        let config1 = parse_bls_config(
            r#"
            title Entry 1
            version 3
            machine-id a
            linux /vmlinuz-3
            initrd /initrd-3
            options opt1
        "#,
        )?;

        let config2 = parse_bls_config(
            r#"
            title Entry 2
            version 5
            machine-id a
            linux /vmlinuz-5
            initrd /initrd-5
            options opt2
        "#,
        )?;

        assert!(config1 > config2);
        Ok(())
    }

    #[test]
    fn test_ordering_by_nontrivial_version() -> Result<()> {
        let config_final = parse_bls_config(
            r#"
            title Entry 1
            version 1.0
            linux /vmlinuz-1
            initrd /initrd-1
        "#,
        )?;

        let config_rc1 = parse_bls_config(
            r#"
            title Entry 2
            version 1.0~rc1
            linux /vmlinuz-2
            initrd /initrd-2
        "#,
        )?;

        // In a sorted list, we want 1.0 to appear before 1.0~rc1 because
        // versions are sorted descending. This means that in Rust's sort order,
        // config_final should be "less than" config_rc1.
        assert!(config_final < config_rc1);
        Ok(())
    }

    #[test]
    fn test_boot_artifact_name_efi_success() -> Result<()> {
        use camino::Utf8PathBuf;

        let efi_path = Utf8PathBuf::from("bootc_composefs-abcd1234.efi");
        let config = BLSConfig {
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(efi_path),
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let artifact_name = config.boot_artifact_name()?;
        assert_eq!(artifact_name, "abcd1234");
        Ok(())
    }

    #[test]
    fn test_boot_artifact_name_non_efi_success() -> Result<()> {
        use camino::Utf8PathBuf;

        let linux_path = Utf8PathBuf::from("/boot/bootc_composefs-xyz5678/vmlinuz");
        let config = BLSConfig {
            cfg_type: BLSConfigType::NonEFI {
                linux: linux_path,
                initrd: vec![],
                options: None,
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let artifact_name = config.boot_artifact_name()?;
        assert_eq!(artifact_name, "xyz5678");
        Ok(())
    }

    #[test]
    fn test_boot_artifact_name_efi_missing_prefix() {
        use camino::Utf8PathBuf;

        let efi_path = Utf8PathBuf::from("/EFI/Linux/abcd1234.efi");
        let config = BLSConfig {
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(efi_path),
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let artifact_name = config
            .boot_artifact_name()
            .expect("Should extract artifact name");
        assert_eq!(artifact_name, "abcd1234");
    }

    #[test]
    fn test_boot_artifact_name_efi_missing_suffix() {
        use camino::Utf8PathBuf;

        let efi_path = Utf8PathBuf::from("bootc_composefs-abcd1234");
        let config = BLSConfig {
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(efi_path),
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let result = config.boot_artifact_name();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("missing expected suffix")
        );
    }

    #[test]
    fn test_boot_artifact_name_efi_no_filename() {
        use camino::Utf8PathBuf;

        let efi_path = Utf8PathBuf::from("/");
        let config = BLSConfig {
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(efi_path),
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let result = config.boot_artifact_name();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("missing file name")
        );
    }

    #[test]
    fn test_boot_artifact_name_unknown_type() {
        let config = BLSConfig {
            cfg_type: BLSConfigType::Unknown,
            version: "1".to_string(),
            ..Default::default()
        };

        let result = config.boot_artifact_name();
        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("unknown config type")
        );
    }
    #[test]
    fn test_boot_artifact_name_efi_nested_path() -> Result<()> {
        let efi_path = Utf8PathBuf::from("/EFI/Linux/bootc/bootc_composefs-deadbeef01234567.efi");
        let config = BLSConfig {
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(efi_path),
            },
            version: "1".to_string(),
            ..Default::default()
        };

        assert_eq!(config.boot_artifact_name()?, "deadbeef01234567");
        Ok(())
    }

    #[test]
    fn test_boot_artifact_name_non_efi_deep_path() -> Result<()> {
        // Realistic Type1 path: /boot/bootc_composefs-<digest>/vmlinuz
        let digest = "7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6";
        let linux_path = Utf8PathBuf::from(format!("/boot/bootc_composefs-{digest}/vmlinuz"));
        let config = BLSConfig {
            cfg_type: BLSConfigType::NonEFI {
                linux: linux_path,
                initrd: vec![],
                options: None,
            },
            version: "1".to_string(),
            ..Default::default()
        };

        assert_eq!(config.boot_artifact_name()?, digest);
        Ok(())
    }

    /// Test boot_artifact_name from parsed EFI config
    #[test]
    fn test_boot_artifact_name_from_parsed_efi_config() -> Result<()> {
        let digest = "f7415d75017a12a387a39d2281e033a288fc15775108250ef70a01dcadb93346";
        // Test 'efi' key
        let input = format!(
            r#"
            title Fedora UKI
            version 1
            efi /EFI/Linux/bootc/bootc_composefs-{digest}.efi
            sort-key bootc-fedora-0
        "#
        );

        let config = parse_bls_config(&input)?;
        assert_eq!(config.boot_artifact_name()?, digest);
        assert_eq!(config.get_verity()?, digest);

        let uki_input = input.replace("efi ", "uki ");
        let config = parse_bls_config(&uki_input)?;
        assert_eq!(config.boot_artifact_name()?, digest);
        assert_eq!(config.get_verity()?, digest);

        Ok(())
    }

    /// Test that Non-EFI boot_artifact_name fails when linux path has no parent
    #[test]
    fn test_boot_artifact_name_non_efi_no_parent() {
        let config = BLSConfig {
            cfg_type: BLSConfigType::NonEFI {
                linux: Utf8PathBuf::from("vmlinuz"),
                initrd: vec![],
                options: None,
            },
            version: "1".to_string(),
            ..Default::default()
        };

        let result = config.boot_artifact_name();
        assert!(result.is_err());
    }

    #[test]
    fn test_efi_key_variants_and_display() -> Result<()> {
        use camino::Utf8PathBuf;

        // Test EFI variant displays "efi"
        let efi_config = BLSConfig {
            title: Some("Test EFI Entry".to_string()),
            version: "1.0".to_string(),
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Efi(Utf8PathBuf::from("/EFI/Linux/test.efi")),
            },
            sort_key: Some("test-key".to_string()),
            ..Default::default()
        };

        let result = efi_config.to_string();
        assert!(result.contains("efi /EFI/Linux/test.efi"));
        assert!(result.contains("title Test EFI Entry"));
        assert!(result.contains("version 1.0"));
        assert!(result.contains("sort-key test-key"));
        assert!(!result.contains("uki"));

        // Test UKI variant displays "uki"
        let uki_config = BLSConfig {
            title: Some("Test UKI Entry".to_string()),
            version: "1.0".to_string(),
            cfg_type: BLSConfigType::EFI {
                key: EFIKey::Uki(Utf8PathBuf::from("/EFI/Linux/test.efi")),
            },
            sort_key: Some("test-key".to_string()),
            ..Default::default()
        };

        let result = uki_config.to_string();
        assert!(result.contains("uki /EFI/Linux/test.efi"));
        assert!(result.contains("title Test UKI Entry"));
        assert!(result.contains("version 1.0"));
        assert!(result.contains("sort-key test-key"));
        // Don't check for absence of "efi" since we're looking for the key, not anywhere in the path
        assert!(!result.starts_with("efi ") && !result.contains("\nefi "));

        // Test that Non-EFI config is unaffected
        let non_efi_config = BLSConfig {
            version: "1.0".to_string(),
            cfg_type: BLSConfigType::NonEFI {
                linux: Utf8PathBuf::from("/boot/vmlinuz"),
                initrd: vec![Utf8PathBuf::from("/boot/initrd.img")],
                options: Some("root=UUID=abc123".into()),
            },
            ..Default::default()
        };

        let result = non_efi_config.to_string();
        assert!(result.contains("linux /boot/vmlinuz"));
        assert!(result.contains("initrd /boot/initrd.img"));
        assert!(result.contains("options root=UUID=abc123"));
        assert!(!result.contains("efi"));
        assert!(!result.contains("uki"));

        Ok(())
    }

    #[test]
    fn test_version_is_digest() -> Result<()> {
        let digest = "7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b67e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6";

        let type1 = |version: &str| {
            parse_bls_config(&format!(
                "title Debian\nversion {version}\nlinux /boot/bootc_composefs-abc/vmlinuz\noptions root=UUID=abc123 rw composefs={digest}\n"
            ))
        };
        assert!(type1(digest)?.version_is_digest());
        assert!(!type1("44")?.version_is_digest());

        // UKIs, with and without our name prefix
        for path in [
            format!("/EFI/Linux/bootc/bootc_composefs-{digest}.efi"),
            format!("/EFI/Linux/{digest}.efi"),
        ] {
            let uki = |version: &str| {
                parse_bls_config(&format!("title Debian\nversion {version}\nuki {path}\n"))
            };
            assert!(uki(digest)?.version_is_digest());
            assert!(!uki("44")?.version_is_digest());
        }

        Ok(())
    }
}
