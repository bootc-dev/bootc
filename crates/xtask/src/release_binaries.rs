//! Checks for the tarball from `just build-release-binaries`.

use std::io::Read;

use anyhow::{Context, Result};
use camino::Utf8Path;
use fn_error_context::context;
use object::Endianness;
use object::elf::{ELFMAG, FileHeader64};
use object::read::elf::FileHeader;

/// The newest symbol versions that the binaries may need. Distributions with
/// older versions of these libraries can't run them.
const VERSION_LIMITS: &[(&str, &[u32])] = &[("GLIBC", &[2, 34]), ("OPENSSL", &[3, 0, 0])];

/// Whether a symbol version, such as `GLIBC_2.34`, is newer than
/// [`VERSION_LIMITS`] allows.
fn is_too_new(version: &str) -> bool {
    VERSION_LIMITS.iter().any(|(library, limit)| {
        let Some(number) = version
            .strip_prefix(library)
            .and_then(|v| v.strip_prefix('_'))
        else {
            return false;
        };
        let number: Result<Vec<u32>, _> = number.split('.').map(str::parse).collect();
        // Also reject names that aren't numbers: GLIBC_ABI_DT_RELR needs glibc 2.36
        number.map_or(true, |number| number.as_slice() > *limit)
    })
}

/// List the symbol versions that an ELF file needs from its shared libraries.
fn needed_versions(elf: &[u8]) -> Result<Vec<String>> {
    let header = FileHeader64::<Endianness>::parse(elf)?;
    let endian = header.endian()?;
    let sections = header.sections(endian, elf)?;
    let mut versions = Vec::new();
    let Some((mut libraries, strings)) = sections.gnu_verneed(endian, elf)? else {
        return Ok(versions);
    };
    let strings = sections.strings(endian, elf, strings)?;
    while let Some((_, mut needed)) = libraries.next()? {
        while let Some(version) = needed.next()? {
            let name = std::str::from_utf8(version.name(endian, strings)?)?;
            versions.push(name.to_owned());
        }
    }
    Ok(versions)
}

/// Check the ELF files in an (uncompressed) tar stream, and return how many
/// there are.
fn check_entries(archive: impl Read) -> Result<usize> {
    let mut checked = 0;
    let mut errors = Vec::new();
    let mut archive = tar::Archive::new(archive);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.to_string_lossy().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data)?;
        if !data.starts_with(&ELFMAG) {
            continue;
        }
        checked += 1;
        let versions = needed_versions(&data).with_context(|| format!("Parsing {path}"))?;
        for version in versions.iter().filter(|v| is_too_new(v)) {
            errors.push(format!("{path} needs {version}"));
        }
    }
    // Drain trailing padding so that zstd doesn't get SIGPIPE
    std::io::copy(&mut archive.into_inner(), &mut std::io::sink())?;
    anyhow::ensure!(checked > 0, "Found no binaries");
    anyhow::ensure!(
        errors.is_empty(),
        "Symbol versions are too new for the distributions that we support:\n  {}",
        errors.join("\n  ")
    );
    Ok(checked)
}

/// Check that the binaries don't need a newer glibc or OpenSSL than the
/// distributions that we support have.
#[context("Checking {path}")]
pub(crate) fn check(path: &Utf8Path) -> Result<()> {
    let checked = crate::read_zstd(path, check_entries)?;
    println!("ok {checked} binaries in {path}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_too_new() {
        let cases = [
            ("GLIBC_2.2.5", false),
            ("GLIBC_2.34", false),
            ("GLIBC_2.35", true),
            ("GLIBC_2.100", true),
            ("GLIBC_ABI_DT_RELR", true),
            ("OPENSSL_3.0.0", false),
            ("OPENSSL_3.0.1", true),
            ("OPENSSL_3.4.0", true),
            ("OPENSSL_4.0.0", true),
            // Libraries without a limit
            ("GCC_3.0", false),
            ("LIBSELINUX_1.0", false),
        ];
        for (version, expected) in cases {
            assert_eq!(is_too_new(version), expected, "{version}");
        }
    }

    #[test]
    fn test_needed_versions() -> Result<()> {
        // Every binary needs this version, or a later one, for __libc_start_main
        let versions = needed_versions(&std::fs::read(std::env::current_exe()?)?)?;
        assert!(
            versions.iter().any(|v| v.starts_with("GLIBC_2.")),
            "{versions:?}"
        );
        Ok(())
    }

    #[test]
    fn test_no_binaries() -> Result<()> {
        let mut archive = tar::Builder::new(Vec::new());
        let script = b"#!/bin/bash\n";
        let mut header = tar::Header::new_gnu();
        header.set_size(script.len().try_into()?);
        archive.append_data(&mut header, "usr/bin/script", script.as_slice())?;
        let e = check_entries(archive.into_inner()?.as_slice()).unwrap_err();
        assert_eq!(e.to_string(), "Found no binaries");
        Ok(())
    }
}
