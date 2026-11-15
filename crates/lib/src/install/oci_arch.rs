//! The OCI architecture an installation targets.
//!
//! An install normally targets the architecture bootc itself runs on, and
//! that remains the default. Building a disk image for another architecture
//! only needs the decisions below to follow the image rather than the host:
//! none of them executes code from the target.

use anyhow::{Context, Result, ensure};
use ocidir::oci_spec::image::{Arch, Os, Platform, PlatformBuilder};
use ostree_ext::container::Transport;

use crate::spec::Bootloader;

/// The partition, before the ESP, that an architecture's firmware boots from.
#[cfg(feature = "install-to-disk")]
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum FirmwareBootPartition {
    /// A BIOS boot partition for GRUB on legacy-BIOS x86.
    BiosBoot,
    /// A PReP boot partition for OpenFirmware on PowerPC.
    PrepBoot,
}

/// The architecture bootc was built for.
pub(crate) fn host() -> Arch {
    Arch::default()
}

/// Whether `arch` is the one bootc runs on.
pub(crate) fn is_host(arch: &Arch) -> bool {
    *arch == host()
}

/// The Discoverable Partitions root partition type for `arch`.
#[cfg(feature = "install-to-disk")]
pub(crate) fn root_partition_type(arch: &Arch) -> Result<&'static str> {
    use bootc_blockdev::dps;
    if is_host(arch) {
        return Ok(dps::this_arch_root());
    }
    Ok(match arch {
        Arch::Amd64 => dps::ROOT_X86_64,
        Arch::ARM64 => dps::ROOT_ARM64,
        Arch::s390x => dps::ROOT_S390X,
        Arch::PowerPC64 => dps::ROOT_PPC64,
        Arch::PowerPC64le => dps::ROOT_PPC64_LE,
        Arch::RISCV64 => dps::ROOT_RISCV64,
        Arch::ARM => dps::ROOT_ARM,
        _ => anyhow::bail!("No root partition type for architecture {arch}"),
    })
}

/// Whether `arch` boots through an EFI system partition.
pub(crate) fn uses_efi(arch: &Arch) -> bool {
    matches!(arch, Arch::Amd64 | Arch::ARM64)
}

/// The firmware boot partition `arch` needs ahead of the ESP, if any. Errors
/// for an architecture whose disk layout bootc does not know.
#[cfg(feature = "install-to-disk")]
pub(crate) fn firmware_boot_partition(arch: &Arch) -> Result<Option<FirmwareBootPartition>> {
    match arch {
        Arch::Amd64 => Ok(Some(FirmwareBootPartition::BiosBoot)),
        Arch::PowerPC64 | Arch::PowerPC64le => Ok(Some(FirmwareBootPartition::PrepBoot)),
        Arch::ARM64 | Arch::s390x => Ok(None),
        _ => anyhow::bail!("Unsupported architecture: {arch}"),
    }
}

/// The OCI platform whose image an install for `arch` reads.
pub(crate) fn platform(arch: &Arch) -> Result<Platform> {
    Ok(PlatformBuilder::default()
        .architecture(arch.clone())
        .os(Os::Linux)
        .build()?)
}

/// Global skopeo arguments that select `arch`'s manifest from an image index
/// instead of the host's.
pub(crate) fn skopeo_platform_args(arch: &Arch) -> [String; 4] {
    [
        "--override-os".into(),
        Os::Linux.to_string(),
        "--override-arch".into(),
        arch.to_string(),
    ]
}

/// `arch` as `std::env::consts::ARCH` names it, which is how
/// `match-architectures` in kargs.d files names architectures.
pub(crate) fn kargs_arch(arch: &Arch) -> Result<&'static str> {
    if is_host(arch) {
        return Ok(std::env::consts::ARCH);
    }
    Ok(match arch {
        Arch::Amd64 => "x86_64",
        Arch::ARM64 => "aarch64",
        Arch::s390x => "s390x",
        Arch::PowerPC64 | Arch::PowerPC64le => "powerpc64",
        Arch::RISCV64 => "riscv64",
        Arch::ARM => "arm",
        _ => anyhow::bail!("No kargs.d architecture name for {arch}"),
    })
}

/// `arch` as `systemd-repart --architecture=` names it.
#[cfg(feature = "install-to-disk")]
pub(crate) fn systemd_arch(arch: &Arch) -> Result<&'static str> {
    Ok(match arch {
        Arch::Amd64 => "x86-64",
        Arch::ARM64 => "arm64",
        Arch::s390x => "s390x",
        Arch::PowerPC64 => "ppc64",
        Arch::PowerPC64le => "ppc64-le",
        Arch::RISCV64 => "riscv64",
        Arch::ARM => "arm",
        _ => anyhow::bail!("No systemd architecture name for {arch}"),
    })
}

/// The `ustar` magic of a POSIX or GNU tar header, and its offset in the
/// header.
const TAR_MAGIC: &[u8; 5] = b"ustar";
const TAR_MAGIC_OFFSET: u64 = 257;

/// Refuses an `oci-archive:` source (`path[:tag]`) that is not an
/// uncompressed tar. composefs-oci selects a platform only when it reads the
/// archive directly, which it does only for an uncompressed tar; anything
/// else goes through the skopeo proxy, which cannot select one, and would
/// fail only once the disk has been partitioned.
pub(crate) fn check_uncompressed_archive(arch: &Arch, name: &str) -> Result<()> {
    // As composefs-oci splits it: a last colon with no slash after it
    // separates a tag.
    let path = match name.rsplit_once(':') {
        Some((path, tag)) if !tag.contains('/') => path,
        _ => name,
    };
    let file = std::fs::File::open(path).with_context(|| format!("Opening {path}"))?;
    let mut magic = [0u8; TAR_MAGIC.len()];
    let is_tar = std::os::unix::fs::FileExt::read_exact_at(&file, &mut magic, TAR_MAGIC_OFFSET)
        .is_ok()
        && &magic == TAR_MAGIC;
    ensure!(
        is_tar,
        "Installing for {arch} from {} requires an uncompressed oci-archive: source; {path} is not an uncompressed tar",
        host()
    );
    Ok(())
}

/// Refuses an install for another architecture outside the combinations
/// bootc supports, so that it fails before anything is written to the
/// target. `bootloader` is the one requested, if any; the bootloader the
/// image selects is checked when it is installed.
pub(crate) fn check_supported(
    arch: &Arch,
    disk_install: bool,
    composefs_backend: bool,
    unified_storage: bool,
    bootloader: Option<&Bootloader>,
    source_transport: Transport,
) -> Result<()> {
    if is_host(arch) {
        return Ok(());
    }
    let host = host();
    ensure!(
        disk_install,
        "Installing for {arch} from {host} is only supported by `install to-disk`"
    );
    ensure!(
        composefs_backend && !unified_storage,
        "Installing for {arch} from {host} requires the composefs backend without unified storage"
    );
    ensure!(
        uses_efi(arch) && matches!(bootloader, None | Some(Bootloader::Systemd)),
        "Installing for {arch} from {host} requires an EFI architecture and systemd-boot"
    );
    ensure!(
        matches!(source_transport, Transport::OciDir | Transport::OciArchive),
        "Installing for {arch} from {host} requires an oci: or oci-archive: --source-imgref, not {source_transport}"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_matches_build_target() {
        assert!(is_host(&host()));
        assert_eq!(kargs_arch(&host()).unwrap(), std::env::consts::ARCH);
        assert!(!matches!(host(), Arch::Other(_)));
    }

    #[test]
    #[cfg(feature = "install-to-disk")]
    fn disk_layouts() {
        assert_eq!(
            root_partition_type(&host()).unwrap(),
            bootc_blockdev::dps::this_arch_root()
        );
        assert_eq!(
            root_partition_type(&Arch::ARM64).unwrap(),
            bootc_blockdev::dps::ROOT_ARM64
        );
        assert_eq!(
            root_partition_type(&Arch::Amd64).unwrap(),
            bootc_blockdev::dps::ROOT_X86_64
        );
        assert!(root_partition_type(&Arch::Mips64).is_err());
        assert_eq!(firmware_boot_partition(&Arch::ARM64).unwrap(), None);
        assert_eq!(
            firmware_boot_partition(&Arch::Amd64).unwrap(),
            Some(FirmwareBootPartition::BiosBoot)
        );
        assert_eq!(
            firmware_boot_partition(&Arch::PowerPC64le).unwrap(),
            Some(FirmwareBootPartition::PrepBoot)
        );
        assert!(firmware_boot_partition(&Arch::RISCV64).is_err());
    }

    #[test]
    fn cross_platforms() {
        assert!(uses_efi(&Arch::ARM64));
        assert!(!uses_efi(&Arch::s390x));
        assert_eq!(platform(&Arch::ARM64).unwrap().architecture(), &Arch::ARM64);
        assert_eq!(
            skopeo_platform_args(&Arch::ARM64),
            ["--override-os", "linux", "--override-arch", "arm64"]
        );
        assert_eq!(kargs_arch(&Arch::PowerPC64le).unwrap(), "powerpc64");
        assert_eq!(kargs_arch(&Arch::ARM64).unwrap(), "aarch64");
        assert_eq!(kargs_arch(&Arch::Amd64).unwrap(), "x86_64");
        assert!(kargs_arch(&Arch::Other("bogus".into())).is_err());
    }

    #[test]
    #[cfg(feature = "install-to-disk")]
    fn systemd_names() {
        assert_eq!(systemd_arch(&Arch::Amd64).unwrap(), "x86-64");
        assert_eq!(systemd_arch(&Arch::ARM64).unwrap(), "arm64");
        assert_eq!(systemd_arch(&Arch::PowerPC64le).unwrap(), "ppc64-le");
        assert!(systemd_arch(&Arch::Wasm).is_err());
    }

    #[test]
    fn uncompressed_archives() {
        let td = tempfile::tempdir().unwrap();
        let dir = td.path().to_str().unwrap();
        let tar = format!("{dir}/image.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&tar).unwrap());
        let mut header = tar::Header::new_ustar();
        header.set_size(0);
        header.set_cksum();
        builder
            .append_data(&mut header, "index.json", std::io::empty())
            .unwrap();
        builder.finish().unwrap();
        // The leading bytes of a gzip stream.
        let gz = format!("{dir}/image.tar.gz");
        std::fs::write(&gz, [0x1f, 0x8b, 0x08, 0x00]).unwrap();

        let arch = Arch::ARM64;
        assert!(check_uncompressed_archive(&arch, &tar).is_ok());
        assert!(check_uncompressed_archive(&arch, &format!("{tar}:latest")).is_ok());
        assert!(check_uncompressed_archive(&arch, &gz).is_err());
        assert!(check_uncompressed_archive(&arch, &format!("{gz}:latest")).is_err());
        assert!(check_uncompressed_archive(&arch, &format!("{dir}/missing.tar")).is_err());
    }

    #[test]
    fn check_supported_combinations() {
        let host = host();
        let cross = if host == Arch::ARM64 {
            Arch::Amd64
        } else {
            Arch::ARM64
        };
        // (arch, disk_install, composefs_backend, bootloader, transport, ok)
        let cases = [
            (&cross, true, true, None, Transport::OciArchive, true),
            (
                &cross,
                true,
                true,
                Some(Bootloader::Systemd),
                Transport::OciDir,
                true,
            ),
            (&cross, false, true, None, Transport::OciArchive, false),
            (&cross, true, false, None, Transport::OciArchive, false),
            (
                &cross,
                true,
                true,
                Some(Bootloader::Grub),
                Transport::OciArchive,
                false,
            ),
            (
                &cross,
                true,
                true,
                Some(Bootloader::Ukiboot),
                Transport::OciArchive,
                false,
            ),
            (&cross, true, true, None, Transport::Registry, false),
            (&cross, true, true, None, Transport::ContainerStorage, false),
            (
                &host,
                false,
                false,
                Some(Bootloader::Grub),
                Transport::Registry,
                true,
            ),
        ];
        for (arch, disk, composefs, bootloader, transport, ok) in cases {
            let r = check_supported(arch, disk, composefs, false, bootloader.as_ref(), transport);
            assert_eq!(
                r.is_ok(),
                ok,
                "{arch} disk={disk} composefs={composefs} {bootloader:?} {transport}: {r:?}"
            );
        }
        // Unified storage pulls through containers-storage, which selects the
        // host's platform.
        assert!(check_supported(&cross, true, true, true, None, Transport::OciArchive).is_err());
        assert!(check_supported(&host, true, true, true, None, Transport::OciArchive).is_ok());
        // Neither a non-EFI architecture nor one the OCI spec does not name is
        // a supported target.
        for arch in [Arch::s390x, Arch::Other("bogus".into())] {
            if !is_host(&arch) {
                assert!(
                    check_supported(&arch, true, true, false, None, Transport::OciArchive).is_err()
                );
            }
        }
    }
}
