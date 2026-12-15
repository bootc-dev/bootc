use std::collections::{HashMap, HashSet};
use std::env;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use anyhow::{Context, Result, anyhow};
use camino::{Utf8Path, Utf8PathBuf};
use cap_std_ext::cap_std::fs::Dir;
use fn_error_context::context;
use serde::Deserialize;

use bootc_utils::CommandRunExt;

pub mod dps;
use dps::{BIOS_BOOT, ESP, XBOOTLDR};

/// Check whether the udev database is accessible (cached for the process lifetime).
///
/// When running inside a container or sandbox without `/run/udev`
/// bind-mounted, tools like `lsblk` that depend on the udev database
/// will return null for fields like `parttype` and `fstype`.
///
/// We check for `/run/udev/data` (the actual database directory) rather
/// than just `/run/udev` because the parent directory can exist as an
/// empty mount point without the database being populated.
fn have_udev() -> bool {
    static HAVE_UDEV: OnceLock<bool> = OnceLock::new();
    *HAVE_UDEV.get_or_init(|| {
        let r = Path::new("/run/udev/data").exists();
        if !r {
            tracing::debug!(
                "udev database not available, will use blkid -p for partition metadata"
            );
        }
        r
    })
}

/// Probe a device with `blkid -p` and return all discovered properties
/// as key-value pairs.
///
/// This uses the `export` output format (`KEY=value`, one per line) to
/// retrieve all tags in a single invocation, rather than spawning blkid
/// once per property.
///
/// Returns `Ok(empty map)` if blkid exits with code 2 (no tags found,
/// e.g. the device is a whole disk). Other non-zero exits are propagated
/// as errors.
fn blkid_probe(dev: &str) -> Result<HashMap<String, String>> {
    let mut cmd = Command::new("blkid");
    cmd.args(["-p", "-o", "export"]).arg(dev);
    cmd.log_debug();
    let output = cmd.output().context("Failed to run blkid")?;
    if !output.status.success() {
        // blkid exits with 2 when no tags are found (e.g. whole disk)
        if output.status.code() == Some(2) {
            return Ok(HashMap::new());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!(
            "blkid -p failed on {dev} (exit status {}): {stderr}",
            output.status
        );
    }
    let text = String::from_utf8(output.stdout).context("blkid output is not UTF-8")?;
    let mut props = HashMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            props.insert(key.to_string(), value.to_string());
        }
    }
    Ok(props)
}

/// MBR partition type IDs that indicate an EFI System Partition.
/// 0x06 is FAT16 (used as ESP on some MBR systems), 0xEF is the
/// explicit EFI System Partition type.
/// Refer to <https://en.wikipedia.org/wiki/Partition_type>
pub const ESP_ID_MBR: &[u8] = &[0x06, 0xEF];

#[derive(Debug, Deserialize)]
struct DevicesOutput {
    blockdevices: Vec<Device>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
pub struct Device {
    pub name: String,
    pub serial: Option<String>,
    pub model: Option<String>,
    pub partlabel: Option<String>,
    pub parttype: Option<String>,
    pub partuuid: Option<String>,
    /// Partition number (1-indexed). None for whole disk devices.
    pub partn: Option<u32>,
    pub children: Option<Vec<Device>>,
    pub size: u64,
    #[serde(rename = "maj:min")]
    pub maj_min: Option<String>,
    // NOTE this one is not available on older util-linux, and
    // will also not exist for whole blockdevs (as opposed to partitions).
    pub start: Option<u64>,

    // Filesystem-related properties
    pub label: Option<String>,
    pub fstype: Option<String>,
    pub uuid: Option<String>,
    pub path: Option<String>,
    /// Partition table type (e.g., "gpt", "dos"). Only present on whole disk devices.
    pub pttype: Option<String>,
    /// Whether the device is read-only (e.g. a loopback over an immutable
    /// rootfs image on a live ISO). `None` if not reported by `lsblk`.
    pub ro: Option<bool>,
}

impl Device {
    // RHEL8's lsblk doesn't have PATH, so we do it
    pub fn path(&self) -> String {
        self.path.clone().unwrap_or(format!("/dev/{}", &self.name))
    }

    /// Alias for path() for compatibility
    #[allow(dead_code)]
    pub fn node(&self) -> String {
        self.path()
    }

    #[allow(dead_code)]
    pub fn has_children(&self) -> bool {
        self.children.as_ref().is_some_and(|v| !v.is_empty())
    }

    // Check if the device is mpath
    pub fn is_mpath(&self) -> Result<bool> {
        let dm_path = Utf8PathBuf::from_path_buf(std::fs::canonicalize(self.path())?)
            .map_err(|_| anyhow::anyhow!("Non-UTF8 path"))?;
        let dm_name = dm_path.file_name().unwrap_or("");
        let uuid_path = Utf8PathBuf::from(format!("/sys/class/block/{dm_name}/dm/uuid"));

        if uuid_path.exists() {
            let uuid = std::fs::read_to_string(&uuid_path)
                .with_context(|| format!("Failed to read {uuid_path}"))?;
            if uuid.trim_start().starts_with("mpath-") {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Get the numeric partition index of the ESP (e.g. "1", "2").
    ///
    /// We read `/sys/class/block/<name>/partition` rather than parsing device
    /// names because naming conventions vary across disk types (sd, nvme, dm, etc.).
    /// On multipath devices the sysfs `partition` attribute doesn't exist, so we
    /// fall back to the `partn` field reported by lsblk, then to parsing the
    /// partition suffix from the ESP device path relative to the parent device
    /// path (e.g. parent `/dev/mapper/mpatha`, ESP `/dev/mapper/mpatha2` → `"2"`).
    pub fn get_esp_partition_number(&self) -> Result<String> {
        let esp_device = self.find_partition_of_esp()?;
        let devname = &esp_device.name;

        let partition_path = Utf8PathBuf::from(format!("/sys/class/block/{devname}/partition"));
        if partition_path.exists() {
            return std::fs::read_to_string(&partition_path)
                .with_context(|| format!("Failed to read {partition_path}"));
        }

        // On multipath the partition attribute is not existing
        if self.is_mpath()? {
            if let Some(partn) = esp_device.partn {
                return Ok(partn.to_string());
            }
            // Last resort: strip the parent device path from the ESP device path,
            // then skip any non-digit separator (e.g. "p") to get the partition number.
            // For example: parent "/dev/mapper/mpatha", ESP "/dev/mapper/mpatha2" → "2"
            //              parent "/dev/mapper/mpatha", ESP "/dev/mapper/mpathap2" → "2"
            let parent_path = self.path();
            let esp_path = esp_device.path();
            if let Some(n) = parse_partition_number_from_suffix(&parent_path, &esp_path) {
                return Ok(n);
            }
        }
        anyhow::bail!("Not supported for {devname}")
    }

    /// Find BIOS boot partition among children.
    pub fn find_partition_of_bios_boot(&self) -> Option<&Device> {
        self.find_partition_of_type(BIOS_BOOT)
    }

    /// Find all ESP partitions across all root devices backing this device.
    /// Calls find_all_roots() to discover physical disks, then searches each for an ESP.
    /// Returns None if no ESPs are found.
    pub fn find_colocated_esps(&self) -> Result<Option<Vec<Device>>> {
        let esps = esps_of_roots(&self.find_all_roots()?)?;
        Ok((!esps.is_empty()).then_some(esps))
    }

    /// Find a single ESP partition among all root devices backing this device.
    ///
    /// Walks the parent chain to find all backing disks, then looks for ESP
    /// partitions on each. Returns the first ESP found. This is the common
    /// case for composefs/UKI boot paths where exactly one ESP is expected.
    pub fn find_first_colocated_esp(&self) -> Result<Device> {
        self.find_colocated_esps()?
            .and_then(|mut v| Some(v.remove(0)))
            .ok_or_else(|| anyhow!("No ESP partition found among backing devices"))
    }

    /// Find all BIOS boot partitions across all root devices backing this device.
    /// Calls find_all_roots() to discover physical disks, then searches each for a BIOS boot partition.
    /// Returns None if no BIOS boot partitions are found.
    pub fn find_colocated_bios_boot(&self) -> Result<Option<Vec<Device>>> {
        let bios_boots: Vec<_> = self
            .find_all_roots()?
            .iter()
            .filter_map(|root| root.find_partition_of_bios_boot())
            .cloned()
            .collect();
        Ok((!bios_boots.is_empty()).then_some(bios_boots))
    }

    /// Find a child partition by partition type (case-insensitive).
    pub fn find_partition_of_type(&self, parttype: &str) -> Option<&Device> {
        self.children.as_ref()?.iter().find(|child| {
            child
                .parttype
                .as_ref()
                .is_some_and(|pt| pt.eq_ignore_ascii_case(parttype))
        })
    }

    /// Find a VFAT Extended Boot Loader Partition (XBOOTLDR) among children.
    ///
    /// Other filesystems are skipped: an XBOOTLDR partition holding UKIs and
    /// boot entries for systemd-boot must be readable by the firmware.
    pub fn find_partition_of_xbootldr(&self) -> Option<&Device> {
        self.find_partition_of_type(XBOOTLDR)
            .filter(|part| part.fstype.as_deref() == Some("vfat"))
    }

    /// Find a VFAT Extended Boot Loader Partition (XBOOTLDR) on the same disk
    /// as this partition, typically the ESP.
    pub fn find_sibling_xbootldr(&self) -> Result<Option<Device>> {
        for parent in self.list_parents()?.unwrap_or_default() {
            let parent = list_dev(Utf8Path::new(&parent.path()))?;
            if let Some(xbootldr) = parent.find_partition_of_xbootldr() {
                return Ok(Some(xbootldr.clone()));
            }
        }
        Ok(None)
    }

    /// Find the EFI System Partition (ESP) among children.
    ///
    /// For GPT disks, this matches by the ESP partition type GUID.
    /// For MBR (dos) disks, this matches by the MBR partition type IDs (0x06 or 0xEF).
    ///
    /// If no ESP is found among direct children, this recurses into children
    /// that have their own partition table (e.g. firmware RAID arrays where the
    /// hierarchy is disk → md array → partitions).
    ///
    /// Returns `Ok(None)` when there are no children or no ESP partition
    /// is present. Returns `Err` only for genuinely unexpected conditions
    /// (e.g. an unsupported partition table type).
    pub fn find_partition_of_esp_optional(&self) -> Result<Option<&Device>> {
        let Some(children) = self.children.as_ref() else {
            return Ok(None);
        };
        let direct = match self.pttype.as_deref() {
            Some("dos") => children.iter().find(|child| {
                child
                    .parttype
                    .as_ref()
                    .and_then(|pt| {
                        let pt = pt.strip_prefix("0x").unwrap_or(pt);
                        u8::from_str_radix(pt, 16).ok()
                    })
                    .is_some_and(|pt| ESP_ID_MBR.contains(&pt))
            }),
            // When pttype is None (e.g. older lsblk or partition devices), default
            // to GPT UUID matching which will simply not match MBR hex types.
            Some("gpt") | None => self.find_partition_of_type(ESP),
            Some(other) => return Err(anyhow!("Unsupported partition table type: {other}")),
        };
        if direct.is_some() {
            return Ok(direct);
        }
        // Recurse into children that carry their own partition table, such as
        // firmware RAID arrays (disk → md array → partitions).
        for child in children {
            if child.pttype.is_some() {
                if let Some(esp) = child.find_partition_of_esp_optional()? {
                    return Ok(Some(esp));
                }
            }
        }
        Ok(None)
    }

    /// Find the EFI System Partition (ESP) among children, or error if absent.
    ///
    /// This is a convenience wrapper around [`Self::find_partition_of_esp_optional`]
    /// for callers that require an ESP to be present.
    pub fn find_partition_of_esp(&self) -> Result<&Device> {
        self.find_partition_of_esp_optional()?
            .ok_or_else(|| anyhow!("ESP partition not found on {}", self.path()))
    }

    /// Find a child partition by partition number (1-indexed).
    pub fn find_device_by_partno(&self, partno: u32) -> Result<&Device> {
        self.children
            .as_ref()
            .ok_or_else(|| anyhow!("Device has no children"))?
            .iter()
            .find(|child| child.partn == Some(partno))
            .ok_or_else(|| anyhow!("Missing partition for index {partno}"))
    }

    /// Find this device or a descendant partition by its PARTUUID (case-insensitive).
    ///
    /// Walks the device tree depth-first: `self` is checked first, then each
    /// child and its descendants before moving to the next sibling. Unlike
    /// [`Self::find_partition_of_esp_optional`], recursion is not gated on the
    /// child carrying its own partition table — a PARTUUID is unique, so any
    /// intermediate device (LVM, dm, md) may sit between the disk and the
    /// partition.
    ///
    /// Returns `None` when neither `self` nor any descendant carries the given
    /// PARTUUID.
    pub fn find_partuuid(&self, partuuid: &str) -> Option<&Device> {
        if self
            .partuuid
            .as_ref()
            .is_some_and(|uuid| uuid.eq_ignore_ascii_case(partuuid))
        {
            return Some(self);
        }
        for child in self.children.iter().flatten() {
            if let Some(found) = child.find_partuuid(partuuid) {
                return Some(found);
            }
        }
        None
    }

    /// Re-query this device's information from lsblk, updating all fields.
    /// This is useful after partitioning when the device's children have changed.
    pub fn refresh(&mut self) -> Result<()> {
        let path = self.path();
        let new_device = list_dev(Utf8Path::new(&path))?;
        *self = new_device;
        Ok(())
    }

    /// Read a sysfs property for this device and parse it as the target type.
    fn read_sysfs_property<T>(&self, property: &str) -> Result<Option<T>>
    where
        T: std::str::FromStr,
        T::Err: std::error::Error + Send + Sync + 'static,
    {
        let Some(majmin) = self.maj_min.as_deref() else {
            return Ok(None);
        };
        let sysfs_path = format!("/sys/dev/block/{majmin}/{property}");
        if !Utf8Path::new(&sysfs_path).try_exists()? {
            return Ok(None);
        }
        let value = std::fs::read_to_string(&sysfs_path)
            .with_context(|| format!("Reading {sysfs_path}"))?;
        let parsed = value
            .trim()
            .parse()
            .with_context(|| format!("Parsing sysfs {property} property"))?;
        tracing::debug!("backfilled {property} to {value}");
        Ok(Some(parsed))
    }

    /// Backfill properties that may be missing from lsblk output.
    ///
    /// Older versions of util-linux may lack `start` and `partn`; these are
    /// backfilled from sysfs. When the udev database is unavailable (e.g.
    /// inside a container sandbox), `parttype` and `pttype` are backfilled
    /// via `blkid -p` which reads directly from the disk.
    pub fn backfill_missing(&mut self) -> Result<()> {
        // The "start" parameter was only added in a version of util-linux that's only
        // in Fedora 40 as of this writing.
        if self.start.is_none() {
            self.start = self.read_sysfs_property("start")?;
        }
        // The "partn" column was added in util-linux 2.39, which is newer than
        // what CentOS 9 / RHEL 9 ship (2.37). Note: sysfs uses "partition" not "partn".
        if self.partn.is_none() {
            self.partn = self.read_sysfs_property("partition")?;
        }
        // When udev is unavailable, lsblk can't populate parttype/pttype from
        // the udev database. Fall back to blkid -p which probes the disk
        // directly. See https://github.com/osbuild/osbuild/pull/2428
        if !have_udev() && (self.parttype.is_none() || self.pttype.is_none()) {
            let props = blkid_probe(&self.path())?;
            if self.parttype.is_none() {
                self.parttype = props.get("PART_ENTRY_TYPE").cloned();
            }
            if self.pttype.is_none() {
                self.pttype = props.get("PTTYPE").cloned();
            }
        }
        // Recurse to child devices
        for child in self.children.iter_mut().flatten() {
            child.backfill_missing()?;
        }
        Ok(())
    }

    /// Query parent devices via `lsblk --inverse`.
    ///
    /// Returns `Ok(None)` if this device is already a root device (no parents).
    /// In the returned `Vec<Device>`, each device's `children` field contains
    /// *its own* parents (grandparents, etc.), forming the full chain to the
    /// root device(s). A device can have multiple parents (e.g. RAID, LVM).
    pub fn list_parents(&self) -> Result<Option<Vec<Device>>> {
        let path = self.path();
        let output: DevicesOutput = Command::new("lsblk")
            .args(["-J", "-b", "-O", "--inverse"])
            .arg(&path)
            .log_debug()
            .run_and_parse_json()?;

        let device = output
            .blockdevices
            .into_iter()
            .next()
            .ok_or_else(|| anyhow!("no device output from lsblk --inverse for {path}"))?;

        match device.children {
            Some(mut children) if !children.is_empty() => {
                for child in &mut children {
                    child.backfill_missing()?;
                }
                Ok(Some(children))
            }
            _ => Ok(None),
        }
    }

    /// Walk the parent chain to find all root (whole disk) devices,
    /// and fail if more than one root is found.
    ///
    /// This is a convenience wrapper around `find_all_roots` for callers
    /// that expect exactly one backing device (e.g. non-RAID setups).
    pub fn require_single_root(&self) -> Result<Device> {
        let mut roots = self.find_all_roots()?;
        match roots.len() {
            1 => Ok(roots.remove(0)),
            n => anyhow::bail!(
                "Expected a single root device for {}, but found {n}",
                self.path()
            ),
        }
    }

    /// Walk the parent chain to find all root (whole disk) devices.
    ///
    /// Returns all root devices with their children (partitions) populated.
    /// This handles devices backed by multiple parents (e.g. RAID arrays)
    /// by following all branches of the parent tree.
    /// If this device is already a root device, returns a single-element list.
    pub fn find_all_roots(&self) -> Result<Vec<Device>> {
        let Some(parents) = self.list_parents()? else {
            // Already a root device; re-query to ensure children are populated
            return Ok(vec![list_dev(Utf8Path::new(&self.path()))?]);
        };

        let mut roots = Vec::new();
        let mut seen = HashSet::new();
        let mut queue = parents;
        while let Some(mut device) = queue.pop() {
            match device.children.take() {
                Some(grandparents) if !grandparents.is_empty() => {
                    queue.extend(grandparents);
                }
                _ => {
                    // Deduplicate: in complex topologies (e.g. multipath)
                    // multiple branches can converge on the same physical disk.
                    let name = device.name.clone();
                    if seen.insert(name) {
                        // Found a new root; re-query to populate its actual children
                        roots.push(list_dev(Utf8Path::new(&device.path()))?);
                    }
                }
            }
        }
        Ok(roots)
    }
}

/// The ESPs found on `roots`, each listed once: an ESP on a firmware RAID
/// array (such as Intel VROC) is found through every disk in the array.
fn esps_of_roots(roots: &[Device]) -> Result<Vec<Device>> {
    let mut esps: Vec<Device> = Vec::new();
    for root in roots {
        if let Some(esp) = root.find_partition_of_esp_optional()? {
            if !esps.iter().any(|known| known.path() == esp.path()) {
                esps.push(esp.clone());
            }
        }
    }
    Ok(esps)
}

#[context("Listing device {dev}")]
pub fn list_dev(dev: &Utf8Path) -> Result<Device> {
    let mut devs: DevicesOutput = Command::new("lsblk")
        .args(["-J", "-b", "-O"])
        .arg(dev)
        .log_debug()
        .run_and_parse_json()?;
    for dev in devs.blockdevices.iter_mut() {
        dev.backfill_missing()?;
    }
    devs.blockdevices
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no device output from lsblk for {dev}"))
}

/// Parse the output of `blkid -o device`: one device path per line.
fn parse_blkid_devices(output: &str) -> Vec<Utf8PathBuf> {
    output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(Utf8PathBuf::from)
        .collect()
}

/// Find the partition carrying `partuuid` anywhere on the system.
///
/// The partition need not be related to the root filesystem's disk: e.g. the
/// booted ESP when the root lives in a loopback image file on another disk, or
/// in a dual-boot layout with root and ESP on separate disks.
/// See <https://github.com/bootc-dev/bootc/issues/2761>
///
/// The udev `/dev/disk/by-partuuid` symlink is used when present. Otherwise
/// (e.g. udev is unavailable) devices are probed with `blkid`, and a warning
/// is logged if more than one partition carries the PARTUUID, as happens with
/// a cloned disk.
///
/// Returns `Ok(None)` when no partition carries the PARTUUID.
#[context("Finding partition with PARTUUID {partuuid}")]
pub fn find_partuuid_device(partuuid: &str) -> Result<Option<Utf8PathBuf>> {
    // udev creates these links in lowercase, while e.g. LoaderDevicePartUUID
    // is uppercase.
    let partuuid = partuuid.to_ascii_lowercase();
    let link = format!("/dev/disk/by-partuuid/{partuuid}");
    match std::fs::canonicalize(&link) {
        Ok(path) => {
            let path = Utf8PathBuf::try_from(path)
                .map_err(|_| anyhow!("Non-UTF8 device path for {link}"))?;
            return Ok(Some(path));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(anyhow::Error::new(e).context(format!("Resolving {link}"))),
    }
    tracing::debug!("{link} not found, probing with blkid");
    let mut cmd = Command::new("blkid");
    cmd.args(["-o", "device", "-t"])
        .arg(format!("PARTUUID={partuuid}"));
    cmd.log_debug();
    let output = cmd.output().context("Failed to run blkid")?;
    if !output.status.success() {
        // blkid exits with 2 when no device matches
        if output.status.code() == Some(2) {
            return Ok(None);
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("blkid failed (exit status {}): {stderr}", output.status);
    }
    let text = String::from_utf8(output.stdout).context("blkid output is not UTF-8")?;
    let mut devices = parse_blkid_devices(&text);
    if devices.len() > 1 {
        tracing::warn!(
            "Multiple partitions carry PARTUUID {partuuid}: {devices:?}; using {}",
            devices[0]
        );
    }
    Ok((!devices.is_empty()).then(|| devices.remove(0)))
}

#[context("Finding block device for ZFS dataset {dataset}")]
fn list_dev_for_zfs_dataset(dataset: &str) -> Result<Device> {
    let dataset = dataset.strip_prefix("ZFS=").unwrap_or(dataset);
    let pool = dataset
        .split('/')
        .next()
        .ok_or_else(|| anyhow!("Invalid ZFS dataset: {dataset}"))?;

    let output = Command::new("zpool")
        .args(["list", "-H", "-v", "-P", pool])
        .run_get_string()
        .with_context(|| format!("Querying ZFS pool {pool}"))?;

    for line in output.lines() {
        if line.starts_with('\t') || line.starts_with(' ') {
            let dev_path = line.trim_start().split('\t').next().unwrap_or("").trim();
            if dev_path.starts_with('/') {
                return list_dev(Utf8Path::new(dev_path));
            }
        }
    }

    anyhow::bail!("Could not find a block device backing ZFS pool {pool}")
}

/// List the device containing the filesystem mounted at the given directory.
pub fn list_dev_by_dir(dir: &Dir) -> Result<Device> {
    let fsinfo = bootc_mount::inspect_filesystem_of_dir(dir)?;
    let source = &fsinfo.source;
    if fsinfo.fstype == "zfs" || source.starts_with("ZFS=") {
        return list_dev_for_zfs_dataset(source);
    }
    list_dev(&Utf8PathBuf::from(source))
}

/// The statfs magic of ZFS (`ZFS_SUPER_MAGIC` in OpenZFS), which libc lacks.
const ZFS_SUPER_MAGIC: u32 = 0x2fc12fc1;

/// Whether a filesystem with the given `st_dev` and statfs magic is backed by
/// a block device.
///
/// The kernel gives filesystems without one (virtiofs, NFS, tmpfs,
/// overlayfs, ...) an anonymous device number, whose major is 0. btrfs and
/// ZFS get anonymous device numbers too (btrfs one per subvolume) even though
/// they sit on block devices, so those are recognized by their magic.
fn is_block_backed(st_dev: u64, fs_magic: u32) -> bool {
    rustix::fs::major(st_dev) != 0
        || fs_magic == libc::BTRFS_SUPER_MAGIC as u32
        || fs_magic == ZFS_SUPER_MAGIC
}

/// List the device containing the filesystem mounted at the given directory,
/// or `None` if that filesystem is not backed by a block device (such as
/// virtiofs, NFS, tmpfs or overlayfs).
///
/// As with [`list_dev_by_dir`], `dir` must be the root of a mount.
#[context("Finding block device backing directory")]
pub fn list_dev_by_dir_optional(dir: &Dir) -> Result<Option<Device>> {
    let st_dev = rustix::fs::fstat(dir)?.st_dev;
    // Filesystem magic numbers are 32 bits; f_type's width varies by arch.
    let fs_magic = rustix::fs::fstatfs(dir)?.f_type as u32;
    if !is_block_backed(st_dev, fs_magic) {
        tracing::debug!("No block device: st_dev={st_dev:#x} f_type={fs_magic:#x}");
        return Ok(None);
    }
    list_dev_by_dir(dir).map(Some)
}

/// Determine whether the block device backing the filesystem mounted at the
/// given directory is physically read-only.
///
/// This is the case for e.g. a live ISO, where `/sysroot` is a loopback device
/// over an immutable rootfs image and the kernel will reject any attempt to
/// remount it read-write.
///
/// Returns `Ok(None)` when the backing device cannot be determined (for example
/// when the filesystem source is not a real block device, such as an overlay),
/// leaving the decision to the caller.
pub fn is_dir_backing_device_ro(dir: &Dir) -> Result<Option<bool>> {
    let fsinfo = bootc_mount::inspect_filesystem_of_dir(dir)?;
    let source = &fsinfo.source;
    // Only real block device nodes can be queried via lsblk; sources like
    // "overlay" or a ZFS dataset are not physical devices we can interrogate
    // for a read-only flag here.
    if !source.starts_with("/dev/") {
        tracing::debug!("Filesystem source {source} is not a block device node");
        return Ok(None);
    }
    let dev = list_dev(&Utf8PathBuf::from(source))?;
    Ok(dev.ro)
}
#[derive(Debug)]
pub struct LoopbackDevice {
    pub dev: Option<Utf8PathBuf>,
    // Handle to the cleanup helper process
    cleanup_handle: Option<LoopbackCleanupHandle>,
}

/// Handle to manage the cleanup helper process for loopback devices
#[derive(Debug)]
struct LoopbackCleanupHandle {
    /// Child process handle
    child: std::process::Child,
}

impl LoopbackDevice {
    // Create a new loopback block device targeting the provided file path.
    pub fn new(path: &Path) -> Result<Self> {
        let direct_io = match env::var("BOOTC_DIRECT_IO") {
            Ok(val) => {
                if val == "on" {
                    "on"
                } else {
                    "off"
                }
            }
            Err(_e) => "off",
        };

        let dev = Command::new("losetup")
            .args([
                "--show",
                format!("--direct-io={direct_io}").as_str(),
                "-P",
                "--find",
            ])
            .arg(path)
            .run_get_string()?;
        let dev = Utf8PathBuf::from(dev.trim());
        tracing::debug!("Allocated loopback {dev}");

        // Try to spawn cleanup helper, but don't fail if it doesn't work
        let cleanup_handle = match Self::spawn_cleanup_helper(dev.as_str()) {
            Ok(handle) => Some(handle),
            Err(e) => {
                tracing::warn!(
                    "Failed to spawn loopback cleanup helper for {}: {}. \
                     Loopback device may not be cleaned up if process is interrupted.",
                    dev,
                    e
                );
                None
            }
        };

        Ok(Self {
            dev: Some(dev),
            cleanup_handle,
        })
    }

    // Access the path to the loopback block device.
    pub fn path(&self) -> &Utf8Path {
        // SAFETY: The option cannot be destructured until we are dropped
        self.dev.as_deref().unwrap()
    }

    /// Spawn a cleanup helper process that will clean up the loopback device
    /// if the parent process dies unexpectedly
    fn spawn_cleanup_helper(device_path: &str) -> Result<LoopbackCleanupHandle> {
        // Try multiple strategies to find the bootc binary
        let bootc_path = bootc_utils::reexec::executable_path()
            .context("Failed to locate bootc binary for cleanup helper")?;

        // Create the helper process
        let mut cmd = Command::new(bootc_path);
        cmd.args([
            "internals",
            "loopback-cleanup-helper",
            "--device",
            device_path,
        ]);

        // Set environment variable to indicate this is a cleanup helper
        cmd.env("BOOTC_LOOPBACK_CLEANUP_HELPER", "1");

        // Set up stdio to redirect to /dev/null
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        // Don't redirect stderr so we can see error messages

        // Spawn the process
        let child = cmd
            .spawn()
            .context("Failed to spawn loopback cleanup helper")?;

        Ok(LoopbackCleanupHandle { child })
    }

    // Shared backend for our `close` and `drop` implementations.
    fn impl_close(&mut self) -> Result<()> {
        // SAFETY: This is the only place we take the option
        let Some(dev) = self.dev.take() else {
            tracing::trace!("loopback device already deallocated");
            return Ok(());
        };

        // Kill the cleanup helper since we're cleaning up normally
        if let Some(mut cleanup_handle) = self.cleanup_handle.take() {
            // Send SIGTERM to the child process and let it do the cleanup
            let _ = cleanup_handle.child.kill();
        }

        Command::new("losetup")
            .args(["-d", dev.as_str()])
            .run_capture_stderr()
    }

    /// Consume this device, unmounting it.
    pub fn close(mut self) -> Result<()> {
        self.impl_close()
    }
}

impl Drop for LoopbackDevice {
    fn drop(&mut self) {
        // Best effort to unmount if we're dropped without invoking `close`
        let _ = self.impl_close();
    }
}

/// Main function for the loopback cleanup helper process
/// This function does not return - it either exits normally or via signal
pub async fn run_loopback_cleanup_helper(device_path: &str) -> Result<()> {
    // Check if we're running as a cleanup helper
    if std::env::var("BOOTC_LOOPBACK_CLEANUP_HELPER").is_err() {
        anyhow::bail!("This function should only be called as a cleanup helper");
    }

    // Set up death signal notification - we want to be notified when parent dies
    rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::TERM))
        .context("Failed to set parent death signal")?;

    // Wait for SIGTERM (either from parent death or normal cleanup)
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("Failed to create signal stream")
        .recv()
        .await;

    // Clean up the loopback device
    let output = std::process::Command::new("losetup")
        .args(["-d", device_path])
        .output();

    match output {
        Ok(output) if output.status.success() => {
            // Log to systemd journal instead of stderr
            tracing::info!("Cleaned up leaked loopback device {}", device_path);
            std::process::exit(0);
        }
        Ok(output) => {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::error!(
                "Failed to clean up loopback device {}: {}. Stderr: {}",
                device_path,
                output.status,
                stderr.trim()
            );
            std::process::exit(1);
        }
        Err(e) => {
            tracing::error!(
                "Error executing losetup to clean up loopback device {}: {}",
                device_path,
                e
            );
            std::process::exit(1);
        }
    }
}

/// Parse a string into mibibytes
pub fn parse_size_mib(mut s: &str) -> Result<u64> {
    let suffixes = [
        ("MiB", 1u64),
        ("M", 1u64),
        ("GiB", 1024),
        ("G", 1024),
        ("TiB", 1024 * 1024),
        ("T", 1024 * 1024),
    ];
    let mut mul = 1u64;
    for (suffix, imul) in suffixes {
        if let Some((sv, rest)) = s.rsplit_once(suffix) {
            if !rest.is_empty() {
                anyhow::bail!("Trailing text after size: {rest}");
            }
            s = sv;
            mul = imul;
        }
    }
    let v = s.parse::<u64>()?;
    Ok(v * mul)
}

/// Extract a partition number by stripping the parent device path from the
/// ESP partition device path, then skipping any non-digit separator characters.
///
/// Multipath partition devices are named by appending a partition suffix to
/// the parent device path. The suffix may include a separator like "p" before
/// the digits:
///   - `/dev/mapper/mpatha`  + `2`  → `/dev/mapper/mpatha2`
///   - `/dev/mapper/mpatha`  + `p2` → `/dev/mapper/mpathap2`
///
/// This function returns `None` if the ESP path doesn't start with the parent
/// path or if no trailing digits are found in the suffix.
fn parse_partition_number_from_suffix(parent_path: &str, esp_path: &str) -> Option<String> {
    let suffix = esp_path.strip_prefix(parent_path)?;
    let digits = suffix.trim_start_matches(|c: char| !c.is_ascii_digit());
    if digits.is_empty() {
        return None;
    }
    Some(digits.to_string())
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_is_block_backed() {
        use rustix::fs::makedev;
        // Filesystem magic numbers are 32 bits; see list_dev_by_dir_optional.
        let cases = [
            (makedev(252, 3), libc::XFS_SUPER_MAGIC as u32, true),
            (makedev(253, 0), libc::EXT4_SUPER_MAGIC as u32, true),
            (makedev(0, 38), libc::BTRFS_SUPER_MAGIC as u32, true),
            (makedev(0, 51), ZFS_SUPER_MAGIC, true),
            (makedev(0, 29), libc::FUSE_SUPER_MAGIC as u32, false),
            (makedev(0, 52), libc::NFS_SUPER_MAGIC as u32, false),
            (makedev(0, 40), libc::OVERLAYFS_SUPER_MAGIC as u32, false),
            (makedev(0, 23), libc::TMPFS_MAGIC as u32, false),
        ];
        for (st_dev, fs_magic, expected) in cases {
            assert_eq!(
                is_block_backed(st_dev, fs_magic),
                expected,
                "st_dev={st_dev:#x} f_type={fs_magic:#x}"
            );
        }
    }

    #[test]
    fn test_list_dev_by_dir_optional_procfs() -> Result<()> {
        let proc = Dir::open_ambient_dir("/proc", cap_std_ext::cap_std::ambient_authority())?;
        assert!(list_dev_by_dir_optional(&proc)?.is_none());
        Ok(())
    }

    #[test]
    fn test_parse_size_mib() {
        let ident_cases = [0, 10, 9, 1024].into_iter().map(|k| (k.to_string(), k));
        let cases = [
            ("0M", 0),
            ("10M", 10),
            ("10MiB", 10),
            ("1G", 1024),
            ("9G", 9216),
            ("11T", 11 * 1024 * 1024),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v));
        for (s, v) in ident_cases.chain(cases) {
            assert_eq!(parse_size_mib(&s).unwrap(), v as u64, "Parsing {s}");
        }
    }

    #[test]
    fn test_parse_lsblk() {
        let fixture = include_str!("../tests/fixtures/lsblk.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        let dev = devs.blockdevices.into_iter().next().unwrap();
        // The parent device has no partition number
        assert_eq!(dev.partn, None);
        let children = dev.children.as_deref().unwrap();
        assert_eq!(children.len(), 3);
        let first_child = &children[0];
        assert_eq!(first_child.partn, Some(1));
        assert_eq!(
            first_child.parttype.as_deref().unwrap(),
            "21686148-6449-6e6f-744e-656564454649"
        );
        assert_eq!(
            first_child.partuuid.as_deref().unwrap(),
            "3979e399-262f-4666-aabc-7ab5d3add2f0"
        );
        // Verify find_device_by_partno works
        let part2 = dev.find_device_by_partno(2).unwrap();
        assert_eq!(part2.partn, Some(2));
        assert_eq!(part2.parttype.as_deref().unwrap(), ESP);
        // Verify find_partition_of_esp works
        let esp = dev.find_partition_of_esp().unwrap();
        assert_eq!(esp.partn, Some(2));
        // Verify find_partition_of_bios_boot works (vda1 is BIOS-BOOT)
        let bios = dev.find_partition_of_bios_boot().unwrap();
        assert_eq!(bios.partn, Some(1));
        assert_eq!(bios.parttype.as_deref().unwrap(), BIOS_BOOT);
    }

    /// Verify that without the udev database, partition type fields are null
    /// and partition discovery fails. This simulates what happens when bootc
    /// runs inside a sandbox (like osbuild's bwrap) without /run/udev.
    #[test]
    fn test_parse_lsblk_no_udev() {
        let fixture = include_str!("../tests/fixtures/lsblk-no-udev.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        let dev = devs.blockdevices.into_iter().next().unwrap();
        // Without udev, parttype and pttype are null
        assert!(dev.pttype.is_none());
        let children = dev.children.as_deref().unwrap();
        assert_eq!(children.len(), 3);
        assert!(children[0].parttype.is_none());
        assert!(children[1].parttype.is_none());
        assert!(children[2].parttype.is_none());
        // ESP and BIOS boot discovery should fail (no parttype to match)
        assert!(dev.find_partition_of_esp_optional().unwrap().is_none());
        assert!(dev.find_partition_of_bios_boot().is_none());
    }

    #[test]
    fn test_parse_lsblk_mbr() {
        let fixture = include_str!("../tests/fixtures/lsblk-mbr.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        let dev = devs.blockdevices.into_iter().next().unwrap();
        // The parent device has no partition number and is MBR
        assert_eq!(dev.partn, None);
        assert_eq!(dev.pttype.as_deref().unwrap(), "dos");
        let children = dev.children.as_deref().unwrap();
        assert_eq!(children.len(), 3);
        // First partition: FAT16 boot partition (MBR type 0x06, an ESP type)
        let first_child = &children[0];
        assert_eq!(first_child.partn, Some(1));
        assert_eq!(first_child.parttype.as_deref().unwrap(), "0x06");
        assert_eq!(first_child.partuuid.as_deref().unwrap(), "a1b2c3d4-01");
        assert_eq!(first_child.fstype.as_deref().unwrap(), "vfat");
        // MBR partitions have no partlabel
        assert!(first_child.partlabel.is_none());
        // Second partition: Linux root (MBR type 0x83)
        let second_child = &children[1];
        assert_eq!(second_child.partn, Some(2));
        assert_eq!(second_child.parttype.as_deref().unwrap(), "0x83");
        assert_eq!(second_child.partuuid.as_deref().unwrap(), "a1b2c3d4-02");
        // Third partition: EFI System Partition (MBR type 0xef)
        let third_child = &children[2];
        assert_eq!(third_child.partn, Some(3));
        assert_eq!(third_child.parttype.as_deref().unwrap(), "0xef");
        assert_eq!(third_child.partuuid.as_deref().unwrap(), "a1b2c3d4-03");
        // Verify find_device_by_partno works on MBR
        let part1 = dev.find_device_by_partno(1).unwrap();
        assert_eq!(part1.partn, Some(1));
        // find_partition_of_esp returns the first matching ESP type (0x06 on partition 1)
        let esp = dev.find_partition_of_esp().unwrap();
        assert_eq!(esp.partn, Some(1));
    }

    /// Helper to construct a minimal MBR disk Device with given child partition types.
    fn make_mbr_disk(parttypes: &[&str]) -> Device {
        Device {
            name: "vda".into(),
            serial: None,
            model: None,
            partlabel: None,
            parttype: None,
            partuuid: None,
            partn: None,
            size: 10737418240,
            maj_min: None,
            start: None,
            label: None,
            fstype: None,
            uuid: None,
            path: Some("/dev/vda".into()),
            pttype: Some("dos".into()),
            ro: None,
            children: Some(
                parttypes
                    .iter()
                    .enumerate()
                    .map(|(i, pt)| Device {
                        name: format!("vda{}", i + 1),
                        serial: None,
                        model: None,
                        partlabel: None,
                        parttype: Some(pt.to_string()),
                        partuuid: None,
                        partn: Some(i as u32 + 1),
                        size: 1048576,
                        maj_min: None,
                        start: Some(2048),
                        label: None,
                        fstype: None,
                        uuid: None,
                        path: None,
                        pttype: Some("dos".into()),
                        ro: None,
                        children: None,
                    })
                    .collect(),
            ),
        }
    }

    #[test]
    fn test_find_partuuid() {
        let fixture = include_str!("../tests/fixtures/lsblk-loop-root.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        assert_eq!(devs.blockdevices.len(), 3);
        let (loop0, sda, nvme) = (
            &devs.blockdevices[0],
            &devs.blockdevices[1],
            &devs.blockdevices[2],
        );

        const BOOTED_ESP: &str = "646b5a27-5cf0-49d8-94d1-e594db642a72";
        let upper_booted_esp = BOOTED_ESP.to_ascii_uppercase();
        let sda1 = &sda.children.as_ref().unwrap()[0];

        let cases = [
            // Not a partition of the root disk
            (loop0, BOOTED_ESP, None),
            // Present on another disk, matched case-insensitively
            (sda, upper_booted_esp.as_str(), Some("sda1")),
            // Direct match when called on the partition itself
            (sda1, BOOTED_ESP, Some("sda1")),
            // Loop image's own ESP on the root disk
            (
                loop0,
                "11111111-2222-3333-4444-555555555555",
                Some("loop0p1"),
            ),
            // Nested inside a firmware RAID array
            (
                nvme,
                "55555555-6666-7777-8888-999999999999",
                Some("md126p1"),
            ),
            // Absent everywhere
            (sda, "00000000-0000-0000-0000-000000000000", None),
        ];
        for (dev, query, expected) in cases {
            assert_eq!(
                dev.find_partuuid(query).map(|d| d.name.as_str()),
                expected,
                "dev={} query={query}",
                dev.name
            );
        }
    }

    #[test]
    fn test_parse_blkid_devices() {
        let cases: &[(&str, &[&str])] = &[
            ("", &[]),
            ("\n", &[]),
            ("/dev/sda1\n", &["/dev/sda1"]),
            // Cloned disk: same PARTUUID on two partitions
            ("/dev/sda1\n/dev/sdb1\n", &["/dev/sda1", "/dev/sdb1"]),
            ("  /dev/nvme0n1p1  \n\n", &["/dev/nvme0n1p1"]),
        ];
        for (input, expected) in cases {
            let expected: Vec<Utf8PathBuf> = expected.iter().map(Utf8PathBuf::from).collect();
            assert_eq!(parse_blkid_devices(input), expected, "input={input:?}");
        }
    }

    #[test]
    fn test_parse_lsblk_vroc() {
        let fixture = include_str!("../tests/fixtures/lsblk-vroc.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        assert_eq!(devs.blockdevices.len(), 2);

        // find_partition_of_esp recurses through the md126 RAID array to
        // locate the ESP (md126p1) even though it is not a direct child of
        // the NVMe disk.
        for nvme in &devs.blockdevices {
            let esp = nvme.find_partition_of_esp().unwrap();
            assert_eq!(esp.name, "md126p1");
            assert_eq!(esp.partn, Some(1));
            assert_eq!(esp.parttype.as_deref().unwrap(), ESP);
            assert_eq!(esp.fstype.as_deref().unwrap(), "vfat");
        }
    }

    #[test]
    fn test_esps_of_roots() {
        let cases = [
            // Each disk of a software RAID has an ESP of its own.
            (
                include_str!("../tests/fixtures/lsblk-swraid.json"),
                &["sda1", "sdb1"][..],
            ),
            // Both NVMe disks of a firmware RAID lead to the array's one ESP.
            (
                include_str!("../tests/fixtures/lsblk-vroc.json"),
                &["md126p1"][..],
            ),
        ];
        for (fixture, expected) in cases {
            let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
            let esps = esps_of_roots(&devs.blockdevices).unwrap();
            let names = esps.iter().map(|esp| esp.name.as_str()).collect::<Vec<_>>();
            assert_eq!(names, expected);
        }
    }

    #[test]
    fn test_parse_lsblk_swraid() {
        let fixture = include_str!("../tests/fixtures/lsblk-swraid.json");
        let devs: DevicesOutput = serde_json::from_str(fixture).unwrap();
        assert_eq!(devs.blockdevices.len(), 2);

        // In a software RAID (mdadm) setup each disk is individually
        // partitioned with its own GPT table and ESP.  The root partition
        // (sda3/sdb3) is a linux_raid_member assembled into md0.
        // find_partition_of_esp should locate the ESP as a direct child of
        // each disk — no recursion through an md array is needed here.
        let sda = &devs.blockdevices[0];
        let esp = sda.find_partition_of_esp().unwrap();
        assert_eq!(esp.name, "sda1");
        assert_eq!(esp.partn, Some(1));
        assert_eq!(esp.parttype.as_deref().unwrap(), ESP);
        assert_eq!(esp.fstype.as_deref().unwrap(), "vfat");

        let sdb = &devs.blockdevices[1];
        let esp = sdb.find_partition_of_esp().unwrap();
        assert_eq!(esp.name, "sdb1");
        assert_eq!(esp.partn, Some(1));
        assert_eq!(esp.parttype.as_deref().unwrap(), ESP);
        assert_eq!(esp.fstype.as_deref().unwrap(), "vfat");

        // Verify the md0 RAID array is visible as a child of the root
        // partition on each disk.
        let sda3 = sda
            .children
            .as_ref()
            .unwrap()
            .iter()
            .find(|c| c.name == "sda3")
            .unwrap();
        assert_eq!(sda3.fstype.as_deref().unwrap(), "linux_raid_member");
        let md0 = sda3
            .children
            .as_ref()
            .unwrap()
            .iter()
            .find(|c| c.name == "md0")
            .unwrap();
        assert_eq!(md0.fstype.as_deref().unwrap(), "ext4");
    }

    #[test]
    fn test_mbr_esp_detection() {
        // 0x06 (FAT16) is recognized as ESP
        let dev = make_mbr_disk(&["0x06"]);
        assert_eq!(dev.find_partition_of_esp().unwrap().partn, Some(1));

        // 0xef (EFI System Partition) is recognized as ESP
        let dev = make_mbr_disk(&["0x83", "0xef"]);
        assert_eq!(dev.find_partition_of_esp().unwrap().partn, Some(2));

        // No ESP types present: 0x83 (Linux) and 0x82 (swap)
        let dev = make_mbr_disk(&["0x83", "0x82"]);
        assert!(dev.find_partition_of_esp().is_err());
    }

    #[test]
    fn test_find_partition_of_xbootldr() {
        let cases = [
            (XBOOTLDR, Some("vfat"), Some(2)),
            (XBOOTLDR, Some("ext4"), None),
            (XBOOTLDR, None, None),
            (ESP, Some("vfat"), None),
        ];
        for (parttype, fstype, expected) in cases {
            let disk: Device = serde_json::from_value(serde_json::json!({
                "name": "vda",
                "size": 10737418240_u64,
                "pttype": "gpt",
                "children": [
                    {"name": "vda1", "size": 104857600, "partn": 1, "parttype": ESP, "fstype": "vfat"},
                    {"name": "vda2", "size": 2147483648_u64, "partn": 2, "parttype": parttype, "fstype": fstype},
                ]
            }))
            .unwrap();
            assert_eq!(
                disk.find_partition_of_xbootldr().and_then(|p| p.partn),
                expected,
                "{parttype} {fstype:?}"
            );
        }
    }

    #[test]
    fn test_parse_partition_number_from_suffix() {
        // Short alias like /dev/mapper/mpatha → /dev/mapper/mpatha2
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/mapper/mpatha2"),
            Some("2".into())
        );
        // With a "p" separator: /dev/mapper/mpatha → /dev/mapper/mpathap2
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/mapper/mpathap2"),
            Some("2".into())
        );
        // WWID-style name with "part" separator
        assert_eq!(
            parse_partition_number_from_suffix(
                "/dev/mapper/3600508b4001",
                "/dev/mapper/3600508b4001-part1"
            ),
            Some("1".into())
        );
        // Multi-digit partition number
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/mapper/mpatha12"),
            Some("12".into())
        );
        // ESP path doesn't share the parent prefix → None
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/sda1"),
            None
        );
        // No digits in suffix → None
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/mapper/mpathap"),
            None
        );
        // Identical paths (no suffix at all) → None
        assert_eq!(
            parse_partition_number_from_suffix("/dev/mapper/mpatha", "/dev/mapper/mpatha"),
            None
        );
    }
}
