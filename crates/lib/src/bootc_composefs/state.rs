use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::{fs::create_dir_all, process::Command};

use anyhow::{Context, Result};
use bootc_initramfs_setup::{mount_at_wrapper, overlay_transient};
use bootc_mount::tempmount::TempMount;
use bootc_utils::CommandRunExt;
use bootc_utils::journal_ids::SWITCH_INPLACE_JOURNAL_ID;
use camino::Utf8PathBuf;
use canon_json::CanonJsonSerialize;
use cap_std_ext::cap_std::ambient_authority;
use cap_std_ext::cap_std::fs::{Dir, Permissions, PermissionsExt};
use cap_std_ext::dirext::CapStdExtDirExt;
use composefs::fsverity::{FsVerityHashValue, Sha512HashValue};
use composefs_ctl::composefs;
use fn_error_context::context;
use linux_kernel_cmdline::utf8::Cmdline;

use ostree_ext::container::deploy::ORIGIN_CONTAINER;
use rustix::{
    fd::AsFd,
    fs::{Mode, OFlags, StatVfsMountFlags, open},
    mount::MountAttrFlags,
    path::Arg,
};

use crate::bootc_composefs::boot::BootType;
use crate::bootc_composefs::status::{
    ComposefsCmdline, StagedDeployment, get_sorted_type1_boot_entries,
};
use crate::parsers::bls_config::{BLSConfigType, EFIKey};
use crate::store::{BootedComposefs, Storage};
use crate::{
    composefs_consts::{
        COMPOSEFS_STAGED_DEPLOYMENT_FNAME, COMPOSEFS_TRANSIENT_STATE_DIR, ORIGIN_KEY_BOOT,
        ORIGIN_KEY_BOOT_DIGEST, ORIGIN_KEY_BOOT_TYPE, ORIGIN_KEY_IMAGE, ORIGIN_KEY_MANIFEST_DIGEST,
        SHARED_VAR_PATH, STATE_DIR_RELATIVE,
    },
    parsers::bls_config::BLSConfig,
    spec::ImageReference,
    spec::{FilesystemOverlay, FilesystemOverlayAccessMode, FilesystemOverlayPersistence},
    utils::path_relative_to,
};

/// Read and parse the `.origin` INI file for a deployment.
///
/// Returns `None` if the state directory or origin file doesn't exist
/// (e.g. the deployment was partially deleted).
#[context("Reading origin for deployment {deployment_id}")]
pub(crate) fn read_origin(sysroot: &Dir, deployment_id: &str) -> Result<Option<tini::Ini>> {
    let depl_state_path = std::path::PathBuf::from(STATE_DIR_RELATIVE).join(deployment_id);

    let Some(state_dir) = sysroot.open_dir_optional(&depl_state_path)? else {
        return Ok(None);
    };

    let origin_filename = format!("{deployment_id}.origin");
    let Some(origin_contents) = state_dir.read_to_string_optional(&origin_filename)? else {
        return Ok(None);
    };

    let ini = tini::Ini::from_string(&origin_contents).context("Failed to parse origin file")?;
    Ok(Some(ini))
}

pub(crate) fn read_boot_type(sysroot: &Dir, deployment_id: &str) -> Result<Option<BootType>> {
    Sha512HashValue::from_hex(deployment_id).context("Invalid deployment digest")?;
    let Some(origin) = read_origin(sysroot, deployment_id)? else {
        return Ok(None);
    };
    origin
        .get::<String>(ORIGIN_KEY_BOOT, ORIGIN_KEY_BOOT_TYPE)
        .map(|value| BootType::try_from(value.as_str()))
        .transpose()
}

pub(crate) fn get_booted_bls(boot_dir: &Dir, booted_cfs: &BootedComposefs) -> Result<BLSConfig> {
    let sorted_entries = get_sorted_type1_boot_entries(boot_dir, true)?;

    for entry in sorted_entries {
        match &entry.cfg_type {
            BLSConfigType::EFI { key } => {
                let path = match key {
                    EFIKey::Efi(path) | EFIKey::Uki(path) => path,
                };
                if path.as_str().contains(&*booted_cfs.cmdline.digest) {
                    return Ok(entry);
                }
            }

            BLSConfigType::NonEFI { options, .. } => {
                let Some(opts) = options else {
                    anyhow::bail!("options not found in bls config")
                };

                let cfs_cmdline = ComposefsCmdline::find_in_cmdline(&Cmdline::from(opts))?
                    .ok_or_else(|| anyhow::anyhow!("composefs param not found in cmdline"))?;

                if cfs_cmdline.digest == booted_cfs.cmdline.digest {
                    return Ok(entry);
                }
            }

            BLSConfigType::Unknown => anyhow::bail!("Unknown BLS Config type"),
        };
    }

    Err(anyhow::anyhow!("Booted BLS not found"))
}

/// Mounts an EROFS image and copies the pristine /etc and /var to the deployment's /etc and /var.
/// Only copies /var for initial installation of deployments (non-staged deployments)
#[context("Initializing /etc and /var for state")]
pub(crate) fn initialize_state(
    sysroot_path: &Utf8PathBuf,
    erofs_id: &String,
    state_path: &Utf8PathBuf,
    initialize_var: bool,
    allow_missing_fsverity: bool,
) -> Result<()> {
    let sysroot_fd = open(
        sysroot_path.as_std_path(),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("Opening sysroot")?;

    let composefs_fd = bootc_initramfs_setup::mount_composefs_image(
        &sysroot_fd,
        &erofs_id,
        allow_missing_fsverity,
    )?;

    let tempdir = TempMount::mount_fd(composefs_fd)?;

    // TODO: Replace this with a function to cap_std_ext
    if initialize_var {
        Command::new("cp")
            .args([
                "-a",
                "--remove-destination",
                &format!("{}/var/.", tempdir.dir.path().as_str()?),
                &format!("{state_path}/var/."),
            ])
            .run_capture_stderr()?;
    }

    Command::new("cp")
        .args([
            "-a",
            "--remove-destination",
            &format!("{}/etc/.", tempdir.dir.path().as_str()?),
            &format!("{state_path}/etc/."),
        ])
        .run_capture_stderr()?;

    // Remove /etc/.updated so that ConditionNeedsUpdate=|/etc services
    // (e.g. systemd-sysusers, systemd-tmpfiles) run on the first boot of
    // this deployment, mirroring what ostree does in sysroot_finalize_deployment.
    // Without this, systemd sees /etc/.updated from the container image and
    // concludes /etc is already up-to-date, causing sysusers to be skipped.
    let state_etc = Dir::open_ambient_dir(format!("{state_path}/etc"), ambient_authority())
        .context("Opening state etc dir")?;
    state_etc
        .remove_file_optional(".updated")
        .context("Removing /etc/.updated")?;

    Ok(())
}

/// Adds or updates the provided key/value pairs in the .origin file of the deployment pointed to
/// by the `deployment_id`
fn add_update_in_origin(
    storage: &Storage,
    deployment_id: &str,
    section: &str,
    kv_pairs: &[(&str, &str)],
) -> Result<()> {
    let path = Path::new(STATE_DIR_RELATIVE).join(deployment_id);

    let state_dir = storage
        .physical_root
        .open_dir(path)
        .context("Opening state dir")?;

    let origin_filename = format!("{deployment_id}.origin");

    let origin_file = state_dir
        .read_to_string(&origin_filename)
        .context("Reading origin file")?;

    let mut ini =
        tini::Ini::from_string(&origin_file).context("Failed to parse file origin file as ini")?;

    for (key, value) in kv_pairs {
        ini = ini.section(section).item(*key, *value);
    }

    state_dir
        .atomic_replace_with(origin_filename, move |f| -> std::io::Result<_> {
            f.write_all(ini.to_string().as_bytes())?;
            f.flush()?;

            let perms = Permissions::from_mode(0o644);
            f.get_mut().as_file_mut().set_permissions(perms)?;

            Ok(())
        })
        .context("Writing to origin file")?;

    Ok(())
}

pub(crate) fn update_boot_digest_in_origin(
    storage: &Storage,
    digest: &str,
    boot_digest: &str,
) -> Result<()> {
    add_update_in_origin(
        storage,
        digest,
        ORIGIN_KEY_BOOT,
        &[(ORIGIN_KEY_BOOT_DIGEST, boot_digest)],
    )
}

/// Rewrite only the tracked image reference of one deployment.
///
/// Boot and manifest keys are left in place. A direct reference change drops a
/// stale offline delivery source when that key is present.
pub(crate) fn switch_origin(
    storage: &Storage,
    deployment_id: &str,
    imgref: &ImageReference,
) -> Result<()> {
    use crate::deploy::{ORIGIN_BOOTC, ORIGIN_SOURCE_IMAGE};

    tracing::info!(
        message_id = SWITCH_INPLACE_JOURNAL_ID,
        bootc.image.reference = &imgref.image,
        bootc.image.transport = &imgref.transport,
        bootc.switch_type = "in_place",
        "Performing in-place switch to image: {}",
        imgref
    );

    let container_ref = origin_container_ref(imgref)?;
    let path = Path::new(STATE_DIR_RELATIVE).join(deployment_id);
    let state_dir = storage
        .physical_root
        .open_dir(path)
        .context("Opening state dir")?;
    let origin_filename = format!("{deployment_id}.origin");
    let origin_file = state_dir
        .read_to_string(&origin_filename)
        .context("Reading origin file")?;

    let mut ini =
        tini::Ini::from_string(&origin_file).context("Failed to parse file origin file as ini")?;
    ini = ini
        .section("origin")
        .item(ORIGIN_CONTAINER, &container_ref)
        .section(ORIGIN_BOOTC)
        .erase(ORIGIN_SOURCE_IMAGE);
    // Drop the delivery section when the source image was its only key.
    if ini.section_iter(ORIGIN_BOOTC).next().is_none() {
        ini = ini.section(ORIGIN_BOOTC).clear();
    }

    state_dir
        .atomic_replace_with(origin_filename, move |f| -> std::io::Result<_> {
            f.write_all(ini.to_string().as_bytes())?;
            f.flush()?;

            let perms = Permissions::from_mode(0o644);
            f.get_mut().as_file_mut().set_permissions(perms)?;

            Ok(())
        })
        .context("Writing to origin file")?;

    Ok(())
}

/// Later upgrades read the signature verification from the origin's reference and enforce it.
fn origin_container_ref(imgref: &ImageReference) -> Result<String> {
    // The conversion below unwraps its transport and panics on one the image proxy rejects.
    let proxy_ref = imgref.to_image_proxy_ref()?;
    Ok(format!(
        "{}:{proxy_ref}",
        ostree_ext::container::OstreeImageReference::from(imgref.clone()).sigverify
    ))
}

/// Creates and populates the composefs state directory for a deployment.
///
/// This function sets up the state directory structure and configuration files
/// needed for a composefs deployment. It creates the deployment state directory,
/// copies configuration, sets up the shared `/var` directory, and writes metadata
/// files including the origin configuration and image information.
///
/// # Arguments
///
/// * `root_path`         - The root filesystem path (typically `/sysroot`)
/// * `deployment_id`     - Unique SHA512 hash identifier for this deployment
/// * `source_imgref`     - Container image reference used to obtain this image
/// * `target_imgref`     - Optional reference for subsequent updates
/// * `initialize_var`    - Whether to populate the shared `/var` from the image
/// * `boot_type`         - Boot artifact type (`Bls`, `Uki`, or `Aboot`)
/// * `boot_digest`       - Optional boot digest for verification
/// * `manifest_digest`   - OCI manifest content digest, stored in the origin file so the
///                         manifest+config can be retrieved from the composefs repo later
///
/// # State Directory Structure
///
/// Creates the following structure under `/sysroot/state/deploy/{deployment_id}/`:
/// * `etc/`                    - Copy of system configuration files
/// * `var`                     - Symlink to shared `/var` directory
/// * `{deployment_id}.origin`  - Origin configuration with image ref, boot, and image metadata
///
#[context("Writing composefs state")]
pub(crate) async fn write_composefs_state(
    root_path: &Utf8PathBuf,
    deployment_id: &Sha512HashValue,
    source_imgref: &ImageReference,
    target_imgref: Option<&ImageReference>,
    initialize_var: bool,
    boot_type: BootType,
    boot_digest: String,
    manifest_digest: &str,
    allow_missing_fsverity: bool,
) -> Result<()> {
    let state_path = root_path
        .join(STATE_DIR_RELATIVE)
        .join(deployment_id.to_hex());

    create_dir_all(state_path.join("etc"))?;

    let actual_var_path = root_path.join(SHARED_VAR_PATH);
    create_dir_all(&actual_var_path)?;

    symlink(
        path_relative_to(state_path.as_std_path(), actual_var_path.as_std_path())
            .context("Getting var symlink path")?,
        state_path.join("var"),
    )
    .context("Failed to create symlink for /var")?;

    initialize_state(
        &root_path,
        &deployment_id.to_hex(),
        &state_path,
        initialize_var,
        allow_missing_fsverity,
    )?;

    let target_imgref = target_imgref.unwrap_or(source_imgref);
    let mut config = tini::Ini::new()
        .section("origin")
        .item(ORIGIN_CONTAINER, origin_container_ref(target_imgref)?);

    if source_imgref != target_imgref {
        config = config.section(crate::deploy::ORIGIN_BOOTC).item(
            crate::deploy::ORIGIN_SOURCE_IMAGE,
            source_imgref.to_string(),
        );
    }

    config = config
        .section(ORIGIN_KEY_BOOT)
        .item(ORIGIN_KEY_BOOT_TYPE, boot_type);

    config = config
        .section(ORIGIN_KEY_BOOT)
        .item(ORIGIN_KEY_BOOT_DIGEST, boot_digest);

    // Store the OCI manifest digest so we can retrieve the manifest+config
    // from the composefs repository later (composefs-rs stores them as splitstreams).
    config = config
        .section(ORIGIN_KEY_IMAGE)
        .item(ORIGIN_KEY_MANIFEST_DIGEST, manifest_digest);

    let state_dir =
        Dir::open_ambient_dir(&state_path, ambient_authority()).context("Opening state dir")?;

    state_dir
        .atomic_write(
            format!("{}.origin", deployment_id.to_hex()),
            config.to_string().as_bytes(),
        )
        .context("Failed to write to .origin file")?;

    Ok(())
}

pub(crate) fn write_staged_deployment(staged: &StagedDeployment) -> Result<()> {
    std::fs::create_dir_all(COMPOSEFS_TRANSIENT_STATE_DIR)
        .with_context(|| format!("Creating {COMPOSEFS_TRANSIENT_STATE_DIR}"))?;
    let dir = Dir::open_ambient_dir(COMPOSEFS_TRANSIENT_STATE_DIR, ambient_authority())
        .with_context(|| format!("Opening {COMPOSEFS_TRANSIENT_STATE_DIR}"))?;
    dir.atomic_write(
        COMPOSEFS_STAGED_DEPLOYMENT_FNAME,
        staged
            .to_canon_json_vec()
            .context("Failed to serialize staged deployment JSON")?,
    )
    .with_context(|| format!("Writing to {COMPOSEFS_STAGED_DEPLOYMENT_FNAME}"))
}

pub(crate) fn remove_staged_deployment() -> Result<()> {
    let Some(dir) =
        Dir::open_ambient_dir("/run", ambient_authority())?.open_dir_optional("composefs")?
    else {
        return Ok(());
    };
    dir.remove_file_optional(COMPOSEFS_STAGED_DEPLOYMENT_FNAME)?;
    Ok(())
}

pub(crate) fn composefs_usr_overlay(access_mode: FilesystemOverlayAccessMode) -> Result<()> {
    let status = get_usr_overlay_status()?;
    if status.is_some() {
        println!("An overlayfs is already mounted on /usr");
        return Ok(());
    }

    let usr = Dir::open_ambient_dir("/usr", ambient_authority()).context("Opening /usr")?;

    let mount_attr_flags = match access_mode {
        FilesystemOverlayAccessMode::ReadOnly => Some(MountAttrFlags::MOUNT_ATTR_RDONLY),
        FilesystemOverlayAccessMode::ReadWrite => None,
    };

    let overlay_fd = overlay_transient(usr.as_fd(), "transient", mount_attr_flags)?;
    mount_at_wrapper(overlay_fd, &usr, ".").context("Attaching /usr overlay")?;

    println!("A {} overlayfs is now mounted on /usr", access_mode);
    println!("All changes there will be discarded on reboot.");

    Ok(())
}

pub(crate) fn get_usr_overlay_status() -> Result<Option<FilesystemOverlay>> {
    let usr = Dir::open_ambient_dir("/usr", ambient_authority()).context("Opening /usr")?;
    let is_usr_mounted = usr
        .is_mountpoint(".")
        .context("Failed to get mount details for /usr")?
        .ok_or_else(|| anyhow::anyhow!("Failed to get mountinfo"))?;

    if is_usr_mounted {
        let st =
            rustix::fs::fstatvfs(usr.as_fd()).context("Failed to get filesystem info for /usr")?;
        let permissions = if st.f_flag.contains(StatVfsMountFlags::RDONLY) {
            FilesystemOverlayAccessMode::ReadOnly
        } else {
            FilesystemOverlayAccessMode::ReadWrite
        };
        // For the composefs backend, assume the /usr overlay is always transient.
        Ok(Some(FilesystemOverlay {
            access_mode: permissions,
            persistence: FilesystemOverlayPersistence::Transient,
        }))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec::ImageSignature;
    use ostree_ext::container::OstreeImageReference;

    #[test]
    fn test_origin_container_ref() {
        let cases = [
            (
                None,
                "ostree-unverified-image:docker://quay.io/example/os:latest",
                None,
            ),
            (
                Some(ImageSignature::Insecure),
                "ostree-unverified-image:docker://quay.io/example/os:latest",
                None,
            ),
            (
                Some(ImageSignature::ContainerPolicy),
                "ostree-image-signed:docker://quay.io/example/os:latest",
                Some(ImageSignature::ContainerPolicy),
            ),
        ];
        for (signature, expected, read_back) in cases {
            let imgref = ImageReference {
                image: "quay.io/example/os:latest".into(),
                transport: "registry".into(),
                signature,
            };
            let origin = origin_container_ref(&imgref).unwrap();
            assert_eq!(origin, expected);
            let parsed = ImageReference::from(origin.parse::<OstreeImageReference>().unwrap());
            assert_eq!(parsed.signature, read_back);
            assert_eq!(parsed.image, imgref.image);
            assert_eq!(parsed.transport, imgref.transport);
        }
    }

    #[test]
    fn test_switch_origin_rewrites_container_ref() -> Result<()> {
        let root = cap_std_ext::cap_tempfile::tempdir(ambient_authority())?;
        let run = cap_std_ext::cap_tempfile::tempdir(ambient_authority())?;
        let storage = Storage::new_composefs_for_test(&root, &run)?;

        // source-image is the only bootc key, so that section goes away.
        write_origin(
            &root,
            "only-source",
            "\
[origin]
container-image-reference = ostree-unverified-image:docker://quay.io/example/os:old

[bootc]
source-image-reference = containers-storage:localhost/offline:old

[boot]
boot_type = bls
digest = bootdigest

[image]
manifest_digest = sha256:manifest
",
        )?;
        // Another bootc key must survive removal of the delivery source.
        write_origin(
            &root,
            "keep-bootc",
            "\
[origin]
container-image-reference = ostree-unverified-image:docker://quay.io/example/os:old

[bootc]
source-image-reference = containers-storage:localhost/offline:old
other = keep

[boot]
digest = bootdigest
",
        )?;

        let imgref = ImageReference {
            image: "quay.io/example/os:new".into(),
            transport: "registry".into(),
            signature: None,
        };
        switch_origin(&storage, "only-source", &imgref)?;
        switch_origin(&storage, "keep-bootc", &imgref)?;

        let only = read_back(&root, "only-source");
        assert_eq!(
            only.get::<String>("origin", ORIGIN_CONTAINER).as_deref(),
            Some("ostree-unverified-image:docker://quay.io/example/os:new")
        );
        assert!(
            only.get::<String>("bootc", "source-image-reference")
                .is_none()
        );
        assert!(only.section_iter("bootc").next().is_none());
        assert_eq!(
            only.get::<String>("boot", "digest").as_deref(),
            Some("bootdigest")
        );
        assert_eq!(
            only.get::<String>("boot", "boot_type").as_deref(),
            Some("bls")
        );
        assert_eq!(
            only.get::<String>("image", "manifest_digest").as_deref(),
            Some("sha256:manifest")
        );

        let kept = read_back(&root, "keep-bootc");
        assert_eq!(
            kept.get::<String>("origin", ORIGIN_CONTAINER).as_deref(),
            Some("ostree-unverified-image:docker://quay.io/example/os:new")
        );
        assert!(
            kept.get::<String>("bootc", "source-image-reference")
                .is_none()
        );
        assert_eq!(
            kept.get::<String>("bootc", "other").as_deref(),
            Some("keep")
        );
        assert_eq!(
            kept.get::<String>("boot", "digest").as_deref(),
            Some("bootdigest")
        );

        let state = root.open_dir(format!("{STATE_DIR_RELATIVE}/only-source"))?;
        let mode = state.metadata("only-source.origin")?.permissions().mode();
        assert_eq!(mode & 0o777, 0o644);
        Ok(())
    }

    fn write_origin(root: &Dir, id: &str, contents: &str) -> Result<()> {
        let path = format!("{STATE_DIR_RELATIVE}/{id}");
        root.create_dir_all(&path)?;
        root.open_dir(&path)?
            .atomic_write(format!("{id}.origin"), contents.as_bytes())?;
        Ok(())
    }

    fn read_back(root: &Dir, id: &str) -> tini::Ini {
        let path = format!("{STATE_DIR_RELATIVE}/{id}");
        let contents = root
            .open_dir(&path)
            .unwrap()
            .read_to_string(format!("{id}.origin"))
            .unwrap();
        tini::Ini::from_string(contents).unwrap()
    }
}
