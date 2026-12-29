use std::{io::Write, process::Command};

use anyhow::{Context, Result, anyhow};
use cap_std_ext::cap_std::fs::Dir;
use cap_std_ext::dirext::CapStdExtDirExt;
use fn_error_context::context;
use ocidir::cap_std::ambient_authority;
use rustix::fs::{AtFlags, RenameFlags, fsync, renameat_with};

use crate::bootc_composefs::aboot;
use crate::bootc_composefs::boot::{
    BootType, FILENAME_PRIORITY_PRIMARY, FILENAME_PRIORITY_SECONDARY, STAGED_GLOBAL_UKI_ADDONS_DIR,
    os_id_from_sort_key, primary_sort_key, secondary_sort_key, type1_entry_conf_file_name,
};
use crate::bootc_composefs::status::{get_composefs_status, get_sorted_type1_boot_entries};
use crate::bootc_composefs::utils::stage_non_manged_bls_entries;
use crate::composefs_consts::{
    COMPOSEFS_STAGED_DEPLOYMENT_FNAME, COMPOSEFS_TRANSIENT_STATE_DIR, TYPE1_ENT_PATH,
    TYPE1_ENT_PATH_STAGED,
};
use crate::spec::{Bootloader, BootloaderKind, Host};
use crate::store::{BootedComposefs, Storage};
use crate::{
    bootc_composefs::{boot::get_efi_uuid_source, status::get_sorted_grub_uki_boot_entries},
    composefs_consts::{
        BOOT_LOADER_ENTRIES, STAGED_BOOT_LOADER_ENTRIES, USER_CFG, USER_CFG_STAGED,
    },
    spec::BootOrder,
};
use bootc_utils::journal_ids::{
    BACKEND_COMPOSEFS, ROLLBACK_JOURNAL_ID, ROLLBACK_REMOVE_STAGED_JOURNAL_ID,
};

/// Atomically rename exchange grub user.cfg with the staged version
/// Performed as the last step in rollback/update/switch operation
#[context("Atomically exchanging user.cfg")]
pub(crate) fn rename_exchange_user_cfg(grub2_dir: &Dir) -> Result<()> {
    tracing::debug!("Atomically exchanging {USER_CFG_STAGED} and {USER_CFG}");
    renameat_with(
        &grub2_dir,
        USER_CFG_STAGED,
        &grub2_dir,
        USER_CFG,
        RenameFlags::EXCHANGE,
    )
    .context("renameat")?;

    tracing::debug!("Removing {USER_CFG_STAGED}");
    rustix::fs::unlinkat(&grub2_dir, USER_CFG_STAGED, AtFlags::empty()).context("unlinkat")?;

    tracing::debug!("Syncing to disk");
    let entries_dir = grub2_dir
        .reopen_as_ownedfd()
        .context("Reopening entries dir as owned fd")?;

    fsync(entries_dir).context("fsync entries dir")?;

    Ok(())
}

/// Atomically rename exchange "entries" <-> "entries.staged"
/// Performed as the last step in rollback/update/switch operation
///
/// `entries_dir` is the directory that contains the BLS entries directories
/// Ex: entries_dir = ESP/loader or boot/loader
#[context("Atomically exchanging BLS entries")]
pub(crate) fn rename_exchange_bls_entries(entries_dir: &Dir) -> Result<()> {
    tracing::debug!("Atomically exchanging {STAGED_BOOT_LOADER_ENTRIES} and {BOOT_LOADER_ENTRIES}");
    renameat_with(
        &entries_dir,
        STAGED_BOOT_LOADER_ENTRIES,
        &entries_dir,
        BOOT_LOADER_ENTRIES,
        RenameFlags::EXCHANGE,
    )
    .context("renameat")?;

    tracing::debug!("Removing {STAGED_BOOT_LOADER_ENTRIES}");
    entries_dir
        .remove_dir_all(STAGED_BOOT_LOADER_ENTRIES)
        .context("Removing staged dir")?;

    tracing::debug!("Syncing to disk");
    let entries_dir = entries_dir
        .reopen_as_ownedfd()
        .context("Reopening as owned fd")?;

    fsync(entries_dir).context("fsync")?;

    Ok(())
}

#[context("Rolling back Grub UKI")]
fn rollback_grub_uki_entries(boot_dir: &Dir) -> Result<()> {
    let mut str = String::new();
    let mut menuentries = get_sorted_grub_uki_boot_entries(&boot_dir, &mut str)
        .context("Getting UKI boot entries")?;

    // TODO(Johan-Liebert): Currently assuming there are only two deployments
    assert!(menuentries.len() == 2);

    let (first, second) = menuentries.split_at_mut(1);
    std::mem::swap(&mut first[0], &mut second[0]);

    let entries_dir = boot_dir.open_dir("grub2").context("Opening grub dir")?;

    entries_dir
        .atomic_replace_with(USER_CFG_STAGED, |f| -> std::io::Result<_> {
            f.write_all(get_efi_uuid_source().as_bytes())?;

            for entry in menuentries {
                f.write_all(entry.to_string().as_bytes())?;
            }

            Ok(())
        })
        .with_context(|| format!("Writing to {USER_CFG_STAGED}"))?;

    rename_exchange_user_cfg(&entries_dir)
}

/// Performs rollback for
/// - Grub Type1 boot entries
/// - Systemd Typ1 boot entries
/// - Systemd UKI (Type2) boot entries [since we use BLS entries for systemd boot]
///
/// Cases
/// 1. We're actually booted into the deployment that has it's sort_key as 0
///    a. Just swap the primary and secondary bootloader entries
///    b. If they're already swapped (rollback was queued), re-swap them (unqueue rollback)
///
/// 2. We're booted into the depl with sort_key 1 (choose the rollback deployment on boot screen)
///    a. Here we assume that rollback is queued as there's no way to differentiate between this
///    case and Case 1-b. This is what ostree does as well
#[context("Rolling back {bootloader} entries")]
fn rollback_composefs_entries(host: &Host, boot_dir: &Dir, bootloader: Bootloader) -> Result<()> {
    // Get all boot entries sorted in descending order by sort-key
    let mut all_configs = get_sorted_type1_boot_entries(&boot_dir, false)?;

    // TODO(Johan-Liebert): Currently assuming there are only two deployments
    assert!(all_configs.len() == 2);

    // Keep the os_id the entries were written with, so rolling back only swaps them.
    // Use "bootc" as default os_id for entries with a sort-key we didn't write.
    let os_id = all_configs
        .iter()
        .find_map(|cfg| os_id_from_sort_key(cfg.sort_key.as_deref()?))
        .unwrap_or("bootc")
        .to_owned();
    let os_id = os_id.as_str();

    // For rollback: previous gets primary sort-key, booted gets secondary sort-key

    // This is the currently booted deployment - it should become secondary
    // OR if rollback was queued, it would become primary
    all_configs[0].sort_key = Some(primary_sort_key(os_id));
    // This is the previous deployment - it should become primary (rollback target)
    // OR if rollback was queued, it would become secondary
    all_configs[1].sort_key = Some(secondary_sort_key(os_id));

    // Ostree will drop any staged deployment on rollback
    // We follow the same approach for now
    //
    // Cleanup any previous staged entries
    boot_dir
        .remove_all_optional(TYPE1_ENT_PATH_STAGED)
        .context("Removing staged entries")?;

    if let Some(staged) = &host.status.staged {
        tracing::info!(
            message_id = ROLLBACK_REMOVE_STAGED_JOURNAL_ID,
            "Removing currently staged composefs deployment {}",
            // SAFETY: This is a staged composefs entry, so composefs property
            // will always exist
            staged.composefs.as_ref().unwrap().verity
        );

        let transient_dir =
            Dir::open_ambient_dir(COMPOSEFS_TRANSIENT_STATE_DIR, ambient_authority())
                .context("Opening transient dir")?;

        transient_dir
            .remove_file(COMPOSEFS_STAGED_DEPLOYMENT_FNAME)
            .context("Removing staged deployment file")?;
    }

    // Write these
    boot_dir
        .create_dir_all(TYPE1_ENT_PATH_STAGED)
        .context("Creating staged dir")?;

    let rollback_entries_dir = boot_dir
        .open_dir(TYPE1_ENT_PATH_STAGED)
        .context("Opening staged entries dir")?;

    // Write the BLS configs in there
    for cfg in all_configs {
        // After rollback: previous deployment becomes primary, booted becomes secondary
        let priority = if cfg.sort_key == Some(secondary_sort_key(os_id)) {
            FILENAME_PRIORITY_SECONDARY
        } else {
            FILENAME_PRIORITY_PRIMARY
        };

        let file_name = type1_entry_conf_file_name(os_id, &cfg.version(), priority);

        rollback_entries_dir
            .atomic_write(&file_name, cfg.to_string())
            .with_context(|| format!("Writing to {file_name}"))?;
    }

    stage_non_manged_bls_entries(&boot_dir.open_dir(TYPE1_ENT_PATH)?, &rollback_entries_dir)?;

    let rollback_entries_dir = rollback_entries_dir
        .reopen_as_ownedfd()
        .context("Reopening as owned fd")?;

    // Should we sync after every write?
    fsync(rollback_entries_dir).context("fsync")?;

    // Atomically exchange "entries" <-> "entries.rollback"
    let dir = boot_dir.open_dir("loader").context("Opening loader dir")?;

    rename_exchange_bls_entries(&dir)
}

#[context("Rolling back composefs")]
pub(crate) async fn composefs_rollback(
    storage: &Storage,
    booted_cfs: &BootedComposefs,
) -> Result<()> {
    let host = get_composefs_status(storage, booted_cfs).await?;

    let new_spec = {
        let mut new_spec = host.spec.clone();
        new_spec.boot_order = new_spec.boot_order.swap();
        new_spec
    };

    // Just to be sure
    host.spec.verify_transition(&new_spec)?;

    let reverting = new_spec.boot_order == BootOrder::Default;
    if reverting {
        println!("notice: Reverting queued rollback state");
    }

    let rollback_status = host
        .status
        .rollback
        .as_ref()
        .ok_or_else(|| anyhow!("No rollback available"))?;

    let Some(rollback_entry) = &rollback_status.composefs else {
        anyhow::bail!("Rollback deployment not a composefs deployment")
    };

    let booted = host.require_composefs_booted()?;

    if booted.boot_type == BootType::Aboot {
        anyhow::ensure!(
            rollback_entry.boot_type == BootType::Aboot,
            "Rollback deployment is not aboot"
        );
        let mut state = aboot::AbootState::open(&storage.physical_root)?;
        state.discard_pending()?;

        let status = Command::new("aboot-deploy")
            .arg("--rollback")
            .status()
            .context("Running aboot-deploy --rollback")?;
        anyhow::ensure!(status.success(), "aboot-deploy exited with status {status}");

        if reverting {
            state.clear_rollback()?;
        } else {
            state.queue_rollback(&rollback_entry.verity)?;
        }
    } else {
        let boot_dir = storage.require_boot_dir()?;

        match &rollback_entry.bootloader.kind()? {
            BootloaderKind::GRUBClassic => match rollback_entry.boot_type {
                BootType::Bls => {
                    rollback_composefs_entries(&host, boot_dir, rollback_entry.bootloader.clone())?;
                }
                BootType::Uki => {
                    rollback_grub_uki_entries(boot_dir)?;
                }
                BootType::Aboot => anyhow::bail!("Unexpected aboot rollback deployment"),
            },

            BootloaderKind::BLSCompatible => {
                // Clean up any staged global addons which is consistent with what we do
                // for staged BLS Config files
                //
                // The fsync for ESP is done when we rollback entries
                let boot_mount = storage.require_boot_mount()?;

                boot_mount
                    .fd
                    .remove_all_optional(STAGED_GLOBAL_UKI_ADDONS_DIR)
                    .context("Removing staged Global UKI Addons")?;

                // We use BLS entries for systemd UKI as well
                rollback_composefs_entries(&host, boot_dir, rollback_entry.bootloader.clone())?;
            }
        }
    }

    // Log only after the new boot order is written, so that this entry
    // means the rollback happened. On revert, the next boot is the booted
    // deployment.
    let (rollback_type, target) = if reverting {
        ("revert", &booted.verity)
    } else {
        ("rollback", &rollback_entry.verity)
    };
    tracing::info!(
        message_id = ROLLBACK_JOURNAL_ID,
        bootc.backend = BACKEND_COMPOSEFS,
        bootc.operation = "rollback",
        bootc.rollback_type = rollback_type,
        bootc.target_deployment = target,
        "Rolled back; next boot is composefs deployment {target}",
    );

    if reverting {
        println!("Next boot: current deployment");
    } else {
        println!("Next boot: rollback deployment");
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use anyhow::{Ok, Result};
    use cap_std_ext::{cap_std, dirext::CapStdExtDirExt};

    use crate::k8sapitypes::Resource;
    use crate::spec::Bootloader;
    use crate::{bootc_composefs::rollback::rollback_composefs_entries, spec::Host};

    #[test]
    fn test_rollback_composefs_entries() -> Result<()> {
        let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;

        let entry1 = r#"
            title Fedora 42.20250623.3.1 (CoreOS)
            version fedora-42.0
            sort-key 1
            linux /boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/vmlinuz-5.14.10
            initrd /boot/7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6/initramfs-5.14.10.img
            options root=UUID=abc123 rw composefs=7e11ac46e3e022053e7226a20104ac656bf72d1a84e3a398b7cce70e9df188b6
        "#;
        let entry2 = r#"
            title Fedora 41.20250214.2.0 (CoreOS)
            version fedora-42.0
            sort-key 2
            efi /EFI/Linux/f7415d75017a12a387a39d2281e033a288fc15775108250ef70a01dcadb93346.efi
            options root=UUID=abc123 rw composefs=febdf62805de2ae7b6b597f2a9775d9c8a753ba1e5f09298fc8fbe0b0d13bf01
        "#;
        let entry3 = r#"
            title Test
            version 1
            sort-key 9
            efi /EFI/boot/test.efi
        "#;

        tempdir.create_dir_all("loader/entries")?;
        tempdir.atomic_write("loader/entries/bootc_entry1.conf", entry1)?;
        tempdir.atomic_write("loader/entries/bootc_entry2.conf", entry2)?;
        tempdir.atomic_write("loader/entries/entry3.conf", entry3)?;

        let host = Host {
            resource: Resource {
                api_version: Default::default(),
                kind: Default::default(),
                metadata: Default::default(),
            },
            spec: Default::default(),
            status: Default::default(),
        };
        let bootloader = Bootloader::None;

        rollback_composefs_entries(&host, &tempdir, bootloader)?;

        assert!(tempdir.exists("loader/entries"));
        assert!(tempdir.exists("loader/entries/bootc_bootc-fedora-42.0-0.conf"));
        assert!(tempdir.exists("loader/entries/bootc_bootc-fedora-42.0-1.conf"));
        assert!(tempdir.exists("loader/entries/entry3.conf"));

        assert_eq!(
            str::from_utf8(&tempdir.read("loader/entries/entry3.conf")?[..])?,
            entry3
        );

        Ok(())
    }
}
