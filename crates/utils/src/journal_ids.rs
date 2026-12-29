//! Journal `MESSAGE_ID` values for bootc's structured log entries, and the
//! values of the fields that several entries share.
//!
//! Every `MESSAGE_ID` that bootc logs is defined here, so that a duplicate
//! is visible in one place. Users and tools match on these values, so treat a
//! change to one as a change to bootc's interface. An ID logged with
//! `tracing::debug!` never reaches the journal, whose layer filters at INFO.
//!
//! Rollback, switch and set-unified log the same ID on the ostree and
//! composefs backends, with a `bootc.backend` field that names the backend:
//! [`BACKEND_OSTREE`] or [`BACKEND_COMPOSEFS`]. The other fields can differ
//! between backends.
//!
//! Generate a new ID with `systemd-id128 new`. Never derive one from an
//! existing ID or type one by hand. The tests below check that every ID is a
//! version 4 (random) UUID and that no two are equal.
//!
//! `docs/src/bootc-journal.7.md` lists every ID for users, and a test checks
//! that it does.

/// Value of the `bootc.backend` field on the ostree backend.
pub const BACKEND_OSTREE: &str = "ostree";

/// Value of the `bootc.backend` field on the composefs backend.
pub const BACKEND_COMPOSEFS: &str = "composefs";

/// Define the ID constants, and a list of all of them for the tests.
macro_rules! journal_ids {
    ($($(#[$meta:meta])* $name:ident = $value:literal;)*) => {
        $(
            $(#[$meta])*
            pub const $name: &str = $value;
        )*

        #[cfg(test)]
        const ALL: &[(&str, &str)] = &[$((stringify!($name), $name)),*];
    };
}

journal_ids! {
    /// Deploying a container image to ostree (`ostree-ext`).
    DEPLOY_JOURNAL_ID = "257e01d334784afbafb77de680a44977";

    /// The record of the booted image, written by `bootc-log-boot.service`.
    /// Documented in `bootc-log-boot.service(5)`.
    BOOT_JOURNAL_ID = "66797517e29842bfa048064146ec92c2";

    /// A failure to enter the `install_t` SELinux domain.
    /// Documented in `bootc-compatible-images(7)`.
    INSTALL_T_JOURNAL_ID = "6ef49a449e1140d8835ada26ce80e0b9";

    /// A composefs deployment with no origin file, found while reading status.
    STATUS_JOURNAL_ID = "d264f924dadb4c31bff0412107d391fb";

    /// Staging an image for deployment (ostree).
    STAGE_JOURNAL_ID = "bae7512f8c7b42b790d3b4e5cfa700cc";

    /// `bootc rollback`. Documented in `bootc-rollback(8)`.
    ROLLBACK_JOURNAL_ID = "26f3b1eb24464d12aa5e7b544a6b5468";

    /// `bootc rollback` discarding a staged composefs deployment, on GRUB with
    /// BLS entries or on systemd-boot. The aboot and GRUB UKI paths do not log it.
    ROLLBACK_REMOVE_STAGED_JOURNAL_ID = "7f44769a86f540dbbe7c9859c0f17554";

    /// `bootc image set-unified`.
    SET_UNIFIED_JOURNAL_ID = "3ddaf888e0e64c28b56edb0ae21039f4";

    /// Pulling logically bound images.
    BOUND_IMAGES_JOURNAL_ID = "2cb4e6faff354420a7374d4ae5cceb60";

    /// `bootc switch`.
    SWITCH_JOURNAL_ID = "4f8b4059a182402ab8fc4de10601a829";

    /// Cleaning up old images and deployments (ostree).
    CLEANUP_JOURNAL_ID = "08d0a32b0cd14da0ab8d82c9048c2b06";

    /// `bootc switch --mutate-in-place`.
    SWITCH_INPLACE_JOURNAL_ID = "ad751f1447e04402842c67192f0edce1";

    /// Pulling a new image (ostree).
    PULLING_NEW_IMAGE_ID = "2431270ad0044b198898819f8c9dcbd2";

    /// The image to pull is already present (ostree).
    IMAGE_ALREADY_PRESENT_ID = "7f4cf2faa05b4ee5a5d2ad926ef78212";

    /// A completed image import (ostree).
    IMPORT_COMPLETE_JOURNAL_ID = "01d27c007bc045c3a061aaa15d38d685";

    /// `bootc install to-disk`.
    INSTALL_DISK_JOURNAL_ID = "f389abf28c994cd1bf941d811d337c26";

    /// `bootc install to-filesystem`.
    INSTALL_FILESYSTEM_JOURNAL_ID = "109006e58948428ebbd00752d86ba6dd";

    /// `bootc install to-existing-root`.
    INSTALL_EXISTING_ROOT_JOURNAL_ID = "ab768975882044d49f9d8966215c3c9e";

    /// `bootc install finalize`.
    INSTALL_FINALIZE_JOURNAL_ID = "6ee3439755fc421b96b2718d6de10cb7";

    /// `bootc internals bootc-install-completion`.
    COMPLETION_JOURNAL_ID = "882394fc522346509cc5bac7195d7460";

    /// Setting up the bootloader for a composefs deployment.
    COMPOSEFS_BOOT_SETUP_JOURNAL_ID = "754463207e0140dca0ca3222cefd65e4";

    /// Deleting a composefs deployment.
    COMPOSEFS_DELETE_JOURNAL_ID = "01947258cc594183adcab1fc177be69a";

    /// Finalizing a staged composefs deployment.
    COMPOSEFS_FINALIZE_JOURNAL_ID = "03138e8ea1bd411cb431bcfc6fe29782";

    /// Garbage-collecting a composefs repository.
    COMPOSEFS_GC_JOURNAL_ID = "36e7cf2a07eb467c83dc7a4235368603";

    /// Initializing a composefs repository for an image.
    COMPOSEFS_REPO_INIT_JOURNAL_ID = "cb49778835514222800783b7a1ab9d53";

    /// Pulling an image into a composefs repository.
    COMPOSEFS_PULL_JOURNAL_ID = "34c619bab9ff476cbb620b12adf4b8c9";

    /// `bootc upgrade` (composefs).
    COMPOSEFS_UPGRADE_JOURNAL_ID = "d6c0c2cfcc5f4a9081c3219de5d4cb96";

    /// Initializing a /var filesystem from the image: filled, left alone
    /// because it holds data, or failed. Documented in
    /// `bootc-install-to-filesystem(8)`.
    VAR_INIT_JOURNAL_ID = "a3dbd7d2ce1341feb6f6003a98eb6657";
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// `sd_id128_from_string()` accepts 32 hex characters. Lowercase is what
    /// `systemd-id128 new` prints and what journald stores.
    #[test]
    fn test_ids_are_valid_id128() {
        for (name, id) in ALL {
            assert_eq!(id.len(), 32, "{name} is {} characters long", id.len());
            assert!(
                id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
                "{name} is not lowercase hex: {id}"
            );
        }
    }

    /// `systemd-id128 new` generates version 4 UUIDs: the version nibble is
    /// `4` and the variant nibble is one of `8`, `9`, `a` or `b`. A hand-typed
    /// ID is unlikely to have both.
    #[test]
    fn test_ids_are_random_uuids() {
        for (name, id) in ALL {
            let id = id.as_bytes();
            assert_eq!(id[12], b'4', "{name} is not a version 4 UUID");
            assert!(
                matches!(id[16], b'8' | b'9' | b'a' | b'b'),
                "{name} does not have the RFC 4122 variant"
            );
        }
    }

    #[test]
    fn test_ids_are_unique() {
        let mut seen = HashMap::new();
        for (name, id) in ALL {
            if let Some(other) = seen.insert(*id, *name) {
                panic!("{name} and {other} share the ID {id}");
            }
        }
    }

    #[test]
    fn test_ids_are_documented() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/src/bootc-journal.7.md"
        );
        let doc = std::fs::read_to_string(path).unwrap();
        for (name, id) in ALL {
            assert!(
                doc.contains(&format!("| `{id}` |")),
                "{name} ({id}) is missing from the table in {path}"
            );
        }
    }
}
