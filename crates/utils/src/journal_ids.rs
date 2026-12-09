//! Journal `MESSAGE_ID` values for bootc's structured log entries, and the
//! values of the fields that several entries share.
//!
//! Every `MESSAGE_ID` that bootc writes is defined here, so that a duplicate
//! is visible in one place. Users and tools match on these values, so treat a
//! change to one as a change to bootc's interface.
//!
//! Rollback, switch and set-unified log the same ID on the ostree and
//! composefs backends, with a `bootc.backend` field that names the backend:
//! [`BACKEND_OSTREE`] or [`BACKEND_COMPOSEFS`]. The other fields can differ
//! between backends.

/// Value of the `bootc.backend` field on the ostree backend.
pub const BACKEND_OSTREE: &str = "ostree";

/// Value of the `bootc.backend` field on the composefs backend.
pub const BACKEND_COMPOSEFS: &str = "composefs";

/// Deploying a container image to ostree (`ostree-ext`).
pub const DEPLOY_JOURNAL_ID: &str = "9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3";

/// The record of the booted image, written by `bootc-log-boot.service`.
pub const BOOT_JOURNAL_ID: &str = "66797517e29842bfa048064146ec92c2";

/// A failure to enter the `install_t` SELinux domain.
pub const INSTALL_T_JOURNAL_ID: &str = "6ef49a449e1140d8835ada26ce80e0b9";

/// A composefs deployment with no origin file, found while reading status.
pub const STATUS_JOURNAL_ID: &str = "d264f924dadb4c31bff0412107d391fb";

/// Staging an image for deployment (ostree).
pub const STAGE_JOURNAL_ID: &str = "8f7a2b1c3d4e5f6a7b8c9d0e1f2a3b4c";

/// `bootc rollback`. Documented in `bootc-rollback(8)`.
pub const ROLLBACK_JOURNAL_ID: &str = "26f3b1eb24464d12aa5e7b544a6b5468";

/// `bootc rollback` discarding a staged composefs deployment, on GRUB with
/// BLS entries or on systemd-boot. The aboot and GRUB UKI paths do not log it.
pub const ROLLBACK_REMOVE_STAGED_JOURNAL_ID: &str = "7f44769a86f540dbbe7c9859c0f17554";

/// `bootc image set-unified`.
pub const SET_UNIFIED_JOURNAL_ID: &str = "1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d";

/// Pulling logically bound images.
pub const BOUND_IMAGES_JOURNAL_ID: &str = "1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6d5";

/// `bootc switch`.
pub const SWITCH_JOURNAL_ID: &str = "7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1";

/// Cleaning up old images and deployments (ostree).
pub const CLEANUP_JOURNAL_ID: &str = "2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7c6";

/// `bootc switch --mutate-in-place`.
pub const SWITCH_INPLACE_JOURNAL_ID: &str = "3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7";

/// Pulling a new image (ostree).
pub const PULLING_NEW_IMAGE_ID: &str = "6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0";

/// The image to pull is already present (ostree).
pub const IMAGE_ALREADY_PRESENT_ID: &str = "5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9";

/// A completed image import (ostree).
pub const IMPORT_COMPLETE_JOURNAL_ID: &str = "4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8";

/// `bootc install to-disk`.
pub const INSTALL_DISK_JOURNAL_ID: &str = "8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2";

/// `bootc install to-filesystem`.
pub const INSTALL_FILESYSTEM_JOURNAL_ID: &str = "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3";

/// `bootc install to-existing-root`.
pub const INSTALL_EXISTING_ROOT_JOURNAL_ID: &str = "7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1";

/// `bootc install finalize`.
pub const INSTALL_FINALIZE_JOURNAL_ID: &str = "6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0";

/// `bootc internals bootc-install-completion`.
pub const COMPLETION_JOURNAL_ID: &str = "0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4";

/// Setting up the bootloader for a composefs deployment.
pub const COMPOSEFS_BOOT_SETUP_JOURNAL_ID: &str = "1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5";

/// Deleting a composefs deployment.
pub const COMPOSEFS_DELETE_JOURNAL_ID: &str = "2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6";

/// Finalizing a staged composefs deployment.
pub const COMPOSEFS_FINALIZE_JOURNAL_ID: &str = "0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4";

/// Garbage-collecting a composefs repository.
pub const COMPOSEFS_GC_JOURNAL_ID: &str = "3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8e7";

/// Initializing a composefs repository for an image.
pub const COMPOSEFS_REPO_INIT_JOURNAL_ID: &str = "5d4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9";

/// Pulling an image into a composefs repository.
pub const COMPOSEFS_PULL_JOURNAL_ID: &str = "4c3b2a1f0e9d8c7b6a5f4e3d2c1b0a9f8";

/// `bootc upgrade` (composefs).
pub const COMPOSEFS_UPGRADE_JOURNAL_ID: &str = "9c8d7f6e5a4b3c2d1e0f9a8b7c6d5e4f3";
