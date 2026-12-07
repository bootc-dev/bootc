use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};

use cap_std_ext::cap_std;
use cap_std_ext::cap_std::fs::PermissionsExt;
use composefs::generic_tree::{FileSystem, Inode, Leaf, LeafContent, LeafId, Stat};
use rustix::fs::{XattrFlags, lsetxattr, symlinkat};

use super::*;

#[test]
fn host_priority_traversal_rejects_fifos_in_image_and_host_trees() -> anyhow::Result<()> {
    for fifo_in_image in [true, false] {
        let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        tempdir.create_dir("image")?;
        tempdir.create_dir("host")?;
        let image = tempdir.open_dir("image")?;
        let host = tempdir.open_dir("host")?;
        let fifo_dir = if fifo_in_image { &image } else { &host };
        fifo_dir.create_dir("nested")?;
        let nested_fifo_dir = fifo_dir.open_dir("nested")?;
        rustix::fs::mkfifoat(
            &nested_fifo_dir,
            "special-pipe",
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;

        let error = traverse_etc_host_priority(&image, &host)
            .expect_err("host-priority traversal must reject FIFOs");
        let unsupported = error
            .downcast_ref::<UnsupportedInodeType>()
            .expect("FIFOs should produce a typed error");
        assert_eq!(unsupported.path, Path::new("nested/special-pipe"));
        let error = format!("{error:#}");
        assert!(error.contains("nested/special-pipe"), "{error}");
        assert!(error.contains("Unsupported inode type"), "{error}");
        assert!(
            error.contains("expected a regular file, directory, or symlink"),
            "{error}"
        );
    }

    Ok(())
}

#[test]
fn host_priority_plans_adds_unchanged_and_complete_leaf_replacements() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;

    image.write("image-only", b"image")?;
    image.write("same", b"same")?;
    host.write("same", b"same")?;
    image.write("content", b"image content")?;
    host.write("content", b"host content")?;
    image.write("metadata", b"same bytes")?;
    host.write("metadata", b"same bytes")?;
    host.open("metadata")?
        .set_permissions(cap_std::fs::Permissions::from_mode(0o600))?;
    image.create_dir_all("shared")?;
    host.create_dir_all("shared")?;
    host.open_dir("shared")?
        .set_permissions(".", cap_std::fs::Permissions::from_mode(0o700))?;
    host.write("host-only", b"host")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert_eq!(plan.added_paths(), [PathBuf::from("host-only")]);
    assert_eq!(
        plan.replacements()
            .iter()
            .map(HostPriorityReplacement::path)
            .collect::<Vec<_>>(),
        [Path::new("content"), Path::new("metadata")]
    );
    assert!(plan.account_paths().is_empty());
    assert!(plan.unmergable_paths().is_empty());
    Ok(())
}

#[test]
fn host_priority_regular_replacement_backup_uses_image_content_hash() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    image.write("settings.conf", b"image bytes")?;
    host.write("settings.conf", b"host bytes")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;
    let replacement = &plan.replacements()[0];
    let expected_hash = hex::encode(openssl::sha::sha256(b"image bytes"));

    assert!(matches!(
        replacement.backup(),
        ReplacementBackup::Known { path, sha256 }
            if path == Path::new(&format!("settings.conf.bootc_{expected_hash}"))
                && sha256 == &expected_hash
    ));
    Ok(())
}

#[test]
fn host_priority_image_account_directory_is_a_conflict_not_an_account_path() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    image.create_dir("passwd")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert!(plan.account_paths().is_empty());
    assert!(plan.added_paths().is_empty());
    assert!(plan.replacements().is_empty());
    assert_eq!(plan.unmergable_paths().len(), 1);
    assert_eq!(plan.unmergable_paths()[0].path, Path::new("passwd"));
    Ok(())
}

#[test]
fn host_priority_traversal_reports_full_paths_for_same_named_fifos() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    let fifo_paths = [
        Path::new("first/nested/special-pipe"),
        Path::new("second/nested/special-pipe"),
    ];

    for path in fifo_paths {
        let parent = path.parent().expect("FIFO path has a parent");
        host.create_dir_all(parent)?;
        let parent_dir = host.open_dir(parent)?;
        rustix::fs::mkfifoat(
            &parent_dir,
            path.file_name().expect("FIFO path has a basename"),
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;
    }

    for (path, other_path) in [
        (fifo_paths[0], fifo_paths[1]),
        (fifo_paths[1], fifo_paths[0]),
    ] {
        host.remove_file(other_path)?;

        let error = traverse_etc_host_priority(&image, &host)
            .expect_err("host-priority traversal must reject FIFOs");
        let error = format!("{error:#}");
        assert!(
            error.contains(path.to_str().expect("UTF-8 test path")),
            "{error}"
        );
        assert!(
            !error.contains(other_path.to_str().expect("UTF-8 test path")),
            "{error}"
        );

        let parent_dir = host.open_dir(other_path.parent().expect("FIFO path has a parent"))?;
        rustix::fs::mkfifoat(
            &parent_dir,
            other_path.file_name().expect("FIFO path has a basename"),
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;
    }

    Ok(())
}

#[test]
fn host_priority_unknown_regular_hash_defers_backup_naming_to_preflight() -> anyhow::Result<()> {
    let mut image_tree = FileSystem::new(Stat::uninitialized());
    let mut host_tree = FileSystem::new(Stat::uninitialized());
    image_tree.leaves.push(Leaf {
        stat: Stat::uninitialized(),
        content: LeafContent::Regular(CustomMetadata::new(
            String::new(),
            Some("verity-digest".to_string()),
        )),
    });
    image_tree
        .root
        .insert(OsStr::new("verified"), Inode::leaf(LeafId(0)));
    host_tree.leaves.push(Leaf {
        stat: Stat::uninitialized(),
        content: LeafContent::Regular(CustomMetadata::new(String::new(), None)),
    });
    host_tree
        .root
        .insert(OsStr::new("verified"), Inode::leaf(LeafId(0)));

    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert!(matches!(
        plan.replacements()[0].backup(),
        ReplacementBackup::NeedsPreflightStaging
    ));
    Ok(())
}

#[test]
fn host_priority_reserves_only_top_level_account_paths() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    image.write("passwd", b"image passwd")?;
    host.write("passwd", b"host passwd")?;
    host.write("group", b"host group")?;
    image.write("shadow", b"image shadow")?;
    image.write("gshadow", b"same gshadow")?;
    host.write("gshadow", b"same gshadow")?;
    host.create_dir_all("nested")?;
    host.write("nested/passwd", b"nested config")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert_eq!(
        plan.account_paths(),
        [
            PathBuf::from("group"),
            PathBuf::from("gshadow"),
            PathBuf::from("passwd"),
            PathBuf::from("shadow")
        ]
    );
    assert_eq!(
        plan.added_paths(),
        [PathBuf::from("nested"), PathBuf::from("nested/passwd")]
    );
    assert!(plan.replacements().is_empty());
    Ok(())
}

#[test]
fn host_priority_ignores_only_selinux_xattr_differences() -> anyhow::Result<()> {
    for (xattr_name, expect_replacement) in [("security.selinux", false), ("user.example", true)] {
        let mut image_tree = FileSystem::new(Stat::uninitialized());
        image_tree.leaves.push(Leaf {
            stat: Stat::uninitialized(),
            content: LeafContent::Regular(CustomMetadata::new("same".to_string(), None)),
        });
        image_tree
            .root
            .insert(OsStr::new("settings"), Inode::leaf(LeafId(0)));

        let mut host_tree = FileSystem::new(Stat::uninitialized());
        host_tree.leaves.push(Leaf {
            stat: Stat::uninitialized(),
            content: LeafContent::Regular(CustomMetadata::new("same".to_string(), None)),
        });
        host_tree
            .root
            .insert(OsStr::new("settings"), Inode::leaf(LeafId(0)));
        host_tree.leaves[0].stat.xattrs.insert(
            OsStr::new(xattr_name).into(),
            b"different".to_vec().into_boxed_slice(),
        );

        let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;
        assert_eq!(
            plan.replacements()
                .iter()
                .map(HostPriorityReplacement::path)
                .collect::<Vec<_>>(),
            if expect_replacement {
                vec![Path::new("settings")]
            } else {
                vec![]
            },
            "unexpected replacement result for {xattr_name}"
        );
    }

    Ok(())
}

#[test]
fn host_priority_host_account_directory_is_a_conflict_not_an_account_path() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    host.create_dir("group")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert!(plan.account_paths().is_empty());
    assert!(plan.added_paths().is_empty());
    assert!(plan.replacements().is_empty());
    assert_eq!(plan.unmergable_paths().len(), 1);
    assert_eq!(plan.unmergable_paths()[0].path, Path::new("group"));
    Ok(())
}

#[test]
fn host_priority_reports_unsupported_indexed_leaf_types_as_conflicts() -> anyhow::Result<()> {
    let mut image_tree = FileSystem::new(Stat::uninitialized());
    let mut host_tree = FileSystem::new(Stat::uninitialized());
    image_tree.leaves.push(Leaf {
        stat: Stat::uninitialized(),
        content: LeafContent::Fifo,
    });
    image_tree
        .root
        .insert(OsStr::new("image-pipe"), Inode::leaf(LeafId(0)));
    host_tree.leaves.push(Leaf {
        stat: Stat::uninitialized(),
        content: LeafContent::Socket,
    });
    host_tree
        .root
        .insert(OsStr::new("host-socket"), Inode::leaf(LeafId(0)));

    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert_eq!(
        plan.unmergable_paths()
            .iter()
            .map(|conflict| conflict.path.as_path())
            .collect::<Vec<_>>(),
        [Path::new("image-pipe"), Path::new("host-socket")]
    );
    assert!(plan.added_paths().is_empty());
    assert!(plan.replacements().is_empty());
    Ok(())
}

#[test]
fn layered_host_priority_baseline_unions_directories_and_tracks_sources() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("root")?;
    tempdir.create_dir("usr")?;
    tempdir.create_dir("host")?;
    let root = tempdir.open_dir("root")?;
    let usr = tempdir.open_dir("usr")?;
    let host = tempdir.open_dir("host")?;

    root.write("root-only.conf", b"root")?;
    root.create_dir_all("shared/root-child")?;
    root.write("shared/root-child/root.conf", b"root child")?;
    usr.create_dir("shared")?;
    usr.write("shared/usr.conf", b"usr child")?;
    root.write("precedence.conf", b"root version")?;
    usr.write("precedence.conf", b"usr version")?;

    root.set_permissions("shared", cap_std::fs::Permissions::from_mode(0o755))?;
    usr.set_permissions("shared", cap_std::fs::Permissions::from_mode(0o700))?;

    let (image, host_tree) = traverse_etc_host_priority_layered(&root, &usr, &host)?;
    let plan = plan_host_priority_reconciliation_layered(&image, &host_tree)?;

    assert_eq!(
        image.layer(Path::new("root-only.conf")),
        Some(ImageEtcLayer::RootEtc)
    );
    assert_eq!(
        image.layer(Path::new("shared/root-child")),
        Some(ImageEtcLayer::RootEtc)
    );
    assert_eq!(
        image.layer(Path::new("shared/usr.conf")),
        Some(ImageEtcLayer::UsrEtc)
    );
    assert_eq!(
        image.layer(Path::new("shared")),
        Some(ImageEtcLayer::UsrEtc)
    );
    assert_eq!(
        image.layer(Path::new("precedence.conf")),
        Some(ImageEtcLayer::UsrEtc)
    );
    assert_eq!(
        host_priority_entry_snapshot(image.tree(), Path::new("precedence.conf"))
            .unwrap()
            .content_sha256
            .as_deref(),
        Some(hex::encode(openssl::sha::sha256(b"usr version")).as_str())
    );
    let Inode::Directory(shared) = image.tree().root.lookup(OsStr::new("shared")).unwrap() else {
        anyhow::bail!("expected shared directory")
    };
    assert_eq!(shared.stat.st_mode & 0o777, 0o700);
    assert!(matches!(
        shared.lookup(OsStr::new("usr.conf")),
        Some(Inode::Leaf(..))
    ));
    let Inode::Directory(root_child) = shared.lookup(OsStr::new("root-child")).unwrap() else {
        anyhow::bail!("expected root-only child directory")
    };
    assert!(matches!(
        root_child.lookup(OsStr::new("root.conf")),
        Some(Inode::Leaf(..))
    ));
    assert_eq!(
        plan.image_layer(Path::new("root-only.conf")),
        Some(ImageEtcLayer::RootEtc)
    );
    Ok(())
}

#[test]
fn host_priority_reports_file_directory_collisions() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    image.write("collision", b"image file")?;
    host.create_dir_all("collision")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;

    assert_eq!(plan.unmergable_paths().len(), 1);
    assert_eq!(plan.unmergable_paths()[0].path, Path::new("collision"));
    assert!(plan.added_paths().is_empty());
    assert!(plan.replacements().is_empty());
    Ok(())
}

#[test]
fn layered_host_priority_traversal_reports_typed_image_fifo_path() -> anyhow::Result<()> {
    // Metadata/xattr failures for FIFOs aren't portably inducible without
    // injecting filesystem I/O. The traversal guards run before either
    // read, so these FIFO cases verify the typed path and the code order
    // guarantees collection cannot mask it.
    for fifo_in_usr_etc in [false, true] {
        let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
        tempdir.create_dir("root")?;
        tempdir.create_dir("usr")?;
        tempdir.create_dir("host")?;
        let root = tempdir.open_dir("root")?;
        let usr = tempdir.open_dir("usr")?;
        let host = tempdir.open_dir("host")?;
        let fifo_dir = if fifo_in_usr_etc { &usr } else { &root };
        fifo_dir.create_dir("nested")?;
        let nested = fifo_dir.open_dir("nested")?;
        rustix::fs::mkfifoat(
            &nested,
            "special-pipe",
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )?;

        let error = traverse_etc_host_priority_layered(&root, &usr, &host)
            .expect_err("layered image traversal must reject FIFOs");
        let unsupported = error
            .downcast_ref::<UnsupportedInodeType>()
            .expect("special files should produce a typed error");
        assert_eq!(unsupported.path, Path::new("nested/special-pipe"));
    }

    Ok(())
}

#[test]
fn host_priority_symlink_replacement_uses_target_bytes_for_backup_name() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    symlinkat("image-target", &image, "link")?;
    symlinkat("host-target", &host, "link")?;

    let (image_tree, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let plan = plan_host_priority_reconciliation(&image_tree, &host_tree)?;
    let replacement = &plan.replacements()[0];
    let expected_hash = hex::encode(openssl::sha::sha256(b"image-target"));

    assert_eq!(replacement.path(), Path::new("link"));
    assert!(matches!(
        replacement.backup(),
        ReplacementBackup::Known { path, sha256 }
            if path == Path::new(&format!("link.bootc_{expected_hash}"))
                && sha256 == &expected_hash
    ));
    Ok(())
}

#[test]
fn host_priority_traversal_collects_large_xattr_lists_and_values() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("image")?;
    tempdir.create_dir("host")?;
    let image = tempdir.open_dir("image")?;
    let host = tempdir.open_dir("host")?;
    host.write("settings", b"settings")?;

    let path = Path::new(&format!("/proc/self/fd/{}", host.as_fd().as_raw_fd())).join("settings");
    let mut expected = BTreeMap::new();
    for index in 0..8 {
        let name = format!("user.host-priority-xattr-{index:02}");
        let value = format!("value-{index:02}").into_bytes();
        match lsetxattr(&path, &name, &value, XattrFlags::empty()) {
            Ok(()) => {
                expected.insert(OsString::from(name), value);
            }
            Err(
                rustix::io::Errno::OPNOTSUPP
                | rustix::io::Errno::NOSYS
                | rustix::io::Errno::PERM
                | rustix::io::Errno::ACCESS,
            ) => {
                eprintln!(
                    "SKIP: host_priority_traversal_collects_large_xattr_lists_and_values requires user xattrs unsupported by this filesystem/platform"
                );
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        }
    }

    let large_value = vec![0xa5; 1024];
    match lsetxattr(
        &path,
        "user.host-priority-large-value",
        &large_value,
        XattrFlags::empty(),
    ) {
        Ok(()) => {
            expected.insert(
                OsString::from("user.host-priority-large-value"),
                large_value.clone(),
            );
        }
        Err(
            rustix::io::Errno::OPNOTSUPP
            | rustix::io::Errno::NOSYS
            | rustix::io::Errno::PERM
            | rustix::io::Errno::ACCESS,
        ) => {
            eprintln!(
                "SKIP: host_priority_traversal_collects_large_xattr_lists_and_values requires user xattrs unsupported by this filesystem/platform"
            );
            return Ok(());
        }
        Err(error) => return Err(error.into()),
    }

    assert!(
        expected
            .keys()
            .map(|name| name.as_bytes().len() + 1)
            .sum::<usize>()
            > 128
    );
    let (_, host_tree) = traverse_etc_host_priority(&image, &host)?;
    let snapshot = host_priority_entry_snapshot(&host_tree, Path::new("settings"))
        .expect("host settings file should be traversed");
    let user_xattrs = snapshot
        .xattrs
        .into_iter()
        .filter(|(name, _)| name.as_bytes() != b"security.selinux")
        .collect::<BTreeMap<_, _>>();
    assert_eq!(user_xattrs, expected);
    assert_eq!(
        user_xattrs[OsStr::new("user.host-priority-large-value")],
        large_value
    );
    Ok(())
}

#[test]
fn layered_host_priority_plan_records_root_only_replacement_source() -> anyhow::Result<()> {
    let tempdir = cap_std_ext::cap_tempfile::tempdir(cap_std::ambient_authority())?;
    tempdir.create_dir("root")?;
    tempdir.create_dir("usr")?;
    tempdir.create_dir("host")?;
    let root = tempdir.open_dir("root")?;
    let usr = tempdir.open_dir("usr")?;
    let host = tempdir.open_dir("host")?;
    root.write("root-only.conf", b"image")?;
    host.write("root-only.conf", b"host")?;

    let (image, host_tree) = traverse_etc_host_priority_layered(&root, &usr, &host)?;
    let plan = plan_host_priority_reconciliation_layered(&image, &host_tree)?;
    assert_eq!(plan.replacements().len(), 1);
    assert_eq!(
        plan.image_layer(Path::new("root-only.conf")),
        Some(ImageEtcLayer::RootEtc)
    );
    Ok(())
}
