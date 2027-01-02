//! APIs to write a tarball stream into an OSTree commit.
//!
//! This functionality already exists in libostree mostly,
//! this API adds a higher level, more ergonomic Rust frontend
//! to it.
//!
//! In the future, this may also evolve into parsing the tar
//! stream in Rust, not in C.

use crate::Result;
use crate::generic_decompress::Decompressor;
use anyhow::{Context, anyhow};
use camino::{Utf8Component, Utf8Path, Utf8PathBuf};

use cap_std_ext::cap_std::fs::Dir;
use cap_std_ext::cap_tempfile;
use containers_image_proxy::oci_spec::image as oci_image;
use fn_error_context::context;
use ostree::prelude::Cast;
use ostree::{gio, glib};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::io::{BufWriter, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncWrite};
use tracing::instrument;

// Exclude things in https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/
// from being placed in the rootfs.
const EXCLUDED_TOPLEVEL_PATHS: &[&str] = &["run", "tmp", "proc", "sys", "dev"];

/// Copy a tar entry to a new tar archive, optionally using a different filesystem path.
#[context("Copying entry")]
pub(crate) fn copy_entry(
    mut entry: tar::Entry<impl std::io::Read>,
    dest: &mut tar::Builder<impl std::io::Write>,
    path: Option<&Path>,
) -> Result<()> {
    // Make copies of both the header and path, since that's required for the append APIs
    let path = if let Some(path) = path {
        path.to_owned()
    } else {
        (*entry.path()?).to_owned()
    };
    let mut header = entry.header().clone();
    if let Some(headers) = entry.pax_extensions()? {
        // Filter out `path` and `linkpath` from PAX extensions. The tar crate
        // will regenerate them from the (possibly remapped) path we pass to
        // append_data/append_link. Keeping the originals would override our
        // remap (e.g. /etc -> /usr/etc) since PAX headers take precedence
        // over basic tar header fields per POSIX.
        let mut extensions_to_keep = Vec::new();
        for ext_res in headers {
            let ext = ext_res?;
            let key = ext.key()?;
            if key != "path" && key != "linkpath" {
                extensions_to_keep.push((key, ext.value_bytes()));
            }
        }
        if !extensions_to_keep.is_empty() {
            dest.append_pax_extensions(extensions_to_keep)?;
        }
    }

    // Need to use the entry.link_name() not the header.link_name()
    // api as the header api does not handle long paths:
    // https://github.com/alexcrichton/tar-rs/issues/192
    match entry.header().entry_type() {
        tar::EntryType::Symlink => {
            let target = entry.link_name()?.ok_or_else(|| anyhow!("Invalid link"))?;
            // Sanity check UTF-8 here too.
            let target: &Utf8Path = (&*target).try_into()?;
            dest.append_link(&mut header, path, target)
        }
        tar::EntryType::Link => {
            let target = entry.link_name()?.ok_or_else(|| anyhow!("Invalid link"))?;
            let target: &Utf8Path = (&*target).try_into()?;
            // We need to also normalize the target in order to handle hardlinked files in /etc
            // where we remap /etc to /usr/etc.
            let target = remap_etc_path(target);
            dest.append_link(&mut header, path, &*target)
        }
        _ => dest.append_data(&mut header, path, entry),
    }
    .map_err(Into::into)
}

/// Configuration for tar layer commits.
#[derive(Debug, Default)]
#[non_exhaustive]
pub struct WriteTarOptions {
    /// Base ostree commit hash
    pub base: Option<String>,
    /// Enable SELinux labeling from the base commit
    /// Requires the `base` option.
    pub selinux: bool,
    /// Allow content not in /usr; this should be paired with ostree rootfs.transient = true
    pub allow_nonusr: bool,
    /// If true, do not move content in /var to /usr/share/factory/var.  This should be used
    /// with ostree v2024.3 or newer.
    pub retain_var: bool,
}

/// The result of writing a tar stream.
///
/// This includes some basic data on the number of files that were filtered
/// out because they were not in `/usr`.
#[derive(Debug, Default)]
pub struct WriteTarResult {
    /// The resulting OSTree commit SHA-256.
    pub commit: String,
    /// Number of paths in a prefix (e.g. `/var` or `/boot`) which were discarded.
    pub filtered: BTreeMap<String, u32>,
}

#[derive(Debug, PartialEq, Eq)]
enum NormalizedPathResult<'a> {
    Filtered(&'a str),
    Normal(Utf8PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct TarImportConfig {
    allow_nonusr: bool,
    remap_factory_var: bool,
}

// If a path starts with /etc or ./etc or etc, remap it to be usr/etc.
fn remap_etc_path(path: &Utf8Path) -> Cow<'_, Utf8Path> {
    let mut components = path.components();
    let Some(prefix) = components.next() else {
        return Cow::Borrowed(path);
    };
    let (prefix, first) = if matches!(prefix, Utf8Component::CurDir | Utf8Component::RootDir) {
        let Some(next) = components.next() else {
            return Cow::Borrowed(path);
        };
        (Some(prefix), next)
    } else {
        (None, prefix)
    };
    if first.as_str() == "etc" {
        let usr = Utf8Component::Normal("usr");
        Cow::Owned(
            prefix
                .into_iter()
                .chain([usr, first])
                .chain(components)
                .collect(),
        )
    } else {
        Cow::Borrowed(path)
    }
}

fn normalize_validate_path<'a>(
    path: &'a Utf8Path,
    config: &'_ TarImportConfig,
) -> Result<NormalizedPathResult<'a>> {
    // This converts e.g. `foo//bar/./baz` into `foo/bar/baz`.
    let mut components = path
        .components()
        .map(|part| {
            match part {
                // Convert absolute paths to relative
                camino::Utf8Component::RootDir => Ok(camino::Utf8Component::CurDir),
                // Allow ./ and regular parts
                camino::Utf8Component::Normal(_) | camino::Utf8Component::CurDir => Ok(part),
                // Barf on Windows paths as well as Unix path uplinks `..`
                _ => Err(anyhow!("Invalid path: {}", path)),
            }
        })
        .peekable();
    let mut ret = Utf8PathBuf::new();
    // Insert a leading `./` if not present
    if let Some(Ok(camino::Utf8Component::Normal(_))) = components.peek() {
        ret.push(camino::Utf8Component::CurDir);
    }
    let mut found_first = false;
    let mut excluded = false;
    for part in components {
        let part = part?;
        if excluded {
            return Ok(NormalizedPathResult::Filtered(part.as_str()));
        }
        if !found_first {
            if let Utf8Component::Normal(part) = part {
                found_first = true;
                match part {
                    // We expect all the OS content to live in usr in general
                    "usr" => ret.push(part),
                    // ostree has special support for /etc
                    "etc" => {
                        ret.push("usr/etc");
                    }
                    "var" => {
                        // Content in /var will get copied by a systemd tmpfiles.d unit
                        if config.remap_factory_var {
                            ret.push("usr/share/factory/var");
                        } else {
                            ret.push(part)
                        }
                    }
                    o if EXCLUDED_TOPLEVEL_PATHS.contains(&o) => {
                        // We don't want to actually drop the toplevel, but mark
                        // *children* of it as excluded.
                        excluded = true;
                        ret.push(part)
                    }
                    _ if config.allow_nonusr => ret.push(part),
                    _ => {
                        return Ok(NormalizedPathResult::Filtered(part));
                    }
                }
            } else {
                ret.push(part);
            }
        } else {
            ret.push(part);
        }
    }

    Ok(NormalizedPathResult::Normal(ret))
}

/// Perform various filtering on imported tar archives.
///  - Move /etc to /usr/etc
///  - Entirely drop files not in /usr
///
/// This also acts as a Rust "pre-parser" of the tar archive, hopefully
/// catching anything corrupt that might be exploitable from the C libarchive side.
/// Remember that we're parsing this while we're downloading it, and in order
/// to verify integrity we rely on the total sha256 of the blob, so all content
/// written before then must be considered untrusted.
pub(crate) fn filter_tar(
    src: impl std::io::Read,
    dest: impl std::io::Write,
    config: &TarImportConfig,
    tmpdir: &Dir,
) -> Result<BTreeMap<String, u32>> {
    let src = std::io::BufReader::new(src);
    let mut src = tar::Archive::new(src);
    let dest = BufWriter::new(dest);
    let mut dest = tar::Builder::new(dest);
    let mut filtered = BTreeMap::new();

    let ents = src.entries()?;

    tracing::debug!("Filtering tar; config={config:?}");

    // Lookaside data for dealing with hardlinked files into /sysroot; see below.
    let mut changed_sysroot_objects = HashMap::new();
    let mut new_sysroot_link_targets = HashMap::<Utf8PathBuf, Utf8PathBuf>::new();

    for entry in ents {
        let mut entry = entry?;
        let header = entry.header();
        let path = entry.path()?;
        let path: &Utf8Path = (&*path).try_into()?;
        // Force all paths to relative
        let path = path.strip_prefix("/").unwrap_or(path);

        let is_modified = header.mtime().unwrap_or_default() > 0;
        let is_regular = header.entry_type() == tar::EntryType::Regular;
        if path.strip_prefix(crate::tar::REPO_PREFIX).is_ok() {
            // If it's a modified file in /sysroot, it may be a target for future hardlinks.
            // In that case, we copy the data off to a temporary file.  Then the first hardlink
            // to it becomes instead the real file, and any *further* hardlinks refer to that
            // file instead.
            if is_modified && is_regular {
                tracing::debug!("Processing modified sysroot file {path}");
                // Create an O_TMPFILE (anonymous file) to use as a temporary store for the file data
                let mut tmpf = cap_tempfile::TempFile::new_anonymous(tmpdir)
                    .map(BufWriter::new)
                    .context("Creating tmpfile")?;
                let path = path.to_owned();
                let header = header.clone();
                std::io::copy(&mut entry, &mut tmpf)
                    .map_err(anyhow::Error::msg)
                    .context("Copying")?;
                let mut tmpf = tmpf.into_inner()?;
                tmpf.seek(std::io::SeekFrom::Start(0))?;
                // Cache this data, indexed by the file path
                changed_sysroot_objects.insert(path, (header, tmpf));
                continue;
            }
        } else if header.entry_type() == tar::EntryType::Link && is_modified {
            let target = header
                .link_name()?
                .ok_or_else(|| anyhow!("Invalid empty hardlink"))?;
            let target: &Utf8Path = (&*target).try_into()?;
            // Canonicalize to a relative path
            let target = path.strip_prefix("/").unwrap_or(target);
            // If this is a hardlink into /sysroot...
            if target.strip_prefix(crate::tar::REPO_PREFIX).is_ok() {
                // And we found a previously processed modified file there
                if let Some((mut header, data)) = changed_sysroot_objects.remove(target) {
                    tracing::debug!("Making {path} canonical for sysroot link {target}");
                    // Make *this* entry the canonical one, consuming the temporary file data
                    dest.append_data(&mut header, path, data)?;
                    // And cache this file path as the new link target
                    new_sysroot_link_targets.insert(target.to_owned(), path.to_owned());
                } else if let Some(real_target) = new_sysroot_link_targets.get(target) {
                    tracing::debug!("Relinking {path} to {real_target}");
                    // We found a 2nd (or 3rd, etc.) link into /sysroot; rewrite the link
                    // target to be the first file outside of /sysroot we found.
                    let mut header = header.clone();
                    dest.append_link(&mut header, path, real_target)?;
                } else {
                    tracing::debug!("Found unhandled modified link from {path} to {target}");
                }
                continue;
            }
        }

        let normalized = match normalize_validate_path(path, config)? {
            NormalizedPathResult::Filtered(path) => {
                tracing::trace!("Filtered: {path}");
                if let Some(v) = filtered.get_mut(path) {
                    *v += 1;
                } else {
                    filtered.insert(path.to_string(), 1);
                }
                continue;
            }
            NormalizedPathResult::Normal(path) => path,
        };

        copy_entry(entry, &mut dest, Some(normalized.as_std_path()))?;
    }
    dest.into_inner()?.flush()?;
    Ok(filtered)
}

/// Asynchronous wrapper for filter_tar()
#[context("Filtering tar stream")]
async fn filter_tar_async(
    src: impl AsyncRead + Send + 'static,
    media_type: oci_image::MediaType,
    mut dest: impl AsyncWrite + Send + Unpin,
    config: &TarImportConfig,
    repo_tmpdir: Dir,
) -> Result<BTreeMap<String, u32>> {
    let (tx_buf, mut rx_buf) = tokio::io::duplex(8192);
    // The source must be moved to the heap so we know it is stable for passing to the worker thread
    let src = Box::pin(src);
    let config = config.clone();
    let tar_transformer = crate::tokio_util::spawn_blocking_flatten(move || {
        let src = tokio_util::io::SyncIoBridge::new(src);
        let mut src = Decompressor::new(&media_type, src)?;
        let dest = tokio_util::io::SyncIoBridge::new(tx_buf);

        let r = filter_tar(&mut src, dest, &config, &repo_tmpdir);

        src.finish()?;

        Ok(r)
    });
    let copier = async move {
        let r = tokio::io::copy(&mut rx_buf, &mut dest).await;
        // If the destination stopped reading, this unblocks the transformer's writes
        drop(rx_buf);
        r
    };
    let (r, v) = tokio::join!(tar_transformer, copier);
    let _v: u64 = v?;
    r?
}

/// Commit the tar stream read from `fd`, and optionally point `refname` at the
/// commit.
///
/// This does what `ostree commit --tree=tar=... --tar-autocreate-parents
/// --no-bindings` does. The filter writing to `fd` may fail partway, and
/// libarchive may accept a tar cut off between two entries as complete. So the
/// commit is kept only once `filter_ok` says the filter finished.
fn commit_tar_from_fd(
    repo: &ostree::Repo,
    fd: OwnedFd,
    refname: Option<&str>,
    sepolicy_base: Option<&str>,
    filter_ok: tokio::sync::oneshot::Receiver<bool>,
) -> Result<String> {
    let cancellable = gio::Cancellable::NONE;
    let txn = repo.auto_transaction(cancellable)?;
    let modifier = sepolicy_base
        .map(|base| {
            let modifier =
                ostree::RepoCommitModifier::new(ostree::RepoCommitModifierFlags::NONE, None);
            modifier.set_sepolicy_from_commit(repo, base, cancellable)?;
            anyhow::Ok(modifier)
        })
        .transpose()
        .context("tar: Preparing sepolicy")?;

    let mtree = ostree::MutableTree::new();
    repo.write_archive_to_mtree_from_fd(
        fd.as_raw_fd(),
        &mtree,
        modifier.as_ref(),
        true,
        cancellable,
    )
    .context("Importing tar")?;
    // Close our end, so a filter still writing gets an error instead of blocking
    drop(fd);
    let root = repo.write_mtree(&mtree, cancellable)?;
    let root = root
        .downcast_ref::<ostree::RepoFile>()
        .ok_or_else(|| anyhow!("write_mtree didn't return a RepoFile"))?;
    let metadata = glib::VariantDict::new(None);
    metadata.insert("ostree.importer.version", env!("CARGO_PKG_VERSION"));
    let metadata = metadata.end();
    let commit = repo.write_commit(None, None, None, Some(&metadata), root, cancellable)?;

    // The sender is dropped without sending only if write_tar was dropped
    if !filter_ok.blocking_recv().unwrap_or(false) {
        // Dropping the guard aborts the transaction
        anyhow::bail!("tar filter failed");
    }
    if let Some(refname) = refname {
        repo.transaction_set_ref(None, refname, Some(&commit));
    }
    txn.commit(cancellable)?;
    Ok(commit.into())
}

/// Write the contents of a tarball as an ostree commit.
pub async fn write_tar(
    repo: &ostree::Repo,
    src: impl tokio::io::AsyncRead + Send + Unpin + 'static,
    media_type: oci_image::MediaType,
    refname: &str,
    options: Option<WriteTarOptions>,
) -> Result<WriteTarResult> {
    write_tar_impl(repo, src, media_type, Some(refname), options).await
}

/// Write the contents of a tarball as an ostree commit, optionally pointing
/// `refname` at the commit.
#[instrument(level = "debug", skip_all)]
pub(crate) async fn write_tar_impl(
    repo: &ostree::Repo,
    src: impl tokio::io::AsyncRead + Send + Unpin + 'static,
    media_type: oci_image::MediaType,
    refname: Option<&str>,
    options: Option<WriteTarOptions>,
) -> Result<WriteTarResult> {
    let options = options.unwrap_or_default();
    let import_config = TarImportConfig {
        allow_nonusr: options.allow_nonusr,
        remap_factory_var: !options.retain_var,
    };
    let repo_tmpdir = Dir::reopen_dir(&repo.dfd_borrow())?
        .open_dir("tmp")
        .context("Getting repo tmpdir")?;
    let sepolicy_base = options.base.filter(|_| options.selinux);

    // The filter writes the tar into this pipe, and libostree reads it on a
    // blocking thread.
    let (tar_tx, tar_rx) = tokio::net::unix::pipe::pipe()?;
    let tar_rx = tar_rx.into_blocking_fd()?;
    let (filter_ok_tx, filter_ok_rx) = tokio::sync::oneshot::channel();
    let commit = {
        let repo = repo.clone();
        let refname = refname.map(str::to_owned);
        crate::tokio_util::spawn_blocking_flatten(move || {
            commit_tar_from_fd(
                &repo,
                tar_rx,
                refname.as_deref(),
                sepolicy_base.as_deref(),
                filter_ok_rx,
            )
        })
    };
    let filtered = async move {
        let r = filter_tar_async(src, media_type, tar_tx, &import_config, repo_tmpdir).await;
        // The receiver is gone only if the commit already failed
        let _ = filter_ok_tx.send(r.is_ok());
        r
    };
    // Wait for both, so the transaction is over before we return
    match tokio::join!(filtered, commit) {
        (Ok(filtered), Ok(commit)) => Ok(WriteTarResult { commit, filtered }),
        (Err(e), Ok(_)) | (Ok(_), Err(e)) => Err(e),
        // A failed commit stops reading, which breaks the filter's pipe
        (Err(filter_err), Err(commit_err)) if is_broken_pipe(&filter_err) => Err(commit_err),
        (Err(filter_err), Err(_)) => Err(filter_err),
    }
}

/// Whether the error chain contains a broken pipe.
fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .any(|e| e.kind() == std::io::ErrorKind::BrokenPipe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cap_std_ext::cap_std;
    use oci_image::MediaType::ImageLayer;
    use std::io::Cursor;

    #[test]
    fn test_remap_etc() {
        // These shouldn't change. Test etc to verify we're not doing string matching.
        let unchanged = ["", "foo", "/etcc/foo", "../etc/baz"];
        for x in unchanged {
            similar_asserts::assert_eq!(x, remap_etc_path(x.into()).as_str());
        }
        // Verify all 3 forms of "./etc", "/etc" and "etc", and also test usage of
        // ".."" (should be unchanged) and "//" (will be normalized).
        for (p, expected) in [
            ("/etc/foo/../bar/baz", "/usr/etc/foo/../bar/baz"),
            ("etc/foo//bar", "usr/etc/foo/bar"),
            ("./etc/foo", "./usr/etc/foo"),
            ("etc", "usr/etc"),
        ] {
            similar_asserts::assert_eq!(remap_etc_path(p.into()).as_str(), expected);
        }
    }

    #[test]
    fn test_normalize_path() {
        let imp_default = &TarImportConfig {
            allow_nonusr: false,
            remap_factory_var: true,
        };
        let allow_nonusr = &TarImportConfig {
            allow_nonusr: true,
            remap_factory_var: true,
        };
        let composefs_and_new_ostree = &TarImportConfig {
            allow_nonusr: true,
            remap_factory_var: false,
        };
        let valid_all = &[
            ("/usr/bin/blah", "./usr/bin/blah"),
            ("usr/bin/blah", "./usr/bin/blah"),
            ("usr///share/.//blah", "./usr/share/blah"),
            ("var/lib/blah", "./usr/share/factory/var/lib/blah"),
            ("./var/lib/blah", "./usr/share/factory/var/lib/blah"),
            ("dev", "./dev"),
            ("/proc", "./proc"),
            ("./", "."),
        ];
        let valid_nonusr = &[("boot", "./boot"), ("opt/puppet/blah", "./opt/puppet/blah")];
        for &(k, v) in valid_all {
            let r = normalize_validate_path(k.into(), imp_default).unwrap();
            let r2 = normalize_validate_path(k.into(), allow_nonusr).unwrap();
            assert_eq!(r, r2);
            match r {
                NormalizedPathResult::Normal(r) => assert_eq!(r, v),
                NormalizedPathResult::Filtered(o) => panic!("Should not have filtered {o}"),
            }
        }
        for &(k, v) in valid_nonusr {
            let strict = normalize_validate_path(k.into(), imp_default).unwrap();
            assert!(
                matches!(strict, NormalizedPathResult::Filtered(_)),
                "Incorrect filter for {k}"
            );
            let nonusr = normalize_validate_path(k.into(), allow_nonusr).unwrap();
            match nonusr {
                NormalizedPathResult::Normal(r) => assert_eq!(r, v),
                NormalizedPathResult::Filtered(o) => panic!("Should not have filtered {o}"),
            }
        }
        let filtered = &["/run/blah", "/sys/foo", "/dev/somedev"];
        for &k in filtered {
            match normalize_validate_path(k.into(), imp_default).unwrap() {
                NormalizedPathResult::Filtered(_) => {}
                NormalizedPathResult::Normal(_) => {
                    panic!("{k} should be filtered")
                }
            }
        }
        let errs = &["usr/foo/../../bar"];
        for &k in errs {
            assert!(normalize_validate_path(k.into(), allow_nonusr).is_err());
            assert!(normalize_validate_path(k.into(), imp_default).is_err());
        }
        assert!(matches!(
            normalize_validate_path("var/lib/foo".into(), composefs_and_new_ostree).unwrap(),
            NormalizedPathResult::Normal(_)
        ));
    }

    #[tokio::test]
    async fn tar_filter() -> Result<()> {
        let tempd = tempfile::tempdir()?;
        let rootfs = &tempd.path().join("rootfs");

        std::fs::create_dir_all(rootfs.join("etc/systemd/system"))?;
        std::fs::write(rootfs.join("etc/systemd/system/foo.service"), "fooservice")?;
        std::fs::write(rootfs.join("blah"), "blah")?;
        let rootfs_tar_path = &tempd.path().join("rootfs.tar");
        let rootfs_tar = std::fs::File::create(rootfs_tar_path)?;
        let mut rootfs_tar = tar::Builder::new(rootfs_tar);
        rootfs_tar.append_dir_all(".", rootfs)?;
        let _ = rootfs_tar.into_inner()?;
        let mut dest = Vec::new();
        let src = tokio::io::BufReader::new(tokio::fs::File::open(rootfs_tar_path).await?);
        let cap_tmpdir = Dir::open_ambient_dir(&tempd, cap_std::ambient_authority())?;
        filter_tar_async(
            src,
            oci_image::MediaType::ImageLayer,
            &mut dest,
            &Default::default(),
            cap_tmpdir,
        )
        .await?;
        let dest = dest.as_slice();
        let mut final_tar = tar::Archive::new(Cursor::new(dest));
        let destdir = &tempd.path().join("destdir");
        final_tar.unpack(destdir)?;
        assert!(destdir.join("usr/etc/systemd/system/foo.service").exists());
        assert!(!destdir.join("blah").exists());
        Ok(())
    }

    /// Regression test: PAX `path` headers (used for non-ASCII filenames)
    /// must not bypass the /etc -> /usr/etc remap, since PAX takes
    /// precedence over basic tar headers per POSIX.
    #[tokio::test]
    async fn tar_filter_pax_etc_remap() -> Result<()> {
        let tempd = tempfile::tempdir()?;
        let src_tar_path = tempd.path().join("src.tar");
        let pax_path = "etc/ssl/certs/Főtanúsítvány.pem";

        // Build a tar with an explicit PAX `path` under etc/, matching how
        // Docker/BuildKit produces layers for non-ASCII filenames.
        {
            let mut builder = tar::Builder::new(std::fs::File::create(&src_tar_path)?);
            let data = b"cert";
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append_pax_extensions([("path", pax_path.as_bytes())].into_iter())?;
            builder.append_data(&mut header, pax_path, &data[..])?;
            builder.into_inner()?;
        }

        let mut dest = Vec::new();
        let src = tokio::io::BufReader::new(tokio::fs::File::open(&src_tar_path).await?);
        let cap_tmpdir = Dir::open_ambient_dir(&tempd, cap_std::ambient_authority())?;
        filter_tar_async(
            src,
            oci_image::MediaType::ImageLayer,
            &mut dest,
            &Default::default(),
            cap_tmpdir,
        )
        .await?;

        // Check the raw PAX headers in the output. We cannot use unpack()
        // because the Rust tar crate resolves PAX-vs-GNU conflicts
        // differently than libarchive/ostree (which gives PAX precedence).
        let mut found_remapped = false;
        let mut archive = tar::Archive::new(Cursor::new(dest.as_slice()));
        for entry in archive.entries()? {
            let mut entry = entry?;
            let entry_path = entry.path()?;
            let entry_path = entry_path.to_string_lossy();
            let entry_path = entry_path.trim_start_matches("./");
            if entry_path == format!("usr/{pax_path}") {
                found_remapped = true;
            }
            if let Some(pax) = entry.pax_extensions()? {
                for ext_res in pax {
                    let ext = ext_res?;
                    if let Ok("path" | "linkpath") = ext.key() {
                        let value = String::from_utf8_lossy(ext.value_bytes());
                        let clean = value.trim_start_matches("./").trim_end_matches('\0');
                        assert!(
                            !clean.starts_with("etc/") && clean != "etc",
                            "PAX header still contains unremapped /etc path: {value}"
                        );
                    }
                }
            }
        }
        assert!(
            found_remapped,
            "Expected remapped file at usr/{pax_path} not found in output"
        );
        Ok(())
    }

    fn header(kind: tar::EntryType, mode: u32) -> tar::Header {
        let mut h = tar::Header::new_ustar();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_size(0);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h
    }

    /// Append a regular file, with its xattrs as PAX records.
    fn append_file(
        tar: &mut tar::Builder<Vec<u8>>,
        path: &str,
        data: &[u8],
        xattrs: &[(&str, &[u8])],
    ) -> Result<()> {
        if !xattrs.is_empty() {
            let mut pax = Vec::new();
            for (k, v) in xattrs {
                // A record is "LEN KEY=VALUE\n", where LEN counts its own digits
                let rest = format!(" SCHILY.xattr.{k}=").len() + v.len() + 1;
                let mut digits = 1;
                while (digits + rest).to_string().len() != digits {
                    digits += 1;
                }
                pax.extend_from_slice(format!("{} SCHILY.xattr.{k}=", digits + rest).as_bytes());
                pax.extend_from_slice(v);
                pax.push(b'\n');
            }
            let mut h = header(tar::EntryType::XHeader, 0o644);
            h.set_path("PaxHeader")?;
            h.set_size(pax.len().try_into()?);
            h.set_cksum();
            tar.append(&h, pax.as_slice())?;
        }
        let mut h = header(tar::EntryType::Regular, 0o755);
        h.set_size(data.len().try_into()?);
        tar.append_data(&mut h, path, data)?;
        Ok(())
    }

    fn append_link(
        tar: &mut tar::Builder<Vec<u8>>,
        kind: tar::EntryType,
        path: &str,
        target: &str,
    ) -> Result<()> {
        let mut h = header(kind, 0o777);
        tar.append_link(&mut h, path, target)?;
        Ok(())
    }

    /// A layer with hard links, symlinks, xattrs, and files whose parent
    /// directories aren't in the tar.
    fn test_layer() -> Result<Vec<u8>> {
        use tar::EntryType::{Link, Symlink};
        let mut tar = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Directory, 0o700);
        tar.append_data(&mut h, "usr/lib/", std::io::empty())?;
        append_file(&mut tar, "usr/bin/hello", b"hello", &[])?;
        append_file(
            &mut tar,
            "usr/lib/data",
            b"data",
            &[("user.test", b"value")],
        )?;
        append_link(&mut tar, Link, "usr/lib/data-link", "usr/lib/data")?;
        append_link(&mut tar, Symlink, "usr/lib/sym", "data")?;
        append_file(&mut tar, "etc/foo.conf", b"conf", &[])?;
        Ok(tar.into_inner()?)
    }

    fn new_repo(td: &tempfile::TempDir) -> Result<ostree::Repo> {
        use std::os::fd::AsFd;
        let dir = Dir::open_ambient_dir(td.path(), cap_std::ambient_authority())?;
        let mode = ostree::RepoMode::Archive;
        Ok(ostree::Repo::create_at_dir(
            dir.as_fd(),
            "repo",
            mode,
            None,
        )?)
    }

    fn ostree_cmd(td: &tempfile::TempDir) -> std::process::Command {
        let mut c = std::process::Command::new("ostree");
        c.arg(format!("--repo={}", td.path().join("repo").display()));
        c
    }

    /// Commit a layer with the `ostree` CLI, the way write_tar used to.
    async fn cli_commit(
        td: &tempfile::TempDir,
        repo: &ostree::Repo,
        layer: &[u8],
        sepolicy: Option<&Path>,
    ) -> Result<String> {
        let mut filtered = Vec::new();
        let config = TarImportConfig {
            allow_nonusr: false,
            remap_factory_var: true,
        };
        let repo_tmpdir = Dir::reopen_dir(&repo.dfd_borrow())?.open_dir("tmp")?;
        let src = Cursor::new(layer.to_vec());
        filter_tar_async(src, ImageLayer, &mut filtered, &config, repo_tmpdir).await?;
        let tarpath = td.path().join("filtered.tar");
        std::fs::write(&tarpath, &filtered)?;
        let mut c = ostree_cmd(td);
        c.args([
            "commit",
            "--no-bindings",
            "--tar-autocreate-parents",
            "--orphan",
        ])
        .arg(format!("--tree=tar={}", tarpath.display()));
        if let Some(sepolicy) = sepolicy {
            c.arg("--selinux-policy").arg(sepolicy);
        }
        let out = c.output()?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "ostree commit failed: {stderr}");
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    }

    /// The checksums of a commit's root directory, which cover all its content.
    fn root_checksums(repo: &ostree::Repo, rev: &str) -> Result<(String, String)> {
        let (root, _) = repo.read_commit(rev, gio::Cancellable::NONE)?;
        let root = root.downcast::<ostree::RepoFile>().unwrap();
        root.ensure_resolved()?;
        let contents = root.tree_get_contents_checksum().unwrap();
        let meta = root.tree_get_metadata_checksum().unwrap();
        Ok((contents.into(), meta.into()))
    }

    /// The xattrs of a file in a commit, as text.
    fn file_xattrs(repo: &ostree::Repo, rev: &str, path: &str) -> Result<String> {
        use ostree::prelude::FileExt;
        let (root, _) = repo.read_commit(rev, gio::Cancellable::NONE)?;
        let f = root.resolve_relative_path(path);
        let f = f.downcast::<ostree::RepoFile>().unwrap();
        f.ensure_resolved()?;
        let (_, _, xattrs) = repo.load_file(&f.checksum(), gio::Cancellable::NONE)?;
        Ok(xattrs.to_string())
    }

    #[tokio::test]
    async fn write_tar_matches_ostree_commit() -> Result<()> {
        let host_policy = Path::new("/etc/selinux/targeted/contexts/files/file_contexts");
        let layer = test_layer()?;
        for selinux in [false, true] {
            if selinux && !host_policy.exists() {
                eprintln!("skipping SELinux: no policy in /etc/selinux");
                continue;
            }
            let td = tempfile::tempdir()?;
            let repo = new_repo(&td)?;
            // A base commit holding the host's policy, in usr/etc/selinux
            let policyroot = td.path().join("policyroot");
            if selinux {
                std::fs::create_dir_all(policyroot.join("usr/etc"))?;
                let st = std::process::Command::new("cp")
                    .args(["-a", "/etc/selinux"])
                    .arg(policyroot.join("usr/etc/"))
                    .status()?;
                assert!(st.success());
                let st = ostree_cmd(&td)
                    .args(["commit", "--branch=base"])
                    .arg(format!("--tree=dir={}", policyroot.display()))
                    .stdout(std::process::Stdio::null())
                    .status()?;
                assert!(st.success());
            }
            let options = WriteTarOptions {
                base: selinux.then(|| "base".into()),
                selinux,
                ..Default::default()
            };

            let src = Cursor::new(layer.clone());
            let new = write_tar(&repo, src, ImageLayer, "new", Some(options)).await?;
            assert_eq!(repo.resolve_rev("new", false)?.unwrap(), new.commit);
            let sepolicy = selinux.then_some(policyroot.as_path());
            let old = cli_commit(&td, &repo, &layer, sepolicy).await?;
            assert_eq!(
                root_checksums(&repo, &new.commit)?,
                root_checksums(&repo, &old)?
            );
            let xattrs = file_xattrs(&repo, &new.commit, "usr/lib/data")?;
            assert!(xattrs.contains("user.test"), "{xattrs}");
            assert_eq!(xattrs.contains("security.selinux"), selinux, "{xattrs}");

            let (commit, _) = repo.load_commit(&new.commit)?;
            assert!(ostree::commit_get_parent(&commit).is_none());
            let metadata = glib::VariantDict::new(Some(&commit.child_value(0)));
            let version = metadata.lookup::<String>("ostree.importer.version")?;
            assert_eq!(version.as_deref(), Some(env!("CARGO_PKG_VERSION")));
            assert!(!metadata.contains("ostree.ref-binding"));
        }
        Ok(())
    }

    /// A failed filter or import returns its own error, and sets no ref.
    #[tokio::test]
    async fn write_tar_error() -> Result<()> {
        // The tar crate refuses to write `..`, so set the name directly
        let mut bad_path = tar::Builder::new(Vec::new());
        append_file(&mut bad_path, "usr/bin/hello", b"hello", &[])?;
        let mut h = header(tar::EntryType::Regular, 0o644);
        let name = b"usr/../escape";
        h.as_old_mut().name[..name.len()].copy_from_slice(name);
        h.set_cksum();
        bad_path.append(&h, std::io::empty())?;
        append_file(&mut bad_path, "usr/bin/after", b"after", &[])?;

        // libostree rejects the FIFO while the filter is still writing the big
        // file, so the filter gets a broken pipe
        let mut fifo = tar::Builder::new(Vec::new());
        let mut h = header(tar::EntryType::Fifo, 0o644);
        fifo.append_data(&mut h, "usr/lib/fifo", std::io::empty())?;
        append_file(&mut fifo, "usr/lib/big", &vec![0u8; 4 << 20], &[])?;

        for (layer, expected) in [(bad_path, "Invalid path"), (fifo, "Unsupported file type")] {
            let td = tempfile::tempdir()?;
            let repo = new_repo(&td)?;
            let src = Cursor::new(layer.into_inner()?);
            let r = write_tar(&repo, src, ImageLayer, "bad", None).await;
            let e = format!("{:#}", r.unwrap_err());
            assert!(e.contains(expected), "{e}");
            assert!(!e.contains("Broken pipe"), "{e}");
            assert!(repo.resolve_rev("bad", true)?.is_none());
            // The failed import didn't leave a transaction behind
            let src = Cursor::new(test_layer()?);
            write_tar(&repo, src, ImageLayer, "good", None).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn write_tar_without_ref() -> Result<()> {
        let td = tempfile::tempdir()?;
        let repo = new_repo(&td)?;
        let src = Cursor::new(test_layer()?);
        let r = write_tar_impl(&repo, src, ImageLayer, None, None).await?;
        assert!(repo.list_refs(None, gio::Cancellable::NONE)?.is_empty());
        let (commit, _) = repo.load_commit(&r.commit)?;
        assert!(ostree::commit_get_parent(&commit).is_none());
        Ok(())
    }
}
