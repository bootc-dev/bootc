use std::collections::BTreeMap;

use anyhow::{Context as _, Result};
use canon_json::CanonJsonSerialize as _;
use cap_std_ext::{cap_std::fs::Dir, dirext::CapStdExtDirExt as _};
use fn_error_context::context;
use ostree_ext::{container as ostree_container, oci_spec};
use serde::Serialize;

use super::SELinuxFinalState;

/// Path to initially deployed version information
pub(crate) const BOOTC_ALEPH_PATH: &str = ".bootc-aleph.json";

/// The "aleph" version information is injected into /root/.bootc-aleph.json
/// and contains the image ID that was initially used to install.  This can
/// be used to trace things like the specific version of `mkfs.ext4` or
/// kernel version that was used.
#[derive(Debug, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) struct InstallAleph {
    /// Digested pull spec for installed image
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) image: Option<String>,
    /// The manifest digest of the installed image
    pub(crate) digest: String,
    /// The target image reference, used for subsequent updates
    #[serde(rename = "target-image")]
    pub(crate) target_image: String,
    /// The OCI image labels from the installed image
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) labels: BTreeMap<String, String>,
    /// The version number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<String>,
    /// When the image was created: its manifest's `created` annotation, else
    /// the `created` field of its config
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) timestamp: Option<chrono::DateTime<chrono::Utc>>,
    /// The `uname -r` of the kernel doing the installation
    pub(crate) kernel: String,
    /// The state of SELinux at install time
    pub(crate) selinux: String,
}

impl InstallAleph {
    /// Create aleph data from an image's references, manifest digest,
    /// manifest and config, without depending on how the image was stored.
    ///
    /// `src_image` and `target_image` are image names without a transport
    /// (`ImageReference::name`), so a temporary local source under `/tmp` is
    /// recognized and left out.
    #[context("Creating aleph data")]
    pub(crate) fn new(
        src_image: &str,
        target_image: &str,
        digest: &oci_spec::image::Digest,
        manifest: &oci_spec::image::ImageManifest,
        config: &oci_spec::image::ImageConfiguration,
        selinux_state: &SELinuxFinalState,
    ) -> Result<Self> {
        let uname = rustix::system::uname();
        let oci_labels = crate::status::labels_of_config(config);
        let timestamp = crate::status::image_created(manifest, config);
        let labels: BTreeMap<String, String> = oci_labels
            .map(|l| l.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default();
        // When installing via osbuild, the source image is usually a
        // temporary local container storage path (e.g. `/tmp/...`) which is not useful.
        let image = if src_image.starts_with("/tmp") {
            tracing::debug!("Not serializing the source imageref as it's a local temporary image.");
            None
        } else {
            Some(src_image.to_owned())
        };
        let r = InstallAleph {
            image,
            target_image: target_image.to_owned(),
            digest: digest.to_string(),
            labels,
            version: ostree_container::version_for_config(config).map(ToOwned::to_owned),
            timestamp,
            kernel: uname.release().to_str()?.to_string(),
            selinux: selinux_state.to_aleph().to_string(),
        };
        Ok(r)
    }

    /// Serialize to a file in the target root.
    pub(crate) fn write_to(&self, root: &Dir) -> Result<()> {
        root.atomic_replace_with(BOOTC_ALEPH_PATH, |f| {
            anyhow::Ok(self.to_canon_json_writer(f)?)
        })
        .context("Writing aleph version")
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::str::FromStr;

    use oci_spec::image::{
        ANNOTATION_CREATED, ANNOTATION_VERSION, ConfigBuilder, Descriptor,
        ImageConfigurationBuilder, ImageManifestBuilder, MediaType, SCHEMA_VERSION,
    };

    use super::*;

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const SOURCE: &str = "quay.io/example/os:latest";
    const TARGET: &str = "quay.io/example/os:stable";
    const CONFIG_CREATED: &str = "2026-11-30T12:00:00Z";
    const MANIFEST_CREATED: &str = "2026-11-30T12:00:05Z";

    #[test]
    fn test_new() {
        struct Case {
            name: &'static str,
            /// `None` builds an image config with no `config` section at all.
            labels: Option<&'static [(&'static str, &'static str)]>,
            /// The manifest's `created` annotation.
            annotation_created: Option<&'static str>,
            /// The config's `created` field.
            created: Option<&'static str>,
            src_image: &'static str,
            image: Option<&'static str>,
            version: Option<&'static str>,
            timestamp: Option<&'static str>,
            keys: &'static [&'static str],
        }
        let cases = [
            Case {
                name: "all labels",
                labels: Some(&[
                    ("containers.bootc", "1"),
                    (ANNOTATION_VERSION, "44.20261130.0"),
                ]),
                annotation_created: None,
                created: Some(CONFIG_CREATED),
                src_image: SOURCE,
                image: Some(SOURCE),
                version: Some("44.20261130.0"),
                timestamp: Some(CONFIG_CREATED),
                keys: &[
                    "digest",
                    "image",
                    "kernel",
                    "labels",
                    "selinux",
                    "target-image",
                    "timestamp",
                    "version",
                ],
            },
            Case {
                name: "manifest annotation sets the timestamp",
                labels: Some(&[]),
                annotation_created: Some(MANIFEST_CREATED),
                created: Some(CONFIG_CREATED),
                src_image: SOURCE,
                image: Some(SOURCE),
                version: None,
                timestamp: Some(MANIFEST_CREATED),
                keys: &[
                    "digest",
                    "image",
                    "kernel",
                    "selinux",
                    "target-image",
                    "timestamp",
                ],
            },
            Case {
                name: "no config omits optional fields",
                labels: None,
                annotation_created: None,
                created: None,
                src_image: SOURCE,
                image: Some(SOURCE),
                version: None,
                timestamp: None,
                keys: &["digest", "image", "kernel", "selinux", "target-image"],
            },
            Case {
                name: "temporary source is dropped",
                labels: Some(&[]),
                annotation_created: None,
                created: None,
                src_image: "/tmp/osbuild-store/image",
                image: None,
                version: None,
                timestamp: None,
                keys: &["digest", "kernel", "selinux", "target-image"],
            },
        ];
        for case in cases {
            let mut manifest = ImageManifestBuilder::default()
                .schema_version(SCHEMA_VERSION)
                .config(Descriptor::new(
                    MediaType::ImageConfig,
                    0,
                    oci_spec::image::Digest::from_str(DIGEST).unwrap(),
                ))
                .layers(Vec::<Descriptor>::new());
            if let Some(created) = case.annotation_created {
                manifest = manifest.annotations(HashMap::from([(
                    ANNOTATION_CREATED.to_owned(),
                    created.to_owned(),
                )]));
            }
            let manifest = manifest.build().unwrap();

            let mut config = ImageConfigurationBuilder::default();
            if let Some(labels) = case.labels {
                let labels: HashMap<String, String> = labels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect();
                config = config.config(ConfigBuilder::default().labels(labels).build().unwrap());
            }
            if let Some(created) = case.created {
                config = config.created(created);
            }
            let config = config.build().unwrap();

            let digest: oci_spec::image::Digest = DIGEST.parse().unwrap();
            let aleph = InstallAleph::new(
                case.src_image,
                TARGET,
                &digest,
                &manifest,
                &config,
                &SELinuxFinalState::Disabled,
            )
            .unwrap();

            let name = case.name;
            assert_eq!(aleph.image.as_deref(), case.image, "{name}");
            assert_eq!(aleph.target_image, TARGET, "{name}");
            assert_eq!(aleph.digest, DIGEST, "{name}");
            assert_eq!(aleph.version.as_deref(), case.version, "{name}");
            assert_eq!(
                aleph.timestamp,
                case.timestamp.map(|t| t.parse().unwrap()),
                "{name}"
            );
            let labels: BTreeMap<String, String> = case
                .labels
                .unwrap_or_default()
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(aleph.labels, labels, "{name}");
            assert_eq!(aleph.selinux, "disabled", "{name}");
            assert!(!aleph.kernel.is_empty(), "{name}");

            let value = serde_json::to_value(&aleph).unwrap();
            let mut keys: Vec<&str> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, case.keys, "{name}");
        }
    }
}
