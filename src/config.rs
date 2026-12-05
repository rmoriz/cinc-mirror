//! Configuration model for `mirror.toml`.
//!
//! The file is the single source of truth for what is mirrored: every project
//! is an explicit policy and every target is named. Unknown keys are errors so
//! a typo cannot silently widen or narrow a run.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::de::{self, SeqAccess, Unexpected, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

use crate::version::{Version, VersionGlob};

/// Name of the configuration file discovered in the working directory when no
/// explicit path is given.
pub const DEFAULT_CONFIG_FILE: &str = "mirror.toml";

/// Errors raised while loading, validating or overriding configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("cannot read config file {}: {source}", path.display())]
    Read {
        /// Path that was opened.
        path: PathBuf,
        /// Underlying I/O failure.
        #[source]
        source: std::io::Error,
    },

    /// The configuration file is not valid TOML for this schema.
    #[error("cannot parse config file {}: {source}", path.display())]
    Parse {
        /// Path that was parsed.
        path: PathBuf,
        /// Parser failure with the offending key and location.
        #[source]
        source: toml::de::Error,
    },

    /// Two project policies share an id.
    #[error("duplicate policy id `{0}`")]
    DuplicatePolicyId(String),

    /// Two targets share a name.
    #[error("duplicate target name `{0}`")]
    DuplicateTargetName(String),

    /// A required string field is blank.
    #[error("{context}: field `{field}` must not be empty")]
    EmptyField {
        /// Section or policy the field belongs to.
        context: String,
        /// Field name as written in the file.
        field: &'static str,
    },

    /// `platform_versions` names a platform the policy does not select.
    #[error(
        "policy `{policy_id}`: platform_versions references platform `{platform}` \
         which is not listed in platforms"
    )]
    PlatformVersionForUnlistedPlatform {
        /// Policy that owns the entry.
        policy_id: String,
        /// Platform key missing from `platforms`.
        platform: String,
    },

    /// A version bound is not dot-separated numeric segments.
    #[error(
        "invalid version bound `{value}`: expected dot-separated numeric segments \
         such as `19.4.46`"
    )]
    InvalidVersionBound {
        /// Rejected value.
        value: String,
    },

    /// A version glob contains something other than segments, `*` or `?`.
    #[error(
        "invalid version glob `{value}`: expected dot-separated numeric segments, \
         `*` or `?`"
    )]
    InvalidVersionGlob {
        /// Rejected value.
        value: String,
    },

    /// A policy's lower bound sorts above its upper bound.
    #[error("{context}: min_version `{min}` is above max_version `{max}`")]
    MinAboveMax {
        /// Policy the bounds belong to.
        context: String,
        /// Lower bound.
        min: String,
        /// Upper bound.
        max: String,
    },

    /// `--set` used a key the configuration does not expose.
    #[error("unknown --set key `{0}`")]
    UnknownSetKey(String),

    /// `--set` received a value that is not `<key>=<value>`.
    #[error("invalid --set override `{0}`: expected <key>=<value>")]
    InvalidOverride(String),

    /// `--set` received a value that does not parse for its key.
    #[error("invalid value `{value}` for --set key `{key}`: expected {expected}")]
    InvalidSetValue {
        /// Key as written on the command line.
        key: String,
        /// Value as written on the command line.
        value: String,
        /// Form the value should have, for the message.
        expected: &'static str,
    },

    /// `--set transport` named a transport that does not exist.
    #[error("invalid transport `{0}`: expected ftp, ftps or https")]
    InvalidTransport(String),

    /// A target contradicts its kind or lacks a required field.
    #[error("target `{name}` is invalid: {reason}")]
    InvalidTarget {
        /// Target name.
        name: String,
        /// What is wrong, phrased for the operator.
        reason: String,
    },

    /// `metadata_transport` is not `https`.
    #[error("metadata_transport must be `https`")]
    MetadataTransportNotHttps,

    /// A numeric setting is zero where at least one is required.
    #[error("`{field}` must be greater than zero")]
    ZeroValue {
        /// Key of the setting, e.g. `concurrency`.
        field: &'static str,
    },
}

/// Payload transports, in ladder order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    /// Plain FTP.
    Ftp,
    /// FTP over TLS.
    Ftps,
    /// HTTPS, the only transport metadata is fetched over.
    Https,
}

impl fmt::Display for TransportKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ftp => "ftp",
            Self::Ftps => "ftps",
            Self::Https => "https",
        })
    }
}

impl FromStr for TransportKind {
    type Err = ConfigError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "ftp" => Ok(Self::Ftp),
            "ftps" => Ok(Self::Ftps),
            "https" => Ok(Self::Https),
            other => Err(ConfigError::InvalidTransport(other.to_string())),
        }
    }
}

/// An exact allow-list or the `*` wildcard.
///
/// Serialises as `"*"` or an array of values, matching the TOML spelling.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Selection {
    /// Every value is allowed; spelled `"*"`.
    #[default]
    All,
    /// Only the listed values are allowed.
    Only(Vec<String>),
}

impl Selection {
    /// Whether every value is allowed.
    #[must_use]
    pub fn is_all(&self) -> bool {
        match self {
            Self::All => true,
            Self::Only(values) => values.iter().any(|value| value == "*"),
        }
    }

    /// Whether `value` is allowed by this selection.
    #[must_use]
    pub fn allows(&self, value: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(values) => values.iter().any(|item| item == "*" || item == value),
        }
    }
}

impl fmt::Display for Selection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => formatter.write_str("*"),
            Self::Only(values) => formatter.write_str(&values.join(",")),
        }
    }
}

impl Serialize for Selection {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::All => serializer.serialize_str("*"),
            Self::Only(values) => values.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for Selection {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SelectionVisitor;

        impl<'de> Visitor<'de> for SelectionVisitor {
            type Value = Selection;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("`\"*\"` or an array of names")
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if value == "*" {
                    Ok(Selection::All)
                } else {
                    Err(E::invalid_value(Unexpected::Str(value), &self))
                }
            }

            fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                while let Some(value) = sequence.next_element::<String>()? {
                    values.push(value);
                }
                Ok(Selection::Only(values))
            }
        }

        deserializer.deserialize_any(SelectionVisitor)
    }
}

/// Ledger branch and remote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LedgerConfig {
    /// Branch the ledger commits are written to.
    pub branch: String,
    /// Git remote the ledger branch is pushed to.
    pub remote: String,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        Self {
            branch: "ledger".to_string(),
            remote: "origin".to_string(),
        }
    }
}

/// Where incident issues are filed.
///
/// `api_base` is the GitHub-compatible API root. It exists as configuration so
/// tests and a GitHub Enterprise installation can point at a local endpoint
/// without changing the code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IncidentConfig {
    /// API root, e.g. `https://api.github.com`.
    pub api_base: String,
    /// Projects whose arch collisions are not opened as incidents.
    ///
    /// Upstream occasionally publishes two files under one descriptive tag (for
    /// example a `.msi` and an `.appx`). That is a packaging alias, not a
    /// tampered download, and the latecomer publishes under a digest-qualified
    /// tag either way; listing the project here additionally keeps the
    /// collision out of the ledger, the alerts and the issue tracker.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore_arch_collisions: Vec<String>,
}

impl IncidentConfig {
    /// Whether an arch collision for `project` should not be recorded.
    #[must_use]
    pub fn ignores_arch_collision(&self, project: &str) -> bool {
        self.ignore_arch_collisions
            .iter()
            .any(|value| value == project)
    }
}

impl Default for IncidentConfig {
    fn default() -> Self {
        Self {
            api_base: "https://api.github.com".to_string(),
            ignore_arch_collisions: Vec::new(),
        }
    }
}

/// How a deleted OCI publication is removed from a registry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeleteMode {
    /// `packages-api` on GHCR and `registry` everywhere else.
    #[default]
    Auto,
    /// The distribution API, which GHCR answers with `405`.
    Registry,
    /// The GitHub Packages API, the only delete path GHCR accepts.
    #[serde(rename = "packages-api")]
    PackagesApi,
}

impl fmt::Display for DeleteMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Registry => "registry",
            Self::PackagesApi => "packages-api",
        })
    }
}

impl FromStr for DeleteMode {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "auto" => Ok(Self::Auto),
            "registry" => Ok(Self::Registry),
            "packages-api" => Ok(Self::PackagesApi),
            other => Err(format!(
                "invalid delete mode `{other}`: expected auto, registry or packages-api"
            )),
        }
    }
}

/// Deserialise a [`DeleteMode`] through its [`FromStr`] implementation.
fn deserialize_delete_mode<'de, D>(deserializer: D) -> Result<DeleteMode, D::Error>
where
    D: Deserializer<'de>,
{
    let value = String::deserialize(deserializer)?;
    value.parse().map_err(de::Error::custom)
}

/// Which OCI publications the mirror keeps.
///
/// A publication is kept exactly while a policy still selects it; everything
/// else in the crawl scope is deleted. Off by default, so an existing
/// `mirror.toml` keeps publishing without ever deleting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    /// Delete publications the policy no longer selects.
    pub prune: bool,
    /// How a pruned publication is deleted.
    #[serde(deserialize_with = "deserialize_delete_mode")]
    pub delete: DeleteMode,
    /// GitHub-compatible API root for the packages delete path.
    ///
    /// Like [`IncidentConfig::api_base`] it exists so a GitHub Enterprise
    /// installation or a test can point somewhere else.
    pub api_base: String,
    /// Deletions allowed per target and run; the rest waits for the next run.
    pub max_deletions: usize,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            prune: false,
            delete: DeleteMode::Auto,
            api_base: "https://api.github.com".to_string(),
            max_deletions: 2000,
        }
    }
}

/// One mirrored project, scoped to a channel and an allow-list of versions,
/// platforms and architectures.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectPolicy {
    /// Stable identifier used by `--set` and in error messages.
    pub id: String,
    /// Upstream project name as it appears in the Cinc channels.
    pub project: String,
    /// Channel whose index is crawled, e.g. `stable`.
    pub channel: String,
    /// Oldest version the policy keeps, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_version: Option<String>,
    /// Newest version the policy keeps, inclusive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_version: Option<String>,
    /// Version globs the policy keeps; empty means every version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    /// Keep every version the channel advertises and ignore the global floor.
    #[serde(default)]
    pub all_versions: bool,
    /// Platforms the policy keeps.
    #[serde(default)]
    pub platforms: Selection,
    /// Per-platform version allow-lists, keyed by platform name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub platform_versions: BTreeMap<String, Vec<String>>,
    /// Architectures the policy keeps.
    #[serde(default)]
    pub arches: Selection,
    /// Whether the policy contributes to a run.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl ProjectPolicy {
    /// A policy with an id and otherwise empty scope, ready for `--set` to
    /// complete it.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            project: String::new(),
            channel: String::new(),
            min_version: None,
            max_version: None,
            versions: Vec::new(),
            all_versions: false,
            platforms: Selection::All,
            platform_versions: BTreeMap::new(),
            arches: Selection::All,
            enabled: true,
        }
    }

    /// Set the upstream project name.
    #[must_use]
    pub fn with_project(mut self, project: impl Into<String>) -> Self {
        self.project = project.into();
        self
    }

    /// Set the channel to crawl.
    #[must_use]
    pub fn with_channel(mut self, channel: impl Into<String>) -> Self {
        self.channel = channel.into();
        self
    }

    fn set_field(&mut self, field: &str, value: &str, key: &str) -> Result<(), ConfigError> {
        match field {
            "project" => {
                self.project = non_empty_value(key, value, "a non-empty project name")?;
            }
            "channel" => {
                self.channel = non_empty_value(key, value, "a non-empty channel name")?;
            }
            "min_version" => self.min_version = Some(checked_version_bound(value)?),
            "max_version" => self.max_version = Some(checked_version_bound(value)?),
            "versions" => {
                let values = parse_list(key, value)?;
                for glob in &values {
                    parse_version_glob(glob)?;
                }
                self.versions = values;
            }
            "all_versions" => self.all_versions = parse_bool(key, value)?,
            "platforms" => self.platforms = parse_selection(key, value)?,
            "arches" => self.arches = parse_selection(key, value)?,
            "enabled" => self.enabled = parse_bool(key, value)?,
            _ => return Err(ConfigError::UnknownSetKey(key.to_string())),
        }
        Ok(())
    }
}

/// What kind of target receives artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    /// An OCI registry, published through the registry API.
    Oci,
    /// An rsync destination: `ssh://`, `rsync://` or a local path.
    Rsync,
}

impl fmt::Display for TargetKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Oci => "oci",
            Self::Rsync => "rsync",
        })
    }
}

/// How a target authenticates.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetAuth {
    /// Docker credentials, from `$DOCKER_CONFIG` or `~/.docker/config.json`.
    Docker,
    /// Username from the environment and password from the environment or
    /// `password_file`.
    Basic,
    /// Pre-issued token from the target's environment.
    Bearer,
    /// No credentials.
    #[default]
    Anonymous,
    /// SSH private key named by `identity_file`.
    #[serde(rename = "ssh-key")]
    SshKey,
    /// Unauthenticated rsync daemon.
    Daemon,
}

impl fmt::Display for TargetAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Docker => "docker",
            Self::Basic => "basic",
            Self::Bearer => "bearer",
            Self::Anonymous => "anonymous",
            Self::SshKey => "ssh-key",
            Self::Daemon => "daemon",
        })
    }
}

/// One publication target.
///
/// Credential material itself is never stored here; `auth` selects where it is
/// read from at use time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetConfig {
    /// Unique name used in logs, the ledger and target environment variables.
    pub name: String,
    /// What the target publishes to.
    pub kind: TargetKind,
    /// Whether a run publishes to this target.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// OCI registry host, e.g. `ghcr.io`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<String>,
    /// Repository namespace below the registry, e.g. `rmoriz/cinc-mirror`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// rsync destination: `ssh://`, `rsync://` or a local path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// How credentials are obtained at use time.
    #[serde(default)]
    pub auth: TargetAuth,
    /// Per-target upload cap such as `40MiB/s`; absent means no cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bandwidth: Option<String>,
    /// SSH private key for `ssh-key` authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<PathBuf>,
    /// File holding the password for `basic` or `daemon` authentication.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
}

impl TargetConfig {
    /// Validate fields that depend on the target kind.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::EmptyField`] for a blank name and
    /// [`ConfigError::InvalidTarget`] when the field a kind requires is
    /// missing or the auth mode does not fit the address form.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::EmptyField {
                context: "target".to_string(),
                field: "name",
            });
        }

        match self.kind {
            TargetKind::Oci => {
                if trim_optional(self.registry.as_deref()).is_none() {
                    return Err(invalid_target(&self.name, "oci targets require `registry`"));
                }
                if trim_optional(self.namespace.as_deref()).is_none() {
                    return Err(invalid_target(
                        &self.name,
                        "oci targets require `namespace`",
                    ));
                }
                if !matches!(
                    self.auth,
                    TargetAuth::Docker
                        | TargetAuth::Basic
                        | TargetAuth::Bearer
                        | TargetAuth::Anonymous
                ) {
                    return Err(invalid_target(
                        &self.name,
                        format!("auth `{}` is not valid for an oci target", self.auth),
                    ));
                }
            }
            TargetKind::Rsync => {
                let Some(url) = trim_optional(self.url.as_deref()) else {
                    return Err(invalid_target(&self.name, "rsync targets require `url`"));
                };
                let wants_ssh = url.starts_with("ssh://");
                let wants_daemon = url.starts_with("rsync://");
                if !wants_ssh && !wants_daemon {
                    if url.contains("://") {
                        return Err(invalid_target(
                            &self.name,
                            "rsync url must start with `ssh://` or `rsync://`, \
                             or be a local filesystem path",
                        ));
                    }
                    if self.auth != TargetAuth::Anonymous {
                        return Err(invalid_target(
                            &self.name,
                            format!(
                                "auth `{}` is not valid for a local rsync path \
                                 (use `anonymous`)",
                                self.auth
                            ),
                        ));
                    }
                    return Ok(());
                }
                match self.auth {
                    TargetAuth::SshKey if wants_ssh => {}
                    TargetAuth::Daemon if wants_daemon => {}
                    TargetAuth::SshKey | TargetAuth::Daemon => {
                        return Err(invalid_target(
                            &self.name,
                            format!(
                                "auth `{}` does not match the address form of `{url}`",
                                self.auth
                            ),
                        ));
                    }
                    other => {
                        return Err(invalid_target(
                            &self.name,
                            format!(
                                "auth `{other}` is not valid for an rsync target \
                                 (use `ssh-key` or `daemon`)"
                            ),
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

/// The complete configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Directory holding the state database, leases and alerts.
    pub state_dir: PathBuf,
    /// Downloads allowed to run at once.
    pub concurrency: u32,
    /// Uploads allowed to run at once per target.
    pub upload_concurrency: u32,
    /// Global upload cap such as `40MiB/s`; `0` means unlimited.
    pub max_bandwidth: String,
    /// Payload transports to try, in order.
    pub transport: Vec<TransportKind>,
    /// Transport used for index and metadata downloads; must be `https`.
    pub metadata_transport: TransportKind,
    /// Default oldest version for policies that set no floor of their own.
    pub min_version: Option<String>,
    /// Policies that define what is mirrored.
    pub projects: Vec<ProjectPolicy>,
    /// Branch and remote of the ledger repository.
    pub ledger: LedgerConfig,
    /// Destinations a run publishes to.
    pub targets: Vec<TargetConfig>,
    /// Repository that receives incident issues, as `owner/repo`.
    ///
    /// `GITHUB_REPOSITORY` wins when it is set; this field is the fallback for
    /// a run outside GitHub Actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issue_repo: Option<String>,
    /// Incident issue filing endpoint.
    #[serde(default)]
    pub incident: IncidentConfig,
    /// Retention policy for OCI publications.
    #[serde(default)]
    pub retention: RetentionConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            state_dir: PathBuf::from("~/.local/state/cinc-mirror"),
            concurrency: 4,
            upload_concurrency: 2,
            max_bandwidth: "0".to_string(),
            transport: vec![
                TransportKind::Ftp,
                TransportKind::Ftps,
                TransportKind::Https,
            ],
            metadata_transport: TransportKind::Https,
            min_version: None,
            projects: Vec::new(),
            ledger: LedgerConfig::default(),
            targets: Vec::new(),
            issue_repo: None,
            incident: IncidentConfig::default(),
            retention: RetentionConfig::default(),
        }
    }
}

impl Config {
    /// Load configuration from `path`, or from [`DEFAULT_CONFIG_FILE`] in the
    /// working directory, or fall back to defaults when neither exists.
    ///
    /// An explicitly requested file must exist. Loading does not validate;
    /// call [`Config::validate`] before acting on the result.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Read`] when the file cannot be read and
    /// [`ConfigError::Parse`] when it is not valid TOML for this schema.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        if let Some(path) = path {
            Self::load_file(path)
        } else {
            let default = Path::new(DEFAULT_CONFIG_FILE);
            if default.is_file() {
                Self::load_file(default)
            } else {
                Ok(Self::default())
            }
        }
    }

    fn load_file(path: &Path) -> Result<Self, ConfigError> {
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;

        toml::from_str(&contents).map_err(|source| ConfigError::Parse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Validate cross-field invariants. This performs no network access.
    ///
    /// # Errors
    ///
    /// Returns the first violated invariant: an empty or zero global setting, a
    /// policy or target that fails its own checks, a duplicate id or name, or a
    /// retention value that cannot be used.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_globals()?;
        self.validate_projects()?;
        self.validate_targets()?;
        self.validate_retention()
    }

    /// Validate the settings that apply to a whole run.
    fn validate_globals(&self) -> Result<(), ConfigError> {
        if self.state_dir.as_os_str().is_empty() {
            return Err(ConfigError::EmptyField {
                context: "config".to_string(),
                field: "state_dir",
            });
        }
        if self.concurrency == 0 {
            return Err(ConfigError::ZeroValue {
                field: "concurrency",
            });
        }
        if self.upload_concurrency == 0 {
            return Err(ConfigError::ZeroValue {
                field: "upload_concurrency",
            });
        }
        if self.transport.is_empty() {
            return Err(ConfigError::EmptyField {
                context: "config".to_string(),
                field: "transport",
            });
        }
        if self.metadata_transport != TransportKind::Https {
            return Err(ConfigError::MetadataTransportNotHttps);
        }
        if let Some(min) = &self.min_version {
            parse_version_bound(min)?;
        }

        Ok(())
    }

    /// Validate every policy and its place among the other policies.
    fn validate_projects(&self) -> Result<(), ConfigError> {
        let global_floor = self.min_version.as_deref();
        let mut policy_ids = HashSet::new();
        for policy in &self.projects {
            if policy.id.trim().is_empty() {
                return Err(ConfigError::EmptyField {
                    context: "project policy".to_string(),
                    field: "id",
                });
            }
            if !policy_ids.insert(policy.id.as_str()) {
                return Err(ConfigError::DuplicatePolicyId(policy.id.clone()));
            }
            if policy.project.trim().is_empty() {
                return Err(ConfigError::EmptyField {
                    context: format!("policy `{}`", policy.id),
                    field: "project",
                });
            }
            if policy.channel.trim().is_empty() {
                return Err(ConfigError::EmptyField {
                    context: format!("policy `{}`", policy.id),
                    field: "channel",
                });
            }

            for bound in [policy.min_version.as_deref(), policy.max_version.as_deref()]
                .into_iter()
                .flatten()
            {
                parse_version_bound(bound)?;
            }
            for glob in &policy.versions {
                parse_version_glob(glob)?;
            }

            let fallback = if policy.all_versions {
                None
            } else {
                global_floor
            };
            let floor = policy.min_version.as_deref().or(fallback);
            if let (Some(min), Some(max)) = (floor, policy.max_version.as_deref()) {
                if compare_version_bounds(min, max)? == Ordering::Greater {
                    return Err(ConfigError::MinAboveMax {
                        context: format!("policy `{}`", policy.id),
                        min: min.to_string(),
                        max: max.to_string(),
                    });
                }
            }

            if !policy.platforms.is_all() {
                for platform in policy.platform_versions.keys() {
                    if !policy.platforms.allows(platform) {
                        return Err(ConfigError::PlatformVersionForUnlistedPlatform {
                            policy_id: policy.id.clone(),
                            platform: platform.clone(),
                        });
                    }
                }
            }
        }

        Ok(())
    }

    /// Validate every target and its name.
    fn validate_targets(&self) -> Result<(), ConfigError> {
        let mut target_names = HashSet::new();
        for target in &self.targets {
            target.validate()?;
            if !target_names.insert(target.name.as_str()) {
                return Err(ConfigError::DuplicateTargetName(target.name.clone()));
            }
        }

        Ok(())
    }

    /// Validate the retention settings and warn when pruning cannot act.
    fn validate_retention(&self) -> Result<(), ConfigError> {
        if self.retention.max_deletions == 0 {
            return Err(ConfigError::ZeroValue {
                field: "retention.max_deletions",
            });
        }
        if self.retention.api_base.trim().is_empty() {
            return Err(ConfigError::EmptyField {
                context: "retention".to_string(),
                field: "api_base",
            });
        }
        if self.retention.prune
            && !self
                .targets
                .iter()
                .any(|target| target.enabled && target.kind == TargetKind::Oci)
        {
            tracing::warn!(
                "`[retention] prune` is on but no enabled oci target exists; \
                 this run deletes nothing"
            );
        }

        Ok(())
    }

    /// Apply `--set <key>=<value>` overrides in place.
    ///
    /// Policy ids are addressed as `<id>.<field>`; a bare key (or
    /// `ledger.<field>`) targets a global setting. An unknown policy id adds a
    /// policy that later overrides must complete. Values are syntax-checked but
    /// the resulting configuration still needs [`Config::validate`]. The
    /// `retention.*` fields are not settable this way; only a configuration
    /// file or the `--prune` flag reaches them.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::InvalidOverride`] for a malformed assignment,
    /// [`ConfigError::UnknownSetKey`] for a key no field answers to, and
    /// [`ConfigError::InvalidSetValue`] or a version error when the value does
    /// not fit the field.
    pub fn apply_overrides(&mut self, overrides: &[String]) -> Result<(), ConfigError> {
        for raw in overrides {
            let (key, value) = raw
                .split_once('=')
                .ok_or_else(|| ConfigError::InvalidOverride(raw.clone()))?;
            if key.is_empty() {
                return Err(ConfigError::InvalidOverride(raw.clone()));
            }

            match key.rsplit_once('.') {
                Some(("ledger", field)) => match field {
                    "branch" => {
                        self.ledger.branch =
                            non_empty_value(key, value, "a non-empty branch name")?;
                    }
                    "remote" => {
                        self.ledger.remote =
                            non_empty_value(key, value, "a non-empty remote name")?;
                    }
                    _ => return Err(ConfigError::UnknownSetKey(key.to_string())),
                },
                Some((policy_id, field)) => {
                    let index = if let Some(index) = self
                        .projects
                        .iter()
                        .position(|policy| policy.id == policy_id)
                    {
                        index
                    } else {
                        self.projects.push(ProjectPolicy::new(policy_id));
                        self.projects.len() - 1
                    };
                    self.projects[index].set_field(field, value, key)?;
                }
                None => self.set_global_field(key, value)?,
            }
        }

        Ok(())
    }

    fn set_global_field(&mut self, key: &str, value: &str) -> Result<(), ConfigError> {
        match key {
            "state_dir" => {
                self.state_dir = PathBuf::from(non_empty_value(key, value, "a path")?);
            }
            "concurrency" => self.concurrency = parse_u32(key, value)?,
            "upload_concurrency" => self.upload_concurrency = parse_u32(key, value)?,
            "max_bandwidth" => {
                self.max_bandwidth = non_empty_value(
                    key,
                    value,
                    "a bandwidth such as `40MiB/s` or `0` for unlimited",
                )?;
            }
            "transport" => self.transport = parse_transport_list(key, value)?,
            "metadata_transport" => {
                self.metadata_transport = value
                    .trim()
                    .parse::<TransportKind>()
                    .map_err(|_| ConfigError::InvalidTransport(value.trim().to_string()))?;
            }
            "min_version" => self.min_version = Some(checked_version_bound(value)?),
            _ => return Err(ConfigError::UnknownSetKey(key.to_string())),
        }

        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn invalid_target(name: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidTarget {
        name: name.to_string(),
        reason: reason.into(),
    }
}

fn trim_optional(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|value| !value.is_empty())
}

fn parse_version_bound(value: &str) -> Result<Version, ConfigError> {
    Version::from_str(value).map_err(|_| ConfigError::InvalidVersionBound {
        value: value.to_string(),
    })
}

fn parse_version_glob(value: &str) -> Result<VersionGlob, ConfigError> {
    VersionGlob::from_str(value).map_err(|_| ConfigError::InvalidVersionGlob {
        value: value.to_string(),
    })
}

fn compare_version_bounds(left: &str, right: &str) -> Result<Ordering, ConfigError> {
    Ok(parse_version_bound(left)?.cmp(&parse_version_bound(right)?))
}

fn set_value_error(key: &str, value: &str, expected: &'static str) -> ConfigError {
    ConfigError::InvalidSetValue {
        key: key.to_string(),
        value: value.to_string(),
        expected,
    }
}

fn non_empty_value(key: &str, value: &str, expected: &'static str) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        Err(set_value_error(key, value, expected))
    } else {
        Ok(trimmed.to_string())
    }
}

fn checked_version_bound(value: &str) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    parse_version_bound(trimmed)?;
    Ok(trimmed.to_string())
}

fn parse_u32(key: &str, value: &str) -> Result<u32, ConfigError> {
    value
        .trim()
        .parse::<u32>()
        .map_err(|_| set_value_error(key, value, "a non-negative integer"))
}

fn parse_bool(key: &str, value: &str) -> Result<bool, ConfigError> {
    match value.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(set_value_error(key, value, "`true` or `false`")),
    }
}

fn parse_list(key: &str, value: &str) -> Result<Vec<String>, ConfigError> {
    let expected = "a comma-separated list of non-empty values";
    value
        .split(',')
        .map(|item| {
            let item = item.trim();
            if item.is_empty() {
                Err(set_value_error(key, value, expected))
            } else {
                Ok(item.to_string())
            }
        })
        .collect()
}

fn parse_selection(key: &str, value: &str) -> Result<Selection, ConfigError> {
    let trimmed = value.trim();
    if trimmed == "*" {
        Ok(Selection::All)
    } else {
        parse_list(key, value).map(Selection::Only)
    }
}

fn parse_transport_list(key: &str, value: &str) -> Result<Vec<TransportKind>, ConfigError> {
    parse_list(key, value)?
        .iter()
        .map(|item| TransportKind::from_str(item))
        .collect()
}
