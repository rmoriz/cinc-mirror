//! Publication targets.
//!
//! A [`Target`] is one place an artifact can be published: an OCI registry, an
//! rsync host, and later the places the plan adds. The runner uploads every
//! artifact to every enabled target, so the trait keeps only the operations
//! that are meaningful everywhere: probe the destination, ask whether an
//! artifact is already there, publish it, and verify a publication.
//!
//! [`TargetSet`] is built once from the configuration and shared between
//! workers; the targets themselves are behind an [`Arc`] because a registry
//! client holds a token cache that must not be copied per upload.
//!
//! # Immutability
//!
//! `put` never replaces a tag that already holds different package bytes. It
//! reports [`TargetError::TagConflict`] instead and leaves the registry
//! untouched; the incident flow decides whether the replacement goes out under
//! the superseded name.

pub mod oci_target;
pub mod rsync_target;

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use thiserror::Error;

use crate::artifact::Artifact;
use crate::config::{Config, TargetConfig, TargetKind};
use crate::oci::OciError;

pub use oci_target::OciTarget;
pub use rsync_target::{RsyncAddress, RsyncConfig, RsyncTarget};

/// What a successful publication wrote, as the target reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutOutcome {
    /// Address a human can retry or inspect, e.g.
    /// `ghcr.io/org/repo/project:<tag>`.
    pub remote_ref: String,
    /// Digest that identifies the published object in the target.
    ///
    /// For an OCI target this is the manifest digest; an rsync target reports
    /// the package SHA-256.
    pub remote_digest: String,
}

/// Errors raised by a target.
#[derive(Debug, Error)]
pub enum TargetError {
    /// The tag already holds different package bytes.
    #[error("tag `{tag}` already holds {existing}; refusing to publish {incoming}")]
    TagConflict {
        /// The contested tag.
        tag: String,
        /// Package digest already published under the tag.
        existing: String,
        /// Package digest the caller wanted to publish.
        incoming: String,
    },

    /// The target has no publication for the artifact.
    #[error("tag `{tag}` is not published")]
    NotPublished {
        /// The tag that was resolved.
        tag: String,
    },

    /// The tag exists but lacks a layer the mirror always writes.
    #[error("tag `{tag}` is missing the `{title}` layer")]
    MissingLayer {
        /// The tag that was resolved.
        tag: String,
        /// Layer title annotation that is missing.
        title: String,
    },

    /// The target kind exists in the configuration model but not in this
    /// build.
    #[error("target kind `{kind}` is not implemented yet")]
    UnsupportedKind {
        /// The configured kind.
        kind: TargetKind,
    },

    /// The configured address does not name a usable destination.
    #[error("invalid rsync address `{url}`: {reason}")]
    InvalidAddress {
        /// The address as configured.
        url: String,
        /// Why it cannot be used.
        reason: String,
    },

    /// A sidecar exists but does not carry a usable digest.
    #[error("corrupt sidecar `{path}`: {reason}")]
    Corrupt {
        /// Sidecar path relative to the target root.
        path: String,
        /// What made the contents unusable.
        reason: String,
    },

    /// An external command failed or could not be started.
    #[error("`{command}` failed (exit {status:?}): {stderr}")]
    Command {
        /// Command line that was executed.
        command: String,
        /// Exit status, absent when the process could not start.
        status: Option<i32>,
        /// Trimmed standard error, or the spawn error.
        stderr: String,
    },

    /// A local file operation failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// Offending path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },

    /// The registry client failed.
    #[error(transparent)]
    Oci(#[from] OciError),
}

impl TargetError {
    /// Whether this is a configuration problem that no retry can fix.
    ///
    /// A run with no other target would otherwise download every artifact and
    /// fail each publication on the same unusable credential.
    #[must_use]
    pub fn is_unusable(&self) -> bool {
        matches!(self, Self::Oci(OciError::Config { .. } | OciError::Auth(_)))
    }
}

/// One place artifacts are published to.
///
/// Implementations are shared between workers, so they must be `Send + Sync`
/// and must not mutate state that a concurrent `put` would corrupt.
#[async_trait]
pub trait Target: Send + Sync {
    /// Configured name, unique within a [`TargetSet`].
    fn name(&self) -> &str;

    /// Check that the destination is reachable and the credentials work.
    async fn probe(&self) -> Result<(), TargetError>;

    /// The package digest already published for `artifact`, if any.
    ///
    /// The spelling may carry the `sha256:` prefix the registry uses; compare
    /// with [`digest_hex`] so a reference that holds the same bytes is not
    /// mistaken for a conflict.
    async fn exists(&self, artifact: &Artifact) -> Result<Option<String>, TargetError>;

    /// Publish `package` for `artifact`.
    ///
    /// The package bytes were verified before this call; a target streams them
    /// and does not re-hash. Publishing an identical package again is a no-op
    /// that returns the existing publication.
    async fn put(&self, artifact: &Artifact, package: &Path) -> Result<PutOutcome, TargetError>;

    /// Publish `artifact` under its canonical reference, replacing different
    /// bytes that a human acknowledged through an incident.
    ///
    /// This is the only operation allowed to move an existing canonical tag or
    /// path away from the bytes it holds. The default delegates to
    /// [`Target::put`], so a target that cannot replace stays safe: it reports
    /// [`TargetError::TagConflict`] instead of overwriting. Implementations
    /// that can move a reference override this.
    async fn republish(
        &self,
        artifact: &Artifact,
        package: &Path,
    ) -> Result<PutOutcome, TargetError> {
        self.put(artifact, package).await
    }

    /// Make the old bytes of `artifact` available under its superseded name
    /// before an acknowledged republish moves the canonical reference.
    ///
    /// The ledger keeps the old row, so the bytes should remain recoverable.
    /// OCI keeps every manifest addressable by digest and needs no action; the
    /// default is therefore a no-op. A target that overwrites the canonical
    /// path overrides this and copies the old package and metadata aside
    /// without touching the canonical files.
    async fn preserve_superseded(&self, artifact: &Artifact) -> Result<(), TargetError> {
        let _ = artifact;
        Ok(())
    }

    /// Check that the publication for `artifact` is complete and current.
    async fn verify(&self, artifact: &Artifact) -> Result<(), TargetError>;
}

/// Whether a publication may replace bytes that are already published.
///
/// An ordinary [`Target::put`] must not move a reference away from the bytes
/// it holds; only an acknowledged republish may. The two-variant enum keeps
/// that decision readable at every call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Replace {
    /// Overwrite what is published; a human acknowledged the replacement.
    Allow,
    /// Report [`TargetError::TagConflict`] instead of overwriting.
    Forbid,
}

/// The enabled targets of one configuration, in configuration order.
pub struct TargetSet {
    targets: Vec<Arc<dyn Target>>,
}

impl TargetSet {
    /// Build a target for every enabled entry of `config.targets`.
    ///
    /// # Errors
    ///
    /// Returns [`TargetError::UnsupportedKind`] for a kind this build cannot
    /// construct, and [`TargetError::Oci`] when an OCI target lacks usable
    /// credentials or configuration.
    pub fn from_config(config: &Config) -> Result<Self, TargetError> {
        let mut targets = Vec::new();
        for target in config.targets.iter().filter(|target| target.enabled) {
            targets.push(build(config, target)?);
        }
        Ok(Self { targets })
    }

    /// Build a target set from already constructed targets.
    ///
    /// Production builds through [`TargetSet::from_config`]; this is the seam
    /// tests and embedders use to inject a target without a configuration file.
    #[must_use]
    pub fn from_targets(targets: Vec<Arc<dyn Target>>) -> Self {
        Self { targets }
    }

    /// Every enabled target, in configuration order.
    #[must_use]
    pub fn all(&self) -> &[Arc<dyn Target>] {
        &self.targets
    }

    /// Whether exactly one target is enabled.
    ///
    /// A single unusable target aborts the run instead of failing every
    /// artifact; with a second target the run keeps publishing there.
    #[must_use]
    pub fn is_single(&self) -> bool {
        self.targets.len() == 1
    }
}

impl fmt::Debug for TargetSet {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_list()
            .entries(self.targets.iter().map(|target| target.name()))
            .finish()
    }
}

fn build(config: &Config, target: &TargetConfig) -> Result<Arc<dyn Target>, TargetError> {
    match target.kind {
        TargetKind::Oci => Ok(Arc::new(OciTarget::from_target(target, config)?)),
        TargetKind::Rsync => Ok(Arc::new(RsyncTarget::from_target(target)?)),
    }
}

/// The hex value of a digest, with an optional `sha256:` prefix removed.
///
/// [`Target::exists`] answers in either spelling: the registry returns an OCI
/// digest (`sha256:<hex>`), the rsync target reads the bare hex from its
/// sidecar. Callers compare on the hex value.
#[must_use]
pub fn digest_hex(digest: &str) -> &str {
    digest.strip_prefix("sha256:").unwrap_or(digest)
}
