//! Filtering SSH agent proxy and per-request signing authorizer.
//!
//! Each agent started through [`Agents`] listens on a private Unix domain socket (`0600`) inside a
//! fresh owner-only directory (`0700`) beside a `0600` `known_hosts` file. It speaks the OpenSSH
//! agent protocol and answers only:
//!
//! - `session-bind@openssh.com`, verifying that the host key matches a single non-revoked bound
//!   `known_hosts` entry, that its strict `ssh-ed25519` signature over the session id is valid,
//!   and that the connection is not forwarded. A failed or repeated bind permanently refuses the
//!   connection.
//! - `REQUEST_IDENTITIES`, on a bound connection only, returning only the allowlisted keys.
//! - `SIGN_REQUEST`, on a bound connection only, for an allowlisted key over an exact SSH user
//!   authentication request for the bound session and host key, after consulting
//!   [`SignAuthorizer::authorize_sign`].
//!
//! Every other opcode (add, remove, lock, unlock, and other extensions) is answered with
//! `SSH_AGENT_FAILURE` without changing state.

#![deny(unsafe_op_in_unsafe_fn)]

use std::fmt;
use std::path::PathBuf;

pub mod private_stage;
pub mod ssh_key;

#[cfg(unix)]
mod filter;
#[cfg(unix)]
mod socket;

#[cfg(unix)]
pub use filter::{Agents, Registry};

/// Where a started filtering agent's private files live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentPaths {
    /// Path to the agent's `0600` Unix domain socket.
    pub socket: PathBuf,
    /// Path to the agent's `0600` `known_hosts` file.
    pub known_hosts: PathBuf,
}

/// Configuration used to start one filtering SSH agent instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterConfig {
    /// Caller-assigned identifier for this agent instance.
    pub agent_id: String,
    /// When `true`, signing requests authorized with [`SignDecision::AllowUpstream`] are forwarded
    /// to the configured upstream agent, and `public_keys` entries may be `SHA256:` fingerprints
    /// resolved from that upstream agent.
    pub upstream: bool,
    /// OpenSSH public key lines (or `SHA256:` fingerprints when `upstream` is `true`).
    pub public_keys: Vec<String>,
    /// `known_hosts` lines defining the bound host keys and `@revoked` entries.
    pub known_hosts: Vec<String>,
}

/// One allowlisted SSH public key exposed by a filtering agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedKey {
    /// SSH wire-encoded public key blob.
    pub blob: Vec<u8>,
    /// Key comment carried in `IDENTITIES_ANSWER`.
    pub comment: String,
    /// `SHA256:` fingerprint of `blob`.
    pub fingerprint: String,
}

impl AllowedKey {
    /// Construct an allowlisted key and compute its `SHA256:` fingerprint from `blob`.
    pub fn new(blob: Vec<u8>, comment: impl Into<String>) -> Self {
        let fingerprint = ssh_key::fingerprint(&blob);
        Self {
            blob,
            comment: comment.into(),
            fingerprint,
        }
    }
}

/// Context passed to [`SignAuthorizer::authorize_sign`] before any signature is produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignRequest {
    /// Caller-supplied session identifier passed when the agent was started.
    pub session_id: String,
    /// Agent identifier from [`FilterConfig::agent_id`].
    pub agent_id: String,
    /// Single host name proven by the verified `session-bind@openssh.com` exchange.
    pub host: String,
    /// `SHA256:` fingerprint of the allowlisted key requested to sign.
    pub key_fingerprint: String,
    /// Raw SSH signing payload. Empty for upstream bindings so key-sign payloads stay local.
    pub data: Vec<u8>,
    /// SSH agent sign request flags.
    pub flags: u32,
}

/// Decision returned by [`SignAuthorizer::authorize_sign`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignDecision {
    /// Allow signing via the configured upstream SSH agent (valid only when `upstream` is `true`).
    AllowUpstream,
    /// Allow signing and return the provided SSH wire signature blob (valid only when `upstream` is `false`).
    AllowSignature(Vec<u8>),
    /// Deny the signing request.
    Deny,
}

/// Per-request signing authorizer consulted by a filtering agent before producing any signature.
///
/// # Example
///
/// ```
/// use toshi_ssh_agent_filter::{SignAuthorizer, SignDecision, SignRequest};
///
/// struct AllowHost(&'static str);
///
/// impl SignAuthorizer for AllowHost {
///     fn authorize_sign(&self, request: &SignRequest) -> Result<SignDecision, String> {
///         if request.host == self.0 {
///             Ok(SignDecision::AllowUpstream)
///         } else {
///             Ok(SignDecision::Deny)
///         }
///     }
/// }
///
/// let auth = AllowHost("git.example");
/// let req = SignRequest { host: "git.example".into(), ..Default::default() };
/// assert_eq!(auth.authorize_sign(&req).unwrap(), SignDecision::AllowUpstream);
/// ```
pub trait SignAuthorizer: Send + Sync {
    /// Decide whether `request` may be signed.
    ///
    /// Returning [`SignDecision::Deny`] or `Err(_)` refuses the request with `SSH_AGENT_FAILURE`
    /// without contacting the upstream agent.
    fn authorize_sign(&self, request: &SignRequest) -> Result<SignDecision, String>;
}

/// Category of failure returned when starting or managing a filtering agent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterErrorKind {
    /// A configuration field was missing or malformed.
    InvalidArgument,
    /// An agent with the requested `agent_id` is already running.
    Conflict,
    /// A required runtime precondition (such as an upstream agent or matching key) was not met.
    PreconditionFailed,
    /// An OS or I/O error occurred while starting the agent.
    ClientError,
}

/// Structured error returned by [`Agents::start`] and [`Agents::stop`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterError {
    /// Error category.
    pub kind: FilterErrorKind,
    /// Configuration or operation field associated with the error.
    pub field: String,
    /// Human-readable description of the error.
    pub message: String,
}

impl FilterError {
    /// Construct a new [`FilterError`].
    pub fn new(
        kind: FilterErrorKind,
        field: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            kind,
            field: field.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for FilterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.field, self.message)
    }
}

impl std::error::Error for FilterError {}
