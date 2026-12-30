use std::{env, io, path::PathBuf};

use thiserror::Error;

use crate::approval::ApprovalScope;

#[derive(Debug, Error)]
pub enum BrokerError {
    // ── Planning errors ──────────────────────────────────────────────────────
    #[error("server alias '{alias}' is not configured")]
    UnknownServer { alias: String },
    #[error("profile '{profile}' is not configured")]
    UnknownProfile { profile: String },
    #[error("profile '{profile}' is not allowed for server '{server}'")]
    ProfileNotAllowed { server: String, profile: String },
    #[error(
        "approval is required for {scope} on '{server}'; {}",
        next_step(.request.as_deref())
    )]
    ApprovalRequired {
        server: String,
        scope: ApprovalScope,
        /// The pending request, unless too many are already waiting.
        request: Option<String>,
    },
    #[error(
        "approval is not valid for {scope} on '{server}': \
         it is unknown, used, expired, or for something else"
    )]
    ApprovalInvalid {
        server: String,
        scope: ApprovalScope,
    },
    #[error("the operator declined {scope} on '{server}'; do not ask again unless they say so")]
    ApprovalDeclined {
        server: String,
        scope: ApprovalScope,
    },
    #[error("the operator paused agent-ssh, so nothing can run{}", reason.as_ref().map(|r| format!(": {r}")).unwrap_or_default())]
    Paused { reason: Option<String> },
    #[error("no approval or request has the id '{id}'")]
    ApprovalNotFound { id: String },
    #[error("cannot grant this approval: {reason}")]
    NotGrantable { reason: String },
    #[error("command is not allowed on server '{server}': {reason}")]
    CommandNotAllowed { server: String, reason: String },
    #[error("command length {length} exceeds maximum {max} bytes")]
    CommandTooLong { length: usize, max: usize },
    #[error("command set '{set}' has an invalid rule '{rule}': {reason}")]
    InvalidCommandRule {
        set: String,
        rule: String,
        reason: String,
    },
    #[error("missing required argument '{name}' for profile '{profile}'")]
    MissingArgument { profile: String, name: String },
    #[error("unexpected argument '{name}' for profile '{profile}'")]
    UnexpectedArgument { profile: String, name: String },
    #[error(
        "argument '{name}' for profile '{profile}' contains control characters and is rejected"
    )]
    InvalidArgumentValue { profile: String, name: String },
    #[error("argument '{name}' for profile '{profile}' must be one of: {allowed}")]
    ArgumentNotAllowed {
        profile: String,
        name: String,
        allowed: String,
    },
    #[error("profile '{profile}' has an unsafe template: {reason}")]
    UnsafeTemplate { profile: String, reason: String },

    // ── Audit errors ─────────────────────────────────────────────────────────
    #[error("failed to write audit log at {path}: {source}")]
    AuditIo { path: PathBuf, source: io::Error },
    #[error("failed to serialize audit event: {source}")]
    AuditSerialize { source: serde_json::Error },

    // ── Execution errors ─────────────────────────────────────────────────────
    #[error("signer '{name}' failed: {reason}")]
    SignerFailed { name: String, reason: String },
    #[error("failed to prepare temporary connection files: {source}")]
    ConnectionFiles { source: io::Error },
    #[error("legacy password auth is misconfigured for server '{server}'")]
    LegacyPasswordConfigMissing { server: String },
    #[error(
        "legacy password secret reference env var '{env_var}' is not set for server '{server}'"
    )]
    LegacyPasswordSecretRefMissing { server: String, env_var: String },
    #[error("legacy password secret reference is invalid for server '{server}': {reason}")]
    LegacyPasswordSecretRefInvalid { server: String, reason: String },
    #[error("legacy password auth is not supported on platform '{platform}'")]
    LegacyPasswordUnsupportedPlatform { platform: String },
    #[error("failed to prepare legacy password askpass helper: {source}")]
    LegacyPasswordAskpassIo { source: io::Error },

    /// The `ssh` binary is not in PATH.
    #[error(
        "the 'ssh' command was not found in PATH\n\
         Install OpenSSH:\n\
         \x20 Debian/Ubuntu:  sudo apt install openssh-client\n\
         \x20 macOS:           ssh ships with the OS — check your PATH"
    )]
    SshNotFound,

    /// An I/O error while spawning or waiting for the SSH process.
    #[error("failed to run ssh: {source}")]
    SshIo { source: io::Error },

    // ── Session errors ────────────────────────────────────────────────────────
    /// Session ID was not found in the session registry.
    #[error("session '{id}' was not found; it may have expired or been closed")]
    SessionNotFound { id: String },
    /// Session TTL has elapsed.
    #[error("session '{id}' has expired (lifetime or idle timeout reached)")]
    SessionExpired { id: String },
    /// Server does not allow unrestricted sessions.
    #[error(
        "server '{server}' does not allow unrestricted sessions; \
         set allow_unrestricted_sessions = true in the server config to enable"
    )]
    UnrestrictedSessionNotAllowed { server: String },
    /// Server requires `requires_approval = true` for unrestricted sessions.
    #[error("server '{server}' must have requires_approval = true to allow unrestricted sessions")]
    UnrestrictedSessionRequiresServerApprovalFlag { server: String },
    #[error("server '{server}' uses password auth, which does not support sessions")]
    SessionNotSupported { server: String },
    /// I/O error within a session operation.
    #[error("session I/O error: {source}")]
    SessionIo { source: io::Error },
    /// Failed to read or write session or approval records.
    #[error("broker state error at {path}: {source}")]
    StateIo { path: PathBuf, source: io::Error },
    /// Failed to parse a session registry record.
    #[error("broker state parse error: {source}")]
    StateParse { source: serde_json::Error },
}

fn next_step(request: Option<&str>) -> String {
    let program = operator_program();
    match request {
        Some(id) => {
            format!("ask the operator to run `{program} approval grant --request {id}`, then retry")
        }
        None => format!(
            "too many requests are waiting; ask the operator to run `{program} approval list`"
        ),
    }
}

/// How the operator starts this program. `sudo` needs the full path of a broker with its own account.
pub fn operator_program() -> String {
    match (env::var_os("SUDO_USER"), env::current_exe()) {
        (Some(_), Ok(path)) => format!("sudo {}", path.display()),
        _ => "agent-ssh".to_string(),
    }
}
