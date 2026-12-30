use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    ConfigValidate,
    HostsList,
    ProfilesList,
    RunPlan,
    RunExecute,
    /// A broker-controlled interactive session was opened.
    SessionOpen,
    /// A broker-controlled interactive session was closed by the caller.
    SessionClose,
    /// A broker-controlled interactive session was expired by the broker.
    SessionExpire,
    /// A command was executed within a broker-controlled interactive session.
    SessionCommand,
    /// The operator issued an approval.
    ApprovalGrant,
    /// The operator revoked an approval or declined a request.
    ApprovalRevoke,
    /// The operator stopped all work.
    Pause,
    /// The operator allowed work again.
    Resume,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Succeeded,
    Blocked,
    Invalid,
    Planned,
    /// SSH command was sent to the remote host and output was captured.
    /// Check `exit_code` to determine whether the command itself succeeded.
    /// 255 usually means that `ssh` could not connect.
    Executed,
    /// The broker could not start `ssh`, for example because signing failed.
    Failed,
    /// Request was explicitly denied by session policy.
    Denied,
    /// A session or resource expired due to TTL or idle timeout.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_id: Uuid,
    pub occurred_at: String,
    pub actor: String,
    pub action: AuditAction,
    pub outcome: AuditOutcome,
    pub message: String,
    pub server_alias: Option<String>,
    pub environment: Option<String>,
    pub profile: Option<String>,
    pub args: BTreeMap<String, String>,
    pub rendered_command: Option<String>,
    pub requires_approval: bool,
    pub approval_reference: Option<String>,
    pub signer: Option<String>,
    pub transport: Option<String>,
    /// The auth method kind label for the run (for example, "certificate").
    pub auth_method_kind: Option<String>,
    /// Exit code from the remote command. Present only for `run_execute` and `session_command` events.
    pub exit_code: Option<i32>,
    /// Session ID for session-scoped events.
    pub session_id: Option<String>,
}
