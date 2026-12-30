//! Broker-held SSH connections that several commands share.
//!
//! A session is an OpenSSH `ControlMaster`. OpenSSH closes it after the idle
//! timeout, and a detached watchdog closes it at the end of its lifetime, so
//! both limits hold even if the broker is never run again.

use std::{
    fs::{self, File},
    io::ErrorKind,
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
};

use agent_ssh_common::{
    AuditAction, AuditEvent, AuditOutcome, AuthMethod, SessionMode, SessionRecord,
};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{
    ApprovalScope, AuditedOutcome, Broker, BrokerError,
    audit::{AuditContext, new_audit_event},
    executor, files,
    planner::require_unrestricted,
};

const MAX_TTL_SECONDS: u64 = 3600;
const DEFAULT_TTL_SECONDS: u64 = 900;
const DEFAULT_IDLE_TIMEOUT_SECONDS: u64 = 300;

/// Runs detached from the broker. `$1` is the lifetime and `$2` the control socket.
const WATCHDOG: &str = r#"(trap "" HUP; sleep "$1"; exec ssh -O exit -o ControlPath="$2" agent-ssh) >/dev/null 2>&1 </dev/null &"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenSessionRequest {
    pub actor: String,
    pub server_alias: String,
    pub mode: SessionMode,
    pub ttl_seconds: Option<u64>,
    pub idle_timeout_seconds: Option<u64>,
    /// Use this grant. Without it, the broker finds a matching one.
    pub approval: Option<String>,
}

impl Broker {
    pub fn open_session(&self, request: &OpenSessionRequest) -> AuditedOutcome<SessionRecord> {
        let result = self.open_session_inner(request);
        let (outcome, message) = match &result {
            Ok(session) => (
                AuditOutcome::Succeeded,
                format!(
                    "{} session opened for {}s",
                    session.mode, session.ttl_seconds
                ),
            ),
            Err(
                error @ (BrokerError::SignerFailed { .. }
                | BrokerError::ConnectionFiles { .. }
                | BrokerError::SshNotFound
                | BrokerError::SshIo { .. }
                | BrokerError::SessionIo { .. }
                | BrokerError::StateIo { .. }),
            ) => (AuditOutcome::Failed, error.to_string()),
            Err(error) => (AuditOutcome::Blocked, error.to_string()),
        };
        let session = result.as_ref().ok();
        let context = AuditContext {
            session_id: session.map(|session| session.id.clone()),
            approval_reference: match session {
                Some(session) => session.approval_reference.clone(),
                None => request.approval.clone(),
            },
            ..self.server_context(&request.server_alias)
        };
        AuditedOutcome {
            audit_event: new_audit_event(
                &request.actor,
                AuditAction::SessionOpen,
                outcome,
                message,
                context,
            ),
            result,
        }
    }

    fn open_session_inner(
        &self,
        request: &OpenSessionRequest,
    ) -> Result<SessionRecord, BrokerError> {
        let alias = request.server_alias.as_str();
        let server = self.server(alias)?;
        self.require_running()?;
        if server.auth_method == AuthMethod::LegacyPassword {
            return Err(BrokerError::SessionNotSupported {
                server: alias.to_string(),
            });
        }
        if request.mode == SessionMode::Unrestricted {
            require_unrestricted(alias, server)?;
        }

        // A command-set grant also permits opening a restricted session, because
        // every command in it is still checked on its own.
        let covered_by_commands = request.mode == SessionMode::Restricted
            && request.approval.is_none()
            && (server.allow_commands.iter().chain(&server.ask_commands)).any(|set| {
                let scope = ApprovalScope::Commands(set.clone());
                self.approvals().is_granted(None, alias, &scope)
            });
        let scope = (server.needs_approval() && !covered_by_commands)
            .then_some(ApprovalScope::Session(request.mode));
        let approval = request.approval.as_deref();
        if let Some(scope) = &scope {
            self.approvals()
                .check(&request.actor, approval, alias, scope)?;
        }

        let id = Uuid::new_v4();
        let ttl_seconds = (request.ttl_seconds)
            .unwrap_or(DEFAULT_TTL_SECONDS)
            .clamp(1, MAX_TTL_SECONDS);
        let mut session = SessionRecord {
            id: id.to_string(),
            server_alias: alias.to_string(),
            host: server.host.clone(),
            port: server.port,
            user: server.user.clone(),
            environment: server.environment.clone(),
            auth_method_kind: server.auth_method.label().to_string(),
            mode: request.mode,
            opened_at_unix: OffsetDateTime::now_utc().unix_timestamp(),
            ttl_seconds,
            idle_timeout_seconds: (request.idle_timeout_seconds)
                .unwrap_or(DEFAULT_IDLE_TIMEOUT_SECONDS)
                .clamp(1, ttl_seconds),
            approval_reference: None,
            // Short, because socket paths are limited to about 100 bytes.
            control_socket_path: format!("/tmp/agent-ssh-{}.sock", &id.simple().to_string()[..16]),
        };

        self.start_master(&session)?;
        // Use the approval last, so that a failed connection does not waste it.
        let finished = scope
            .map(|scope| {
                self.approvals()
                    .consume(&request.actor, approval, alias, &scope)
            })
            .transpose()
            .and_then(|grant| {
                session.approval_reference = grant.map(|grant| grant.id);
                self.save_session(&session)
            })
            // The operator may have paused while this was connecting.
            .and_then(|()| self.require_running());
        if let Err(error) = finished {
            let _ = self.end_session(&session);
            return Err(error);
        }
        Ok(session)
    }

    pub fn close_session(&self, actor: &str, id: &str) -> AuditedOutcome<()> {
        let session = self.load_session(id);
        let context = AuditContext {
            session_id: Some(id.to_string()),
            ..match &session {
                Ok(session) => self.server_context(&session.server_alias),
                Err(_) => AuditContext::default(),
            }
        };
        let result = session.and_then(|session| self.end_session(&session).map(|_| ()));
        let (outcome, message) = match &result {
            Ok(()) => (AuditOutcome::Succeeded, "session closed".to_string()),
            Err(error) => (AuditOutcome::Failed, error.to_string()),
        };
        AuditedOutcome {
            audit_event: new_audit_event(
                actor,
                AuditAction::SessionClose,
                outcome,
                message,
                context,
            ),
            result,
        }
    }

    /// Open sessions, plus one audit event for each ended session it cleaned up.
    pub fn list_sessions(
        &self,
        actor: &str,
    ) -> Result<(Vec<SessionRecord>, Vec<AuditEvent>), BrokerError> {
        let dir = self.data_dir().join("sessions");
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok((vec![], vec![])),
            Err(source) => return Err(BrokerError::StateIo { path: dir, source }),
        };
        let mut open = Vec::new();
        let mut events = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".json")) else {
                continue;
            };
            let session = match self.load_session(id) {
                Ok(session) => session,
                // Another caller closed it, or the record is damaged.
                Err(BrokerError::SessionNotFound { .. } | BrokerError::StateParse { .. }) => {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if is_alive(&session) {
                open.push(session);
            } else if self.end_session(&session)? {
                events.push(new_audit_event(
                    actor,
                    AuditAction::SessionExpire,
                    AuditOutcome::Expired,
                    "session had reached its lifetime or idle timeout".to_string(),
                    AuditContext {
                        session_id: Some(session.id),
                        ..self.server_context(&session.server_alias)
                    },
                ));
            }
        }
        open.sort_by_key(|session| session.opened_at_unix);
        Ok((open, events))
    }

    /// Fail, and clean up, if the session's lifetime is over.
    pub(crate) fn require_open(&self, session: &SessionRecord) -> Result<(), BrokerError> {
        if is_expired(session) {
            self.end_session(session)?;
            return Err(BrokerError::SessionExpired {
                id: session.id.clone(),
            });
        }
        Ok(())
    }

    /// As [`Self::require_open`], and check that OpenSSH still holds the connection.
    pub(crate) fn require_alive(&self, session: &SessionRecord) -> Result<(), BrokerError> {
        if !is_alive(session) {
            self.end_session(session)?;
            return Err(BrokerError::SessionExpired {
                id: session.id.clone(),
            });
        }
        Ok(())
    }

    fn start_master(&self, session: &SessionRecord) -> Result<(), BrokerError> {
        let connection = self.connect(&session.server_alias)?;
        // The master outlives this call and would hold a pipe open, so use a file.
        let log = connection.dir().join("master.log");
        let log_file = File::create(&log).map_err(|source| BrokerError::SessionIo { source })?;
        let status = connection
            .command()
            .args(["-f", "-N", "-M"])
            .arg("-o")
            .arg(format!("ControlPersist={}", session.idle_timeout_seconds))
            .arg("-o")
            .arg(format!("ControlPath={}", session.control_socket_path))
            .args(["-p", &session.port.to_string()])
            .arg(format!("{}@{}", session.user, session.host))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log_file)
            .status()
            .map_err(executor::map_ssh_spawn_error)?;
        if !status.success() {
            let reason = fs::read_to_string(&log).unwrap_or_default();
            return Err(BrokerError::SessionIo {
                source: std::io::Error::other(format!("could not connect: {}", reason.trim())),
            });
        }
        let watchdog = Command::new("sh")
            .args(["-c", WATCHDOG, "sh", &session.ttl_seconds.to_string()])
            .arg(&session.control_socket_path)
            .process_group(0)
            .status();
        if !watchdog.is_ok_and(|status| status.success()) {
            executor::control(session, "exit");
            return Err(BrokerError::SessionIo {
                source: std::io::Error::other("could not start the lifetime watchdog"),
            });
        }
        Ok(())
    }

    /// Returns whether this call removed the record, and not another caller.
    fn end_session(&self, session: &SessionRecord) -> Result<bool, BrokerError> {
        executor::control(session, "exit");
        let path = self.session_path(&session.id)?;
        match files::claim(&path) {
            Ok(()) => Ok(true),
            Err(source) if source.kind() == ErrorKind::NotFound => Ok(false),
            Err(source) => Err(BrokerError::StateIo { path, source }),
        }
    }

    fn session_path(&self, id: &str) -> Result<PathBuf, BrokerError> {
        // The id becomes a file name.
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(BrokerError::SessionNotFound { id: id.to_string() });
        }
        Ok(self.data_dir().join("sessions").join(format!("{id}.json")))
    }

    pub(crate) fn save_session(&self, session: &SessionRecord) -> Result<(), BrokerError> {
        let path = self.session_path(&session.id)?;
        let body =
            serde_json::to_vec(session).map_err(|source| BrokerError::StateParse { source })?;
        files::create_private_dir(&self.data_dir().join("sessions"))
            .and_then(|()| files::write_private(&path, &body))
            .map_err(|source| BrokerError::StateIo { path, source })
    }

    pub(crate) fn load_session(&self, id: &str) -> Result<SessionRecord, BrokerError> {
        let path = self.session_path(id)?;
        let body = fs::read(&path).map_err(|source| match source.kind() {
            ErrorKind::NotFound => BrokerError::SessionNotFound { id: id.to_string() },
            _ => BrokerError::StateIo { path, source },
        })?;
        serde_json::from_slice(&body).map_err(|source| BrokerError::StateParse { source })
    }
}

fn is_expired(session: &SessionRecord) -> bool {
    session.is_expired(OffsetDateTime::now_utc().unix_timestamp())
}

fn is_alive(session: &SessionRecord) -> bool {
    !is_expired(session) && executor::control(session, "check")
}
