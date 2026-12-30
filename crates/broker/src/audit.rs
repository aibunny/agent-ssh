use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{self, BufRead, BufReader, Write},
    path::{Path, PathBuf},
};

use agent_ssh_common::{AuditAction, AuditEvent, AuditOutcome};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{BrokerError, files};

#[derive(Debug, Clone)]
pub struct AuditLogger {
    path: PathBuf,
}

impl AuditLogger {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
        }
    }

    pub fn append(&self, event: &AuditEvent) -> Result<(), BrokerError> {
        let mut line = serde_json::to_string(event)
            .map_err(|source| BrokerError::AuditSerialize { source })?;
        line.push('\n');

        // One write in append mode: separate writes interleave between processes.
        self.path
            .parent()
            .map_or(Ok(()), files::create_private_dir)
            .and_then(|()| {
                files::open_private(&self.path, OpenOptions::new().create(true).append(true))
            })
            .and_then(|mut file| file.write_all(line.as_bytes()))
            .map_err(|source| BrokerError::AuditIo {
                path: self.path.clone(),
                source,
            })
    }
}

/// Which audit events to show. Unset fields match everything.
#[derive(Debug, Default)]
pub struct AuditFilter {
    pub server: Option<String>,
    /// Matches part of the actor label.
    pub actor: Option<String>,
    pub outcome: Option<AuditOutcome>,
    pub session: Option<String>,
    pub since: Option<OffsetDateTime>,
}

impl AuditFilter {
    pub fn matches(&self, event: &AuditEvent) -> bool {
        let is =
            |wanted: &Option<String>, actual: &Option<String>| wanted.is_none() || wanted == actual;
        is(&self.server, &event.server_alias)
            && is(&self.session, &event.session_id)
            && (self.actor.as_ref()).is_none_or(|actor| event.actor.contains(actor))
            && self.outcome.is_none_or(|outcome| outcome == event.outcome)
            && self.since.is_none_or(|since| {
                OffsetDateTime::parse(&event.occurred_at, &Rfc3339).is_ok_and(|at| at >= since)
            })
    }
}

/// Reads events in order. At the end of the log, call it again later for new ones.
#[derive(Debug)]
pub struct AuditReader {
    log: BufReader<File>,
    line: Vec<u8>,
    /// Lines that were not valid events, for example from versions before 0.3.
    pub unreadable: usize,
}

impl AuditReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            log: BufReader::new(File::open(path)?),
            line: Vec::new(),
            unreadable: 0,
        })
    }

    pub fn next_event(&mut self) -> io::Result<Option<AuditEvent>> {
        loop {
            self.log.read_until(b'\n', &mut self.line)?;
            // Keep a line that is still being written for the next call.
            if !self.line.ends_with(b"\n") {
                return Ok(None);
            }
            let event = serde_json::from_slice(&self.line);
            self.line.clear();
            match event {
                Ok(event) => return Ok(Some(event)),
                Err(_) => self.unreadable += 1,
            }
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct AuditContext {
    pub server_alias: Option<String>,
    pub environment: Option<String>,
    pub profile: Option<String>,
    pub args: BTreeMap<String, String>,
    pub rendered_command: Option<String>,
    pub requires_approval: bool,
    pub approval_reference: Option<String>,
    pub signer: Option<String>,
    pub transport: Option<String>,
    /// Kind label only; never exposes env var values or raw password material.
    pub auth_method_kind: Option<String>,
    pub exit_code: Option<i32>,
    pub session_id: Option<String>,
}

pub(crate) fn new_audit_event(
    actor: &str,
    action: AuditAction,
    outcome: AuditOutcome,
    message: String,
    context: AuditContext,
) -> AuditEvent {
    AuditEvent {
        event_id: Uuid::new_v4(),
        occurred_at: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
        actor: actor.to_string(),
        action,
        outcome,
        message,
        server_alias: context.server_alias,
        environment: context.environment,
        profile: context.profile,
        args: context.args,
        rendered_command: context.rendered_command,
        requires_approval: context.requires_approval,
        approval_reference: context.approval_reference,
        signer: context.signer,
        transport: context.transport,
        auth_method_kind: context.auth_method_kind,
        exit_code: context.exit_code,
        session_id: context.session_id,
    }
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt, thread};

    use super::*;

    #[test]
    fn reader_filters_skips_bad_lines_and_picks_up_new_ones() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let logger = AuditLogger::new(&path);
        let append = |server: &str, outcome| {
            let context = AuditContext {
                server_alias: Some(server.to_string()),
                ..AuditContext::default()
            };
            let event = new_audit_event(
                "sam/ci",
                AuditAction::RunPlan,
                outcome,
                String::new(),
                context,
            );
            logger.append(&event).expect("append");
        };
        append("web-1", AuditOutcome::Blocked);
        let mut raw = OpenOptions::new().append(true).open(&path).expect("open");
        raw.write_all(b"not json\n").expect("write");
        append("web-2", AuditOutcome::Planned);

        let mut reader = AuditReader::open(&path).expect("open");
        let first = reader.next_event().expect("read").expect("event");
        let second = reader.next_event().expect("read").expect("event");
        assert!(reader.next_event().expect("read").is_none());
        assert_eq!(reader.unreadable, 1);

        let filter = AuditFilter {
            server: Some("web-1".to_string()),
            actor: Some("sam".to_string()),
            outcome: Some(AuditOutcome::Blocked),
            since: Some(OffsetDateTime::now_utc() - time::Duration::minutes(1)),
            session: None,
        };
        assert!(filter.matches(&first) && !filter.matches(&second));
        let later = AuditFilter {
            since: Some(OffsetDateTime::now_utc() + time::Duration::minutes(1)),
            ..AuditFilter::default()
        };
        assert!(!later.matches(&first));

        append("web-3", AuditOutcome::Planned);
        let new = reader.next_event().expect("read").expect("new event");
        assert_eq!(new.server_alias.as_deref(), Some("web-3"));
    }

    #[test]
    fn concurrent_writers_never_split_a_line_and_the_log_is_private() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("data/audit.jsonl");
        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let logger = AuditLogger::new(&path);
                    for _ in 0..50 {
                        let event = new_audit_event(
                            "test",
                            AuditAction::HostsList,
                            AuditOutcome::Succeeded,
                            "x".repeat(300),
                            AuditContext::default(),
                        );
                        logger.append(&event).expect("append");
                    }
                });
            }
        });

        let log = fs::read_to_string(&path).expect("read");
        assert_eq!(log.lines().count(), 400);
        for line in log.lines() {
            serde_json::from_str::<serde_json::Value>(line).expect("one record per line");
        }
        let mode = |path: &Path| fs::metadata(path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&dir.path().join("data")), 0o700);
    }
}
