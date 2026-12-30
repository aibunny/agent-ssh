//! One switch that stops all work.

use std::{
    fs::{self, OpenOptions},
    io::{ErrorKind, Write},
    path::PathBuf,
};

use agent_ssh_common::{AuditAction, AuditOutcome};

use crate::{
    AuditedOutcome, Broker, BrokerError,
    audit::{AuditContext, new_audit_event},
    files,
};

impl Broker {
    fn pause_path(&self) -> PathBuf {
        self.data_dir().join("paused")
    }

    /// Refuse all work until [`Self::resume`]. The file holds the operator's reason,
    /// but any file there pauses the broker, even one that is not complete.
    pub fn pause(&self, actor: &str, reason: Option<&str>) -> AuditedOutcome<()> {
        let path = self.pause_path();
        let result = files::create_private_dir(self.data_dir())
            .and_then(|()| {
                let mut options = OpenOptions::new();
                files::open_private(&path, options.write(true).create(true).truncate(true))
            })
            .and_then(|mut file| file.write_all(reason.unwrap_or_default().as_bytes()))
            .map_err(|source| BrokerError::StateIo { path, source });
        let message = reason.unwrap_or("no reason given");
        audited(actor, AuditAction::Pause, message, result)
    }

    pub fn resume(&self, actor: &str) -> AuditedOutcome<()> {
        let path = self.pause_path();
        let result = match fs::remove_file(&path) {
            Err(source) if source.kind() != ErrorKind::NotFound => {
                Err(BrokerError::StateIo { path, source })
            }
            _ => Ok(()),
        };
        audited(actor, AuditAction::Resume, "work is allowed again", result)
    }

    pub(crate) fn require_running(&self) -> Result<(), BrokerError> {
        let path = self.pause_path();
        match fs::read_to_string(&path) {
            Ok(reason) => Err(BrokerError::Paused {
                reason: Some(reason).filter(|reason| !reason.is_empty()),
            }),
            Err(source) if source.kind() == ErrorKind::NotFound => Ok(()),
            Err(source) => Err(BrokerError::StateIo { path, source }),
        }
    }
}

fn audited(
    actor: &str,
    action: AuditAction,
    message: &str,
    result: Result<(), BrokerError>,
) -> AuditedOutcome<()> {
    let (outcome, message) = match &result {
        Ok(()) => (AuditOutcome::Succeeded, message.to_string()),
        Err(error) => (AuditOutcome::Failed, error.to_string()),
    };
    AuditedOutcome {
        result,
        audit_event: new_audit_event(actor, action, outcome, message, AuditContext::default()),
    }
}
