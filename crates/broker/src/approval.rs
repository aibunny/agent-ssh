//! Approvals: what a caller asked for, and what the operator granted.
//!
//! Each request and grant is one file in the broker's data directory. Deleting a
//! grant's file uses it, so only one of several racing callers can succeed.

use std::{
    collections::BTreeMap,
    fmt,
    fs::{self, File},
    io::ErrorKind,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use agent_ssh_common::SessionMode;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{BrokerError, files};

/// Stops a caller from flooding the operator or the disk.
const MAX_PENDING_REQUESTS: usize = 100;
const REQUEST_TTL_SECONDS: i64 = 24 * 60 * 60;
/// Extension of a declined request's file.
const DECLINED: &str = "declined";
/// Longer than any request can wait.
const DECLINED_FOR: Duration = Duration::from_secs(2 * 24 * 60 * 60);
const ANSWER_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// What a request asks for and a grant permits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    /// One execution of a named profile. A request names the arguments; a grant
    /// without them permits any.
    Profile {
        name: String,
        args: Option<BTreeMap<String, String>>,
    },
    /// Opening one session in the given mode.
    Session(SessionMode),
    /// Every command the named set covers, until the grant expires.
    Commands(String),
    /// One execution of exactly this command.
    Command(String),
}

impl ApprovalScope {
    fn is_single_use(&self) -> bool {
        !matches!(self, Self::Commands(_))
    }

    /// Whether a grant with this scope permits `need`.
    fn covers(&self, need: &Self) -> bool {
        match (self, need) {
            (Self::Profile { name, args: None }, Self::Profile { name: needed, .. }) => {
                name == needed
            }
            _ => self == need,
        }
    }
}

impl fmt::Display for ApprovalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile { name, args } => {
                write!(f, "profile '{name}'")?;
                for (index, (name, value)) in args.iter().flatten().enumerate() {
                    let separator = if index == 0 { " with" } else { "," };
                    write!(f, "{separator} {name}={}", printable(value))?;
                }
                Ok(())
            }
            Self::Session(mode) => write!(f, "opening one {mode} session"),
            Self::Commands(name) => write!(f, "command set '{name}'"),
            Self::Command(command) => write!(f, "command: {}", printable(command)),
        }
    }
}

/// Escape characters that could disguise text shown to the operator.
pub fn printable(text: &str) -> String {
    text.chars()
        .flat_map(|char| {
            let hidden = char.is_control() || (!char.is_ascii() && char.escape_debug().count() > 1);
            let escaped = hidden.then(|| char.escape_unicode());
            let plain = (!hidden).then_some(char);
            escaped.into_iter().flatten().chain(plain)
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalGrant {
    pub id: String,
    /// Fixed when granted: servers added to a group later are not covered.
    pub servers: Vec<String>,
    pub scope: ApprovalScope,
    /// Operator's own reference, such as a ticket number.
    pub note: Option<String>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub server: String,
    pub scope: ApprovalScope,
    /// The command that led to the request.
    #[serde(default)]
    pub command: Option<String>,
    pub actor: String,
    pub requested_at_unix: i64,
}

pub(crate) struct ApprovalStore {
    grants: PathBuf,
    requests: PathBuf,
    command: Option<String>,
}

impl ApprovalStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            grants: data_dir.join("approvals"),
            requests: data_dir.join("requests"),
            command: None,
        }
    }

    /// Show `command` to the operator in any request this store records.
    pub fn for_command(mut self, command: &str) -> Self {
        self.command = Some(command.to_string());
        self
    }

    /// Wait until a request is gone. `false` if the operator declined it, and `None`
    /// if nobody answered in time. After `true`, another caller may still have used
    /// the approval first.
    pub fn wait(&self, id: &str, stop: impl Fn() -> bool, deadline: Instant) -> Option<bool> {
        let declined = self.requests.join(id).with_extension(DECLINED);
        loop {
            // Declining renames the file, so look for the new name last.
            let gone = !self.requests().iter().any(|(_, request)| request.id == id);
            if gone {
                return Some(!declined.exists());
            }
            if stop() || Instant::now() >= deadline {
                return None;
            }
            thread::sleep(ANSWER_POLL_INTERVAL);
        }
    }

    pub fn grant(
        &self,
        servers: Vec<String>,
        scope: ApprovalScope,
        note: Option<String>,
        ttl_seconds: u32,
    ) -> Result<ApprovalGrant, BrokerError> {
        let grant = ApprovalGrant {
            id: new_id(),
            servers,
            scope,
            note,
            expires_at_unix: now() + i64::from(ttl_seconds),
        };
        self.grants();
        write(&self.grants, &grant.id, &grant)?;
        for (path, request) in read_all::<ApprovalRequest>(&self.requests) {
            if grant.scope.covers(&request.scope) && grant.servers.contains(&request.server) {
                let _ = fs::remove_file(path);
            }
        }
        Ok(grant)
    }

    /// Active grants. Expired ones are deleted on the way.
    pub fn grants(&self) -> Vec<(PathBuf, ApprovalGrant)> {
        keep_or_delete(read_all(&self.grants), |grant: &ApprovalGrant| {
            grant.expires_at_unix > now()
        })
    }

    pub fn requests(&self) -> Vec<(PathBuf, ApprovalRequest)> {
        keep_or_delete(read_all(&self.requests), |request: &ApprovalRequest| {
            request.requested_at_unix + REQUEST_TTL_SECONDS > now()
        })
    }

    /// Make a used grant available again, because nothing ran under it.
    pub fn restore(&self, grant: &ApprovalGrant) {
        if grant.scope.is_single_use() {
            // If this fails, the operator has to approve again.
            let _ = write(&self.grants, &grant.id, grant);
        }
    }

    /// Delete a grant, or decline a pending request.
    pub fn revoke(&self, id: &str) -> Result<String, BrokerError> {
        let grants = (self.grants().into_iter())
            .map(|(path, grant)| (path, grant.id, grant.scope, grant.servers.join(", ")));
        let requests = (self.requests().into_iter())
            .map(|(path, request)| (path, request.id, request.scope, request.server));
        let (path, _, scope, servers) =
            grants
                .chain(requests)
                .find(|(_, found, ..)| found == id)
                .ok_or_else(|| BrokerError::ApprovalNotFound { id: id.to_string() })?;
        let removed = if path.starts_with(&self.requests) {
            self.forget_declined();
            fs::rename(&path, path.with_extension(DECLINED))
        } else {
            fs::remove_file(&path)
        };
        removed.map_err(|source| BrokerError::StateIo { path, source })?;
        Ok(format!("{scope} on {servers}"))
    }

    /// Declined requests stay for a while, so that waiting callers can see the answer.
    fn forget_declined(&self) {
        let entries = fs::read_dir(&self.requests).into_iter().flatten().flatten();
        for path in entries.map(|entry| entry.path()) {
            let is_declined = path.extension().is_some_and(|end| end == DECLINED);
            let age = || path.metadata().ok()?.modified().ok()?.elapsed().ok();
            if is_declined && age().is_some_and(|age| age > DECLINED_FOR) {
                let _ = fs::remove_file(path);
            }
        }
    }

    fn find(
        &self,
        id: Option<&str>,
        server: &str,
        scope: &ApprovalScope,
    ) -> Vec<(PathBuf, ApprovalGrant)> {
        let mut grants = self.grants();
        grants.retain(|(_, grant)| {
            grant.scope.covers(scope)
                && grant.servers.iter().any(|granted| granted == server)
                && id.is_none_or(|id| id == grant.id)
        });
        grants
    }

    pub fn is_granted(&self, id: Option<&str>, server: &str, scope: &ApprovalScope) -> bool {
        !self.find(id, server, scope).is_empty()
    }

    /// Find a grant without using it. Without one, record a request for the operator.
    pub fn check(
        &self,
        actor: &str,
        id: Option<&str>,
        server: &str,
        scope: &ApprovalScope,
    ) -> Result<ApprovalGrant, BrokerError> {
        if let Some((_, grant)) = self.find(id, server, scope).pop() {
            return Ok(grant);
        }
        Err(self.missing(actor, id, server, scope))
    }

    fn missing(
        &self,
        actor: &str,
        id: Option<&str>,
        server: &str,
        scope: &ApprovalScope,
    ) -> BrokerError {
        let (server_name, wanted) = (server.to_string(), scope.clone());
        if id.is_some() {
            return BrokerError::ApprovalInvalid {
                server: server_name,
                scope: wanted,
            };
        }
        match self.request(actor, server, scope) {
            Ok(request) => BrokerError::ApprovalRequired {
                server: server_name,
                scope: wanted,
                request,
            },
            Err(error) => error,
        }
    }

    /// Use a grant. A command-set grant stays valid until it expires.
    pub fn consume(
        &self,
        actor: &str,
        id: Option<&str>,
        server: &str,
        scope: &ApprovalScope,
    ) -> Result<ApprovalGrant, BrokerError> {
        for (path, grant) in self.find(id, server, scope) {
            if !scope.is_single_use() {
                return Ok(grant);
            }
            match files::claim(&path) {
                Ok(()) => return Ok(grant),
                // Another caller used it first.
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(source) => return Err(BrokerError::StateIo { path, source }),
            }
        }
        Err(self.missing(actor, id, server, scope))
    }

    /// Record what the caller wants, once. `None` if too many requests are waiting.
    fn request(
        &self,
        actor: &str,
        server: &str,
        scope: &ApprovalScope,
    ) -> Result<Option<String>, BrokerError> {
        let io_error = |source| BrokerError::StateIo {
            path: self.requests.clone(),
            source,
        };
        files::create_private_dir(&self.requests).map_err(io_error)?;
        // One caller at a time, so that equal requests are recorded once.
        let lock = File::open(&self.requests).map_err(io_error)?;
        lock.lock().map_err(io_error)?;
        let pending = self.requests();
        if let Some((_, request)) = (pending.iter())
            .find(|(_, request)| request.server == server && request.scope == *scope)
        {
            return Ok(Some(request.id.clone()));
        }
        if pending.len() >= MAX_PENDING_REQUESTS {
            return Ok(None);
        }
        let request = ApprovalRequest {
            id: new_id(),
            server: server.to_string(),
            scope: scope.clone(),
            command: self.command.clone(),
            actor: actor.to_string(),
            requested_at_unix: now(),
        };
        write(&self.requests, &request.id, &request)?;
        Ok(Some(request.id))
    }
}

fn new_id() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn write(dir: &Path, id: &str, value: &impl Serialize) -> Result<(), BrokerError> {
    let path = dir.join(format!("{id}.json"));
    let body = serde_json::to_vec(value).map_err(|source| BrokerError::StateParse { source })?;
    files::create_private_dir(dir)
        .and_then(|()| files::write_private(&path, &body))
        .map_err(|source| BrokerError::StateIo { path, source })
}

fn read_all<T: DeserializeOwned>(dir: &Path) -> Vec<(PathBuf, T)> {
    let entries = fs::read_dir(dir).into_iter().flatten().flatten();
    entries
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .filter_map(|path| {
            let value = serde_json::from_slice(&fs::read(&path).ok()?).ok()?;
            Some((path, value))
        })
        .collect()
}

fn keep_or_delete<T>(items: Vec<(PathBuf, T)>, keep: impl Fn(&T) -> bool) -> Vec<(PathBuf, T)> {
    let (kept, expired): (Vec<_>, Vec<_>) = items.into_iter().partition(|(_, item)| keep(item));
    for (path, _) in expired {
        let _ = fs::remove_file(path);
    }
    kept
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn store() -> (tempfile::TempDir, ApprovalStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = ApprovalStore::new(dir.path());
        (dir, store)
    }

    fn logs() -> ApprovalScope {
        ApprovalScope::Profile {
            name: "logs".to_string(),
            args: None,
        }
    }

    fn prod() -> Vec<String> {
        vec!["prod".to_string()]
    }

    #[test]
    fn grant_that_cannot_be_used_up_is_refused() {
        let (_dir, store) = store();
        store.grant(prod(), logs(), None, 60).expect("grant");
        let mode = |mode| {
            fs::set_permissions(&store.grants, fs::Permissions::from_mode(mode)).expect("chmod");
        };
        mode(0o500);
        let result = store.consume("a", None, "prod", &logs());
        mode(0o700);
        // Root can delete from a read-only directory, and then the grant is used up.
        let still_there = !store.grants().is_empty();
        assert_eq!(result.is_err(), still_there, "{result:?}");
    }

    #[test]
    fn simultaneous_equal_requests_are_recorded_once() {
        let (_dir, store) = store();
        std::thread::scope(|scope| {
            for _ in 0..16 {
                scope.spawn(|| {
                    store
                        .check("a", None, "prod", &logs())
                        .expect_err("no grant")
                });
            }
        });
        assert_eq!(store.requests().len(), 1);
    }

    #[test]
    fn simultaneous_callers_cannot_share_a_single_use_grant() {
        let (_dir, store) = store();
        for _ in 0..50 {
            store.grant(prod(), logs(), None, 60).expect("grant");
            let barrier = std::sync::Barrier::new(8);
            let used = std::thread::scope(|scope| {
                let callers: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            store.consume("a", None, "prod", &logs()).is_ok()
                        })
                    })
                    .collect();
                let results = callers.into_iter().map(|c| c.join().expect("caller"));
                results.filter(|used| *used).count()
            });
            assert_eq!(used, 1);
        }
    }

    #[test]
    fn approved_profile_request_covers_only_its_arguments() {
        let (_dir, store) = store();
        let with = |service: &str| ApprovalScope::Profile {
            name: "logs".to_string(),
            args: Some(BTreeMap::from([(
                "service".to_string(),
                service.to_string(),
            )])),
        };
        store.grant(prod(), with("web"), None, 60).expect("grant");
        store
            .consume("a", None, "prod", &with("db"))
            .expect_err("other arguments");
        store
            .consume("a", None, "prod", &with("web"))
            .expect("same");

        store.grant(prod(), logs(), None, 60).expect("grant");
        store.consume("a", None, "prod", &with("db")).expect("any");
        assert_eq!(with("db").to_string(), "profile 'logs' with service=db");
    }

    #[test]
    fn waiting_ends_when_the_operator_answers() {
        let (_dir, store) = store();
        let ask = || match store.check("a", None, "prod", &logs()) {
            Err(BrokerError::ApprovalRequired {
                request: Some(id), ..
            }) => id,
            other => panic!("{other:?}"),
        };
        let wait = |id: &str, millis| {
            let deadline = Instant::now() + Duration::from_millis(millis);
            store.wait(id, || false, deadline)
        };
        let id = ask();
        assert_eq!(wait(&id, 0), None);
        store.revoke(&id).expect("decline");
        assert_eq!(wait(&id, 0), Some(false));

        let id = ask();
        let answer = thread::scope(|scope| {
            let waiting = scope.spawn(|| wait(&id, 10_000));
            store.grant(prod(), logs(), None, 60).expect("grant");
            waiting.join().expect("wait")
        });
        assert_eq!(answer, Some(true));
        // Another caller used the approval first. That is not a refusal.
        let grant = store.consume("a", None, "prod", &logs()).expect("use");
        assert_eq!(wait(&id, 0), Some(true));

        store.restore(&grant);
        store.consume("a", None, "prod", &logs()).expect("restored");
    }

    #[test]
    fn single_use_grant_works_once_and_only_for_its_server_and_scope() {
        let (_dir, store) = store();
        let grant = store.grant(prod(), logs(), None, 60).expect("grant");
        let other = ApprovalScope::Session(SessionMode::Restricted);

        store
            .check("a", None, "staging", &logs())
            .expect_err("other server");
        store
            .check("a", None, "prod", &other)
            .expect_err("other scope");
        store
            .check("a", None, "prod", &logs())
            .expect("checking does not use it");
        store
            .check("a", Some(&grant.id), "prod", &logs())
            .expect("by id");
        store
            .consume("a", None, "prod", &logs())
            .expect("first use");
        store
            .consume("a", None, "prod", &logs())
            .expect_err("second use");
    }

    #[test]
    fn command_set_grant_lasts_until_it_expires_or_is_revoked() {
        let (_dir, store) = store();
        let scope = ApprovalScope::Commands("operate".to_string());
        let servers = vec!["web-1".to_string(), "web-2".to_string()];
        let grant = store
            .grant(servers, scope.clone(), None, 60)
            .expect("grant");
        for server in ["web-1", "web-2", "web-1"] {
            store.consume("a", None, server, &scope).expect("reusable");
        }
        store.revoke(&grant.id).expect("revoke");
        store
            .consume("a", None, "web-1", &scope)
            .expect_err("revoked");
        store.grant(prod(), scope.clone(), None, 0).expect("grant");
        store
            .consume("a", None, "prod", &scope)
            .expect_err("expired");
    }

    #[test]
    fn rejects_invented_and_path_like_ids() {
        let (_dir, store) = store();
        store.grant(prod(), logs(), None, 60).expect("grant");
        for id in ["", "CAB-1", "../x"] {
            let error = store.check("a", Some(id), "prod", &logs()).expect_err(id);
            assert!(
                matches!(error, BrokerError::ApprovalInvalid { .. }),
                "{error}"
            );
        }
    }

    #[test]
    fn repeated_requests_are_recorded_once_and_cleared_by_a_grant() {
        let (_dir, store) = store();
        for _ in 0..3 {
            store
                .check("a", None, "prod", &logs())
                .expect_err("no grant");
        }
        assert_eq!(store.requests().len(), 1);
        for index in 0..150 {
            let scope = ApprovalScope::Command(format!("echo {index}"));
            store
                .check("a", None, "prod", &scope)
                .expect_err("no grant");
        }
        assert_eq!(store.requests().len(), MAX_PENDING_REQUESTS);
        store.grant(prod(), logs(), None, 60).expect("grant");
        assert_eq!(store.requests().len(), MAX_PENDING_REQUESTS - 1);
    }

    #[test]
    fn printable_reveals_hidden_characters() {
        assert_eq!(
            printable("ls 'é' \u{202e}x\u{7}"),
            "ls 'é' \\u{202e}x\\u{7}"
        );
    }
}
