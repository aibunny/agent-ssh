//! Policy: decides whether a request may run, then runs it.

use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};

use agent_ssh_common::{
    AuditAction, AuditEvent, AuditOutcome, AuthMethod, Config, ProfileName, ServerConfig,
    SessionMode, SessionRecord,
};
use serde::Serialize;

use crate::{
    ApprovalGrant, ApprovalRequest, ApprovalScope, AuditLogger, BrokerError,
    approval::ApprovalStore,
    audit::{AuditContext, new_audit_event},
    command::{CommandLine, CommandRule, Pattern, permitted},
    executor::{self, CommandOutput, Connection},
    render::CompiledProfile,
    write::{FileWrite, MAX_CONTENT_BYTES},
};

const MAX_COMMAND_LEN: usize = 4096;
/// Longest time a grant may last: about one working day.
pub const MAX_APPROVAL_TTL_SECONDS: u32 = 8 * 60 * 60;

#[derive(Debug, Clone)]
pub struct Broker {
    pub(crate) config: Config,
    compiled_profiles: BTreeMap<ProfileName, CompiledProfile>,
    command_sets: BTreeMap<String, CommandSet>,
    secret_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct CommandSet {
    rules: Vec<CommandRule>,
    write: Vec<Pattern>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HostSummary {
    pub alias: String,
    pub group: Option<String>,
    pub environment: String,
    pub user: String,
    pub requires_approval: bool,
}

/// Everything a caller may do on one server.
#[derive(Debug, Clone, Serialize)]
pub struct ServerDetails {
    #[serde(flatten)]
    pub host: HostSummary,
    pub commands: Vec<CommandSetSummary>,
    /// Whether the operator can approve single commands that no set covers.
    pub ask_unlisted: bool,
    pub allow_unrestricted_sessions: bool,
    pub profiles: Vec<ProfileSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CommandSetSummary {
    pub name: String,
    pub description: Option<String>,
    pub requires_approval: bool,
    pub rules: Vec<String>,
    /// Paths of files that a caller may replace.
    pub write: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub description: Option<String>,
    pub requires_approval: bool,
    /// Every placeholder the caller must supply, with its permitted values if limited.
    pub args: BTreeMap<String, Vec<String>>,
}

/// Where to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// A new connection to this server alias.
    Server(String),
    /// An open session, by id.
    Session(String),
}

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Profile {
        name: String,
        args: BTreeMap<String, String>,
    },
    Command(String),
    /// Replace one file.
    Write {
        path: String,
        content: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunRequest {
    pub actor: String,
    pub target: Target,
    pub action: Action,
    /// Use this grant. Without it, the broker finds a matching one.
    pub approval: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunPlan {
    pub server_alias: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub environment: String,
    /// Set only when the server uses certificate auth.
    pub signer: Option<String>,
    /// How the broker authenticates. Safe to print or log.
    pub auth_method: &'static str,
    pub profile: Option<String>,
    pub rendered_command: String,
    /// Why policy permits this command.
    pub reason: String,
    pub requires_approval: bool,
    /// Grants that cover this plan.
    pub approvals: Vec<String>,
    pub session_id: Option<String>,
    #[serde(skip)]
    needs: Vec<ApprovalScope>,
    #[serde(skip)]
    session: Option<SessionRecord>,
    #[serde(skip)]
    write: Option<FileWrite>,
    /// Approvals already used for this plan.
    #[serde(skip)]
    claimed: Option<Vec<ApprovalGrant>>,
}

#[derive(Debug)]
pub struct AuditedOutcome<T> {
    pub result: Result<T, BrokerError>,
    pub audit_event: AuditEvent,
}

struct Authorization {
    command: String,
    needs: Vec<ApprovalScope>,
    reason: String,
    write: Option<FileWrite>,
}

impl Broker {
    pub fn from_config(config: Config) -> Result<Self, BrokerError> {
        Self::from_config_with_secret_env(config, BTreeMap::new())
    }

    pub fn from_config_with_secret_env(
        config: Config,
        secret_env: BTreeMap<String, String>,
    ) -> Result<Self, BrokerError> {
        let mut compiled_profiles = BTreeMap::new();
        for (name, profile) in &config.profiles {
            let compiled = CompiledProfile::compile(name.as_str(), profile)?;
            compiled_profiles.insert(name.clone(), compiled);
        }
        let mut command_sets = BTreeMap::new();
        for (name, set) in &config.commands {
            let rules = set.rules.iter().map(|rule| {
                CommandRule::parse(rule).map_err(|reason| BrokerError::InvalidCommandRule {
                    set: name.clone(),
                    rule: rule.clone(),
                    reason,
                })
            });
            let write = set.write.iter().map(|path| {
                Pattern::parse_path(path).map_err(|reason| BrokerError::InvalidCommandRule {
                    set: name.clone(),
                    rule: path.clone(),
                    reason,
                })
            });
            let set = CommandSet {
                rules: rules.collect::<Result<_, _>>()?,
                write: write.collect::<Result<_, _>>()?,
            };
            command_sets.insert(name.clone(), set);
        }

        Ok(Self {
            config,
            compiled_profiles,
            command_sets,
            secret_env,
        })
    }

    pub fn audit_logger(&self) -> AuditLogger {
        AuditLogger::new(self.audit_log_path())
    }

    pub fn audit_log_path(&self) -> &Path {
        &self.config.broker.audit_log_path
    }

    pub(crate) fn data_dir(&self) -> &Path {
        self.audit_log_path().parent().unwrap_or(Path::new("."))
    }

    pub(crate) fn approvals(&self) -> ApprovalStore {
        ApprovalStore::new(self.data_dir())
    }

    pub(crate) fn server(&self, alias: &str) -> Result<&ServerConfig, BrokerError> {
        self.config
            .servers
            .get(alias)
            .ok_or_else(|| BrokerError::UnknownServer {
                alias: alias.to_string(),
            })
    }

    pub(crate) fn connect(&self, alias: &str) -> Result<Connection, BrokerError> {
        Connection::prepare(&self.config, alias, self.server(alias)?, &self.secret_env)
    }

    /// Audit fields that describe a server.
    pub(crate) fn server_context(&self, alias: &str) -> AuditContext {
        let server = self.config.servers.get(alias);
        AuditContext {
            server_alias: Some(alias.to_string()),
            environment: server.map(|server| server.environment.clone()),
            signer: server.and_then(|server| self.certificate_signer(server)),
            transport: Some("system_ssh".to_string()),
            // Kind label only; password values are never recorded.
            auth_method_kind: server.map(|server| server.auth_method.label().to_string()),
            ..AuditContext::default()
        }
    }

    // ── Approvals ────────────────────────────────────────────────────────────
    // Only the operator should be able to call these.

    pub fn servers_in_group(&self, group: &str) -> Vec<String> {
        (self.config.servers.iter())
            .filter(|(_, server)| server.group.as_deref() == Some(group))
            .map(|(alias, _)| alias.as_str().to_string())
            .collect()
    }

    pub fn approval_requests(&self) -> Vec<ApprovalRequest> {
        let mut requests: Vec<_> = (self.approvals().requests().into_iter())
            .map(|(_, request)| request)
            .collect();
        requests.sort_by_key(|request| request.requested_at_unix);
        requests
    }

    pub fn approval_grants(&self) -> Vec<ApprovalGrant> {
        let mut grants: Vec<_> = (self.approvals().grants().into_iter())
            .map(|(_, grant)| grant)
            .collect();
        grants.sort_by_key(|grant| grant.expires_at_unix);
        grants
    }

    pub fn grant_approval(
        &self,
        actor: &str,
        servers: Vec<String>,
        scope: ApprovalScope,
        note: Option<String>,
        ttl_seconds: u32,
    ) -> AuditedOutcome<ApprovalGrant> {
        let names = servers.join(", ");
        let message = format!(
            "{scope} on {names} for {ttl_seconds}s, note: {}",
            note.as_deref().unwrap_or("-")
        );
        let context = match servers.as_slice() {
            [server] => self.server_context(server),
            _ => AuditContext::default(),
        };
        let result = self
            .check_grantable(&servers, &scope, ttl_seconds)
            .and_then(|()| self.approvals().grant(servers, scope, note, ttl_seconds));

        let (outcome, message) = match &result {
            Ok(_) => (AuditOutcome::Succeeded, message),
            Err(error) => (AuditOutcome::Failed, error.to_string()),
        };
        let audit_event = new_audit_event(
            actor,
            AuditAction::ApprovalGrant,
            outcome,
            message,
            AuditContext {
                approval_reference: result.as_ref().ok().map(|grant| grant.id.clone()),
                ..context
            },
        );
        AuditedOutcome {
            result,
            audit_event,
        }
    }

    /// Refuse grants that could never be used, so a typo is reported at once.
    fn check_grantable(
        &self,
        servers: &[String],
        scope: &ApprovalScope,
        ttl_seconds: u32,
    ) -> Result<(), BrokerError> {
        let refuse = |reason: String| Err(BrokerError::NotGrantable { reason });
        if servers.is_empty() {
            return refuse("no server matches".to_string());
        }
        if !(1..=MAX_APPROVAL_TTL_SECONDS).contains(&ttl_seconds) {
            return refuse("the time limit must be between 1 second and 8 hours".to_string());
        }
        for alias in servers {
            let server = self.server(alias)?;
            let usable = match scope {
                ApprovalScope::Profile { name, .. } => {
                    server.allowed_profiles.iter().any(|p| p.as_str() == name)
                }
                ApprovalScope::Session(SessionMode::Restricted) => true,
                ApprovalScope::Session(SessionMode::Unrestricted) => {
                    server.allow_unrestricted_sessions
                }
                ApprovalScope::Commands(name) => {
                    server.allow_commands.contains(name) || server.ask_commands.contains(name)
                }
                ApprovalScope::Command(_) => server.ask_unlisted,
            };
            if !usable {
                return refuse(format!("server '{alias}' does not permit {scope}"));
            }
        }
        Ok(())
    }

    pub fn revoke_approval(&self, actor: &str, id: &str) -> AuditedOutcome<String> {
        let result = self.approvals().revoke(id);
        let (outcome, message) = match &result {
            Ok(what) => (AuditOutcome::Succeeded, what.clone()),
            Err(error) => (AuditOutcome::Failed, error.to_string()),
        };
        let context = AuditContext {
            approval_reference: Some(id.to_string()),
            ..AuditContext::default()
        };
        AuditedOutcome {
            result,
            audit_event: new_audit_event(
                actor,
                AuditAction::ApprovalRevoke,
                outcome,
                message,
                context,
            ),
        }
    }

    /// Wait for the operator to answer the request in `error`. After `Ok`, plan again.
    /// An unanswered request returns `error` itself.
    pub fn wait_for_answer(
        &self,
        error: BrokerError,
        stop: impl Fn() -> bool,
        deadline: Instant,
    ) -> Result<(), BrokerError> {
        let BrokerError::ApprovalRequired {
            server,
            scope,
            request: Some(id),
        } = &error
        else {
            return Err(error);
        };
        match self.approvals().wait(id, stop, deadline) {
            Some(true) => Ok(()),
            Some(false) => Err(BrokerError::ApprovalDeclined {
                server: server.clone(),
                scope: scope.clone(),
            }),
            None => Err(error),
        }
    }

    // ── Discovery ────────────────────────────────────────────────────────────

    pub fn config_validated_event(&self, actor: &str) -> AuditEvent {
        new_audit_event(
            actor,
            AuditAction::ConfigValidate,
            AuditOutcome::Succeeded,
            "configuration is valid".to_string(),
            AuditContext::default(),
        )
    }

    pub fn list_hosts(&self, actor: &str, group: Option<&str>) -> AuditedOutcome<Vec<HostSummary>> {
        let hosts = (self.config.servers.iter())
            .filter(|(_, server)| group.is_none() || server.group.as_deref() == group)
            .map(|(alias, server)| host_summary(alias.as_str(), server))
            .collect::<Vec<_>>();

        let audit_event = new_audit_event(
            actor,
            AuditAction::HostsList,
            AuditOutcome::Succeeded,
            format!("listed {} configured hosts", hosts.len()),
            AuditContext::default(),
        );

        AuditedOutcome {
            result: Ok(hosts),
            audit_event,
        }
    }

    pub fn describe_server(&self, actor: &str, alias: &str) -> AuditedOutcome<ServerDetails> {
        let result = self.server(alias).map(|server| ServerDetails {
            host: host_summary(alias, server),
            commands: self.command_sets_for(server),
            ask_unlisted: server.ask_unlisted,
            allow_unrestricted_sessions: server.allow_unrestricted_sessions,
            profiles: self.profiles_for(server),
        });
        let (outcome, message) = match &result {
            Ok(details) => (
                AuditOutcome::Succeeded,
                format!(
                    "listed {} command sets and {} profiles for server '{alias}'",
                    details.commands.len(),
                    details.profiles.len()
                ),
            ),
            Err(error) => (AuditOutcome::Blocked, error.to_string()),
        };
        AuditedOutcome {
            audit_event: new_audit_event(
                actor,
                AuditAction::ProfilesList,
                outcome,
                message,
                self.server_context(alias),
            ),
            result,
        }
    }

    fn command_sets_for(&self, server: &ServerConfig) -> Vec<CommandSetSummary> {
        let allow = (server.allow_commands.iter()).map(|name| (name, server.needs_approval()));
        let ask = server.ask_commands.iter().map(|name| (name, true));
        allow
            .chain(ask)
            .map(|(name, requires_approval)| CommandSetSummary {
                name: name.clone(),
                description: (self.config.commands.get(name))
                    .and_then(|set| set.description.clone()),
                requires_approval,
                rules: (self.rules(name).iter())
                    .map(|rule| rule.source().to_string())
                    .collect(),
                write: (self.config.commands.get(name))
                    .map(|set| set.write.clone())
                    .unwrap_or_default(),
            })
            .collect()
    }

    fn profiles_for(&self, server: &ServerConfig) -> Vec<ProfileSummary> {
        (server.allowed_profiles.iter())
            .filter_map(|name| {
                let profile = self.config.profiles.get(name.as_str())?;
                let compiled = self.compiled_profiles.get(name.as_str())?;
                Some(ProfileSummary {
                    name: name.as_str().to_string(),
                    description: profile.description.clone(),
                    requires_approval: server.needs_approval() || profile.requires_approval,
                    args: compiled.args(),
                })
            })
            .collect()
    }

    // ── Planning and execution ───────────────────────────────────────────────

    /// Check a request against policy. Runs nothing and uses no approval.
    pub fn plan(&self, request: &RunRequest) -> AuditedOutcome<RunPlan> {
        let session = match &request.target {
            Target::Server(_) => None,
            Target::Session(id) => Some(self.load_session(id)),
        };
        let alias = match (&request.target, &session) {
            (Target::Server(alias), _) => Some(alias.clone()),
            (_, Some(Ok(session))) => Some(session.server_alias.clone()),
            _ => None,
        };
        let result = session
            .transpose()
            .and_then(|session| self.plan_inner(request, session));

        let (outcome, message) = match &result {
            Ok(plan) => (AuditOutcome::Planned, plan.reason.clone()),
            Err(error @ BrokerError::SessionExpired { .. }) => {
                (AuditOutcome::Expired, error.to_string())
            }
            Err(error) => (AuditOutcome::Blocked, error.to_string()),
        };
        let mut context = match alias {
            Some(alias) => self.server_context(&alias),
            None => AuditContext::default(),
        };
        // For a blocked free-form command, record what was attempted.
        context.rendered_command = match (&result, &request.action) {
            (Ok(plan), _) => Some(plan.rendered_command.clone()),
            (Err(_), Action::Command(text)) => Some(text.chars().take(MAX_COMMAND_LEN).collect()),
            (Err(_), Action::Write { path, .. }) => Some(
                format!("write {path}")
                    .chars()
                    .take(MAX_COMMAND_LEN)
                    .collect(),
            ),
            (Err(_), Action::Profile { .. }) => None,
        };
        context.requires_approval = match &result {
            Ok(plan) => plan.requires_approval,
            Err(error) => matches!(
                error,
                BrokerError::ApprovalRequired { .. } | BrokerError::ApprovalInvalid { .. }
            ),
        };
        context.approval_reference = match &result {
            Ok(plan) => join(&plan.approvals),
            Err(_) => request.approval.clone(),
        };
        AuditedOutcome {
            audit_event: run_event(request, AuditAction::RunPlan, outcome, message, context),
            result,
        }
    }

    fn plan_inner(
        &self,
        request: &RunRequest,
        session: Option<SessionRecord>,
    ) -> Result<RunPlan, BrokerError> {
        let alias = match (&request.target, &session) {
            (_, Some(session)) => {
                self.require_open(session)?;
                session.server_alias.as_str()
            }
            (Target::Server(name) | Target::Session(name), None) => name,
        };
        let server = self.server(alias)?;
        self.require_running()?;
        let Authorization {
            command,
            needs,
            reason,
            write,
        } = match &request.action {
            Action::Profile { name, args } => {
                self.authorize_profile(alias, server, name, args, session.as_ref())?
            }
            Action::Command(text) => {
                self.authorize_command(alias, server, text, session.as_ref())?
            }
            Action::Write { path, content } => {
                self.authorize_write(alias, server, path, content, session.as_ref())?
            }
        };
        let store = self.approvals().for_command(&command);
        let approvals = (needs.iter())
            .zip(self.approval_ids(request, alias, &needs))
            .map(|(scope, id)| {
                let grant = store.check(&request.actor, id, alias, scope);
                grant.map(|grant| grant.id)
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(RunPlan {
            server_alias: alias.to_string(),
            host: server.host.clone(),
            port: server.port,
            user: server.user.clone(),
            environment: server.environment.clone(),
            signer: self.certificate_signer(server),
            auth_method: server.auth_method.label(),
            profile: match &request.action {
                Action::Profile { name, .. } => Some(name.clone()),
                Action::Command(_) | Action::Write { .. } => None,
            },
            rendered_command: command,
            reason,
            requires_approval: !needs.is_empty(),
            approvals,
            session_id: session.as_ref().map(|session| session.id.clone()),
            needs,
            session,
            write,
            claimed: None,
        })
    }

    fn authorize_profile(
        &self,
        alias: &str,
        server: &ServerConfig,
        name: &str,
        args: &BTreeMap<String, String>,
        session: Option<&SessionRecord>,
    ) -> Result<Authorization, BrokerError> {
        let (Some(profile), Some(compiled)) = (
            self.config.profiles.get(name),
            self.compiled_profiles.get(name),
        ) else {
            return Err(BrokerError::UnknownProfile {
                profile: name.to_string(),
            });
        };
        if !server.allowed_profiles.iter().any(|p| p.as_str() == name) {
            return Err(BrokerError::ProfileNotAllowed {
                server: alias.to_string(),
                profile: name.to_string(),
            });
        }
        let protected = profile.requires_approval || is_protected(server, session);
        Ok(Authorization {
            command: compiled.render(name, args)?,
            needs: (protected.then(|| ApprovalScope::Profile {
                name: name.to_string(),
                args: Some(args.clone()),
            }))
            .into_iter()
            .collect(),
            reason: format!("permitted by profile '{name}'"),
            write: None,
        })
    }

    fn authorize_command(
        &self,
        alias: &str,
        server: &ServerConfig,
        text: &str,
        session: Option<&SessionRecord>,
    ) -> Result<Authorization, BrokerError> {
        let text = text.trim();
        if text.len() > MAX_COMMAND_LEN {
            return Err(BrokerError::CommandTooLong {
                length: text.len(),
                max: MAX_COMMAND_LEN,
            });
        }
        let refuse = |reason: String| BrokerError::CommandNotAllowed {
            server: alias.to_string(),
            reason,
        };
        if text.is_empty() || text.chars().any(|c| c.is_control() && c != '\t') {
            return Err(refuse(
                "it is empty or contains a line break or control character".to_string(),
            ));
        }
        if session.is_some_and(|session| session.mode == SessionMode::Unrestricted) {
            require_unrestricted(alias, server)?;
            return Ok(Authorization {
                command: text.to_string(),
                needs: Vec::new(),
                reason: "permitted by an unrestricted session".to_string(),
                write: None,
            });
        }
        match self.match_command_sets(alias, server, text, session) {
            Ok(authorization) => Ok(authorization),
            Err(_) if server.ask_unlisted => Ok(Authorization {
                command: text.to_string(),
                needs: vec![ApprovalScope::Command(text.to_string())],
                reason: "the operator approved this exact command".to_string(),
                write: None,
            }),
            Err(reason) => Err(refuse(reason)),
        }
    }

    /// Every part of the command must be covered. A set in `ask_commands` wins over
    /// one in `allow_commands`.
    fn match_command_sets(
        &self,
        alias: &str,
        server: &ServerConfig,
        text: &str,
        session: Option<&SessionRecord>,
    ) -> Result<Authorization, String> {
        let line = CommandLine::parse(text)?;
        let protected = is_protected(server, session);
        let mut commands = Vec::new();
        let mut needs = Vec::new();
        let mut used = Vec::new();
        for words in line.commands() {
            let (set, words, need) = self
                .choose_set(alias, server, protected, |set| {
                    permitted(self.rules(set), &words)
                })
                .ok_or_else(|| self.explain_refusal(server, &words))?;
            if let Some(scope) = need
                && !needs.contains(&scope)
            {
                needs.push(scope);
            }
            if !used.contains(&set) {
                used.push(set);
            }
            commands.push(words);
        }
        Ok(Authorization {
            command: line.render(&commands),
            needs,
            reason: format!("permitted by command set {}", used.join(", ")),
            write: None,
        })
    }

    /// The command set that permits something, and the approval it needs. Prefers
    /// a set that is already approved.
    fn choose_set<T: Clone>(
        &self,
        alias: &str,
        server: &ServerConfig,
        protected: bool,
        permits: impl Fn(&str) -> Option<T>,
    ) -> Option<(String, T, Option<ApprovalScope>)> {
        let matching = |sets: &[String]| -> Vec<(String, T)> {
            sets.iter()
                .filter_map(|set| Some((set.clone(), permits(set)?)))
                .collect()
        };
        let asks = matching(&server.ask_commands);
        let ask = !asks.is_empty() || protected;
        let candidates = if asks.is_empty() {
            matching(&server.allow_commands)
        } else {
            asks
        };
        let scope = |set: &str| ApprovalScope::Commands(set.to_string());
        let store = self.approvals();
        let (set, matched) = (candidates.iter())
            .find(|(set, _)| ask && store.is_granted(None, alias, &scope(set)))
            .or(candidates.first())
            .cloned()?;
        let need = ask.then(|| scope(&set));
        Some((set, matched, need))
    }

    fn authorize_write(
        &self,
        alias: &str,
        server: &ServerConfig,
        path: &str,
        content: &[u8],
        session: Option<&SessionRecord>,
    ) -> Result<Authorization, BrokerError> {
        let refuse = |reason: String| BrokerError::CommandNotAllowed {
            server: alias.to_string(),
            reason,
        };
        if content.len() > MAX_CONTENT_BYTES {
            return Err(refuse(format!(
                "a file may have at most {MAX_CONTENT_BYTES} bytes"
            )));
        }
        // The remote script also refuses symlinks, which cannot be seen from here.
        if !path.starts_with('/')
            || path.len() > MAX_COMMAND_LEN
            || path.contains(char::is_control)
            || path
                .split('/')
                .skip(1)
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(refuse(
                "a file needs an absolute path without empty, '.' or '..' parts".to_string(),
            ));
        }
        let write = FileWrite {
            path: path.to_string(),
            content: content.to_vec(),
        };
        let (needs, reason) =
            if session.is_some_and(|session| session.mode == SessionMode::Unrestricted) {
                require_unrestricted(alias, server)?;
                (vec![], "permitted by an unrestricted session".to_string())
            } else {
                let protected = is_protected(server, session);
                let permits = |set: &str| {
                    let patterns = &self.command_sets.get(set)?.write;
                    patterns.iter().any(|p| p.matches(path)).then_some(())
                };
                let (set, (), need) = self
                    .choose_set(alias, server, protected, permits)
                    .ok_or_else(|| self.explain_refused_write(server, path))
                    .map_err(refuse)?;
                let reason = format!("permitted by command set {set}");
                (need.into_iter().collect(), reason)
            };
        Ok(Authorization {
            command: write.describe(),
            needs,
            reason,
            write: Some(write),
        })
    }

    fn explain_refused_write(&self, server: &ServerConfig, path: &str) -> String {
        let paths: Vec<_> = (server.allow_commands.iter().chain(&server.ask_commands))
            .filter_map(|set| self.config.commands.get(set))
            .flat_map(|set| &set.write)
            .map(String::as_str)
            .collect();
        let permitted = match paths.as_slice() {
            [] => "none".to_string(),
            paths => paths.join("; "),
        };
        format!(
            "no rule lets you write {}; permitted paths: {permitted}",
            crate::printable(path)
        )
    }

    /// Name the refused command and the permitted forms of the same program.
    fn explain_refusal(&self, server: &ServerConfig, words: &[String]) -> String {
        let command = crate::printable(&words.join(" "));
        let program = words.first().map(String::as_str).unwrap_or_default();
        let forms: Vec<_> = (server.allow_commands.iter().chain(&server.ask_commands))
            .flat_map(|set| self.rules(set))
            .filter(|rule| rule.source().split_whitespace().next() == Some(program))
            .map(CommandRule::source)
            .collect();
        if forms.is_empty() {
            format!("no rule covers `{command}`")
        } else {
            format!(
                "no rule covers `{command}`; permitted forms: {}",
                forms.join("; ")
            )
        }
    }

    fn rules(&self, set: &str) -> &[CommandRule] {
        self.command_sets.get(set).map_or(&[], |set| &set.rules)
    }

    /// The SSH command a plan would run. Issues no credentials.
    pub fn describe(&self, plan: &RunPlan) -> String {
        self.server(&plan.server_alias)
            .map(|server| executor::describe(server, &plan.remote_command()))
            .unwrap_or_default()
    }

    /// Execute a plan from [`Self::plan`], using its approvals.
    ///
    /// The caller must append the plan's audit event first, so that a command
    /// never runs without a record of it.
    pub fn execute(&self, request: &RunRequest, plan: &RunPlan) -> AuditedOutcome<CommandOutput> {
        let mut approvals = Vec::new();
        let result = self.execute_inner(request, plan, &mut approvals);
        let (outcome, message, exit_code) = match &result {
            Ok(output) => (
                AuditOutcome::Executed,
                output.summary(),
                Some(output.exit_code),
            ),
            Err(error @ BrokerError::SessionExpired { .. }) => {
                (AuditOutcome::Expired, error.to_string(), None)
            }
            Err(error) => (AuditOutcome::Failed, error.to_string(), None),
        };
        let context = AuditContext {
            rendered_command: Some(plan.rendered_command.clone()),
            requires_approval: plan.requires_approval,
            approval_reference: join(&approvals),
            exit_code,
            ..self.server_context(&plan.server_alias)
        };
        AuditedOutcome {
            audit_event: run_event(request, AuditAction::RunExecute, outcome, message, context),
            result,
        }
    }

    fn execute_inner(
        &self,
        request: &RunRequest,
        plan: &RunPlan,
        approvals: &mut Vec<String>,
    ) -> Result<CommandOutput, BrokerError> {
        let alias = plan.server_alias.as_str();
        let server = self.server(alias)?;
        self.require_running()?;
        if let Some(session) = &plan.session {
            self.require_alive(session)?;
        }
        // Connect first, so that a signing failure does not waste an approval.
        let connection = match &plan.session {
            Some(_) => None,
            None => Some(self.connect(alias)?),
        };
        let grants = match &plan.claimed {
            Some(grants) => grants.clone(),
            None => self.use_approvals(request, plan)?,
        };
        approvals.extend(grants.into_iter().map(|grant| grant.id));
        let timeout = Duration::from_secs(self.config.broker.command_timeout_seconds);
        let command = plan.remote_command();
        let input = plan.write.as_ref().map(|write| write.content.as_slice());
        match (&plan.session, connection) {
            (Some(session), _) => {
                let output = executor::execute_in_session(session, &command, input, timeout)?;
                // Pausing closes the connection, and `ssh` then exits with this code.
                if output.exit_code == 255 {
                    self.require_running()?;
                }
                Ok(output)
            }
            (None, Some(connection)) => {
                executor::execute(&connection, server, &command, input, timeout)
            }
            (None, None) => unreachable!("connected above"),
        }
    }

    /// Use the plan's approvals now, so that several plans start together or not at all.
    pub fn claim(&self, request: &RunRequest, plan: &mut RunPlan) -> Result<(), BrokerError> {
        plan.claimed = Some(self.use_approvals(request, plan)?);
        Ok(())
    }

    /// Undo [`Self::claim`] for a plan that did not run.
    pub fn release(&self, plan: &mut RunPlan) {
        for grant in plan.claimed.take().into_iter().flatten() {
            self.approvals().restore(&grant);
        }
    }

    /// Use every approval that the plan needs, or none.
    fn use_approvals(
        &self,
        request: &RunRequest,
        plan: &RunPlan,
    ) -> Result<Vec<ApprovalGrant>, BrokerError> {
        let alias = plan.server_alias.as_str();
        let ids = self.approval_ids(request, alias, &plan.needs);
        let mut used = Vec::new();
        for (scope, id) in plan.needs.iter().zip(ids) {
            match (self.approvals()).consume(&request.actor, id, alias, scope) {
                Ok(grant) => used.push(grant),
                Err(error) => {
                    used.iter()
                        .for_each(|grant| self.approvals().restore(grant));
                    return Err(error);
                }
            }
        }
        Ok(used)
    }

    /// The caller's approval id for each scope. If the id fits some scopes, the
    /// others use any approval that matches.
    fn approval_ids<'a>(
        &self,
        request: &'a RunRequest,
        alias: &str,
        needs: &[ApprovalScope],
    ) -> Vec<Option<&'a str>> {
        let id = request.approval.as_deref();
        let fits: Vec<_> = (needs.iter())
            .map(|scope| self.approvals().is_granted(id, alias, scope))
            .collect();
        let fits_none = !fits.contains(&true);
        (fits.into_iter())
            .map(|fits| id.filter(|_| fits || fits_none))
            .collect()
    }

    fn certificate_signer(&self, server: &ServerConfig) -> Option<String> {
        (server.auth_method == AuthMethod::Certificate)
            .then(|| self.config.signer_name(server).map(str::to_string))
            .flatten()
    }
}

impl RunPlan {
    fn remote_command(&self) -> String {
        match &self.write {
            Some(write) => write.remote_command(),
            None => self.rendered_command.clone(),
        }
    }
}

/// Whether the server's own approval flag still applies. An approval used to open
/// the session already covers it.
fn is_protected(server: &ServerConfig, session: Option<&SessionRecord>) -> bool {
    server.needs_approval() && session.is_none_or(|session| session.approval_reference.is_none())
}

pub(crate) fn require_unrestricted(alias: &str, server: &ServerConfig) -> Result<(), BrokerError> {
    if !server.allow_unrestricted_sessions {
        return Err(BrokerError::UnrestrictedSessionNotAllowed {
            server: alias.to_string(),
        });
    }
    if !server.needs_approval() {
        return Err(BrokerError::UnrestrictedSessionRequiresServerApprovalFlag {
            server: alias.to_string(),
        });
    }
    Ok(())
}

fn host_summary(alias: &str, server: &ServerConfig) -> HostSummary {
    HostSummary {
        alias: alias.to_string(),
        group: server.group.clone(),
        environment: server.environment.clone(),
        user: server.user.clone(),
        requires_approval: server.needs_approval(),
    }
}

fn join(ids: &[String]) -> Option<String> {
    (!ids.is_empty()).then(|| ids.join(","))
}

fn run_event(
    request: &RunRequest,
    action: AuditAction,
    outcome: AuditOutcome,
    message: String,
    context: AuditContext,
) -> AuditEvent {
    let (profile, args) = match &request.action {
        Action::Profile { name, args } => (Some(name.clone()), args.clone()),
        Action::Command(_) | Action::Write { .. } => (None, BTreeMap::new()),
    };
    let (action, session_id) = match &request.target {
        Target::Server(_) => (action, None),
        Target::Session(id) => (AuditAction::SessionCommand, Some(id.clone())),
    };
    new_audit_event(
        &request.actor,
        action,
        outcome,
        message,
        AuditContext {
            profile,
            args,
            session_id,
            ..context
        },
    )
}

#[cfg(test)]
mod tests {
    use agent_ssh_common::parse_config;

    use super::*;

    const CONFIG: &str = r#"
[broker]
audit_log_path = "audit.jsonl"
default_signer = "ca"

[signers.ca]
kind = "local-ca"
ca_key = "ca"

[commands.diagnose]
rules = ["df [-h]", "journalctl [-u= -n=]", "systemctl status *"]

[commands.operate]
rules = ["systemctl restart api", "systemctl status sshd"]

[commands.deploy]
rules = ["systemctl reload api"]

[groups.web]
user = "deploy"
environment = "staging"
allow_commands = ["diagnose"]
ask_commands = ["operate", "deploy"]

[servers.web-1]
group = "web"
host = "10.0.0.1"

[servers.web-2]
group = "web"
host = "10.0.0.2"
ask_unlisted = true

[servers.staging-api]
host = "10.0.1.10"
user = "deploy"
environment = "staging"
allowed_profiles = ["logs", "disk", "guarded"]

[servers.prod-web-1]
host = "10.0.10.21"
user = "deploy"
environment = "production"
allowed_profiles = ["logs"]
allow_commands = ["diagnose"]
requires_approval = true
allow_unrestricted_sessions = true

[servers.legacy-db]
host = "10.0.5.12"
user = "deploy"
environment = "migration"
allowed_profiles = ["disk"]
auth_method = "legacy_password"
password_secret_ref_env_var = "AGENT_SSH_LEGACY_DB_PASSWORD_REF"
legacy_password_acknowledged = true
fail2ban_allowlist_confirmed = true

[profiles.logs]
template = "journalctl -u {{service}} --since {{since}} --no-pager"

[profiles.disk]
template = "df -h"

[profiles.guarded]
template = "uptime"
requires_approval = true
"#;

    fn fixture() -> (tempfile::TempDir, Broker) {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = parse_config(CONFIG).expect("config");
        config.broker.audit_log_path = dir.path().join("audit.jsonl");
        (dir, Broker::from_config(config).expect("broker"))
    }

    fn command(target: Target, text: &str) -> RunRequest {
        RunRequest {
            actor: "test".to_string(),
            target,
            action: Action::Command(text.to_string()),
            approval: None,
        }
    }

    fn on(server: &str) -> Target {
        Target::Server(server.to_string())
    }

    fn profile(server: &str, name: &str, args: &[(&str, &str)]) -> RunRequest {
        let args = args
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()));
        RunRequest {
            action: Action::Profile {
                name: name.to_string(),
                args: args.collect(),
            },
            ..command(on(server), "")
        }
    }

    const LOGS: [(&str, &str); 2] = [("service", "api"), ("since", "10 min ago")];

    fn error(outcome: AuditedOutcome<RunPlan>) -> String {
        assert_eq!(outcome.audit_event.outcome, AuditOutcome::Blocked);
        outcome.result.expect_err("must be blocked").to_string()
    }

    fn grant(broker: &Broker, servers: &[&str], scope: ApprovalScope) -> ApprovalGrant {
        let servers = servers.iter().map(|server| server.to_string()).collect();
        let outcome = broker.grant_approval("operator", servers, scope, None, 60);
        outcome.result.expect("grant")
    }

    /// Record a session without connecting.
    fn session(broker: &Broker, server: &str, mode: SessionMode, approval: Option<&str>) -> Target {
        let record = SessionRecord {
            id: format!("{server}-{mode}-{}", approval.is_some()),
            server_alias: server.to_string(),
            host: "10.0.0.1".to_string(),
            port: 22,
            user: "deploy".to_string(),
            environment: "staging".to_string(),
            auth_method_kind: "certificate".to_string(),
            mode,
            opened_at_unix: 4_000_000_000,
            ttl_seconds: 300,
            idle_timeout_seconds: 60,
            approval_reference: approval.map(str::to_string),
            control_socket_path: "/nonexistent/agent-ssh.sock".to_string(),
        };
        broker.save_session(&record).expect("save");
        Target::Session(record.id)
    }

    // ── Command sets ─────────────────────────────────────────────────────────

    #[test]
    fn allowed_commands_run_without_asking() {
        let (_dir, broker) = fixture();
        let outcome = broker.plan(&command(on("web-1"), "df -h && journalctl -u 'my api'"));
        let plan = outcome.result.expect("allowed");
        assert_eq!(plan.rendered_command, "df -h && journalctl -u 'my api'");
        assert!(!plan.requires_approval);
        assert_eq!(
            outcome.audit_event.message,
            "permitted by command set diagnose"
        );
    }

    #[test]
    fn refused_command_is_recorded_and_explained() {
        let (_dir, broker) = fixture();
        let outcome = broker.plan(&command(on("web-1"), "journalctl --vacuum-time=1s"));
        let event = &outcome.audit_event;
        assert_eq!(
            event.rendered_command.as_deref(),
            Some("journalctl --vacuum-time=1s")
        );
        let message = error(outcome);
        assert!(
            message.contains("permitted forms: journalctl [-u= -n=]"),
            "{message}"
        );
        let unknown = error(broker.plan(&command(on("web-1"), "rm -rf /")));
        assert!(unknown.contains("no rule covers `rm -rf /`"), "{unknown}");
        assert!(broker.approval_requests().is_empty(), "nothing to approve");
    }

    #[test]
    fn ask_set_needs_one_grant_that_then_covers_many_commands_on_its_servers() {
        let (_dir, broker) = fixture();
        let restart = command(on("web-1"), "systemctl restart api");
        let message = error(broker.plan(&restart));
        let [request] = &broker.approval_requests()[..] else {
            panic!("one request expected");
        };
        assert!(
            message.contains(&format!("--request {}", request.id)),
            "{message}"
        );

        let granted = grant(&broker, &["web-1"], request.scope.clone());
        for _ in 0..3 {
            let plan = broker.plan(&restart).result.expect("granted");
            assert_eq!(plan.approvals, std::slice::from_ref(&granted.id));
        }
        broker
            .plan(&command(on("web-1"), "df -h; systemctl restart api"))
            .result
            .expect("mixed line");
        error(broker.plan(&command(on("web-2"), "systemctl restart api")));
        broker
            .revoke_approval("operator", &granted.id)
            .result
            .expect("revoke");
        error(broker.plan(&restart));
    }

    #[test]
    fn approval_id_applies_only_to_the_set_it_is_for() {
        let (_dir, broker) = fixture();
        let mut request = command(on("web-1"), "systemctl restart api; systemctl reload api");
        let set = |name: &str| ApprovalScope::Commands(name.to_string());
        let operate = grant(&broker, &["web-1"], set("operate"));
        request.approval = Some(operate.id);
        error(broker.plan(&request));
        grant(&broker, &["web-1"], set("deploy"));
        assert_eq!(
            broker.plan(&request).result.expect("both").approvals.len(),
            2
        );
        request.approval = Some("invented".to_string());
        error(broker.plan(&request));
    }

    #[test]
    fn ask_wins_over_a_wider_allow_rule() {
        let (_dir, broker) = fixture();
        broker
            .plan(&command(on("web-1"), "systemctl status api"))
            .result
            .expect("allowed");
        error(broker.plan(&command(on("web-1"), "systemctl status sshd")));
    }

    #[test]
    fn unlisted_command_can_be_approved_once_and_only_as_written() {
        let (_dir, broker) = fixture();
        let raw = "for f in /srv/*; do du -sh $f; done";
        error(broker.plan(&command(on("web-2"), raw)));
        let scope = broker.approval_requests()[0].scope.clone();
        grant(&broker, &["web-2"], scope);
        error(broker.plan(&command(on("web-2"), &raw.replace("du", "rm"))));
        let request = command(on("web-2"), raw);
        let plan = broker.plan(&request).result.expect("approved");
        assert_eq!(plan.rendered_command, raw);

        let store = broker.approvals();
        store
            .consume("test", None, "web-2", &plan.needs[0])
            .expect("first use");
        error(broker.plan(&request));
    }

    #[test]
    fn protected_server_needs_a_grant_even_for_allowed_commands() {
        let (_dir, broker) = fixture();
        error(broker.plan(&command(on("prod-web-1"), "df -h")));
        grant(
            &broker,
            &["prod-web-1"],
            ApprovalScope::Commands("diagnose".to_string()),
        );
        broker
            .plan(&command(on("prod-web-1"), "df -h"))
            .result
            .expect("granted");
    }

    #[test]
    fn grants_that_could_never_be_used_are_refused() {
        let (_dir, broker) = fixture();
        let refused = |server: &str, scope: ApprovalScope, ttl| {
            let servers = vec![server.to_string()];
            let outcome = broker.grant_approval("operator", servers, scope, None, ttl);
            outcome.result.expect_err("must be refused");
        };
        let operate = || ApprovalScope::Commands("operate".to_string());
        refused("prod-web-1", operate(), 60);
        refused("nope", operate(), 60);
        refused("web-1", operate(), 0);
        refused("web-1", operate(), MAX_APPROVAL_TTL_SECONDS + 1);
        refused(
            "web-1",
            ApprovalScope::Session(SessionMode::Unrestricted),
            60,
        );
        refused("web-1", ApprovalScope::Command("id".to_string()), 60);
        refused(
            "web-1",
            ApprovalScope::Profile {
                name: "disk".to_string(),
                args: None,
            },
            60,
        );
        assert_eq!(broker.servers_in_group("web"), ["web-1", "web-2"]);
    }

    // ── Sessions ─────────────────────────────────────────────────────────────

    #[test]
    fn sessions_follow_the_same_policy_as_single_commands() {
        let (_dir, broker) = fixture();
        let open = session(&broker, "web-1", SessionMode::Restricted, None);
        broker
            .plan(&command(open.clone(), "df -h"))
            .result
            .expect("allowed");
        error(broker.plan(&command(open.clone(), "rm x")));
        error(broker.plan(&command(open, "systemctl restart api")));

        let unapproved = session(&broker, "prod-web-1", SessionMode::Restricted, None);
        error(broker.plan(&command(unapproved, "df -h")));
        let approved = session(&broker, "prod-web-1", SessionMode::Restricted, Some("x"));
        broker
            .plan(&command(approved.clone(), "df -h"))
            .result
            .expect("covered");
        error(broker.plan(&command(approved, "rm x")));
    }

    #[test]
    fn unrestricted_session_runs_anything_until_the_server_forbids_it() {
        let (_dir, mut broker) = fixture();
        let open = session(&broker, "prod-web-1", SessionMode::Unrestricted, Some("x"));
        let request = command(open, "echo $HOME > /tmp/x");
        let plan = broker.plan(&request).result.expect("unrestricted");
        assert_eq!(plan.rendered_command, "echo $HOME > /tmp/x");
        error(broker.plan(&RunRequest {
            action: Action::Command("id\nrm x".to_string()),
            ..request.clone()
        }));

        let alias = agent_ssh_common::ServerAlias::new("prod-web-1").expect("alias");
        let server = broker.config.servers.get_mut(&alias).expect("server");
        server.allow_unrestricted_sessions = false;
        error(broker.plan(&request));
    }

    #[test]
    fn profile_approval_applies_inside_an_approved_session() {
        let (_dir, broker) = fixture();
        let open = session(&broker, "staging-api", SessionMode::Restricted, Some("x"));
        let request = RunRequest {
            target: open,
            ..profile("", "guarded", &[])
        };
        error(broker.plan(&request));
        grant(
            &broker,
            &["staging-api"],
            ApprovalScope::Profile {
                name: "guarded".to_string(),
                args: None,
            },
        );
        broker.plan(&request).result.expect("granted");
    }

    #[test]
    fn missing_expired_and_path_like_sessions_are_refused() {
        let (_dir, broker) = fixture();
        for id in ["missing", "../audit", ""] {
            let outcome = broker.plan(&command(Target::Session(id.to_string()), "df"));
            assert_eq!(outcome.audit_event.session_id.as_deref(), Some(id));
            assert!(error(outcome).contains("not found"), "{id}");
        }
        let Target::Session(id) = session(&broker, "web-1", SessionMode::Restricted, None) else {
            panic!("session target");
        };
        let mut record = broker.load_session(&id).expect("load");
        broker.close_session("test", &id).result.expect("close");
        record.opened_at_unix = 0;
        broker.save_session(&record).expect("save");
        let outcome = broker.plan(&command(Target::Session(id), "df"));
        assert_eq!(outcome.audit_event.outcome, AuditOutcome::Expired);
        assert_eq!(outcome.audit_event.server_alias.as_deref(), Some("web-1"));
    }

    // ── Profiles ─────────────────────────────────────────────────────────────

    #[test]
    fn profile_plan_escapes_arguments() {
        let (_dir, broker) = fixture();
        let outcome = broker.plan(&profile("staging-api", "logs", &LOGS));
        let plan = outcome.result.expect("plan");
        assert_eq!(
            plan.rendered_command,
            "journalctl -u 'api' --since '10 min ago' --no-pager"
        );
        assert_eq!(plan.auth_method, "certificate");
        assert_eq!(outcome.audit_event.outcome, AuditOutcome::Planned);
        assert_eq!(
            outcome.audit_event.auth_method_kind.as_deref(),
            Some("certificate")
        );
    }

    #[test]
    fn protected_profile_run_needs_a_real_approval() {
        let (_dir, broker) = fixture();
        let mut request = profile("prod-web-1", "logs", &LOGS);
        let outcome = broker.plan(&request);
        assert!(outcome.audit_event.requires_approval);
        assert_eq!(outcome.audit_event.rendered_command, None);
        error(outcome);

        request.approval = Some("CAB-9999".to_string());
        assert!(error(broker.plan(&request)).contains("approval is not valid"));

        let scope = ApprovalScope::Profile {
            name: "logs".to_string(),
            args: None,
        };
        request.approval = Some(grant(&broker, &["prod-web-1"], scope).id);
        assert!(
            broker
                .plan(&request)
                .result
                .expect("approved")
                .requires_approval
        );
    }

    #[test]
    fn refuses_unknown_names_and_wrong_arguments() {
        let (_dir, broker) = fixture();
        for (request, expected) in [
            (profile("nope", "logs", &LOGS), "not configured"),
            (profile("staging-api", "nope", &[]), "not configured"),
            (profile("prod-web-1", "disk", &[]), "not allowed"),
            (
                profile("staging-api", "logs", &LOGS[..1]),
                "missing required argument",
            ),
            (
                profile("staging-api", "disk", &[("x", "y")]),
                "unexpected argument",
            ),
        ] {
            let message = error(broker.plan(&request));
            assert!(message.contains(expected), "{message}");
        }
        broker
            .describe_server("test", "staging")
            .result
            .expect_err("no prefix match");
    }

    #[test]
    fn password_servers_always_need_approval_and_leak_no_secret_names() {
        let (_dir, broker) = fixture();
        let outcome = broker.plan(&profile("legacy-db", "disk", &[]));
        assert!(outcome.audit_event.requires_approval);
        assert!(!format!("{:?}", outcome.audit_event).contains("PASSWORD_REF"));
        assert!(error(outcome).contains("approval is required"));
    }

    // ── Discovery ────────────────────────────────────────────────────────────

    #[test]
    fn describes_what_a_server_permits() {
        let (_dir, broker) = fixture();
        let hosts = broker
            .list_hosts("test", Some("web"))
            .result
            .expect("hosts");
        assert_eq!(hosts.len(), 2);
        assert_eq!(
            broker.list_hosts("test", None).result.expect("hosts").len(),
            5
        );

        let details = broker
            .describe_server("test", "web-1")
            .result
            .expect("details");
        let sets: Vec<_> = (details.commands.iter())
            .map(|set| (set.name.as_str(), set.requires_approval))
            .collect();
        assert_eq!(
            sets,
            [("diagnose", false), ("operate", true), ("deploy", true)]
        );
        let details = broker
            .describe_server("test", "staging-api")
            .result
            .expect("details");
        assert!(
            details
                .profiles
                .iter()
                .any(|p| p.name == "logs" && p.args.len() == 2)
        );
    }

    #[test]
    fn invalid_rules_stop_the_config_from_loading() {
        let config = parse_config(&CONFIG.replace("df [-h]", "bash *")).expect("config");
        let message = Broker::from_config(config)
            .expect_err("open rule")
            .to_string();
        assert!(message.contains("command set 'diagnose'"), "{message}");
    }
}
