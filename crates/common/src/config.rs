use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::{ConfigError, ProfileName, ServerAlias, SignerName, ValidationError};

// Conservative upper bounds that prevent abuse while accommodating real deployments.
const MAX_HOST_LEN: usize = 253;
const MAX_USER_LEN: usize = 32;
const MAX_ENVIRONMENT_LEN: usize = 64;
const MAX_TEMPLATE_LEN: usize = 4096;
const DEFAULT_CERT_TTL_SECONDS: u64 = 120;
const DEFAULT_COMMAND_TIMEOUT_SECONDS: u64 = 300;

/// How the broker authenticates to a remote server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthMethod {
    /// Issue a short-lived SSH certificate via the configured signer (default).
    Certificate,
    /// Use the SSH key already available to the broker's OS account.
    Key,
    /// Use a broker-managed, compatibility-only password flow.
    LegacyPassword,
}

impl AuthMethod {
    /// Label that is safe to print or log.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::Key => "key",
            Self::LegacyPassword => "legacy_password",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPasswordConfig {
    pub secret_ref_env_var: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub broker: BrokerConfig,
    pub signers: BTreeMap<SignerName, SignerConfig>,
    pub servers: BTreeMap<ServerAlias, ServerConfig>,
    pub profiles: BTreeMap<ProfileName, ProfileConfig>,
    pub commands: BTreeMap<String, CommandSetConfig>,
}

/// A named list of command rules. The broker compiles and matches them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSetConfig {
    pub description: Option<String>,
    #[serde(default)]
    pub rules: Vec<String>,
    /// Paths of files that a caller may replace.
    #[serde(default)]
    pub write: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerConfig {
    pub cert_ttl_seconds: u64,
    pub audit_log_path: PathBuf,
    pub default_signer: Option<SignerName>,
    pub command_timeout_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignerConfig {
    /// Sign with a CA private key on disk, using `ssh-keygen`.
    LocalCa { ca_key: PathBuf },
    /// Request a certificate from step-ca, using the `step` CLI.
    StepCa {
        ca_url: String,
        provisioner: String,
        password_file: PathBuf,
        root: Option<PathBuf>,
        subject: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub environment: String,
    pub allowed_profiles: Vec<ProfileName>,
    pub requires_approval: bool,
    pub signer: Option<SignerName>,
    pub auth_method: AuthMethod,
    pub legacy_password: Option<LegacyPasswordConfig>,
    /// Whether unrestricted interactive sessions are allowed for this server.
    /// Requires `requires_approval = true` to be effective.
    pub allow_unrestricted_sessions: bool,
    pub group: Option<String>,
    /// Command sets that run without asking.
    pub allow_commands: Vec<String>,
    /// Command sets that need an active approval.
    pub ask_commands: Vec<String>,
    /// Let the operator approve single commands that no set covers, instead of refusing them.
    pub ask_unlisted: bool,
    /// Pinned host public key (`<type> <base64>`). Without it, the first key seen is trusted.
    pub host_key: Option<String>,
}

impl ServerConfig {
    /// Password servers are always protected, whatever the config says.
    pub fn needs_approval(&self) -> bool {
        self.requires_approval || self.auth_method == AuthMethod::LegacyPassword
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileConfig {
    pub description: Option<String>,
    pub template: String,
    pub requires_approval: bool,
    /// Permitted values per placeholder. Placeholders not listed accept any safe value.
    pub allowed_values: BTreeMap<String, Vec<String>>,
}

pub fn load_config(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    let path = path.as_ref();
    let source = fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })?;

    let mut config = parse_config(&source)?;
    let base = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    config.resolve_paths(base);
    Ok(config)
}

impl Config {
    /// The signer a server uses: its own, or the broker default.
    pub fn signer_name<'a>(&'a self, server: &'a ServerConfig) -> Option<&'a str> {
        let name = server
            .signer
            .as_ref()
            .or(self.broker.default_signer.as_ref());
        name.map(SignerName::as_str)
    }

    /// Anchor relative paths to the config file so callers can run from any directory.
    fn resolve_paths(&mut self, base: &Path) {
        self.broker.audit_log_path = base
            .join(&self.broker.audit_log_path)
            .components()
            .collect();
        for signer in self.signers.values_mut() {
            match signer {
                SignerConfig::LocalCa { ca_key } => *ca_key = base.join(&*ca_key),
                SignerConfig::StepCa {
                    password_file,
                    root,
                    ..
                } => {
                    *password_file = base.join(&*password_file);
                    if let Some(root) = root {
                        *root = base.join(&*root);
                    }
                }
            }
        }
    }
}

pub fn parse_config(source: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = toml::from_str(source)?;
    validate_config(raw).map_err(ConfigError::from)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    broker: RawBrokerConfig,
    #[serde(default)]
    signers: BTreeMap<String, RawSignerConfig>,
    #[serde(default)]
    servers: BTreeMap<String, RawServerConfig>,
    #[serde(default)]
    profiles: BTreeMap<String, RawProfileConfig>,
    #[serde(default)]
    commands: BTreeMap<String, CommandSetConfig>,
    #[serde(default)]
    groups: BTreeMap<String, RawGroupConfig>,
}

/// Defaults for the servers that name this group.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGroupConfig {
    port: Option<u16>,
    user: Option<String>,
    environment: Option<String>,
    allowed_profiles: Option<Vec<String>>,
    requires_approval: Option<bool>,
    signer: Option<String>,
    auth_method: Option<String>,
    allow_unrestricted_sessions: Option<bool>,
    allow_commands: Option<Vec<String>>,
    ask_commands: Option<Vec<String>>,
    ask_unlisted: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBrokerConfig {
    cert_ttl_seconds: Option<u64>,
    audit_log_path: String,
    default_signer: Option<String>,
    command_timeout_seconds: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignerConfig {
    kind: String,
    ca_key: Option<String>,
    ca_url: Option<String>,
    provisioner: Option<String>,
    password_file: Option<String>,
    root: Option<String>,
    subject: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServerConfig {
    group: Option<String>,
    host: String,
    port: Option<u16>,
    user: Option<String>,
    environment: Option<String>,
    allowed_profiles: Option<Vec<String>>,
    allow_commands: Option<Vec<String>>,
    ask_commands: Option<Vec<String>>,
    ask_unlisted: Option<bool>,
    requires_approval: Option<bool>,
    signer: Option<String>,
    root_login_acknowledged: Option<bool>,
    /// Optional explicit auth selector.
    auth_method: Option<String>,
    /// Retained only so we can reject raw password-env configs with a clear error.
    password_env_var: Option<String>,
    /// Retained only so we can reject inline passwords with a clear error.
    password: Option<String>,
    /// Name of the env var whose value is an opaque secret reference such as
    /// `os_keychain:agent-ssh:prod-web-1`.
    password_secret_ref_env_var: Option<String>,
    /// Explicit operator acknowledgment that this server is using the
    /// compatibility-only password lane.
    legacy_password_acknowledged: Option<bool>,
    /// Explicit operator acknowledgment that fail2ban allowlisting must be
    /// handled on the remote side for this server.
    fail2ban_allowlist_confirmed: Option<bool>,
    /// Whether unrestricted interactive sessions are allowed for this server.
    allow_unrestricted_sessions: Option<bool>,
    host_key: Option<String>,
}

impl RawServerConfig {
    /// Fill the fields this server does not set. Its own values win.
    fn inherit(&mut self, group: &RawGroupConfig) {
        fn fill<T: Clone>(own: &mut Option<T>, inherited: &Option<T>) {
            if own.is_none() {
                own.clone_from(inherited);
            }
        }
        fill(&mut self.port, &group.port);
        fill(&mut self.user, &group.user);
        fill(&mut self.environment, &group.environment);
        fill(&mut self.allowed_profiles, &group.allowed_profiles);
        fill(&mut self.requires_approval, &group.requires_approval);
        fill(&mut self.signer, &group.signer);
        fill(&mut self.auth_method, &group.auth_method);
        fill(
            &mut self.allow_unrestricted_sessions,
            &group.allow_unrestricted_sessions,
        );
        fill(&mut self.allow_commands, &group.allow_commands);
        fill(&mut self.ask_commands, &group.ask_commands);
        fill(&mut self.ask_unlisted, &group.ask_unlisted);
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProfileConfig {
    description: Option<String>,
    template: String,
    requires_approval: Option<bool>,
    #[serde(default)]
    allowed_values: BTreeMap<String, Vec<String>>,
}

fn validate_config(raw: RawConfig) -> Result<Config, ValidationError> {
    let mut issues = Vec::new();

    let default_signer = match raw.broker.default_signer.as_deref().map(SignerName::new) {
        Some(Ok(name)) => Some(name),
        Some(Err(reason)) => {
            issues.push(format!("broker.default_signer: {reason}"));
            None
        }
        None => None,
    };

    let audit_log_path = raw.broker.audit_log_path.trim();
    if audit_log_path.is_empty() {
        issues.push("broker.audit_log_path must not be empty".to_string());
    }

    let cert_ttl_seconds = raw
        .broker
        .cert_ttl_seconds
        .unwrap_or(DEFAULT_CERT_TTL_SECONDS);
    if cert_ttl_seconds == 0 {
        issues.push("broker.cert_ttl_seconds must be greater than zero".to_string());
    }

    if cert_ttl_seconds > 3600 {
        issues
            .push("broker.cert_ttl_seconds must be less than or equal to 3600 seconds".to_string());
    }

    let command_timeout_seconds = raw
        .broker
        .command_timeout_seconds
        .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECONDS);
    if !(1..=3600).contains(&command_timeout_seconds) {
        issues.push("broker.command_timeout_seconds must be between 1 and 3600".to_string());
    }

    if raw.servers.is_empty() {
        issues.push("at least one server must be configured under [servers]".to_string());
    }

    for (section, name) in raw
        .groups
        .keys()
        .map(|name| ("groups", name))
        .chain(raw.commands.keys().map(|name| ("commands", name)))
    {
        if let Err(reason) = ServerAlias::new(name) {
            issues.push(format!("{section}.{name}: {reason}"));
        }
    }

    for (name, set) in &raw.commands {
        if set.rules.is_empty() && set.write.is_empty() {
            issues.push(format!("commands.{name} needs rules or write"));
        }
    }

    let mut signers = BTreeMap::new();
    for (name, signer) in raw.signers {
        let signer_name = match SignerName::new(&name) {
            Ok(name) => name,
            Err(reason) => {
                issues.push(format!("signers.{name}: {reason}"));
                continue;
            }
        };

        match validate_signer(&name, signer) {
            Ok(signer) => {
                signers.insert(signer_name, signer);
            }
            Err(issue) => issues.push(issue),
        }
    }

    if let Some(default_signer) = &default_signer
        && !signers.contains_key(default_signer.as_str())
    {
        issues.push(format!(
            "broker.default_signer references unknown signer '{}'",
            default_signer
        ));
    }

    let mut profiles = BTreeMap::new();
    for (name, profile) in raw.profiles {
        let profile_name = match ProfileName::new(&name) {
            Ok(name) => name,
            Err(reason) => {
                issues.push(format!("profiles.{name}: {reason}"));
                continue;
            }
        };

        let template = profile.template.trim();
        if template.is_empty() {
            issues.push(format!("profiles.{name}.template must not be empty"));
            continue;
        }

        if template.len() > MAX_TEMPLATE_LEN {
            issues.push(format!(
                "profiles.{name}.template must not exceed {MAX_TEMPLATE_LEN} characters"
            ));
            continue;
        }

        profiles.insert(
            profile_name,
            ProfileConfig {
                description: normalize_optional_string(profile.description),
                template: template.to_string(),
                requires_approval: profile.requires_approval.unwrap_or(false),
                allowed_values: profile.allowed_values,
            },
        );
    }

    let mut servers = BTreeMap::new();
    for (server_name, mut server) in raw.servers {
        let alias = match ServerAlias::new(&server_name) {
            Ok(alias) => alias,
            Err(reason) => {
                issues.push(format!("servers.{server_name}: {reason}"));
                continue;
            }
        };

        if let Some(name) = &server.group {
            match raw.groups.get(name) {
                Some(group) => server.inherit(group),
                None => issues.push(format!(
                    "servers.{server_name}.group references unknown group '{name}'"
                )),
            }
        }

        let host = server.host.trim();
        if !is_non_empty_without_whitespace(host) {
            issues.push(format!(
                "servers.{server_name}.host must not be empty or contain whitespace"
            ));
        } else if host.len() > MAX_HOST_LEN {
            issues.push(format!(
                "servers.{server_name}.host must not exceed {MAX_HOST_LEN} characters"
            ));
        }

        let user = server.user.as_deref().unwrap_or_default().trim();
        if !is_valid_remote_user(user) {
            issues.push(format!(
                "servers.{server_name}.user must use a conservative SSH username character set"
            ));
        } else if user.len() > MAX_USER_LEN {
            issues.push(format!(
                "servers.{server_name}.user must not exceed {MAX_USER_LEN} characters"
            ));
        }

        if user == "root" && !server.root_login_acknowledged.unwrap_or(false) {
            issues.push(format!(
                "servers.{server_name}.user = \"root\" is discouraged and requires root_login_acknowledged = true"
            ));
        }

        if user != "root" && server.root_login_acknowledged.unwrap_or(false) {
            issues.push(format!(
                "servers.{server_name}.root_login_acknowledged is only allowed when user = \"root\""
            ));
        }

        let environment = server.environment.as_deref().unwrap_or_default().trim();
        if !is_non_empty_without_controls(environment) {
            issues.push(format!(
                "servers.{server_name}.environment must not be empty or contain control characters"
            ));
        } else if environment.len() > MAX_ENVIRONMENT_LEN {
            issues.push(format!(
                "servers.{server_name}.environment must not exceed {MAX_ENVIRONMENT_LEN} characters"
            ));
        }

        let port = server.port.unwrap_or(22);
        if port == 0 {
            issues.push(format!(
                "servers.{server_name}.port must be greater than zero"
            ));
        }

        let requested_profiles = server.allowed_profiles.unwrap_or_default();
        let allow_commands = server.allow_commands.unwrap_or_default();
        let ask_commands = server.ask_commands.unwrap_or_default();
        let ask_unlisted = server.ask_unlisted.unwrap_or(false);
        let allow_unrestricted_sessions = server.allow_unrestricted_sessions.unwrap_or(false);
        if requested_profiles.is_empty()
            && allow_commands.is_empty()
            && ask_commands.is_empty()
            && !ask_unlisted
            && !allow_unrestricted_sessions
        {
            issues.push(format!(
                "servers.{server_name} permits nothing; set allow_commands, ask_commands, ask_unlisted, or allowed_profiles"
            ));
        }
        if allow_unrestricted_sessions && !server.requires_approval.unwrap_or(false) {
            issues.push(format!(
                "servers.{server_name}: allow_unrestricted_sessions needs requires_approval = true"
            ));
        }
        for name in allow_commands.iter().chain(&ask_commands) {
            if !raw.commands.contains_key(name) {
                issues.push(format!(
                    "servers.{server_name} references unknown command set '{name}'"
                ));
            }
        }

        let mut allowed_profiles = Vec::new();
        for profile_name in requested_profiles {
            let parsed = match ProfileName::new(&profile_name) {
                Ok(name) => name,
                Err(reason) => {
                    issues.push(format!(
                        "servers.{server_name}.allowed_profiles contains invalid profile '{profile_name}': {reason}"
                    ));
                    continue;
                }
            };

            if !profiles.contains_key(parsed.as_str()) {
                issues.push(format!(
                    "servers.{server_name}.allowed_profiles references unknown profile '{profile_name}'"
                ));
                continue;
            }

            allowed_profiles.push(parsed);
        }

        let signer = match server.signer {
            Some(signer_name) => match SignerName::new(&signer_name) {
                Ok(parsed_signer_name) => {
                    if !signers.contains_key(parsed_signer_name.as_str()) {
                        issues.push(format!(
                            "servers.{server_name}.signer references unknown signer '{signer_name}'"
                        ));
                    }
                    Some(parsed_signer_name)
                }
                Err(reason) => {
                    issues.push(format!("servers.{server_name}.signer: {reason}"));
                    None
                }
            },
            None => None,
        };

        let host_key = match server.host_key.as_deref().map(parse_host_key) {
            Some(None) => {
                issues.push(format!(
                    "servers.{server_name}.host_key must look like 'ssh-ed25519 AAAA...'"
                ));
                None
            }
            Some(key) => key,
            None => None,
        };

        if server.password_env_var.is_some() {
            issues.push(format!(
                "servers.{server_name}.password_env_var is not supported; use password_secret_ref_env_var only with auth_method = \"legacy_password\" and an opaque secret reference"
            ));
        }

        if server.password.is_some() {
            issues.push(format!(
                "servers.{server_name}.password is not supported; plaintext passwords are not allowed"
            ));
        }

        let auth_method = match server.auth_method.as_deref().map(str::trim) {
            None | Some("certificate") => AuthMethod::Certificate,
            Some("key") => AuthMethod::Key,
            Some("legacy_password") => AuthMethod::LegacyPassword,
            Some("") => {
                issues.push(format!(
                    "servers.{server_name}.auth_method must not be empty when provided"
                ));
                AuthMethod::Certificate
            }
            Some(other) => {
                issues.push(format!(
                    "servers.{server_name}.auth_method must be 'certificate', 'key', or 'legacy_password', got '{other}'"
                ));
                AuthMethod::Certificate
            }
        };

        if auth_method == AuthMethod::Certificate && signer.is_none() && default_signer.is_none() {
            issues.push(format!(
                "servers.{server_name} uses certificate auth but has no valid signer; set broker.default_signer, or auth_method = \"key\" to use the broker account's SSH key"
            ));
        }

        let password_secret_ref_env_var =
            server.password_secret_ref_env_var.as_deref().map(str::trim);
        let legacy_password = match auth_method {
            AuthMethod::Certificate | AuthMethod::Key => {
                if password_secret_ref_env_var.is_some() {
                    issues.push(format!(
                        "servers.{server_name}.password_secret_ref_env_var is only allowed when auth_method = \"legacy_password\""
                    ));
                }
                if server.legacy_password_acknowledged.unwrap_or(false) {
                    issues.push(format!(
                        "servers.{server_name}.legacy_password_acknowledged is only allowed when auth_method = \"legacy_password\""
                    ));
                }
                if server.fail2ban_allowlist_confirmed.unwrap_or(false) {
                    issues.push(format!(
                        "servers.{server_name}.fail2ban_allowlist_confirmed is only allowed when auth_method = \"legacy_password\""
                    ));
                }
                None
            }
            AuthMethod::LegacyPassword => {
                if password_secret_ref_env_var.is_none() {
                    issues.push(format!(
                        "servers.{server_name}.password_secret_ref_env_var is required when auth_method = \"legacy_password\""
                    ));
                }
                if password_secret_ref_env_var.is_some_and(|name| !is_valid_env_var_name(name)) {
                    issues.push(format!(
                        "servers.{server_name}.password_secret_ref_env_var must be a valid environment variable name"
                    ));
                }
                if !server.legacy_password_acknowledged.unwrap_or(false) {
                    issues.push(format!(
                        "servers.{server_name}.legacy_password_acknowledged must be true when auth_method = \"legacy_password\""
                    ));
                }
                if !server.fail2ban_allowlist_confirmed.unwrap_or(false) {
                    issues.push(format!(
                        "servers.{server_name}.fail2ban_allowlist_confirmed must be true when auth_method = \"legacy_password\""
                    ));
                }

                password_secret_ref_env_var.map(|name| LegacyPasswordConfig {
                    secret_ref_env_var: name.to_string(),
                })
            }
        };

        servers.insert(
            alias,
            ServerConfig {
                host: host.to_string(),
                port,
                user: user.to_string(),
                environment: environment.to_string(),
                allowed_profiles,
                requires_approval: server.requires_approval.unwrap_or(false),
                signer,
                auth_method,
                legacy_password,
                allow_unrestricted_sessions,
                group: server.group,
                allow_commands,
                ask_commands,
                ask_unlisted,
                host_key,
            },
        );
    }

    if !issues.is_empty() {
        return Err(ValidationError::new(issues));
    }

    Ok(Config {
        broker: BrokerConfig {
            cert_ttl_seconds,
            audit_log_path: PathBuf::from(audit_log_path),
            default_signer,
            command_timeout_seconds,
        },
        signers,
        servers,
        profiles,
        commands: raw.commands,
    })
}

fn validate_signer(name: &str, raw: RawSignerConfig) -> Result<SignerConfig, String> {
    let required = |field: &str, value: Option<String>| {
        normalize_optional_string(value)
            .ok_or_else(|| format!("signers.{name}.{field} is required"))
    };

    match raw.kind.trim() {
        "local-ca" => Ok(SignerConfig::LocalCa {
            ca_key: required("ca_key", raw.ca_key)?.into(),
        }),
        "step-ca" => Ok(SignerConfig::StepCa {
            ca_url: required("ca_url", raw.ca_url)?,
            provisioner: required("provisioner", raw.provisioner)?,
            password_file: required("password_file", raw.password_file)?.into(),
            root: normalize_optional_string(raw.root).map(PathBuf::from),
            subject: normalize_optional_string(raw.subject)
                .unwrap_or_else(|| "agent-ssh".to_string()),
        }),
        other => Err(format!(
            "signers.{name}.kind must be 'local-ca' or 'step-ca', got '{other}'"
        )),
    }
}

/// Keep only `<type> <base64>`; the value is written to a known_hosts file.
fn parse_host_key(value: &str) -> Option<String> {
    let mut parts = value.split_ascii_whitespace();
    let (kind, key) = (parts.next()?, parts.next()?);
    let valid = kind
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '@' | '.'))
        && key.starts_with("AAAA")
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='));
    valid.then(|| format!("{kind} {key}"))
}

fn normalize_optional_string(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    })
}

fn is_non_empty_without_controls(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !trimmed.chars().any(char::is_control)
}

fn is_non_empty_without_whitespace(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && !trimmed.chars().any(char::is_whitespace)
}

fn is_valid_remote_user(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    if !matches!(first, 'a'..='z' | 'A'..='Z' | '_') {
        return false;
    }

    chars.all(|char| matches!(char, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '_' | '-'))
}

pub fn is_valid_env_var_name(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };

    if !matches!(first, 'A'..='Z' | 'a'..='z' | '_') {
        return false;
    }

    chars.all(|char| matches!(char, 'A'..='Z' | 'a'..='z' | '0'..='9' | '_'))
}

#[cfg(test)]
mod tests {
    use super::{AuthMethod, MAX_HOST_LEN, MAX_TEMPLATE_LEN, MAX_USER_LEN, parse_config};

    const VALID_CONFIG: &str = r#"
[broker]
cert_ttl_seconds = 120
audit_log_path = "./data/audit.jsonl"
default_signer = "step_ca"

[signers.step_ca]
kind = "local-ca"
ca_key = "ca"

[servers.staging-api]
host = "10.0.1.10"
port = 22
user = "deploy"
environment = "staging"
allowed_profiles = ["logs", "disk"]

[profiles.logs]
template = "journalctl -u {{service}} --since {{since}} --no-pager"

[profiles.disk]
template = "df -h"
"#;

    // ── Basic parsing ────────────────────────────────────────────────────────

    #[test]
    fn parses_valid_configuration() {
        let config = match parse_config(VALID_CONFIG) {
            Ok(config) => config,
            Err(error) => panic!("valid config should parse: {error}"),
        };

        assert_eq!(config.servers.len(), 1);
        assert_eq!(config.profiles.len(), 2);
        assert_eq!(
            config.broker.default_signer.as_ref().map(|s| s.as_str()),
            Some("step_ca")
        );
        assert_eq!(
            config
                .servers
                .get("staging-api")
                .expect("server exists")
                .allowed_profiles
                .len(),
            2
        );
    }

    #[test]
    fn rejects_root_user() {
        let source = VALID_CONFIG.replace("user = \"deploy\"", "user = \"root\"");
        let error = match parse_config(&source) {
            Ok(_) => panic!("root user without acknowledgment must be rejected"),
            Err(error) => error,
        };
        let message = error.to_string();

        assert!(message.contains("root_login_acknowledged"));
    }

    #[test]
    fn accepts_root_user_when_acknowledged() {
        let source = VALID_CONFIG.replace(
            "user = \"deploy\"",
            "user = \"root\"\nroot_login_acknowledged = true",
        );
        let config = parse_config(&source).expect("acknowledged root should parse");
        let server = config.servers.get("staging-api").expect("server exists");
        assert_eq!(server.user, "root");
    }

    #[test]
    fn rejects_root_acknowledgement_for_non_root_user() {
        let source = VALID_CONFIG.replace(
            "user = \"deploy\"",
            "user = \"deploy\"\nroot_login_acknowledged = true",
        );
        let error = parse_config(&source).expect_err("non-root ack flag must be rejected");
        assert!(
            error
                .to_string()
                .contains("root_login_acknowledged is only allowed")
        );
    }

    #[test]
    fn rejects_unknown_profile_reference() {
        let source = VALID_CONFIG.replace("[\"logs\", \"disk\"]", "[\"logs\", \"missing\"]");
        let error = match parse_config(&source) {
            Ok(_) => panic!("unknown profile should be rejected"),
            Err(error) => error,
        };
        let message = error.to_string();

        assert!(message.contains("references unknown profile 'missing'"));
    }

    #[test]
    fn trims_host_user_and_environment_values() {
        let source = VALID_CONFIG
            .replace("host = \"10.0.1.10\"", "host = \" 10.0.1.10 \"")
            .replace("user = \"deploy\"", "user = \" deploy \"")
            .replace("environment = \"staging\"", "environment = \" staging \"");
        let config = match parse_config(&source) {
            Ok(config) => config,
            Err(error) => panic!("trimmed values should still parse: {error}"),
        };
        let server = match config.servers.get("staging-api") {
            Some(server) => server,
            None => panic!("staging-api should exist"),
        };

        assert_eq!(server.host, "10.0.1.10");
        assert_eq!(server.user, "deploy");
        assert_eq!(server.environment, "staging");
    }

    // ── AuthMethod: certificate (default) ────────────────────────────────────

    #[test]
    fn defaults_to_certificate_auth() {
        let config = parse_config(VALID_CONFIG).expect("valid config");
        let server = config.servers.get("staging-api").expect("server exists");
        assert_eq!(server.auth_method, AuthMethod::Certificate);
    }

    #[test]
    fn accepts_explicit_certificate_auth_method() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"certificate\"",
        );
        let config = parse_config(&source).expect("explicit certificate should parse");
        let server = config.servers.get("staging-api").expect("server exists");
        assert_eq!(server.auth_method, AuthMethod::Certificate);
    }

    // ── Legacy password auth ────────────────────────────────────────────────

    #[test]
    fn accepts_legacy_password_auth_with_secret_reference() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"legacy_password\"\npassword_secret_ref_env_var = \"AGENT_SSH_STAGING_PASSWORD_REF\"\nlegacy_password_acknowledged = true\nfail2ban_allowlist_confirmed = true",
        );
        let config = parse_config(&source).expect("legacy password auth should parse");
        let server = config.servers.get("staging-api").expect("server exists");
        assert_eq!(server.auth_method, AuthMethod::LegacyPassword);
        assert_eq!(
            server
                .legacy_password
                .as_ref()
                .expect("legacy password config")
                .secret_ref_env_var,
            "AGENT_SSH_STAGING_PASSWORD_REF"
        );
    }

    #[test]
    fn rejects_password_env_var() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\npassword_env_var = \"LEGACY_SSH_PASS\"",
        );
        let error = parse_config(&source).expect_err("password_env_var must be rejected");
        assert!(error.to_string().contains("password_secret_ref_env_var"));
    }

    #[test]
    fn rejects_missing_legacy_password_reference() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"legacy_password\"\nlegacy_password_acknowledged = true\nfail2ban_allowlist_confirmed = true",
        );
        let error = parse_config(&source).expect_err("missing secret ref env var must be rejected");
        assert!(
            error
                .to_string()
                .contains("password_secret_ref_env_var is required")
        );
    }

    #[test]
    fn rejects_legacy_password_without_acknowledgement() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"legacy_password\"\npassword_secret_ref_env_var = \"AGENT_SSH_STAGING_PASSWORD_REF\"\nfail2ban_allowlist_confirmed = true",
        );
        let error = parse_config(&source).expect_err("legacy password ack must be required");
        assert!(
            error
                .to_string()
                .contains("legacy_password_acknowledged must be true")
        );
    }

    #[test]
    fn rejects_legacy_password_without_fail2ban_confirmation() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"legacy_password\"\npassword_secret_ref_env_var = \"AGENT_SSH_STAGING_PASSWORD_REF\"\nlegacy_password_acknowledged = true",
        );
        let error = parse_config(&source).expect_err("fail2ban confirmation must be required");
        assert!(
            error
                .to_string()
                .contains("fail2ban_allowlist_confirmed must be true")
        );
    }

    #[test]
    fn rejects_invalid_secret_ref_env_var_name() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"legacy_password\"\npassword_secret_ref_env_var = \"BAD-NAME\"\nlegacy_password_acknowledged = true\nfail2ban_allowlist_confirmed = true",
        );
        let error = parse_config(&source).expect_err("invalid env var name must be rejected");
        assert!(
            error
                .to_string()
                .contains("must be a valid environment variable name")
        );
    }

    #[test]
    fn rejects_inline_password_field() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\npassword = \"supersecret\"",
        );
        let error = parse_config(&source).expect_err("inline password must be rejected");
        assert!(
            error
                .to_string()
                .contains("plaintext passwords are not allowed")
        );
    }

    #[test]
    fn rejects_unknown_auth_method() {
        let source = VALID_CONFIG.replace(
            "allowed_profiles = [\"logs\", \"disk\"]",
            "allowed_profiles = [\"logs\", \"disk\"]\nauth_method = \"ssh-key\"",
        );
        let error = parse_config(&source).expect_err("unknown auth_method must be rejected");
        assert!(
            error
                .to_string()
                .contains("auth_method must be 'certificate', 'key', or 'legacy_password'")
        );
    }

    // ── Length limits ────────────────────────────────────────────────────────

    #[test]
    fn rejects_host_exceeding_max_length() {
        let long_host = "a".repeat(MAX_HOST_LEN + 1);
        let source =
            VALID_CONFIG.replace("host = \"10.0.1.10\"", &format!("host = \"{long_host}\""));
        let error = parse_config(&source).expect_err("overlong host must be rejected");
        assert!(error.to_string().contains("host must not exceed"));
    }

    #[test]
    fn rejects_user_exceeding_max_length() {
        let long_user = "a".repeat(MAX_USER_LEN + 1);
        let source = VALID_CONFIG.replace("user = \"deploy\"", &format!("user = \"{long_user}\""));
        let error = parse_config(&source).expect_err("overlong user must be rejected");
        assert!(error.to_string().contains("user must not exceed"));
    }

    #[test]
    fn rejects_template_exceeding_max_length() {
        let long_template = format!("echo {}", "a".repeat(MAX_TEMPLATE_LEN));
        let source = VALID_CONFIG.replace(
            "template = \"df -h\"",
            &format!("template = \"{long_template}\""),
        );
        let error = parse_config(&source).expect_err("overlong template must be rejected");
        assert!(error.to_string().contains("template must not exceed"));
    }

    // ── Structural rejections ────────────────────────────────────────────────

    #[test]
    fn rejects_zero_cert_ttl() {
        let source = VALID_CONFIG.replace("cert_ttl_seconds = 120", "cert_ttl_seconds = 0");
        let error = parse_config(&source).expect_err("zero TTL must be rejected");
        assert!(error.to_string().contains("must be greater than zero"));
    }

    #[test]
    fn rejects_cert_ttl_exceeding_one_hour() {
        let source = VALID_CONFIG.replace("cert_ttl_seconds = 120", "cert_ttl_seconds = 3601");
        let error = parse_config(&source).expect_err("TTL > 3600 must be rejected");
        assert!(error.to_string().contains("less than or equal to 3600"));
    }

    #[test]
    fn rejects_empty_server_list() {
        // Remove the server section entirely.
        let source = VALID_CONFIG
            .lines()
            .filter(|line| {
                !line.starts_with("[servers")
                    && !line.contains("host =")
                    && !line.contains("port =")
                    && !line.contains("user =")
                    && !line.contains("environment =")
                    && !line.contains("allowed_profiles =")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let error = parse_config(&source).expect_err("no servers must be rejected");
        assert!(error.to_string().contains("at least one server"));
    }

    #[test]
    fn rejects_zero_port() {
        let source = VALID_CONFIG.replace("port = 22", "port = 0");
        let error = parse_config(&source).expect_err("port 0 must be rejected");
        assert!(error.to_string().contains("port must be greater than zero"));
    }

    #[test]
    fn rejects_user_with_invalid_chars() {
        // Leading digit is not allowed for SSH usernames.
        let source = VALID_CONFIG.replace("user = \"deploy\"", "user = \"1deploy\"");
        let error = parse_config(&source).expect_err("bad username must be rejected");
        assert!(error.to_string().contains("conservative SSH username"));
    }

    #[test]
    fn collects_multiple_validation_issues() {
        let source = VALID_CONFIG
            .replace("user = \"deploy\"", "user = \"root\"")
            .replace("port = 22", "port = 0");
        let error = parse_config(&source).expect_err("multiple issues must be rejected");
        let message = error.to_string();
        // Both issues should appear in the combined error.
        assert!(message.contains("root_login_acknowledged"), "{message}");
        assert!(
            message.contains("port must be greater than zero"),
            "{message}"
        );
    }

    // ── Groups and command sets ──────────────────────────────────────────────

    const GROUP_CONFIG: &str = r#"
[broker]
audit_log_path = "audit.jsonl"

[commands.diagnose]
rules = ["df [-h]"]

[groups.web]
user = "deploy"
environment = "staging"
auth_method = "key"
allow_commands = ["diagnose"]

[servers.web-1]
group = "web"
host = "10.0.0.1"

[servers.web-2]
group = "web"
host = "10.0.0.2"
user = "admin"
requires_approval = true
"#;

    #[test]
    fn servers_inherit_from_their_group_and_can_override_it() {
        let config = parse_config(GROUP_CONFIG).expect("group config");
        let (first, second) = (&config.servers["web-1"], &config.servers["web-2"]);
        assert_eq!(
            (first.user.as_str(), first.requires_approval),
            ("deploy", false)
        );
        assert_eq!(
            (second.user.as_str(), second.requires_approval),
            ("admin", true)
        );
        assert_eq!(second.allow_commands, ["diagnose"]);
        assert_eq!(second.group.as_deref(), Some("web"));
    }

    #[test]
    fn rejects_unknown_groups_command_sets_and_servers_that_permit_nothing() {
        let error = |from: &str, to: &str| {
            parse_config(&GROUP_CONFIG.replace(from, to))
                .expect_err("must be rejected")
                .to_string()
        };
        assert!(error("group = \"web\"", "group = \"db\"").contains("unknown group 'db'"));
        let typo = error(
            "allow_commands = [\"diagnose\"]",
            "allow_commands = [\"typo\"]",
        );
        assert!(typo.contains("unknown command set 'typo'"), "{typo}");
        let empty = error("allow_commands = [\"diagnose\"]", "");
        assert!(empty.contains("permits nothing"), "{empty}");
        let unusable = error(
            "allow_commands = [\"diagnose\"]",
            "allow_unrestricted_sessions = true",
        );
        assert!(unusable.contains("needs requires_approval"), "{unusable}");
    }

    // ── Signers, host keys, and paths ────────────────────────────────────────

    #[test]
    fn rejects_unknown_signer_kind() {
        let source = VALID_CONFIG.replace("local-ca", "made-up");
        let error = parse_config(&source).expect_err("unknown signer kind must be rejected");
        assert!(error.to_string().contains("got 'made-up'"), "{error}");
    }

    #[test]
    fn certificate_server_needs_a_signer_but_key_server_does_not() {
        let source = VALID_CONFIG
            .replace("default_signer = \"step_ca\"\n", "")
            .replace(
                "[signers.step_ca]\nkind = \"local-ca\"\nca_key = \"ca\"\n",
                "",
            );
        let error = parse_config(&source).expect_err("certificate auth without signer");
        assert!(error.to_string().contains("has no valid signer"), "{error}");

        let source = source.replace("port = 22", "port = 22\nauth_method = \"key\"");
        parse_config(&source).expect("key auth needs no signer");
    }

    #[test]
    fn host_key_keeps_type_and_key_only() {
        let with = |key: &str| {
            parse_config(
                &VALID_CONFIG.replace("port = 22", &format!("port = 22\nhost_key = \"{key}\"")),
            )
        };
        let config = with("ssh-ed25519 AAAAC3Nz comment").expect("valid host key");
        assert_eq!(
            config.servers["staging-api"].host_key.as_deref(),
            Some("ssh-ed25519 AAAAC3Nz")
        );
        with("AAAAC3Nz").expect_err("key without type must be rejected");
    }

    #[test]
    fn relative_paths_resolve_from_the_config_directory() {
        let mut config = parse_config(VALID_CONFIG).expect("config");
        config.resolve_paths(std::path::Path::new("/etc/agent-ssh"));
        assert_eq!(
            config.broker.audit_log_path,
            std::path::Path::new("/etc/agent-ssh/./data/audit.jsonl")
        );
        assert_eq!(
            config.signers["step_ca"],
            super::SignerConfig::LocalCa {
                ca_key: "/etc/agent-ssh/ca".into()
            }
        );
    }
}
