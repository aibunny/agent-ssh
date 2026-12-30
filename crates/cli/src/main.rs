use std::{
    collections::{BTreeMap, VecDeque},
    env, fs,
    io::{self, ErrorKind, Read, Write},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{self, ExitCode},
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::Duration,
};

use agent_ssh_broker::{
    Action, ApprovalGrant, ApprovalRequest, ApprovalScope, AuditFilter, AuditReader, BrokerError,
    CommandOutput, MAX_APPROVAL_TTL_SECONDS, MAX_CONTENT_BYTES, OpenSessionRequest, RunPlan,
    RunRequest, Target, operator_program, printable,
};
use agent_ssh_common::{AuditEvent, AuditOutcome, SessionMode};
use agent_ssh_mcp::{AgentSshClient, AgentSshError, RunResult, Wait, results_json};
use clap::{ArgGroup, Args, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use time::OffsetDateTime;

mod import;

/// Config used when the broker runs as its own account.
const SYSTEM_CONFIG: &str = "/etc/agent-ssh/agent-ssh.toml";
const STARTER_CONFIG: &str = include_str!("starter.toml");
const SETUP_SCRIPT: &str = include_str!("../../../scripts/setup-isolation.sh");
const TYPED_AHEAD: Duration = Duration::from_millis(200);
const FOLLOW_INTERVAL: Duration = Duration::from_millis(500);

// Unlike `println!`, these do not panic when the reader has gone, as in `... | head`.
macro_rules! out {
    ($($arg:tt)*) => {{ let _ = writeln!(io::stdout(), $($arg)*); }};
}
macro_rules! err {
    ($($arg:tt)*) => {{ let _ = writeln!(io::stderr(), $($arg)*); }};
}

// ── CLI definition ────────────────────────────────────────────────────────────

#[derive(Debug, Parser)]
#[command(
    name = "agent-ssh",
    version,
    about = "SSH broker for AI agents: they run the commands you permit and never hold the keys"
)]
struct Cli {
    /// Path to the config file [default: $AGENT_SSH_CONFIG, then ./agent-ssh.toml, or
    /// /etc/agent-ssh/agent-ssh.toml as root]
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Label recorded in every audit event to identify the caller
    #[arg(long, global = true, default_value = "cli")]
    actor: String,
    /// Print one JSON document on standard output, including for errors
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check the config file
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// List servers, or show what one permits
    Hosts {
        #[command(subcommand)]
        command: HostsCommand,
    },
    /// List the profiles of a server
    Profiles {
        #[command(subcommand)]
        command: ProfilesCommand,
    },
    /// Check whether a command is permitted, without connecting
    #[command(visible_alias = "check")]
    Run(RunArgs),
    /// Run a command or profile on one or more servers
    Exec(ExecArgs),
    /// Replace a file on one or more servers with standard input
    Write(WriteArgs),
    /// Share one connection between several commands
    Session {
        #[command(subcommand)]
        command: SessionCommand,
    },
    /// Review and answer approval requests (operator only)
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    /// Show the audit log (operator only)
    Audit(AuditArgs),
    /// Refuse all work and close all sessions, until `resume` (operator only)
    Pause {
        /// Why, shown to callers
        #[arg(long)]
        note: Option<String>,
    },
    /// Allow work again (operator only)
    Resume,
    /// Serve the broker to an MCP client over standard input and output
    Mcp,
    /// Write a starter config
    Init(InitArgs),
    /// Give the broker its own account, which only this user can call (root only)
    Setup {
        /// The user that runs the agent
        agent_user: String,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigCommand {
    /// Validate the config file and exit
    Validate,
}

#[derive(Debug, Subcommand)]
enum HostsCommand {
    /// List the configured servers
    List {
        /// Only servers in this group
        #[arg(long)]
        group: Option<String>,
    },
    /// Show the commands and profiles a server permits
    Show { server: String },
}

#[derive(Debug, Subcommand)]
enum ProfilesCommand {
    /// List profiles allowed for a server
    List {
        #[arg(long)]
        server: String,
    },
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("action").required(true).args(["cmd", "profile"]))]
struct ActionArgs {
    /// Command line to run, checked against the server's command sets
    #[arg(long)]
    cmd: Option<String>,
    /// Profile to run
    #[arg(long)]
    profile: Option<String>,
    /// Profile argument as key=value, repeated for each argument
    #[arg(long = "arg", conflicts_with = "cmd")]
    args: Vec<String>,
    /// Use this approval id [default: any matching approval]
    #[arg(long)]
    approval: Option<String>,
}

#[derive(Debug, Args)]
#[command(group = ArgGroup::new("target").required(true).args(["servers", "group"]))]
struct TargetArgs {
    /// Server to use, repeated for several. Nothing runs if one of them refuses
    #[arg(long = "server", value_name = "SERVER")]
    servers: Vec<String>,
    /// Every server in this group
    #[arg(long)]
    group: Option<String>,
}

#[derive(Debug, Args)]
struct RunArgs {
    #[command(flatten)]
    target: TargetArgs,
    #[command(flatten)]
    action: ActionArgs,
}

#[derive(Debug, Args)]
struct WriteArgs {
    #[command(flatten)]
    target: TargetArgs,
    /// Absolute path of the file
    #[arg(long)]
    path: String,
    /// Use this approval id [default: any matching approval]
    #[arg(long)]
    approval: Option<String>,
    #[command(flatten)]
    wait: WaitArg,
}

#[derive(Debug, Args)]
struct WaitArg {
    /// If it needs approval, wait this long for the operator, such as 10m
    #[arg(long, default_value = "0", hide_default_value = true, value_parser = parse_duration)]
    wait: Duration,
}

#[derive(Debug, Args)]
struct ExecArgs {
    #[command(flatten)]
    run: RunArgs,
    #[command(flatten)]
    wait: WaitArg,
    /// Show the SSH command that would run, then exit
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Args)]
struct InitArgs {
    #[arg(long, default_value = "agent-ssh.toml")]
    output: PathBuf,
    /// Overwrite the file if it already exists
    #[arg(long)]
    force: bool,
    /// Add a server for each host in ~/.ssh/config
    #[arg(long)]
    from_ssh_config: bool,
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Open a session and print its id
    Open(SessionOpenArgs),
    /// Run a command or profile in a session
    Exec {
        /// Session id from `session open`
        #[arg(long)]
        session: String,
        #[command(flatten)]
        action: ActionArgs,
        #[command(flatten)]
        wait: WaitArg,
    },
    /// Close a session
    Close { session: String },
    /// List open sessions
    List,
}

#[derive(Debug, Args)]
struct SessionOpenArgs {
    #[arg(long)]
    server: String,
    /// "restricted" applies the server's rules; "unrestricted" runs anything and needs approval
    #[arg(long, default_value = "restricted", value_parser = parse_session_mode)]
    mode: SessionMode,
    /// Total lifetime in seconds [default: 900, max: 3600]
    #[arg(long)]
    ttl: Option<u64>,
    /// Close after this many seconds without use [default: 300]
    #[arg(long)]
    idle_timeout: Option<u64>,
    /// Use this approval id [default: any matching approval]
    #[arg(long)]
    approval: Option<String>,
    #[command(flatten)]
    wait: WaitArg,
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    /// Show waiting requests and active approvals
    List,
    /// Approve a request, or grant access in advance
    Grant(GrantArgs),
    /// Withdraw an approval or decline a request
    Revoke { id: String },
    /// Answer requests as they arrive
    Watch {
        /// How long approvals last, such as 30m or 4h (max 8h)
        #[arg(long, default_value = "15m", value_parser = parse_duration)]
        ttl: Duration,
    },
}

#[derive(Debug, Args)]
#[command(
    group = ArgGroup::new("where").required(true).args(["request", "server", "group"]),
    group = ArgGroup::new("what").args(["commands", "profile", "session"]),
)]
struct GrantArgs {
    /// Approve this request from `approval list`
    #[arg(long, conflicts_with = "what")]
    request: Option<String>,
    /// Server to grant access to
    #[arg(long, requires = "what")]
    server: Option<String>,
    /// Every server now in this group (with --commands)
    #[arg(long, requires = "commands")]
    group: Option<String>,
    /// Permit this command set until the approval expires
    #[arg(long)]
    commands: Option<String>,
    /// Permit one run of this profile
    #[arg(long)]
    profile: Option<String>,
    /// Permit opening one session: restricted or unrestricted
    #[arg(long, value_parser = parse_session_mode)]
    session: Option<SessionMode>,
    /// How long it lasts, such as 30m or 4h (max 8h)
    #[arg(long, default_value = "15m", value_parser = parse_duration)]
    ttl: Duration,
    /// Your reference, such as a ticket number
    #[arg(long)]
    note: Option<String>,
}

#[derive(Debug, Args)]
struct AuditArgs {
    #[arg(long)]
    server: Option<String>,
    /// Part of the caller's label
    #[arg(long)]
    by: Option<String>,
    /// planned, executed, blocked, failed, succeeded or expired
    #[arg(long, value_parser = parse_outcome)]
    outcome: Option<AuditOutcome>,
    #[arg(long)]
    session: Option<String>,
    /// Only events from the last while, such as 30m, 4h or 7d
    #[arg(long, value_parser = parse_duration)]
    since: Option<Duration>,
    /// Show at most this many of the newest events
    #[arg(long, default_value_t = 50)]
    limit: usize,
    /// Keep printing new events (with --json, one per line)
    #[arg(long)]
    follow: bool,
}

fn parse_session_mode(value: &str) -> Result<SessionMode, String> {
    from_name(value).ok_or_else(|| "must be restricted or unrestricted".to_string())
}

fn parse_outcome(value: &str) -> Result<AuditOutcome, String> {
    from_name(value).ok_or_else(|| "is not an outcome".to_string())
}

fn from_name<T: for<'de> Deserialize<'de>>(value: &str) -> Option<T> {
    serde_json::from_value(value.into()).ok()
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    let split = value.find(|c: char| !c.is_ascii_digit());
    let (number, unit) = value.split_at(split.unwrap_or(value.len()));
    let seconds = match unit {
        "s" | "" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => 0,
    };
    match number.parse::<u32>() {
        Ok(number) if seconds > 0 => Ok(Duration::from_secs(u64::from(number) * seconds)),
        _ => Err("must look like 90s, 30m, 4h or 7d".to_string()),
    }
}

// ── Entry point ───────────────────────────────────────────────────────────────

enum Failure {
    Message(String),
    Client(AgentSshError),
}

impl From<AgentSshError> for Failure {
    fn from(error: AgentSshError) -> Self {
        Self::Client(error)
    }
}

impl From<BrokerError> for Failure {
    fn from(error: BrokerError) -> Self {
        Self::Client(error.into())
    }
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self::Message(message)
    }
}

fn main() -> ExitCode {
    let cli = Cli::try_parse().unwrap_or_else(|error| {
        if error.use_stderr() && env::args_os().any(|arg| arg == "--json") {
            let text = error.to_string();
            let text = text.strip_prefix("error: ").unwrap_or(&text).trim_end();
            print_json(&json!({ "error": text }));
            process::exit(error.exit_code());
        }
        error.exit()
    });
    let json = cli.json;
    match run(cli) {
        Ok(code) => code,
        Err(failure) => {
            let (text, value) = match &failure {
                Failure::Message(message) => (message.clone(), json!({ "error": message })),
                Failure::Client(error) => (error.to_string(), error.to_json()),
            };
            if json {
                out!("{value}");
            } else {
                err!("error: {text}");
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Result<ExitCode, Failure> {
    let caller = Caller::detect();
    if caller.is_agent()
        && let Some(name) = operator_only(&cli.command)
    {
        return Err(format!("`{name}` is for the operator; run it with sudo as root").into());
    }
    match &cli.command {
        Command::Init(args) => return handle_init(args, cli.json),
        Command::Setup { agent_user } => return setup(&caller, agent_user),
        _ => {}
    }

    let config_path = caller.config_path(cli.config)?;
    let load = || AgentSshClient::from_config_path(&config_path, caller.actor(&cli.actor));
    let client = load()?;
    let actor = client.actor().to_string();
    let json = cli.json;

    match cli.command {
        Command::Init(_) | Command::Setup { .. } => unreachable!("handled above"),
        Command::Mcp => {
            agent_ssh_mcp::serve(load, io::stdin().lock(), io::stdout())
                .map_err(|error| format!("MCP connection failed: {error}"))?;
        }

        Command::Config {
            command: ConfigCommand::Validate,
        } => {
            let broker = client.broker();
            let event = broker.config_validated_event(&actor);
            broker.audit_logger().append(&event)?;
            let audit_log = broker.audit_log_path();
            if json {
                print_json(&json!({
                    "valid": true,
                    "config": config_path,
                    "audit_log": audit_log,
                    "isolated": caller.is_isolated(&config_path, audit_log),
                }));
            } else {
                out!("configuration is valid: {}", config_path.display());
                out!("audit log: {}", audit_log.display());
                out!("{}", caller.isolation(&config_path, audit_log));
            }
        }

        Command::Hosts {
            command: HostsCommand::List { group },
        } => {
            let hosts = client.list_hosts(group.as_deref())?;
            if json {
                print_json(&hosts);
            } else {
                for host in hosts {
                    out!(
                        "{}\tgroup={}\tenvironment={}\tuser={}\trequires_approval={}",
                        host.alias,
                        host.group.as_deref().unwrap_or("-"),
                        host.environment,
                        host.user,
                        host.requires_approval
                    );
                }
            }
        }

        Command::Hosts {
            command: HostsCommand::Show { server },
        } => {
            let details = client.describe_server(&server)?;
            if json {
                print_json(&details);
                return Ok(ExitCode::SUCCESS);
            }
            out!(
                "{}  {}  {}",
                details.host.alias,
                details.host.environment,
                details.host.user
            );
            for set in details.commands {
                out!(
                    "\ncommand set {} ({})  {}",
                    set.name,
                    approval_word(set.requires_approval),
                    set.description.unwrap_or_default()
                );
                for rule in set.rules {
                    out!("  {rule}");
                }
                for path in set.write {
                    out!("  write {path}");
                }
            }
            for profile in details.profiles {
                out!(
                    "\nprofile {} ({})  {}",
                    profile.name,
                    approval_word(profile.requires_approval),
                    profile.description.unwrap_or_default()
                );
                for (name, allowed) in profile.args {
                    out!("  --arg {name}=<{}>", allowed.join("|"));
                }
            }
            out!(
                "\nother commands: {}",
                if details.ask_unlisted {
                    "each needs its own approval"
                } else {
                    "refused"
                }
            );
            if details.allow_unrestricted_sessions {
                out!("unrestricted sessions: each needs its own approval");
            }
        }

        Command::Profiles {
            command: ProfilesCommand::List { server },
        } => {
            let profiles = client.describe_server(&server)?.profiles;
            if json {
                print_json(&profiles);
            } else {
                for profile in profiles {
                    out!(
                        "{}\trequires_approval={}\tdescription={}",
                        profile.name,
                        profile.requires_approval,
                        profile.description.as_deref().unwrap_or("-")
                    );
                }
            }
        }

        Command::Run(args) => {
            let is_single = args.target.is_single();
            let (_, requests) = fleet(&client, args.target, args.action.parse()?)?;
            let plans = client.plan_all(&requests, Wait::default())?;
            if json {
                print_json(&one_or_all(is_single, &plans));
                return Ok(ExitCode::SUCCESS);
            }
            for plan in plans {
                out!("server:            {}", plan.server_alias);
                out!(
                    "target:            {}@{}:{}",
                    plan.user,
                    plan.host,
                    plan.port
                );
                out!("environment:       {}", plan.environment);
                out!("auth_method:       {}", plan.auth_method);
                out!(
                    "signer:            {}",
                    plan.signer.as_deref().unwrap_or("-")
                );
                out!("command:           {}", plan.rendered_command);
                out!("reason:            {}", plan.reason);
                out!("requires_approval: {}", plan.requires_approval);
                out!("\n(Permitted. Use `agent-ssh exec` to run it.)");
            }
        }

        Command::Exec(ExecArgs { run, wait, dry_run }) => {
            let is_single = run.target.is_single();
            let (servers, requests) = fleet(&client, run.target, run.action.parse()?)?;
            if dry_run {
                let plans = client.plan_all(&requests, Wait::default())?;
                let describe = |plan: &RunPlan| client.broker().describe(plan);
                if json {
                    let plans: Vec<_> = (plans.iter())
                        .map(|plan| json!({ "plan": plan, "ssh_command": describe(plan) }))
                        .collect();
                    print_json(&one_or_all(is_single, &plans));
                } else {
                    for plan in &plans {
                        out!(
                            "dry-run: would execute the following SSH command:\n\n  {}",
                            describe(plan)
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let servers = (!is_single).then_some(servers);
            return Ok(execute(&client, servers, &requests, wait, json)?);
        }

        Command::Write(args) => {
            let mut content = Vec::new();
            // One byte more than permitted, so that the broker refuses it.
            (io::stdin().take(MAX_CONTENT_BYTES as u64 + 1))
                .read_to_end(&mut content)
                .map_err(|error| format!("cannot read standard input: {error}"))?;
            let action = Action::Write {
                path: args.path,
                content,
            };
            let is_single = args.target.is_single();
            let (servers, requests) = fleet(&client, args.target, (action, args.approval))?;
            let servers = (!is_single).then_some(servers);
            return Ok(execute(&client, servers, &requests, args.wait, json)?);
        }

        Command::Pause { note } => {
            let closed = client.pause(note.as_deref())?;
            if json {
                print_json(&json!({ "paused": true, "sessions_closed": closed }));
            } else {
                out!("paused; closed {closed} sessions. Allow work again with `resume`");
            }
        }

        Command::Resume => {
            client.resume()?;
            if json {
                print_json(&json!({ "paused": false }));
            } else {
                out!("resumed");
            }
        }

        Command::Session { command } => match command {
            SessionCommand::Open(args) => {
                let request = OpenSessionRequest {
                    actor,
                    server_alias: args.server,
                    mode: args.mode,
                    ttl_seconds: args.ttl,
                    idle_timeout_seconds: args.idle_timeout,
                    approval: args.approval,
                };
                let session = client.open_session(&request, args.wait.start())?;
                if json {
                    print_json(&session);
                } else {
                    out!("{}", session.id);
                    err!(
                        "session opened on {} (mode={}, ttl={}s, idle_timeout={}s)",
                        session.server_alias,
                        session.mode,
                        session.ttl_seconds,
                        session.idle_timeout_seconds,
                    );
                }
            }
            SessionCommand::Exec {
                session,
                action,
                wait,
            } => {
                let (action, approval) = action.parse()?;
                let request = RunRequest {
                    actor,
                    target: Target::Session(session),
                    action,
                    approval,
                };
                return Ok(execute(&client, None, &[request], wait, json)?);
            }
            SessionCommand::Close { session } => {
                client.close_session(&session)?;
                if json {
                    print_json(&json!({ "closed": session }));
                } else {
                    err!("session closed: {session}");
                }
            }
            SessionCommand::List => {
                let sessions = client.list_sessions()?;
                if json {
                    print_json(&sessions);
                } else if sessions.is_empty() {
                    out!("no open sessions");
                } else {
                    for session in sessions {
                        out!(
                            "{}\tserver={}\tmode={}\tenvironment={}\tttl={}s",
                            session.id,
                            session.server_alias,
                            session.mode,
                            session.environment,
                            session.ttl_seconds,
                        );
                    }
                }
            }
        },

        Command::Approval {
            command: ApprovalCommand::Watch { ttl },
        } => watch_approvals(load, ttl)?,

        Command::Approval { command } => handle_approval(&client, command, json)?,

        Command::Audit(args) => {
            let path = client.broker().audit_log_path();
            match show_audit(path, &args, json) {
                Err(error) if error.kind() == ErrorKind::BrokenPipe => {}
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(format!("no audit log yet at {}", path.display()).into());
                }
                result => {
                    result.map_err(|error| format!("cannot read {}: {error}", path.display()))?;
                }
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

/// The name of a command that a separated agent must not run.
fn operator_only(command: &Command) -> Option<&'static str> {
    match command {
        Command::Approval { .. } => Some("approval"),
        Command::Audit(_) => Some("audit"),
        Command::Init(_) => Some("init"),
        Command::Pause { .. } => Some("pause"),
        Command::Resume => Some("resume"),
        Command::Setup { .. } => Some("setup"),
        _ => None,
    }
}

// ── Isolation ─────────────────────────────────────────────────────────────────

/// Who is running this process.
struct Caller {
    is_root: bool,
    /// Set by `sudo`, which the caller cannot prevent.
    sudo_user: Option<String>,
}

impl Caller {
    fn detect() -> Self {
        Self {
            is_root: rustix::process::geteuid().is_root(),
            sudo_user: env::var("SUDO_USER").ok().filter(|user| !user.is_empty()),
        }
    }

    /// An agent that `sudo` lets run only this program, as the broker's account.
    fn is_agent(&self) -> bool {
        !self.is_root && self.sudo_user.is_some()
    }

    fn actor(&self, label: &str) -> String {
        match &self.sudo_user {
            Some(user) => format!("{user}/{label}"),
            None => label.to_string(),
        }
    }

    fn config_path(&self, requested: Option<PathBuf>) -> Result<PathBuf, String> {
        if self.is_agent() {
            return match requested {
                Some(_) => {
                    Err("--config is not allowed here; the operator chose the config".into())
                }
                None => Ok(SYSTEM_CONFIG.into()),
            };
        }
        let from_env = env::var("AGENT_SSH_CONFIG")
            .ok()
            .filter(|path| !path.trim().is_empty());
        if let Some(path) = requested.or(from_env.map(PathBuf::from)) {
            return Ok(path);
        }
        // Root never trusts a file from the current directory.
        let default = if self.is_root {
            SYSTEM_CONFIG
        } else {
            "agent-ssh.toml"
        };
        if Path::new(default).is_file() {
            return Ok(default.into());
        }
        Err(format!(
            "no config file found\n\
             \x20 --config <path>, $AGENT_SSH_CONFIG, or {default}\n\
             \x20 `agent-ssh init` writes a starter config\n\
             \x20 if the broker has its own account, run it as: \
             sudo -n -u agent-ssh /opt/agent-ssh/agent-ssh"
        ))
    }

    fn is_isolated(&self, config_path: &Path, audit_log: &Path) -> bool {
        // Root is the operator, so look at who owns the broker's data instead.
        let has_account = || {
            let data = audit_log.parent().and_then(|dir| fs::metadata(dir).ok());
            data.is_some_and(|data| data.uid() != 0)
        };
        config_path == Path::new(SYSTEM_CONFIG)
            && (self.is_agent() || (self.is_root && has_account()))
    }

    fn isolation(&self, config_path: &Path, audit_log: &Path) -> String {
        if self.is_isolated(config_path, audit_log) {
            return "isolation: the broker has its own account".to_string();
        }
        let program = env::current_exe().unwrap_or_else(|_| "agent-ssh".into());
        format!(
            "isolation: NONE. The broker uses your own account, so an agent running as you can \
             read its keys, approve its own requests, and edit its log. \
             To separate them, run `sudo {} setup <agent-user>`",
            program.display()
        )
    }
}

// ── Running commands ──────────────────────────────────────────────────────────

impl ActionArgs {
    /// The action and the approval id.
    fn parse(self) -> Result<(Action, Option<String>), String> {
        let action = match (self.cmd, self.profile) {
            (Some(command), _) => Action::Command(command),
            (None, name) => Action::Profile {
                name: name.unwrap_or_default(),
                args: parse_named_args(self.args)?,
            },
        };
        Ok((action, self.approval))
    }
}

impl TargetArgs {
    fn is_single(&self) -> bool {
        self.group.is_none() && self.servers.len() == 1
    }
}

impl WaitArg {
    fn start(&self) -> Wait<'static> {
        if !self.wait.is_zero() {
            err!("if this needs approval, it waits for the operator");
        }
        Wait::up_to(self.wait)
    }
}

/// The servers, and the same request for each of them.
fn fleet(
    client: &AgentSshClient,
    target: TargetArgs,
    (action, approval): (Action, Option<String>),
) -> Result<(Vec<String>, Vec<RunRequest>), AgentSshError> {
    let servers = client.select_servers(target.servers, target.group)?;
    let requests = (servers.iter())
        .map(|server| RunRequest {
            actor: client.actor().to_string(),
            target: Target::Server(server.clone()),
            action: action.clone(),
            approval: approval.clone(),
        })
        .collect();
    Ok((servers, requests))
}

/// A flat JSON object for a caller that named one server. A group always gives a
/// list, even if it has one server.
fn one_or_all<T: Serialize>(is_single: bool, values: &[T]) -> Value {
    match values {
        [value] if is_single => json!(value),
        values => json!({ "results": values }),
    }
}

/// Run a command, and exit with its exit code or that of the first server where it
/// failed. `servers` names the servers if the caller asked for more than one.
fn execute(
    client: &AgentSshClient,
    servers: Option<Vec<String>>,
    requests: &[RunRequest],
    wait: WaitArg,
    json: bool,
) -> Result<ExitCode, AgentSshError> {
    let Some(servers) = servers else {
        let result = client.run(&requests[0], wait.start())?;
        if json {
            print_json(&result);
        } else {
            let label = format!(
                "{} {}",
                result.plan.server_alias, result.plan.rendered_command
            );
            print_output(&label, &result.output);
        }
        return Ok(exit_code(&result));
    };
    let results = client.run_all(requests, wait.start())?;
    if json {
        print_json(&results_json(&servers, &results));
    } else {
        for (server, result) in servers.iter().zip(&results) {
            print_result(server, result);
        }
    }
    let codes = results.iter().map(|result| match result {
        Ok(result) => exit_code(result),
        Err(_) => ExitCode::FAILURE,
    });
    let failure = codes.into_iter().find(|code| *code != ExitCode::SUCCESS);
    Ok(failure.unwrap_or(ExitCode::SUCCESS))
}

fn exit_code(result: &RunResult) -> ExitCode {
    ExitCode::from(u8::try_from(result.output.exit_code).unwrap_or(255))
}

/// One server of several: each line starts with its name, as in `grep`.
fn print_result(server: &str, result: &Result<RunResult, AgentSshError>) {
    match result {
        Ok(RunResult { output, .. }) => {
            for line in output.stdout.lines() {
                out!("{server}: {line}");
            }
            for line in output.stderr.lines() {
                err!("{server}: {line}");
            }
            err!("{server}: exit {}", output.exit_code);
        }
        Err(error) => err!("{server}: {error}"),
    }
}

/// Standard output carries only the remote output, so it can be piped.
fn print_output(label: &str, output: &CommandOutput) {
    err!("--- agent-ssh: {label} ---");
    if output.stdout.is_empty() {
        err!("[stdout: empty]");
    } else {
        out!("{}", without_newline(&output.stdout));
    }
    if !output.stderr.is_empty() {
        err!("--- stderr ---\n{}", without_newline(&output.stderr));
    }
    err!("--- exit {} ---", output.exit_code);
}

fn without_newline(text: &str) -> &str {
    text.strip_suffix('\n').unwrap_or(text)
}

fn print_json(value: &impl Serialize) {
    out!("{}", json!(value));
}

fn approval_word(requires_approval: bool) -> &'static str {
    if requires_approval {
        "needs approval"
    } else {
        "allowed"
    }
}

fn parse_named_args(raw_args: Vec<String>) -> Result<BTreeMap<String, String>, String> {
    let mut parsed = BTreeMap::new();

    for raw_arg in raw_args {
        let Some((name, value)) = raw_arg.split_once('=') else {
            return Err(format!(
                "invalid --arg '{raw_arg}'; expected the form key=value"
            ));
        };

        if name.is_empty() {
            return Err("argument names must not be empty".to_string());
        }

        if parsed.insert(name.to_string(), value.to_string()).is_some() {
            return Err(format!("duplicate --arg key '{name}'"));
        }
    }

    Ok(parsed)
}

// ── Approvals ─────────────────────────────────────────────────────────────────

fn handle_approval(
    client: &AgentSshClient,
    command: ApprovalCommand,
    json: bool,
) -> Result<(), Failure> {
    let broker = client.broker();
    match command {
        ApprovalCommand::List => {
            let (requests, grants) = (broker.approval_requests(), broker.approval_grants());
            if json {
                print_json(&json!({ "requests": requests, "approvals": grants }));
            } else {
                print_approvals(&requests, &grants);
            }
        }
        ApprovalCommand::Grant(args) => {
            let (servers, scope) = match &args.request {
                Some(id) => {
                    let request = (broker.approval_requests().into_iter())
                        .find(|request| request.id == *id)
                        .ok_or_else(|| BrokerError::ApprovalNotFound { id: id.clone() })?;
                    (vec![request.server], request.scope)
                }
                None => {
                    let scope = match (args.commands, args.profile, args.session) {
                        (Some(name), _, _) => ApprovalScope::Commands(name),
                        (_, Some(name), _) => ApprovalScope::Profile { name, args: None },
                        (_, _, Some(mode)) => ApprovalScope::Session(mode),
                        _ => return Err("say what to grant".to_string().into()),
                    };
                    let servers = match (args.server, args.group) {
                        (Some(server), _) => vec![server],
                        (None, group) => broker.servers_in_group(&group.unwrap_or_default()),
                    };
                    (servers, scope)
                }
            };
            let ttl = u32::try_from(args.ttl.as_secs()).unwrap_or(u32::MAX);
            let actor = client.actor();
            let grant =
                client.record(broker.grant_approval(actor, servers, scope, args.note, ttl))?;
            if json {
                print_json(&grant);
            } else {
                out!(
                    "approved {}: {} on {} for {}",
                    grant.id,
                    grant.scope,
                    grant.servers.join(", "),
                    time_left(grant.expires_at_unix)
                );
            }
        }
        ApprovalCommand::Revoke { id } => {
            let what = client.record(broker.revoke_approval(client.actor(), &id))?;
            if json {
                print_json(&json!({ "revoked": id }));
            } else {
                out!("revoked {id}: {what}");
            }
        }
        ApprovalCommand::Watch { .. } => unreachable!("handled by the caller"),
    }
    Ok(())
}

fn print_approvals(requests: &[ApprovalRequest], grants: &[ApprovalGrant]) {
    out!("waiting for you:");
    for request in requests {
        out!(
            "  {}  {}  {}  (from {})",
            request.id,
            request.server,
            request.scope,
            printable(&request.actor)
        );
        print_command(request);
    }
    if requests.is_empty() {
        out!("  none");
    } else {
        out!(
            "  approve with: {} approval grant --request <id>",
            operator_program()
        );
    }
    out!("active approvals:");
    for grant in grants {
        out!(
            "  {}  {}  {}  ({} left)",
            grant.id,
            grant.servers.join(", "),
            grant.scope,
            time_left(grant.expires_at_unix)
        );
    }
    if grants.is_empty() {
        out!("  none");
    }
}

/// What the caller will run, unless the scope already says it.
fn print_command(request: &ApprovalRequest) {
    if let Some(command) = &request.command
        && !matches!(request.scope, ApprovalScope::Command(_))
    {
        out!("      to run: {}", printable(command));
    }
}

/// Ask the operator about each request. Equal requests on several servers are one question.
fn watch_approvals(
    load: impl Fn() -> Result<AgentSshClient, AgentSshError>,
    ttl: Duration,
) -> Result<(), Failure> {
    let ttl = u32::try_from(ttl.as_secs()).unwrap_or(u32::MAX);
    if !(1..=MAX_APPROVAL_TTL_SECONDS).contains(&ttl) {
        return Err("--ttl must be from 1s to 8h".to_string().into());
    }
    let mut client = load()?;
    let (send, answers) = mpsc::channel();
    thread::spawn(move || {
        (io::stdin().lines().map_while(Result::ok)).try_for_each(|line| send.send(line))
    });
    let mut skipped = Vec::new();
    out!("waiting for requests; press Ctrl-C to stop");
    loop {
        let mut requests = client.broker().approval_requests();
        requests.retain(|request| !skipped.contains(&request.id));
        let Some(first) = requests.first().cloned() else {
            match answers.recv_timeout(FOLLOW_INTERVAL) {
                Err(RecvTimeoutError::Disconnected) => return Ok(()),
                _ => continue,
            }
        };
        // The request may be for a server that was added a moment ago. While the
        // config is being edited and has errors, the last good one stays.
        client = load().unwrap_or(client);
        let broker = client.broker();
        // What was typed before a question must not answer it.
        while answers.recv_timeout(TYPED_AHEAD).is_ok() {}
        requests.retain(|request| {
            (&request.scope, &request.actor, &request.command)
                == (&first.scope, &first.actor, &first.command)
        });
        let mut servers: Vec<_> = requests.iter().map(|r| r.server.clone()).collect();
        servers.sort();
        out!(
            "\x07\n{} asks for {}\n      on: {}",
            printable(&first.actor),
            first.scope,
            servers.join(", ")
        );
        print_command(&first);
        out!("approve, decline or skip? [a/d/s]");
        let Ok(answer) = answers.recv() else {
            return Ok(());
        };
        match answer.trim() {
            "a" | "approve" => {
                // Each server needs its own approval if one run uses it up.
                let grants = match first.scope {
                    ApprovalScope::Commands(_) => vec![servers],
                    _ => servers.into_iter().map(|server| vec![server]).collect(),
                };
                for servers in grants {
                    let scope = first.scope.clone();
                    let grant = broker.grant_approval(client.actor(), servers, scope, None, ttl);
                    report(
                        client
                            .record(grant)
                            .map(|grant| format!("approved {}", grant.id)),
                    );
                }
            }
            "d" | "decline" => {
                for request in requests {
                    let revoked = broker.revoke_approval(client.actor(), &request.id);
                    report(
                        client
                            .record(revoked)
                            .map(|what| format!("declined {what}")),
                    );
                }
            }
            "s" | "skip" => skipped.extend(requests.into_iter().map(|request| request.id)),
            _ => {}
        }
    }
}

/// A request may expire while the operator reads it, so an error does not end the watch.
fn report(result: Result<String, AgentSshError>) {
    match result {
        Ok(message) => out!("{message}"),
        Err(error) => err!("error: {error}"),
    }
}

fn time_left(expires_at_unix: i64) -> String {
    let seconds = (expires_at_unix - OffsetDateTime::now_utc().unix_timestamp()).max(0);
    match seconds {
        0..120 => format!("{seconds}s"),
        120..7200 => format!("{}m", seconds / 60),
        _ => format!("{}h{:02}m", seconds / 3600, seconds % 3600 / 60),
    }
}

// ── Audit log ─────────────────────────────────────────────────────────────────

fn show_audit(path: &Path, args: &AuditArgs, json: bool) -> io::Result<()> {
    let filter = AuditFilter {
        server: args.server.clone(),
        actor: args.by.clone(),
        outcome: args.outcome,
        session: args.session.clone(),
        since: (args.since)
            .and_then(|since| OffsetDateTime::now_utc().checked_sub(since.try_into().ok()?)),
    };
    let mut out = io::stdout().lock();
    let mut reader = AuditReader::open(path)?;
    let mut newest = VecDeque::new();
    while let Some(event) = reader.next_event()? {
        if filter.matches(&event) {
            newest.push_back(event);
            if newest.len() > args.limit {
                newest.pop_front();
            }
        }
    }
    if json && !args.follow {
        writeln!(out, "{}", json!(newest))?;
    } else {
        for event in &newest {
            write_event(&mut out, event, json)?;
        }
    }
    if reader.unreadable > 0 {
        err!("note: {} unreadable lines were skipped", reader.unreadable);
    }
    if !args.follow {
        return Ok(());
    }
    // shortcut: keeps reading the same file, so restart it after the log is rotated.
    loop {
        out.flush()?;
        thread::sleep(FOLLOW_INTERVAL);
        while let Some(event) = reader.next_event()? {
            if filter.matches(&event) {
                write_event(&mut out, &event, json)?;
            }
        }
    }
}

fn write_event(out: &mut impl Write, event: &AuditEvent, json: bool) -> io::Result<()> {
    if json {
        return writeln!(out, "{}", json!(event));
    }
    let name = |value: Value| value.as_str().unwrap_or_default().to_string();
    let mut line = format!(
        "{}  {:<9}  {:<15}  {}  {}",
        event.occurred_at.get(..19).unwrap_or(&event.occurred_at),
        name(json!(event.outcome)),
        name(json!(event.action)),
        event.server_alias.as_deref().unwrap_or("-"),
        event.actor,
    );
    if let Some(command) = &event.rendered_command {
        line.push_str(&format!("  $ {command}"));
    }
    line.push_str(&format!("  ({})", event.message));
    if let Some(approval) = &event.approval_reference {
        line.push_str(&format!("  approval={approval}"));
    }
    writeln!(out, "{}", printable(&line))
}

// ── Setup ─────────────────────────────────────────────────────────────────────

/// Run the script that this binary was built with, so that no download is needed.
fn setup(caller: &Caller, agent_user: &str) -> Result<ExitCode, Failure> {
    let program = env::current_exe().map_err(|error| error.to_string())?;
    if !caller.is_root {
        return Err(format!(
            "run this with sudo: sudo {} setup <agent-user>",
            program.display()
        )
        .into());
    }
    let status = process::Command::new("bash")
        .args(["-c", SETUP_SCRIPT, "agent-ssh setup", agent_user])
        .arg(program)
        .status()
        .map_err(|error| format!("cannot run bash: {error}"))?;
    Ok(if status.success() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

// ── init subcommand ───────────────────────────────────────────────────────────

fn handle_init(args: &InitArgs, json: bool) -> Result<ExitCode, Failure> {
    if args.output.exists() && !args.force {
        return Err(format!(
            "{} already exists; use --force to overwrite",
            args.output.display()
        )
        .into());
    }
    let (config, imported) = if args.from_ssh_config {
        let (config, count) = import::config()?;
        (config, Some(count))
    } else {
        (STARTER_CONFIG.to_string(), None)
    };
    fs::write(&args.output, config)
        .map_err(|e| format!("failed to write {}: {e}", args.output.display()))?;

    let path = args.output.display();
    if json {
        print_json(&json!({ "created": args.output, "imported": imported }));
    } else if let Some(count) = imported {
        out!("created: {path} with {count} servers from your SSH config\n\nnext steps:");
        out!("  1. Edit {path}: choose what each server permits");
        out!("  2. agent-ssh config validate --config {path}");
        out!("  3. agent-ssh exec --config {path} --group imported --cmd uptime");
    } else {
        out!("created: {path}\n\nnext steps:");
        out!("  1. Edit {path}: fill in the values marked CHANGE ME");
        out!("  2. agent-ssh config validate --config {path}");
        out!("  3. agent-ssh exec --config {path} --server my-server --cmd \"df -h\"");
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use agent_ssh_broker::Broker;
    use agent_ssh_common::parse_config;
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn shipped_configs_load() {
        let example = include_str!("../../../configs/agent-ssh.example.toml");
        for source in [STARTER_CONFIG, example] {
            let config = parse_config(source).expect("shipped config");
            Broker::from_config(config).expect("shipped rules");
        }
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("4h"), Ok(Duration::from_secs(14400)));
        assert_eq!(parse_duration("90"), Ok(Duration::from_secs(90)));
        for bad in ["", "h", "4w", "-1h", "1.5h", "99999999999s"] {
            parse_duration(bad).expect_err(bad);
        }
    }

    #[test]
    fn separated_agent_cannot_choose_the_config_or_use_operator_commands() {
        let agent = Caller {
            is_root: false,
            sudo_user: Some("sam".to_string()),
        };
        assert!(agent.is_agent());
        agent
            .config_path(Some("mine.toml".into()))
            .expect_err("own config");
        assert_eq!(agent.config_path(None), Ok(SYSTEM_CONFIG.into()));
        assert_eq!(agent.actor("bot"), "sam/bot");
        for args in [
            &["approval", "list"][..],
            &["audit"],
            &["init"],
            &["pause"],
            &["resume"],
            &["setup", "x"],
        ] {
            let cli = Cli::parse_from([&["agent-ssh"], args].concat());
            assert!(operator_only(&cli.command).is_some(), "{args:?}");
        }
        let operator = Caller {
            is_root: true,
            sudo_user: Some("sam".to_string()),
        };
        assert!(!operator.is_agent());
    }
}
