//! Runs the real binary against a real `sshd` on a loopback port.
//!
//! The tests are skipped if `sshd` is not installed, unless
//! `AGENT_SSH_REQUIRE_SSHD` is set, as it is in CI.

use std::{
    env, fs,
    io::Write,
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde_json::{Value, json};
use tempfile::TempDir;

struct Server {
    dir: TempDir,
    sshd: Child,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
    }
}

fn run_ok(command: &mut Command) -> String {
    let output = command.output().expect("spawn");
    assert!(output.status.success(), "{command:?}: {output:?}");
    String::from_utf8(output.stdout)
        .expect("utf-8")
        .trim()
        .to_string()
}

fn keygen(dir: &Path, name: &str) -> String {
    run_ok(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(dir.join(name)),
    );
    fs::read_to_string(dir.join(format!("{name}.pub"))).expect("public key")
}

impl Server {
    /// Start an `sshd` that accepts only certificates from this test's CA.
    fn start() -> Option<Self> {
        let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd"]
            .into_iter()
            .find(|path| Path::new(path).exists());
        let Some(sshd) = sshd else {
            assert!(
                env::var_os("AGENT_SSH_REQUIRE_SSHD").is_none(),
                "sshd is not installed"
            );
            eprintln!("skipped: sshd is not installed");
            return None;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path();
        keygen(path, "ca");
        let host_key = keygen(path, "host");
        let host_key = host_key
            .rsplit_once(' ')
            .map_or(host_key.as_str(), |(key, _)| key);
        let user = run_ok(Command::new("id").arg("-un"));
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("port")
            .port();

        let shown = path.display();
        fs::write(
            path.join("sshd_config"),
            format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {shown}/host\nPidFile none\n\
                 TrustedUserCAKeys {shown}/ca.pub\nAuthorizedKeysFile none\n\
                 PasswordAuthentication no\nKbdInteractiveAuthentication no\n\
                 PermitRootLogin yes\nStrictModes no\nMaxStartups 100\nUsePAM no\n"
            ),
        )
        .expect("sshd_config");
        let root = if user == "root" {
            "root_login_acknowledged = true"
        } else {
            ""
        };
        fs::write(
            path.join("agent-ssh.toml"),
            format!(
                r#"
[broker]
audit_log_path = "data/audit.jsonl"
default_signer = "ca"
command_timeout_seconds = 4

[signers.ca]
kind = "local-ca"
ca_key = "ca"

[commands.look]
rules = ["echo [-n] * ...", "grep [-i] *", "sleep *", "touch {shown}/*"]

[commands.change]
rules = ["touch /tmp/agent-ssh-test-nothing"]

[servers.box]
host = "127.0.0.1"
port = {port}
user = "{user}"
{root}
environment = "test"
host_key = "{host_key}"
allow_commands = ["look"]
ask_commands = ["change"]
ask_unlisted = true

[servers.locked]
host = "127.0.0.1"
port = {port}
user = "{user}"
{root}
environment = "test"
host_key = "{host_key}"
allow_commands = ["look"]
requires_approval = true
"#
            ),
        )
        .expect("config");

        let child = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(path.join("sshd_config"))
            .stderr(fs::File::create(path.join("sshd.log")).expect("log"))
            .spawn()
            .expect("sshd");
        let server = Self { dir, sshd: child };
        wait_until("sshd to listen", || {
            TcpStream::connect(("127.0.0.1", port)).is_ok()
        });
        Some(server)
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_agent-ssh"));
        // An unrelated directory: paths must resolve from the config file.
        command
            .current_dir("/")
            .arg("--config")
            .arg(self.dir.path().join("agent-ssh.toml"))
            .args(args);
        command
    }

    fn agent_ssh(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("agent-ssh")
    }

    /// Run with `--json` and return the document and exit code.
    fn json(&self, args: &[&str]) -> (Value, i32) {
        let output = self.agent_ssh(&[&["--json"], args].concat());
        let value = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| panic!("{output:?}"));
        (value, output.status.code().expect("exit code"))
    }

    fn exec(&self, command: &str) -> (Value, i32) {
        self.json(&["exec", "--server", "box", "--cmd", command])
    }

    fn open(&self, extra: &[&str]) -> Value {
        let (session, code) = self.json(&[&["session", "open", "--server", "box"], extra].concat());
        assert_eq!(code, 0, "{session}");
        session
    }

    fn approve(&self, id: &str) {
        let (grant, code) = self.json(&["approval", "grant", "--request", id]);
        assert_eq!(code, 0, "{grant}");
    }

    fn audit(&self) -> Vec<Value> {
        let log = fs::read_to_string(self.dir.path().join("data/audit.jsonl")).expect("log");
        log.lines()
            .map(|line| serde_json::from_str(line).expect("one event per line"))
            .collect()
    }
}

fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn runs_permitted_commands_with_a_fresh_certificate() {
    let Some(server) = Server::start() else {
        return;
    };
    let (result, code) = server.exec("echo 'a  b' \"$\" | grep -i A");
    assert_eq!(code, 1, "a bare $ in double quotes is refused: {result}");
    let (result, code) = server.exec("echo 'a  b' '$HOME' | grep -i A");
    assert_eq!(
        (result["stdout"].as_str(), code),
        (Some("a  b $HOME\n"), 0),
        "{result}"
    );

    // The account's login shell may not be POSIX: fish reads \\' differently.
    let (result, _) = server.exec(r"echo 'x\' '; echo no #'");
    assert_eq!(result["stdout"], "x\\ ; echo no #\n", "{result}");

    let log = fs::read_to_string(server.dir.path().join("sshd.log")).expect("sshd log");
    assert!(log.contains("ED25519-CERT"), "{log}");

    let temp = tempfile::tempdir().expect("tempdir");
    let mut exec = server.command(&["exec", "--server", "box", "--cmd", "echo hi"]);
    run_ok(exec.env("TMPDIR", temp.path()));
    let left = fs::read_dir(temp.path()).expect("temp").count();
    assert_eq!(left, 0, "the key and certificate must be deleted");
}

#[test]
fn nothing_runs_without_a_log_or_a_certificate() {
    let Some(server) = Server::start() else {
        return;
    };
    let marker = server.dir.path().join("marker");
    let command = format!("touch {}", marker.display());
    let log = server.dir.path().join("data/audit.jsonl");
    fs::create_dir_all(&log).expect("a directory in place of the log");
    let (result, code) = server.exec(&command);
    assert_eq!(code, 1, "{result}");
    assert!(!marker.exists(), "ran without a record");
    fs::remove_dir(&log).expect("remove");
    assert_eq!(server.exec(&command).1, 0);
    assert!(marker.exists());

    // A signing failure must not use up the approval.
    let (refusal, _) = server.exec("echo $HOME");
    server.approve(refusal["approval_request"].as_str().expect("request id"));
    let ca = server.dir.path().join("ca");
    let away = server.dir.path().join("ca.away");
    fs::rename(&ca, &away).expect("rename");
    assert_eq!(server.exec("echo $HOME").1, 1);
    fs::rename(&away, &ca).expect("rename");
    assert_eq!(server.exec("echo $HOME").1, 0);
}

#[test]
fn protected_server_needs_approval_to_open_a_session() {
    let Some(server) = Server::start() else {
        return;
    };
    let open = || server.json(&["session", "open", "--server", "locked"]);
    let (refusal, code) = open();
    assert_eq!(code, 1, "{refusal}");
    server.approve(refusal["approval_request"].as_str().expect("request id"));
    let (session, code) = open();
    assert_eq!(code, 0, "{session}");
    let id = session["id"].as_str().expect("id");
    let (result, _) = server.json(&["session", "exec", "--session", id, "--cmd", "echo hi"]);
    assert_eq!(result["stdout"], "hi\n", "{result}");
    server.agent_ssh(&["session", "close", id]);
    assert_eq!(open().1, 1, "used approval");
}

#[test]
fn output_survives_usage_errors_and_closed_pipes() {
    let Some(server) = Server::start() else {
        return;
    };
    let (error, code) = server.json(&["exec", "--server", "box"]);
    assert_eq!(code, 2);
    assert!(error["error"].is_string(), "{error}");

    let mut child = server
        .command(&["exec", "--server", "box", "--cmd", "echo hi"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("exec");
    drop(child.stdout.take());
    assert_eq!(child.wait().expect("wait").code(), Some(0));
}

#[test]
fn approval_lets_one_exact_command_through_once() {
    let Some(server) = Server::start() else {
        return;
    };
    let command = "echo $HOME; exit 7";
    let (refusal, code) = server.exec(command);
    assert_eq!(code, 1);
    server.approve(refusal["approval_request"].as_str().expect("request id"));
    let (result, code) = server.exec(command);
    assert_eq!(
        (result["stdout"].as_str(), code),
        (
            Some(format!("{}\n", env::var("HOME").expect("HOME")).as_str()),
            7
        ),
        "{result}"
    );
    assert!(server.exec(command).0["error"].is_string(), "used approval");
}

#[test]
fn many_callers_share_one_approval_and_one_log() {
    let Some(server) = Server::start() else {
        return;
    };
    let command = "touch /tmp/agent-ssh-test-nothing";
    let (refusal, _) = server.exec(command);
    assert!(refusal["approval_request"].is_string(), "{refusal}");
    let (_, code) = server.json(&[
        "approval",
        "grant",
        "--server",
        "box",
        "--commands",
        "change",
        "--ttl",
        "1h",
    ]);
    assert_eq!(code, 0);
    let before = server.audit().len();
    thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| assert_eq!(server.exec(command).1, 0));
        }
    });
    assert_eq!(
        server.audit().len() - before,
        32,
        "one plan and one result each"
    );
    let (events, _) = server.json(&["audit", "--server", "box", "--outcome", "executed"]);
    assert_eq!(events.as_array().map(Vec::len), Some(16));
}

#[test]
fn slow_command_is_cut_off() {
    let Some(server) = Server::start() else {
        return;
    };
    let (result, code) = server.exec("sleep 30");
    assert_eq!(
        (result["timed_out"].as_bool(), code),
        (Some(true), 124),
        "{result}"
    );
}

#[test]
fn wrong_host_key_is_refused() {
    let Some(server) = Server::start() else {
        return;
    };
    let config = server.dir.path().join("agent-ssh.toml");
    let other = keygen(server.dir.path(), "other");
    let other = other.rsplit_once(' ').expect("comment").0;
    let source = fs::read_to_string(&config).expect("config");
    let pinned = source
        .lines()
        .find(|line| line.starts_with("host_key"))
        .expect("host_key");
    fs::write(
        &config,
        source.replace(pinned, &format!("host_key = \"{other}\"")),
    )
    .expect("write");
    let (result, code) = server.exec("echo hi");
    assert_eq!(
        (result["stdout"].as_str(), code),
        (Some(""), 255),
        "{result}"
    );
}

#[test]
fn session_reuses_one_connection_and_keeps_to_policy() {
    let Some(server) = Server::start() else {
        return;
    };
    let session = server.open(&[]);
    let id = session["id"].as_str().expect("id");
    let exec = |command: &str| server.json(&["session", "exec", "--session", id, "--cmd", command]);
    for word in ["one", "two"] {
        assert_eq!(
            exec(&format!("echo {word}")).0["stdout"],
            format!("{word}\n")
        );
    }
    assert!(exec("rm -rf /tmp/x").0["error"].is_string());
    let sshd_log = fs::read_to_string(server.dir.path().join("sshd.log")).expect("sshd log");
    assert_eq!(
        sshd_log.matches("Accepted publickey").count(),
        1,
        "{sshd_log}"
    );
    assert!(server.audit().iter().any(|event| {
        event["action"] == "session_command" && event["rendered_command"] == "echo one"
    }));

    // Losing the shared connection must not open another one.
    fs::remove_file(session["control_socket_path"].as_str().expect("socket")).expect("remove");
    let (result, _) = exec("echo three");
    assert!(
        result["error"]
            .as_str()
            .is_some_and(|e| e.contains("expired")),
        "{result}"
    );
}

#[test]
fn session_ends_on_its_own() {
    let Some(server) = Server::start() else {
        return;
    };
    let socket = |session: &Value| {
        session["control_socket_path"]
            .as_str()
            .expect("socket")
            .to_string()
    };
    let short = server.open(&["--ttl", "3"]);
    let idle = server.open(&["--ttl", "60", "--idle-timeout", "2"]);

    // A running command keeps a session past its idle timeout.
    let id = idle["id"].as_str().expect("id");
    let args = ["session", "exec", "--session", id, "--cmd", "sleep 3"];
    thread::scope(|scope| {
        let running = scope.spawn(|| server.json(&args));
        thread::sleep(Duration::from_millis(2500));
        let (open, _) = server.json(&["session", "list"]);
        assert!(open.to_string().contains(id), "listing ended it: {open}");
        let (result, code) = running.join().expect("session exec");
        assert_eq!(code, 0, "{result}");
    });

    // Many callers clean up at once: no errors, and one event for each session.

    for session in [&short, &idle] {
        let socket = socket(session);
        wait_until("the session to end", || !Path::new(&socket).exists());
    }
    thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| assert_eq!(server.json(&["session", "list"]).0, json!([])));
        }
    });
    let expired = server
        .audit()
        .iter()
        .filter(|e| e["action"] == "session_expire")
        .count();
    assert_eq!(expired, 2);
}

#[test]
fn mcp_client_can_run_a_command() {
    let Some(server) = Server::start() else {
        return;
    };
    let mut mcp = server
        .command(&["--actor", "bot", "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("mcp");
    let call = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "run", "arguments": { "server": "box", "command": "echo hi" } },
    });
    writeln!(mcp.stdin.take().expect("stdin"), "{call}").expect("send");
    let output = mcp.wait_with_output().expect("mcp output");
    let response: Value = serde_json::from_slice(&output.stdout).expect("one response");
    assert_eq!(
        response["result"]["structuredContent"]["stdout"], "hi\n",
        "{response}"
    );
    assert!(server.audit().iter().all(|event| event["actor"] == "bot"));
}
