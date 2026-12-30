//! Runs the real binary against a real `sshd` on a loopback port.
//!
//! The tests are skipped if `sshd` is not installed, unless
//! `AGENT_SSH_REQUIRE_SSHD` is set, as it is in CI.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, ChildStdout, Command, Output, Stdio},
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
        // Writes refuse symlinks, and on macOS the temporary directory is behind one.
        let real = path.canonicalize().expect("path");
        let real = real.display();
        fs::create_dir(path.join("files")).expect("files");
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
rules = ["echo [-n] * ...", "grep [-i] *", "sleep *", "touch {shown}/*", "seq *"]
write = ["{real}/files/*"]

[commands.change]
rules = ["touch /tmp/agent-ssh-test-nothing", "ls {shown}/missing"]

[profiles.say]
template = "echo -w {{{{word}}}}"
requires_approval = true

[groups.pair]
port = {port}
user = "{user}"
environment = "test"
allow_commands = ["look"]
ask_commands = ["change"]
ask_unlisted = true
allowed_profiles = ["say"]

[servers.box]
group = "pair"
host = "127.0.0.1"
host_key = "{host_key}"
{root}

[servers.box2]
group = "pair"
host = "127.0.0.1"
host_key = "{host_key}"
{root}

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

    /// Run with `input` on standard input. Returns standard output and the exit code.
    fn with_input(&self, args: &[&str], input: &str) -> (String, i32) {
        let mut child = self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("agent-ssh");
        let mut stdin = child.stdin.take().expect("stdin");
        stdin.write_all(input.as_bytes()).expect("send");
        drop(stdin);
        let output = child.wait_with_output().expect("output");
        let text = String::from_utf8(output.stdout).expect("utf-8");
        (text, output.status.code().expect("exit code"))
    }

    /// Answer the first question of `approval watch`. Returns what it showed.
    fn answer(&self, answer: &str) -> String {
        let mut watch = self
            .command(&["approval", "watch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("watch");
        let mut stdin = watch.stdin.take().expect("stdin");
        // Typed before the question, so it must not count as the answer.
        writeln!(stdin, "{}", if answer == "a" { "d" } else { "a" }).expect("send");
        let mut stdout = BufReader::new(watch.stdout.take().expect("stdout"));
        let mut shown = String::new();
        while !shown.contains("[a/d/s]") {
            assert_ne!(stdout.read_line(&mut shown).expect("read"), 0, "{shown}");
        }
        writeln!(stdin, "{answer}").expect("send");
        drop(stdin);
        stdout.read_to_string(&mut shown).expect("read");
        assert_eq!(watch.wait().expect("wait").code(), Some(0));
        shown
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

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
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

#[test]
fn one_command_runs_on_a_group_or_not_at_all() {
    let Some(server) = Server::start() else {
        return;
    };
    let stdouts = |value: &Value| -> Vec<Value> {
        let results = value["results"].as_array().expect("results");
        results.iter().map(|r| r["stdout"].clone()).collect()
    };
    let started = Instant::now();
    let (result, _) = server.json(&["exec", "--group", "pair", "--cmd", "sleep 3"]);
    assert!(
        started.elapsed() < Duration::from_secs(6),
        "one after the other"
    );
    let names: Vec<_> = (result["results"].as_array().expect("results").iter())
        .map(|result| result["server_alias"].clone())
        .collect();
    assert_eq!(names, ["box", "box2"]);

    let (result, code) = server.json(&["exec", "--group", "pair", "--cmd", "echo hi"]);
    assert_eq!((stdouts(&result), code), (vec!["hi\n".into(); 2], 0));

    // One server refuses, so the others do not run it either.
    let marker = server.dir.path().join("marker");
    let touch = format!("touch {}", marker.display());
    let both = [
        "exec", "--server", "box", "--server", "locked", "--cmd", &touch,
    ];
    let (refusal, code) = server.json(&both);
    let error = refusal["error"].as_str().expect("error");
    assert!(code == 1 && error.contains("nothing ran") && error.contains("locked"));
    assert!(!marker.exists());

    // An approved change stops at the first server where it fails.
    let fails = format!("ls {}/missing", server.dir.path().display());
    let change = ["exec", "--group", "pair", "--cmd", &fails];
    let (refusal, _) = server.json(&change);
    let requests = refusal["approval_requests"].as_array().expect("requests");
    assert_eq!(requests.len(), 2, "{refusal}");
    for id in requests {
        server.approve(id.as_str().expect("id"));
    }
    let (result, code) = server.json(&change);
    assert_ne!(code, 0);
    assert_ne!(result["results"][0]["exit_code"], 0, "{result}");
    let second = &result["results"][1];
    assert_eq!(second["server_alias"], "box2");
    let error = second["error"].as_str().expect("error");
    assert!(error.contains("not run"), "{result}");
}

#[test]
fn group_change_uses_all_approvals_before_it_starts() {
    let Some(server) = Server::start() else {
        return;
    };
    let marker = server.dir.path().join("marker");
    let command = format!("touch {}; sleep 2; exit 3 # $x", marker.display());
    let group = ["exec", "--group", "pair", "--cmd", &command];
    let ids = server.json(&group).0["approval_requests"].clone();
    for id in ids.as_array().expect("requests") {
        server.approve(id.as_str().expect("id"));
    }
    thread::scope(|scope| {
        let change = scope.spawn(|| server.json(&group));
        wait_until("the change to start", || marker.exists());
        let other = server
            .json(&["exec", "--server", "box2", "--cmd", &command])
            .0;
        assert!(other["approval_request"].is_string(), "{other}");
        let id = other["approval_request"].as_str().expect("id");
        server.json(&["approval", "revoke", id]);
        assert_eq!(change.join().expect("change").1, 3);
    });
    // The second server did not run it, so its approval is still there.
    let (result, code) = server.json(&["exec", "--server", "box2", "--cmd", &command]);
    assert_eq!(code, 3, "{result}");
}

#[test]
fn hosts_are_imported_from_the_ssh_config() {
    let home = tempfile::tempdir().expect("tempdir");
    let init = |config: &str| {
        fs::create_dir_all(home.path().join(".ssh")).expect("mkdir");
        fs::write(home.path().join(".ssh/config"), config).expect("ssh config");
        let output = Command::new(env!("CARGO_BIN_EXE_agent-ssh"))
            .current_dir(home.path())
            .env("HOME", home.path())
            .args(["--json", "init", "--force", "--from-ssh-config"])
            .output()
            .expect("init");
        assert!(output.status.success(), "{output:?}");
        let result: Value = serde_json::from_slice(&output.stdout).expect("json");
        let text = fs::read_to_string(home.path().join("agent-ssh.toml")).expect("config");
        (result["imported"].clone(), text)
    };
    let (count, text) = init(
        "Host web-1 # main box\n HostName 10.0.0.1\n User deploy\nHost web.1\n User deploy\n\
         Host db\n User root\nHost github.com\n User git\nHost *.internal\n User x\n",
    );
    assert_eq!(count, 2);
    assert!(text.contains("[servers.web-1]") && text.contains("[servers.web-1-2]"));
    assert!(text.contains("# [servers.db]") && !text.contains("github-com"));
    assert!(!text.contains("servers.main") && !text.contains("servers.internal"));
    run_ok(
        Command::new(env!("CARGO_BIN_EXE_agent-ssh"))
            .current_dir(home.path())
            .args(["config", "validate"]),
    );
    assert_eq!(init("Host db\n User root\n").0, 0);
}

#[test]
fn files_are_written_only_where_permitted() {
    let Some(server) = Server::start() else {
        return;
    };
    let files = (server.dir.path().canonicalize().expect("path")).join("files");
    let write = |path: &str, content: &str| {
        let (text, code) = server.with_input(
            &["--json", "write", "--group", "pair", "--path", path],
            content,
        );
        (serde_json::from_str::<Value>(&text).expect("json"), code)
    };
    let path = files.join("app.conf");
    let content = "secret = 'x'\n$HOME `id`\n".repeat(20_000);
    let (result, code) = write(path.to_str().expect("path"), &content);
    assert_eq!(code, 0, "{result}");
    assert_eq!(fs::read_to_string(&path).expect("read"), content);

    let outside = server.dir.path().join("outside");
    fs::write(&outside, "before").expect("write");
    let shown = files.display();
    for bad in [
        format!("{shown}/../outside"),
        "/etc/agent-ssh-test".to_string(),
        "files/app.conf".to_string(),
    ] {
        let (result, code) = write(&bad, "x");
        let error = result["error"].as_str().unwrap_or_default();
        assert!(
            code == 1 && error.contains("nothing ran"),
            "{bad}: {result}"
        );
    }
    let link = files.join("link");
    std::os::unix::fs::symlink(&outside, &link).expect("symlink");
    assert_ne!(write(link.to_str().expect("path"), "x").1, 0);
    assert_eq!(fs::read_to_string(&outside).expect("read"), "before");

    let log = serde_json::to_string(&server.audit()).expect("log");
    assert!(log.contains("sha256") && !log.contains("secret = "));
}

#[test]
fn pause_stops_everything_until_resume() {
    let Some(server) = Server::start() else {
        return;
    };
    let session = server.open(&[]);
    let socket = session["control_socket_path"].as_str().expect("socket");
    let (paused, code) = server.json(&["pause", "--note", "incident 7"]);
    assert_eq!((&paused["sessions_closed"], code), (&json!(1), 0));
    assert!(!Path::new(socket).exists());
    for args in [
        &["exec", "--server", "box", "--cmd", "echo hi"][..],
        &["session", "open", "--server", "box"],
    ] {
        let (refusal, code) = server.json(args);
        let error = refusal["error"].as_str().unwrap_or_default();
        assert!(code == 1 && error.contains("incident 7"), "{refusal}");
    }
    assert_eq!(server.json(&["resume"]).1, 0);

    // A caller whose session is closed under it learns why.
    let id = server.open(&[])["id"].as_str().expect("id").to_string();
    let args = ["session", "exec", "--session", &id, "--cmd", "sleep 3"];
    thread::scope(|scope| {
        let running = scope.spawn(|| server.json(&args).0);
        thread::sleep(Duration::from_millis(1000));
        assert_eq!(server.json(&["pause"]).1, 0);
        let result = running.join().expect("session exec");
        let error = result["error"].as_str().unwrap_or_default();
        assert!(error.contains("paused"), "{result}");
    });
    assert_eq!(server.json(&["resume"]).1, 0);
    assert_eq!(server.exec("echo hi").1, 0);
}

#[test]
fn callers_wait_for_the_operator() {
    let Some(server) = Server::start() else {
        return;
    };
    let waiting = |args: &[&str]| server.json(&[args, &["--wait", "20s"]].concat());
    let requests = || server.json(&["approval", "list"]).0["requests"].clone();
    let count = |expected: usize| {
        wait_until("requests", || {
            requests().as_array().map(Vec::len) == Some(expected)
        });
    };
    // One answer covers the same question on two servers.
    let group = ["exec", "--group", "pair", "--cmd", "echo $HOME"];
    thread::scope(|scope| {
        let caller = scope.spawn(|| waiting(&group));
        count(2);
        let shown = server.answer("a");
        assert_eq!(shown.matches("approve, decline").count(), 1, "{shown}");
        assert!(shown.contains("box, box2"), "{shown}");
        let (result, code) = caller.join().expect("caller");
        assert_eq!(
            (result["results"].as_array().map(Vec::len), code),
            (Some(2), 0)
        );
    });
    // Declining ends the wait, and does not make another request.
    thread::scope(|scope| {
        let caller = scope.spawn(|| waiting(&["exec", "--server", "box", "--cmd", "echo $PATH"]));
        count(1);
        server.answer("d");
        let (result, code) = caller.join().expect("caller");
        let error = result["error"].as_str().unwrap_or_default();
        assert!(code == 1 && error.contains("declined"), "{result}");
        assert_eq!(requests(), json!([]));
    });
    // Approving a profile approves only the arguments that were shown.
    let say =
        |word: &str| server.json(&["exec", "--server", "box", "--profile", "say", "--arg", word]);
    let id = say("word=yes").0["approval_request"].clone();
    server.approve(id.as_str().expect("id"));
    assert!(say("word=no").0["error"].is_string());
    assert_eq!(say("word=yes").0["stdout"], "-w yes\n");
}

struct Mcp {
    child: Child,
    output: BufReader<ChildStdout>,
}

impl Mcp {
    fn start(server: &Server) -> Self {
        let mut child = server
            .command(&["mcp"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("mcp");
        let output = BufReader::new(child.stdout.take().expect("stdout"));
        Self { child, output }
    }

    fn send(&mut self, id: u32, name: &str, arguments: &Value) {
        let call = json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": { "name": name, "arguments": arguments },
        });
        writeln!(self.child.stdin.as_mut().expect("stdin"), "{call}").expect("send");
    }

    /// The id and content of the next answer.
    fn next(&mut self) -> (Value, Value) {
        let mut line = String::new();
        self.output.read_line(&mut line).expect("read");
        let mut answer: Value = serde_json::from_str(&line).expect("json");
        (
            answer["id"].take(),
            answer["result"]["structuredContent"].take(),
        )
    }

    fn call(&mut self, name: &str, arguments: &Value) -> Value {
        self.send(1, name, arguments);
        self.next().1
    }
}

#[test]
fn mcp_answers_while_commands_run_and_follows_the_config() {
    let Some(server) = Server::start() else {
        return;
    };
    let mut mcp = Mcp::start(&server);
    mcp.send(1, "run", &json!({ "server": "box", "command": "sleep 2" }));
    mcp.send(2, "list_hosts", &json!({}));
    assert_eq!(
        mcp.next().0,
        2,
        "a slow command must not delay the next call"
    );
    assert_eq!(mcp.next().0, 1);

    let slow = json!({ "server": "box", "command": "sleep 2; echo done", "background": true });
    let job = mcp.call("run", &slow);
    assert_eq!(job["status"], "running", "{job}");
    let result = mcp.call("job_result", &json!({ "job_id": job["job_id"] }));
    assert_eq!(result["stdout"], "done\n", "{result}");

    let long = json!({ "group": "pair", "command": "seq 200000" });
    let result = mcp.call("run", &long);
    assert!(result.to_string().len() < 60_000);
    let stdout = result["results"][1]["stdout"].as_str().expect("stdout");
    assert!(stdout.starts_with("1\n2\n") && stdout.ends_with("\n200000\n"));

    let hello = json!({ "server": "box", "command": "echo hi" });
    assert_eq!(mcp.call("run", &hello)["stdout"], "hi\n");
    let config = server.dir.path().join("agent-ssh.toml");
    let text = fs::read_to_string(&config).expect("config");
    fs::write(&config, text.replace("\"echo [-n] * ...\", ", "")).expect("config");
    let refusal = mcp.call("run", &hello);
    assert!(refusal["error"].is_string(), "removed rule: {refusal}");

    // When the client goes, calls that wait for approval end too.
    let ask = json!({ "server": "box", "command": "echo $HOME", "wait_seconds": 600 });
    for id in 1..=32 {
        mcp.send(id, "run", &ask);
    }
    mcp.send(33, "list_hosts", &json!({}));
    assert_eq!(mcp.next(), (json!(33), Value::Null), "refused, not queued");
    drop(mcp.child.stdin.take());
    wait_until("the server to stop", || {
        mcp.child.try_wait().expect("wait").is_some()
    });
}
