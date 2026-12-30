# agent-ssh

`agent-ssh` is an SSH broker for AI agents, written in Rust. You list the servers and the commands an agent may use in a TOML file. The agent asks the broker to run a command. The broker checks the command, connects with the system `ssh`, returns the output, and writes the request to an audit log.

```console
$ agent-ssh exec --server my-server --cmd "df -h"
--- agent-ssh: my-server df -h ---
Filesystem      Size  Used Avail Use% Mounted on
/dev/sda1        20G  8.1G   11G  44% /
--- exit 0 ---

$ agent-ssh exec --server my-server --cmd "rm -rf /srv/app"
error: approval is required for command: rm -rf /srv/app on 'my-server'; ask the operator to run `agent-ssh approval grant --request bde9f9e1339c`, then retry
```

## Install

You need an OpenSSH client. The broker runs on Linux and macOS. On Windows, use WSL2.

With Homebrew:

```sh
brew tap aibunny/agent-ssh https://github.com/aibunny/agent-ssh
brew install aibunny/agent-ssh/agent-ssh
```

With the install script, which checks the download against the release checksums:

```sh
curl -fsSL https://raw.githubusercontent.com/aibunny/agent-ssh/main/scripts/install.sh | sh
```

From source, with Rust 1.90 or later:

```sh
cargo install --locked --git https://github.com/aibunny/agent-ssh agent-ssh-cli
```

The [releases](https://github.com/aibunny/agent-ssh/releases) also have `.deb` packages for Debian and Ubuntu.

These docs describe version 0.4. `agent-ssh --version` prints the version you have. If it is older, read [Upgrading from 0.3](#upgrading-from-03) to see what it lacks. Release 0.2.0 prints `0.1.0`.

## Create a config

If your servers are already in `~/.ssh/config`, run `agent-ssh init --from-ssh-config`. It adds a server for each host there. The servers permit commands that only read, and anything else needs your approval. Hosts that log in as root, or that the config cannot express, are written as comments. Files that your SSH config includes are not read.

To start from an example instead:

1. Write a starter config to `agent-ssh.toml` in the current directory:

   ```sh
   agent-ssh init
   ```

2. Open the file and edit the values marked `CHANGE ME`: the user, the host, and the restart command. The starter config connects with the SSH key your account already uses for that server.

3. Check the config:

   ```sh
   agent-ssh config validate
   ```

The starter config has two command sets. The server runs commands from `diagnose` without asking. Commands from `restart`, and any command that no set covers, need your approval.

To add servers, write command rules, or use short-lived certificates, see [Configuration](docs/configuration.md).

## Run a command

```sh
agent-ssh hosts show my-server                            # what the server permits
agent-ssh run --server my-server --cmd "uptime"           # check only, does not connect
agent-ssh exec --server my-server --cmd "uptime"          # run it
```

`exec` prints the remote standard output on standard output and everything else on standard error. It exits with the remote command's exit code. If the broker refuses the command or cannot start it, `exec` exits with code 1. If `ssh` cannot connect, the code is 255, and the audit log records it as `executed` with that code. Add `--json` to any command to get JSON, including for errors.

To ask several servers at once, repeat `--server` or name a group:

```sh
agent-ssh exec --group staging --cmd "df -h"
agent-ssh exec --server web-1 --server web-2 --cmd "uptime"
```

If any server refuses the command, it runs on none of them. A command that needs no approval runs on up to 8 servers at a time. A command that needs approval runs on one server at a time and stops at the first server where it fails. Each line of output starts with the server's name. With `--json`, a group or several servers give a list in `results`. The exit code is 0, or that of the first server in the list that failed.

To run several commands over one connection, open a session:

```sh
agent-ssh session open --server my-server                 # prints the session id
agent-ssh session exec --session <session-id> --cmd "uptime"
agent-ssh session close <session-id>
```

## Write a file

A command set can permit writes to paths, with `write = ["/srv/app/*"]`. The content comes from standard input and replaces the whole file:

```sh
agent-ssh write --server my-server --path /srv/app/app.conf < app.conf
```

`--group` and several `--server` flags work here too, one server at a time. The broker refuses to write through a symlink. The audit log records the path, the size, and the SHA-256 of the content, not the content.

## Connect an agent

`agent-ssh mcp` serves the broker to an MCP client over standard input and output. Use the absolute path of your config, because the client may start the broker in another directory.

For Claude Code:

```sh
claude mcp add agent-ssh -- agent-ssh --config /absolute/path/agent-ssh.toml mcp
```

For clients that read a JSON config:

```json
{
  "mcpServers": {
    "agent-ssh": {
      "command": "agent-ssh",
      "args": ["--config", "/absolute/path/agent-ssh.toml", "mcp"]
    }
  }
}
```

The agent gets eight tools: `list_hosts`, `describe_server`, `run`, `write_file`, `job_result`, `open_session`, `close_session`, and `list_sessions`. It cannot grant approvals through MCP.

The server reads the config again for each call, so you can change the rules while the agent works. Slow commands do not block other calls. With `background`, `run` returns a job id, and `job_result` returns the result later.

An agent without MCP can call the CLI. Give it the [skill](skills/agent-ssh/SKILL.md) or the [CLAUDE.md text](docs/claude-code-agent-ssh-prompt.md).

## Approve a request

When a command needs approval, the broker refuses it and records a request. The error contains the request id:

```console
$ agent-ssh exec --server my-server --cmd "sudo -n systemctl restart my-app"
error: approval is required for command set 'restart' on 'my-server'; ask the operator to run `agent-ssh approval grant --request b6162914fd65`, then retry
```

1. See what is waiting:

   ```sh
   agent-ssh approval list
   ```

2. Approve the request by its id:

   ```sh
   agent-ssh approval grant --request b6162914fd65
   ```

3. Tell the agent to send the same command again. It does not need to pass an id, because the broker finds the approval.

To skip step 3, the agent can wait for your answer with `--wait 10m`, or `wait_seconds` over MCP. To skip steps 1 and 2, keep this running in a terminal. It asks you about each request as it arrives:

```sh
agent-ssh approval watch
```

An approval for a command set works for every command in that set until it expires. An approval for a profile, a session, or one exact command works once. Both kinds expire after 15 minutes unless you set `--ttl`, which can be at most `8h`.

You can also approve a command set before the agent asks, on one server or on every server that is in a group now:

```sh
agent-ssh approval grant --server my-server --commands restart --ttl 4h --note OPS-123
agent-ssh approval grant --group staging --commands restart --ttl 4h
```

To withdraw an approval or decline a request, run `agent-ssh approval revoke <id>`.

## Stop everything

```sh
agent-ssh pause --note "incident 7"                       # refuse all work, close all sessions
agent-ssh resume
```

While the broker is paused, it refuses every command, write, and session, and shows your note. It stops waiting for commands in sessions. A command that already runs on a server may still finish there.

## View the audit log

```sh
agent-ssh audit                                           # the newest 50 events
agent-ssh audit --outcome blocked --since 1h              # what was refused
agent-ssh audit --server my-server --follow               # keep watching
```

The log is a local JSONL file, `data/audit.jsonl` next to the config by default. The account that runs the broker can rewrite it, and nothing rotates it. If you need tamper evidence, send it to another machine.

## Give the broker its own account

Until you do this, the broker runs as your own user. An agent that runs as you can read the broker's keys, approve its own requests, and edit the log. `agent-ssh config validate` prints which case applies.

`agent-ssh setup` installs the broker under an account named `agent-ssh`, and lets one user call it through `sudo`.

1. On macOS, first create an account and a group named `agent-ssh`, with the home directory `/var/lib/agent-ssh` and the shell `/usr/bin/false`. The group must be the account's primary group. On Linux, `setup` creates them.

2. Run `setup`. Replace `<agent-user>` with the user that runs the agent:

   ```sh
   sudo "$(command -v agent-ssh)" setup <agent-user>
   ```

   That user must not have general `sudo` rights, or it can bypass the broker. `setup` warns if it finds such a rule.

3. Edit `/etc/agent-ssh/agent-ssh.toml` as root. `setup` writes a small example there and does not copy your own config.

4. Create an SSH key for the broker account, and add the public key to `~/.ssh/authorized_keys` on each server:

   ```sh
   sudo -u agent-ssh mkdir -m 700 /var/lib/agent-ssh/.ssh
   sudo -u agent-ssh ssh-keygen -t ed25519 -N "" -f /var/lib/agent-ssh/.ssh/id_ed25519
   ```

   To use certificates instead, see [Certificates](docs/configuration.md#certificates).

5. As the agent's user, check that the broker has its own account:

   ```sh
   sudo -n -u agent-ssh /opt/agent-ssh/agent-ssh config validate
   ```

From then on, the agent puts `sudo -n -u agent-ssh /opt/agent-ssh/agent-ssh` where this README says `agent-ssh`. `setup` prints the matching MCP config. The broker refuses `--config`, `init`, `setup`, `approval`, `audit`, `pause`, and `resume` from the agent.

You, the operator, use:

```sh
sudo /opt/agent-ssh/agent-ssh approval watch
sudo /opt/agent-ssh/agent-ssh approval list
sudo /opt/agent-ssh/agent-ssh approval grant --request <id>
sudo /opt/agent-ssh/agent-ssh approval revoke <id>
sudo /opt/agent-ssh/agent-ssh audit
sudo /opt/agent-ssh/agent-ssh pause
```

The setup admits one user. If you run it again for another user, that user replaces the first one. Run it again after you upgrade `agent-ssh`, because it copies the binary.

On macOS, the broker's `sudo` path leaves out Homebrew directories, so the broker does not find a `step` installed there.

## Upgrading from 0.3

Version 0.4 adds `--group` and repeated `--server`, `write`, `--wait`, `approval watch`, `pause`, `resume`, `setup`, and `init --from-ssh-config`. Check these changes before you upgrade:

- More open-ended rules fail validation, such as `python3.12 *`, `rsync *`, or `docker exec app sh [-c=]`. Run `agent-ssh config validate` with the new version.
- Approving a request for a profile now approves only the arguments in that request. `approval grant --profile` still permits any arguments, once.
- If a command prints more than 1 MiB, the broker keeps the start and the end. Version 0.3 kept only the start. Over MCP, a result has at most 40 KiB of output.
- The MCP server can answer calls in a different order from the one they arrived in. Match them by id.
- In Rust, `run` and `open_session` of `AgentSshClient` take a `Wait`, and `agent_ssh_mcp::serve` takes a function that loads the client.

## Upgrading from 0.2

- Version 0.2 never issued certificates. It connected with your account's own SSH key whatever the signer said. To keep that, set `auth_method = "key"` on each server or group and remove the signer. To get real certificates, configure a `local-ca` or `step-ca` signer. Other signer kinds are rejected, and `step-ca` now needs `password_file`.
- Free-text approvals such as `--approval CAB-1234` are rejected. Only an approval you grant counts. Put your ticket number in `--note`.
- Restricted sessions on a server with `requires_approval = true` now need approval.
- Relative paths in the config start from the config file's directory, not from the working directory.
- The broker stops waiting for a command after 300 seconds. Change `command_timeout_seconds` for longer jobs.
- `exec` exits with the remote command's exit code. Version 0.2 exited with 1 for every failure.
- In Rust, `Broker` and `AgentSshClient` methods replace `SessionManager` and `AgentCommandSettings`.

## More documentation

- [Configuration](docs/configuration.md): every config field and the command rule syntax
- [Threat model](docs/threat-model.md): what the broker protects, and what it does not
- [Architecture](docs/architecture.md): how a request moves through the code
- [step-ca example](examples/step-ca/README.md)

`agent-ssh <command> --help` lists the flags of each command. The license is [MIT](LICENSE).
