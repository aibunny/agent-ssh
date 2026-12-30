# Configuration

The config is one TOML file. Unknown fields are errors. After each change, run `agent-ssh config validate`.

The broker uses the first config it finds:

1. The path in `--config`.
2. The path in `$AGENT_SSH_CONFIG`.
3. `agent-ssh.toml` in the current directory, or `/etc/agent-ssh/agent-ssh.toml` if you run the broker as root.

An agent that calls a broker with its own account always gets `/etc/agent-ssh/agent-ssh.toml`.

Relative paths in the config start from the directory of the config file. `~` is not expanded.

[configs/agent-ssh.example.toml](../configs/agent-ssh.example.toml) is a complete example.

## `[broker]`

| Field | Default | Meaning |
|---|---|---|
| `audit_log_path` | required | The audit log. Approvals, requests, and sessions are stored in the same directory. |
| `default_signer` | none | The signer for servers that do not name one. |
| `cert_ttl_seconds` | `120` | How long a certificate is valid, from 1 to 3600. |
| `command_timeout_seconds` | `300` | How long the broker waits for a command, from 1 to 3600. After that it returns exit code 124 and the output so far. The remote command may keep running until it next writes output. |

The broker keeps at most 1 MiB of standard output and 1 MiB of standard error for each command. Of longer output it keeps the start and the end. Over MCP, one result has at most 40 KiB of output.

## `[servers.<alias>]` and `[groups.<name>]`

A server takes every setting it omits from its group. Its own value wins, even if that value is `false` or `[]`.

| Field | In a group | Default | Meaning |
|---|---|---|---|
| `group` | no | none | The group to take settings from. |
| `host` | no | required | Host name or IP address. |
| `host_key` | no | none | The server's public host key, such as `"ssh-ed25519 AAAA..."`. Without it, the broker trusts the first key it sees and refuses a changed one. |
| `port` | yes | `22` | SSH port. |
| `user` | yes | required | Remote user. |
| `environment` | yes | required | A label for people and for the audit log, such as `"staging"`. |
| `allow_commands` | yes | `[]` | Command sets that run without approval. |
| `ask_commands` | yes | `[]` | Command sets that need approval. If a set in each list matches a command, this list wins. |
| `ask_unlisted` | yes | `false` | If `true`, you can approve a command that no set covers, as exact text, for one use. If `false`, the broker refuses such commands. |
| `allowed_profiles` | yes | `[]` | Profiles the server permits. |
| `requires_approval` | yes | `false` | If `true`, everything on this server needs approval, including sets in `allow_commands`. |
| `allow_unrestricted_sessions` | yes | `false` | Permit sessions that run any command. Needs `requires_approval = true`. |
| `auth_method` | yes | `"certificate"` | `"certificate"`, `"key"`, or `"legacy_password"`. |
| `signer` | yes | `default_signer` | The signer for this server. |
| `root_login_acknowledged` | no | `false` | Must be `true` if `user = "root"`. |

A server must permit something: a command set, a profile, `ask_unlisted`, or unrestricted sessions.

Names of servers, groups, command sets, profiles, and signers use lowercase letters, digits, `-`, and `_`. They start with a letter or digit and have at most 64 characters.

This config has one group and one server:

```toml
[broker]
audit_log_path = "./data/audit.jsonl"

[commands.diagnose]
description = "Look at the system without changing it"
rules = [
  "uptime",
  "df [-h]",
  "journalctl [-u= --since= --no-pager]",
  "grep [-i -v] *",
]

[commands.restart]
rules = ["sudo -n systemctl restart my-app"]

[groups.staging]
user = "deploy"
environment = "staging"
auth_method = "key"
allow_commands = ["diagnose"]
ask_commands = ["restart"]

[servers.staging-api]
group = "staging"
host = "10.0.1.10"
```

To pin a host key, run `ssh-keyscan -t ed25519 <host>` and copy the last two fields into `host_key`. Compare the result with `/etc/ssh/ssh_host_ed25519_key.pub` on the server.

## `[commands.<name>]`: command rules

A command set has a list of `rules`, a list of [`write` paths](#file-writes), or both, and an optional `description`. A rule describes one permitted command form, in this order: fixed words, flags in `[...]`, then operands.

```text
tail [-n= -f] /var/log/* ...
```

| Part of a rule | What it permits |
|---|---|
| `systemctl status` | These words, exactly and in this order. |
| `[-f --no-pager]` | These flags, anywhere after the fixed words. Short flags can be bundled, as in `-fr`, if each one is listed. |
| `[-n=]` | This flag with any value: `-n 5` or `-n5`. A long flag takes `--since=today` or `--since today`. A value in its own word cannot start with `-`. |
| `[-u=api]` | This flag with only this value. |
| `[-f=/etc/app/*]` | This flag with a value that starts with `/etc/app/`. |
| `*` | One word that is not a flag. |
| `/var/log/*` | One word that starts with `/var/log/` and has no `..` part. |
| `...` | At the end of a rule, the last operand may repeat. |

`*` can only end a word. A command may have fewer operands than the rule, so `tail /var/log/*` also permits `tail` with no file.

The broker splits a command into words as a shell does, checks the words, and sends its own quoted copy. It applies these limits:

- Commands joined with `|`, `&&`, `||`, or `;` must each match a rule.
- The only redirections are `2>&1`, `2>/dev/null`, and `>/dev/null`.
- A command with a variable, glob, substitution, backslash, or other redirection matches no rule. Single quotes make the text plain, as in `grep '*'`.
- A command is one line of at most 4096 bytes.

If `ask_unlisted = true`, you can still approve a one-line command that matches no rule, including one that uses variables or redirections. The broker then sends the text exactly as you approved it.

A rule for a shell, an interpreter, or a wrapper such as `bash`, `python3.12`, `env`, `xargs`, or `docker exec <container>` fails validation if it contains a bare `*` or a flag with a free value. This check catches mistakes. It cannot know every program that runs its arguments.

When you write rules:

- List `flag=` only for flags that require a value. If the value is optional, the program can read the next word as an operand, and the broker has checked it only as a value.
- Leave out flags that write or run something. The rule `find [-name=] /srv/* ...` refuses `find /srv/app -delete`, because `-delete` is not listed.
- For `sudo`, include `-n`, because nobody can type a password.
- Remember that the rule matches a program's name. The remote `PATH` chooses the program, and a path prefix does not stop symlinks. The permissions of the remote account are the last limit.

### File writes

`write` lists paths of files that a caller may create or replace:

```toml
[commands.deploy-config]
rules = ["sudo -n systemctl reload nginx"]
write = ["/srv/app/app.conf", "/srv/app/conf.d/*"]
```

- `/srv/app/conf.d/*` permits every path that starts with `/srv/app/conf.d/`, in subdirectories too. `*` can only end a path.
- The approval rules are the same as for commands: free in `allow_commands`, on approval in `ask_commands`.
- `ask_unlisted` does not apply. A path that no set lists is always refused.
- The directory must exist, and neither it nor the file may be a symlink or be reached through one.
- An existing file keeps its mode, and its owner if the remote account may set it. A new file gets the account's default mode.
- A file has at most 1 MiB.
- The new file is complete before it replaces the old one, so the account needs write access to the directory.

Do not permit paths that the remote account runs, such as `~/.ssh/`, `~/.bashrc`, cron directories, or scripts that a permitted command starts. Writing there permits any command.

To test a rule without connecting, run `agent-ssh run --server <alias> --cmd "<command>"`. The output names the set that permits the command.

## `[profiles.<name>]`

A profile is a fixed command with named arguments.

| Field | Default | Meaning |
|---|---|---|
| `template` | required | The command, at most 4096 bytes. `{{name}}` marks an argument. |
| `description` | none | Shown to callers. |
| `requires_approval` | `false` | If `true`, each run needs approval on every server. |
| `allowed_values` | none | Permitted values for each argument. An argument that is not listed accepts any text without control characters. |

```toml
[profiles.logs]
description = "View service logs"
template = "journalctl -u {{service}} --since {{since}} --no-pager"
allowed_values = { service = ["api", "web"] }

[servers.staging-web]
group = "staging"
host = "10.0.1.11"
allowed_profiles = ["logs"]
```

```sh
agent-ssh exec --server staging-web --profile logs --arg service=api --arg "since=5 min ago"
```

Each argument must be a separate word that follows a word starting with `-`, and can appear once. The other words may contain only letters, digits, and `_ . / : = @ + - , %`. The broker quotes each value.

## Authentication

### Keys

`auth_method = "key"` uses the SSH key and the SSH client config of the account that runs the broker. The key must work without a passphrase prompt.

### Certificates

`auth_method = "certificate"` is the default. For each connection, the broker makes a new ed25519 key, has it signed for the remote user, and deletes both when SSH is done with them. The servers must trust the CA.

| Field in `[signers.<name>]` | Signer | Default | Meaning |
|---|---|---|---|
| `kind` | both | required | `"local-ca"` or `"step-ca"`. |
| `ca_key` | `local-ca` | required | The CA private key. It must have no passphrase. |
| `ca_url` | `step-ca` | required | Address of the CA. |
| `provisioner` | `step-ca` | required | Name of the provisioner. |
| `password_file` | `step-ca` | required | File with the provisioner password. |
| `root` | `step-ca` | none | Root certificate of the CA. |
| `subject` | `step-ca` | `"agent-ssh"` | Name in the certificate request. |

`local-ca` signs with `ssh-keygen` and a CA key on the broker's machine. To set it up:

1. Create the CA key as the account that runs the broker:

   ```sh
   ssh-keygen -t ed25519 -N "" -f ca
   ```

   If the broker has its own account, use `sudo -u agent-ssh` and the path `/var/lib/agent-ssh/ca`.

2. Copy `ca.pub` and [install-server-ca-trust.sh](../scripts/install-server-ca-trust.sh) to each server. Run the script there as root:

   ```sh
   sudo ./install-server-ca-trust.sh ca.pub
   ```

   The script appends `TrustedUserCAKeys` to `sshd_config` and reloads `sshd`. If the file already has a `TrustedUserCAKeys` line or a `Match` block, edit it by hand instead.

3. Name the signer in the config:

   ```toml
   [signers.ca]
   kind = "local-ca"
   ca_key = "/var/lib/agent-ssh/ca"

   [servers.prod-web-1]
   host = "10.0.10.21"
   user = "deploy"
   environment = "production"
   signer = "ca"
   allow_commands = ["diagnose"]
   requires_approval = true
   ```

For `step-ca`, see the [step-ca example](../examples/step-ca/README.md).

### Passwords

`auth_method = "legacy_password"` is for servers that cannot use keys yet. Every request on such a server needs approval, and sessions are not available. These fields are valid only with this method, and only on a server:

| Field | Meaning |
|---|---|
| `password_secret_ref_env_var` | Name of a variable that holds a reference to the password. Required. |
| `legacy_password_acknowledged` | Must be `true`. |
| `fail2ban_allowlist_confirmed` | Must be `true`. It states that failed logins will not get the broker's address banned on the server. The broker cannot check this. |

```toml
[servers.legacy-web]
host = "10.0.20.5"
user = "deploy"
environment = "migration"
allow_commands = ["diagnose"]
auth_method = "legacy_password"
password_secret_ref_env_var = "AGENT_SSH_LEGACY_WEB_PASSWORD_REF"
legacy_password_acknowledged = true
fail2ban_allowlist_confirmed = true
```

The variable has the form `os_keychain:<service>:<account>`:

```dotenv
AGENT_SSH_LEGACY_WEB_PASSWORD_REF=os_keychain:agent-ssh:legacy-web
```

The broker reads the variable from its environment, then from `.env` next to the config. `$AGENT_SSH_ENV_FILE` names another file. The password stays in the OS keychain, where the broker reads it with `security` on macOS or `secret-tool` on Linux. The config rejects plaintext passwords.

## Approvals

`agent-ssh approval grant` takes one of these forms:

| Flags | What it permits |
|---|---|
| `--request <id>` | What the caller asked for. For a profile, one run with the same arguments. |
| `--server <alias>` or `--group <name>`, with `--commands <set>` | Every command in the set, until the approval expires. |
| `--server <alias> --profile <name>` | One run of the profile, with any arguments. |
| `--server <alias> --session restricted` or `unrestricted` | Opening one session. |

`agent-ssh approval watch` shows requests as they arrive and asks you about each one. Equal requests from one caller on several servers are one question. Its `--ttl` applies to every approval you give there.

A caller can wait for the answer: `--wait 10m` on `exec`, `write`, `session open`, and `session exec`, or `wait_seconds` over MCP. If you decline, the caller is told so.

- `--ttl` accepts values such as `30m` or `4h`. The default is `15m` and the maximum is `8h`.
- `--note` stores your own reference in the approval and the audit log.
- A group approval covers the servers that are in the group when you grant it.
- Identical requests share one id. A request disappears after 24 hours, and at most 100 can wait.
- An approval is not tied to one caller. Any caller of the broker can use it.
- A caller can pass `--approval <id>` to choose one approval. Without it, the broker uses any that matches. If a command line needs two approvals, the id applies to the one it is for.

## Sessions

A session is one SSH connection that several commands share.

| | Restricted (default) | Unrestricted |
|---|---|---|
| Commands | The same rules as `exec` | Any single-line command |
| Approval to open | Only if the server has `requires_approval = true` | Always |

- `--ttl` sets the total lifetime in seconds. The default is 900 and the maximum is 3600.
- `--idle-timeout` closes the session after that many seconds without use. The default is 300.
- An active approval for one of the server's command sets also permits opening a restricted session.
- The approval that opened a session covers the server's `requires_approval`. In a restricted session, sets in `ask_commands`, unlisted commands, and profiles with `requires_approval = true` still need their own approval.
