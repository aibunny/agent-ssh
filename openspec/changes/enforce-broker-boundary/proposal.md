# Change: Enforce the broker boundary

## Why

A review of v0.2.0 against a live `sshd` found that several documented protections were not enforced: restricted sessions skipped approval, any string counted as an approval, certificates were never issued, session commands were missing from the audit log, and the broker ran as the same user as the agent it was meant to constrain.

It was also too strict to delegate work to. A command was either a fixed profile or an unrestricted session with an approval each time, every server was configured by hand, and nothing displayed the audit log.

## What Changes

- Command sets: rules for free-form commands, matched word by word, that run without asking (`allow_commands`) or under an approval (`ask_commands`).
- Approvals can cover a command set on a server or group for up to 8 hours. A caller that lacks one gets a request id, and the operator approves by id.
- Server groups hold shared settings.
- `agent-ssh audit` shows, filters, and follows the audit log.

- **BREAKING** Only the operator can create approvals. Free-text references are rejected.
- **BREAKING** `auth_method = "certificate"` issues a real short-lived certificate through a `local-ca` or `step-ca` signer. Unknown signer kinds are rejected. The old behaviour (the broker account's own SSH key) is available under its real name, `auth_method = "key"`.
- Restricted sessions honour approval and command policy. They also accept free-form commands.
- **BREAKING** The Rust `SessionManager` and `AgentCommandSettings` APIs are replaced by `Broker` and `AgentSshClient` methods that take one request type.
- Audit intent is written before a command runs, session commands are recorded, and concurrent writers cannot corrupt the log.
- OpenSSH enforces the session idle timeout; a watchdog enforces the total lifetime.
- Commands have a timeout and bounded output. `exec` returns the remote exit code.
- Relative paths resolve from the config file, not the working directory.
- Profiles can list allowed argument values. Servers can pin a host key.
- `agent-ssh mcp` serves the broker over MCP stdio. `--json` is available on every command.
- `scripts/setup-isolation.sh` runs the broker as a separate OS account through `sudo`.
- Release packaging: correct Homebrew checksums, version check, ARM `.deb`, dependency checks in CI.

## Impact

- Affected code: all four crates, release and CI workflows, `Formula/`, docs, site, skill.
- Existing configs that relied on a non-existent signer must set `auth_method = "key"` or configure a real signer.
