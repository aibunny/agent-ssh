# Design

## Isolation uses `sudo`, not a daemon

The broker needs a user the agent cannot act as. A socket daemon would need its own protocol, peer authentication, and service files. `sudo` already provides the user switch, a fixed environment, and caller identity (`SUDO_USER`).

`setup-isolation.sh` creates an `agent-ssh` account, installs a root-owned binary, and lets one named user run only that binary as that account. When the process sees `SUDO_USER` and is not root it is *locked*:

- it always loads `/etc/agent-ssh/agent-ssh.toml` and refuses `--config`,
- it refuses `init`, `approval`, and `audit`,
- it records `SUDO_USER` in every audit event.

Without this setup the tool still works, but the agent and broker share an account. The docs say so and `config validate` reports it.

## Command rules

Three models (Opus 5.6, Sonnet 5.6, Haiku 5.5) proposed designs independently from the same research. All three chose allow rules on parsed words over deny lists, server groups, timed grants, a dry-run check, and an audit viewer. All three rejected deny lists on raw text, "destructive command" detection, permanent "approve and remember", role matrices, a web UI, and session recording.

A rule is fixed words, then permitted flags, then operand patterns: `tail [-n=] /var/log/* ...`. The broker splits a command as a POSIX shell would, refuses anything the shell would expand or redirect, matches each part of a pipeline, and sends its own quoted words. A long flag and its value are sent as `--flag=value`, so a program cannot read the value as an operand.

Rejected: an `allow` rule with a list of dangerous flags to deny (Haiku). Forgetting one flag, such as `find -delete`, would permit it.

Known limits: the server's `PATH` chooses the program, a path prefix does not stop symlinks, and a permitted program may do more than the operator expects. The remote account's own permissions stay the last line of defence.

## Approvals are grant files

A grant is `<data>/approvals/<id>.json`, naming its servers and one scope. The broker finds a matching grant itself, so a caller repeats its request after approval. A caller uses a single-use grant by renaming its file and then deleting it, so two callers racing for it cannot both win. Deleting alone is not enough, because on macOS simultaneous deletes of one file can all succeed. A command-set grant is reusable until it expires; its servers are fixed when it is granted.

A missing approval writes `<data>/requests/<id>.json`. Identical requests share one file, and at most 100 can wait, so a caller cannot flood the operator.

Grants are not tied to one caller, because `SUDO_USER` is the only identity the broker can trust and the setup script admits one user.

## Certificates

Each connection gets a new ed25519 key in a private temporary directory, signed for one remote user and `cert_ttl_seconds`. `local-ca` calls `ssh-keygen -s`; `step-ca` calls `step ssh certificate`. The directory is deleted once SSH has finished with it. A `match` on the signer kind replaces the unused `Signer` trait.

## Sessions

`ControlPersist=<idle>` makes OpenSSH close an unused master and never one with a running command, so the broker no longer tracks last use. Session and single commands share one policy path. If the shared connection is gone, `ProxyCommand=false` stops `ssh` from opening a new one with the account's own keys. A detached watchdog closes the master at its total lifetime.

## MCP

The server speaks newline-delimited JSON-RPC on stdio. It answers per-request-metadata clients (2026-07-28) and `initialize` clients (2025-11-25 and earlier). It exposes tools only, so an SDK and async runtime are not justified. Calls run one at a time.

## Known limits

- A timed-out remote command may keep running until it next writes output.
- First connection to a server without `host_key` is still trust-on-first-use.
- `setup-isolation.sh` creates the account on Linux only; on macOS the operator creates it first.
