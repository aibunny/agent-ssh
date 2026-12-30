# agent-ssh CLI cheatsheet

If the broker has its own account, use `sudo -n -u agent-ssh /opt/agent-ssh/agent-ssh` instead of `agent-ssh`.

## Look

```sh
agent-ssh config validate
agent-ssh hosts list [--group <group>]
agent-ssh hosts show <server>
agent-ssh run --server <server> --cmd "<command>"      # check only, does not connect
```

## Run

```sh
agent-ssh exec --server <server> --cmd "<command>"
agent-ssh exec --server <server> --profile <name> [--arg key=value ...]
agent-ssh exec --group <group> --cmd "<command>"       # or repeat --server
agent-ssh write --server <server> --path <path> < <local-file>
```

## Share one connection

```sh
agent-ssh session open --server <server> [--ttl <seconds>] [--idle-timeout <seconds>]
agent-ssh session exec --session <session-id> --cmd "<command>"
agent-ssh session list
agent-ssh session close <session-id>
```

## Options

- `--json` prints one JSON document, including for errors. A missing approval has its id in `approval_request`, or in `approval_requests` for several servers. Several servers give a list in `results`.
- `--wait 10m`, on `exec`, `write`, `session open`, and `session exec`, waits for the operator's approval.
- `--actor <label>` names you in the audit log.

## For the operator only

Agents must not run these commands. If the broker has its own account, the operator runs them as `sudo /opt/agent-ssh/agent-ssh`.

```sh
agent-ssh approval watch
agent-ssh approval list
agent-ssh approval grant --request <id> [--ttl 4h] [--note <text>]
agent-ssh approval revoke <id>
agent-ssh pause [--note <text>]
agent-ssh resume
agent-ssh audit [--outcome blocked] [--since 1h] [--follow]
```
