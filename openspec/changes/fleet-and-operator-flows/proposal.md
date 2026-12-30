# Fleet runs and operator flows

## Why

Two people use this product: a developer who gives an agent access to many servers, and the agent that works on them. Walking through both flows in 0.3.0, and comparing it with the most used SSH MCP servers and their issue trackers, shows these gaps:

- An agent needs one call per server to ask the same question of a group.
- An agent cannot change a file. A here-document is several lines, and the broker accepts one.
- Work stops at every approval until the operator types an id and tells the agent to retry.
- An approval for a profile does not say which arguments it is for, so the agent can ask with one set and run another.
- There is no single way to stop all access at once.
- A running MCP server keeps the policy it started with, even after the operator tightens it.
- A slow MCP call delays every other call.
- A developer with servers in `~/.ssh/config` must type them again.
- The isolation script is not in the released packages.
- The check for open-ended rules misses many programs that run their arguments. Published bypasses of similar tools use this kind of gap (CVE-2026-55581, CVE-2026-55582).

## What Changes

- `exec` and the MCP tool `run` accept several servers or a group.
- `agent-ssh write` and the MCP tool `write_file` replace one file under paths that a command set lists in `write`.
- `agent-ssh approval watch` asks the operator about each request as it arrives. A caller can wait for the answer.
- **BREAKING** A requested approval for a profile covers only the arguments that were asked for.
- `agent-ssh pause` refuses all work and closes sessions until `agent-ssh resume`.
- The MCP server reads the config for each call, runs calls in parallel, runs long commands in the background, and shortens long output.
- `agent-ssh init --from-ssh-config` writes a config from the hosts in `~/.ssh/config`.
- `agent-ssh setup <agent-user>` gives the broker its own account.
- **BREAKING** More open-ended rules are refused when the config loads.

## Not included

- MCP elicitation for approvals. The agent's own client would answer, so an agent with a shell could approve itself. This would undo the separate account.
- Interactive terminals, port forwarding, and denylists.
- A hash chain in the audit log. The broker's account could recompute it; ship the log elsewhere instead.

## Impact

- Affected crates: all. New dependency: `sha2`, to record what a file write contained.
