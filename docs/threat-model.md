# Threat model

The broker limits what an AI agent can do over SSH. It assumes the agent may be wrong, or may follow instructions that someone hid in its input.

## What is protected

- The SSH keys, the CA key, and password references
- The config, which holds the policy
- Approvals
- The audit log
- The remote servers

## Who is trusted

- The operator, who writes the config and grants approvals, is trusted. Validation catches some mistakes.
- The agent is not trusted. Everything it sends is checked.
- The remote server is a separate system. The broker does not check what a permitted program does there.

## The account decides how strong the limit is

| | Broker runs as the agent's user | Broker has its own account |
|---|---|---|
| Rules, approvals, and log for requests sent through the broker | Yes | Yes |
| The agent cannot read keys or the config | No | Yes |
| The agent cannot grant approvals or change the policy | No | Yes |
| The agent cannot edit the audit log | No | Yes |
| The log names the operating system user who called | No | Yes |

The first column guards against mistakes only. An agent in that column can avoid the broker completely. [Give the broker its own account](../README.md#give-the-broker-its-own-account) describes the setup.

The second column holds only if the agent's user has no other way to become root or `agent-ssh`, such as a general `sudo` rule.

## Threats and what the broker does

| Threat | Response |
|---|---|
| The agent sends a command you did not permit | Each part of the command must match a rule. The rest is refused, or waits for your approval. |
| The agent hides a second command in the first | The broker splits the text into words, refuses what a shell would expand or redirect, and sends its own quoted copy. |
| The agent invents an approval | Only an approval that the operator granted counts. It must match the server and the request, and it expires. |
| The agent changes a command after you approved it | An approval for one command covers that exact text. |
| The agent asks for one thing and runs another | An approval for a profile request covers only its arguments. A request shows the command that led to it. |
| The agent writes where it should not | A write needs a rule for its path, and the broker refuses symlinks. |
| One mistake reaches every server | A run on several servers starts only if all of them permit it. A command that needs approval stops at the first server where it fails. |
| Something goes wrong and you do not know what yet | `agent-ssh pause` refuses all work and closes all sessions. |
| The agent floods you with requests | Identical requests are stored once, and at most 100 can wait. |
| A request contains characters that hide its meaning | `approval list` and `audit` print hidden characters as escape codes. |
| A certificate leaks | It works for one remote user and expires after `cert_ttl_seconds`. A `local-ca` certificate permits no forwarding and no terminal. |
| Someone replaces the server | The broker refuses a changed host key. With `host_key` set, it also checks the first connection. |
| A command never ends or prints too much | The broker stops waiting at the timeout and limits the output it keeps. |
| A session is forgotten | It closes at its idle timeout or at the end of its lifetime. |

## What the broker does not protect against

- **A permitted program that does more than you expect.** The broker checks only the words of a command. The remote `PATH` chooses the program, and a symlink can lead a permitted path elsewhere. Give the remote account only the permissions the work needs.
- **A written file that something runs.** If you permit writes to a script, a cron file, or a shell profile, the agent can run any command through it.
- **A directory that changes during a write.** The broker checks for symlinks just before it writes. Another user who can change the parent directories could still redirect the write in that moment.
- **An unrestricted session.** It runs any command the remote account can run until it closes.
- **Output.** The agent sees everything a permitted command prints, including secrets in a log file. That text can also contain instructions meant for the agent.
- **Secrets in commands.** The audit log stores commands and profile arguments as plain text.
- **Changes to the log by the broker's account or root.** The log has no signatures.
- **The first connection to a server without `host_key`.** The broker trusts the key it sees.
- **A command that was cut off.** After a timeout, the remote program may continue until it next writes output.
- **Repeated failed logins.** A tool such as fail2ban on the server may block the broker's address. The broker makes one password attempt for each connection and never prompts, but it does not limit how often an agent connects.
