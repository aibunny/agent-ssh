# Design

## Fleet runs

The client plans the request on every server first. If any server refuses, nothing runs, so a typo or a missing approval cannot leave a group half changed. Commands that need no approval run on up to 8 servers at once. Commands that need one run on one server at a time and stop at the first failure, because the operator marked them as changes. All approvals are used before the first server starts, and given back for servers where nothing ran.

This reverses an earlier decision against running one command across a group. The objection was that one mistake reaches every server. The two rules above answer it.

## File writes

A write is a request like any other: it is planned, logged, approved, and run on the same path as a command. Its rule is a path or a path prefix. The remote side is a fixed `sh` script. The path is a quoted argument and the content arrives on standard input, so neither is parsed as shell text.

The script refuses a path whose directory is reached through a symlink, or that is itself a symlink. It writes a temporary file next to the target, checks its size, and renames it, so a lost connection cannot leave half a file. The log records the size and SHA-256, not the content.

A path that no set covers is refused, even with `ask_unlisted`.

## Waiting for approval

A waiting caller polls for its request. Granting deletes the file, and the caller plans again. Declining renames the file to `<id>.declined`, which waiting callers report. An answer cannot be guessed from a missing grant, because another caller may have used it first.

## Pause

`<data>/paused` holds the reason; who and when are in the audit log. Every plan, execution, and session open checks it. Pausing also closes every session. The broker then stops waiting for the commands in them, but the server may let such a command finish, because it has no terminal. A single command that is already running continues.

## MCP server

Each tool call loads the config and runs on its own thread. A background run returns a job id and keeps its result in the server's memory, so it is lost if the client stops the server.
