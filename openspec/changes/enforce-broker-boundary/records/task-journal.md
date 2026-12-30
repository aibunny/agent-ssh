# Task Journal

Record one append-only row for each completed task. Do not delete or rewrite prior rows; add a new row if follow-up work is needed for the same task.

| Timestamp (UTC) | Task | Agent | Summary | Files | Verification | Artifacts |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-12-30T15:05:07Z | 1.1 | Claude Opus 5.6 | Operator grants, request ids, and timed grants for command sets | crates/broker/src/approval.rs, crates/broker/src/planner.rs | Unit and sshd tests; replay, wrong server, revoked and invented grants refused | - |
| 2026-12-30T15:05:07Z | 1.2 | Claude Opus 5.6 | Intent logged before execution; session commands logged; whole-line appends | crates/broker/src/audit.rs, crates/broker/src/planner.rs | 16 parallel callers left an intact log | - |
| 2026-12-30T15:05:07Z | 1.3 | Claude Opus 5.6 | Allowed values, config-relative paths, private files | crates/common/src/config.rs, crates/broker/src/files.rs | Unit tests; modes checked in Ubuntu | - |
| 2026-12-30T15:05:08Z | 1.4 | Claude Opus 5.6 | Command rules with allow, ask, and exact-command approval | crates/broker/src/command.rs | Unit tests; commands with extra parts, flags, and redirections refused over a real sshd | - |
| 2026-12-30T15:05:08Z | 1.5 | Claude Opus 5.6 | Groups with server overrides | crates/common/src/config.rs | Unit tests | - |
| 2026-12-30T15:05:08Z | 2.1 | Claude Opus 5.6 | Real certificates, key auth, host key pinning | crates/broker/src/signer.rs, crates/broker/src/executor.rs | sshd accepted local-ca and step-ca certificates; changed host key refused | - |
| 2026-12-30T15:05:08Z | 2.2 | Claude Opus 5.6 | Timeouts, output limits, session limits | crates/broker/src/executor.rs, crates/broker/src/session.rs | sshd tests; TTL ended a session under sudo | - |
| 2026-12-30T15:05:08Z | 3.1 | Claude Opus 5.6 | JSON output and remote exit codes on the shared client | crates/cli/src/main.rs, crates/mcp/src/lib.rs | CLI tests; exit code 7 returned | - |
| 2026-12-30T15:05:08Z | 3.2 | Claude Opus 5.6 | MCP stdio server | crates/mcp/src/server.rs | Unit tests; MCP Inspector listed and called tools | - |
| 2026-12-30T15:05:08Z | 3.3 | Claude Opus 5.6 | Separate broker account | scripts/setup-isolation.sh, crates/cli/src/main.rs | Ubuntu 24.04 container with the real binary, sudo, and sshd | - |
| 2026-12-30T15:05:08Z | 3.4 | Claude Opus 5.6 | agent-ssh audit | crates/broker/src/audit.rs, crates/cli/src/main.rs | Filters and --follow checked over a real sshd | - |
| 2026-12-30T15:05:08Z | 4.1 | Claude Opus 5.6 | Checksums, version check, ARM package, dependency checks | Formula, scripts/update-formula.sh, .github/workflows, deny.toml | Checksums match v0.2.0 assets; actionlint and cargo-deny pass; release workflow not run | - |
| 2026-12-30T15:05:08Z | 4.2 | Claude Opus 5.6 | Docs rewritten from the code | README.md, docs, site, skills | Documented commands and configs run against the binary | - |
| 2026-12-30T15:05:08Z | 5.1 | Claude Opus 5.6 | End-to-end verification | crates/cli/tests/sshd.rs | macOS and Ubuntu 24.04 suites pass; step-ca issued 300-second certificates | - |
