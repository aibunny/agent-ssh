## 1. Policy and audit

- [x] 1.1 Operator approvals (single-use, by request id, and timed for a command set), enforced for runs and all sessions
- [x] 1.2 Audit intent before execution, record session commands, write whole lines
- [x] 1.3 Allowed argument values, config-relative paths, private file modes
- [x] 1.4 Command sets with allow, ask, and exact-command approval
- [x] 1.5 Server groups

## 2. Transport

- [x] 2.1 `local-ca` and `step-ca` certificates, explicit `key` auth, host key pinning
- [x] 2.2 Command timeout, bounded output, session idle and lifetime enforcement

## 3. Interfaces

- [x] 3.1 `--json`, remote exit codes, CLI on the shared client
- [x] 3.2 MCP stdio server
- [x] 3.3 Separate-account isolation
- [x] 3.4 Audit log viewer

## 4. Release and docs

- [ ] 4.1 Homebrew checksums, version check, ARM package, dependency checks
- [x] 4.2 README, docs, site, and skill match behaviour

## 5. Verification

- [x] 5.1 Tests against a real `sshd`, step-ca, a Linux isolation container, and an MCP client
