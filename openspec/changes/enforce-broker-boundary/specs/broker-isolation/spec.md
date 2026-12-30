## ADDED Requirements

### Requirement: Separate broker account
The system SHALL support running the broker as an OS account the agent cannot act as.

#### Scenario: Agent tries to bypass the broker
- **GIVEN** an isolated installation
- **WHEN** the agent's user reads the config, CA key, audit log, or approvals
- **THEN** the operating system denies access

#### Scenario: Agent tries to change broker policy
- **GIVEN** an isolated installation
- **WHEN** the agent's user passes `--config`, or runs `approval grant` or `init`
- **THEN** the broker refuses

#### Scenario: Caller identity
- **GIVEN** an isolated installation
- **WHEN** the agent runs a command
- **THEN** the audit record names the OS user who called it
