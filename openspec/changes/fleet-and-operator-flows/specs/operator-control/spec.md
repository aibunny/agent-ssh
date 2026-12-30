## ADDED Requirements

### Requirement: Pause
The system SHALL let the operator refuse all runs, writes, and sessions until resumed, and SHALL close open sessions when paused.

#### Scenario: Paused broker
- **GIVEN** the operator ran `agent-ssh pause`
- **WHEN** a caller runs a permitted command
- **THEN** the broker refuses and says it is paused

### Requirement: Setup command
The system SHALL install the broker under its own account from the released binary alone.

#### Scenario: Setup without the repository
- **WHEN** root runs `agent-ssh setup <agent-user>`
- **THEN** that user can call the broker through `sudo` and cannot read its files
