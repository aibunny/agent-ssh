## ADDED Requirements

### Requirement: Remote exit codes
The CLI SHALL exit with the remote command's exit code.

#### Scenario: Remote command exits 7
- **GIVEN** a remote command that exits 7
- **WHEN** it is run through the CLI
- **THEN** the CLI exits 7

### Requirement: Machine-readable output
The CLI SHALL print one JSON document on standard output when `--json` is given, including for errors.

#### Scenario: Blocked request
- **GIVEN** `--json`
- **WHEN** a request is blocked
- **THEN** standard output is a JSON object with an `error` field

### Requirement: Paths resolve from the config file
The system SHALL resolve relative paths in the configuration from the directory that contains it.

#### Scenario: Different working directory
- **GIVEN** a session opened from one directory
- **WHEN** a command uses it from another directory with the same config
- **THEN** the session is found
