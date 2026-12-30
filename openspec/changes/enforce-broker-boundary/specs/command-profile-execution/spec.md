## ADDED Requirements

### Requirement: Bounded execution
The system SHALL stop waiting for a command after `command_timeout_seconds` and SHALL cap captured output at a valid character boundary.

#### Scenario: Command does not finish
- **GIVEN** a command that never exits
- **WHEN** the timeout elapses
- **THEN** the caller receives the partial output with exit code 124

### Requirement: Allowed argument values
The system SHALL reject an argument value that is not listed when the profile lists allowed values for that argument.

#### Scenario: Value is not listed
- **GIVEN** a profile that allows `service` to be `api` or `web`
- **WHEN** a caller supplies `sshd`
- **THEN** the broker rejects the request
