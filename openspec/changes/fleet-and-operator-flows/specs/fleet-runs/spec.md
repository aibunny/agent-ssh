## ADDED Requirements

### Requirement: Runs on several servers
The system SHALL run one request on several servers or a group, and SHALL run nothing if any of them refuses it.

#### Scenario: One server refuses
- **GIVEN** three servers, one of which does not permit the command
- **WHEN** a caller runs the command on all three
- **THEN** it runs on none of them, and the error names the server that refused

#### Scenario: Read-only question
- **GIVEN** a group that allows the command without approval
- **WHEN** a caller runs it on the group
- **THEN** the caller gets the output and exit code of each server

#### Scenario: Approved change fails
- **GIVEN** a command that needs approval and is approved on the group
- **WHEN** it fails on the first server
- **THEN** it does not run on the others
