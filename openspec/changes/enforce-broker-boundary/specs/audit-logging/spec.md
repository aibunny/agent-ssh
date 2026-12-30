## ADDED Requirements

### Requirement: Intent is recorded before execution
The system SHALL append an audit record containing the command before that command is sent, and SHALL NOT run the command if the record cannot be written.

#### Scenario: Audit log is not writable
- **GIVEN** the audit log cannot be written
- **WHEN** a caller requests an allowed command
- **THEN** the command is not run

#### Scenario: Session command
- **GIVEN** an open session
- **WHEN** a caller runs a command in it
- **THEN** the audit records include the command text

### Requirement: Concurrent audit writers
The system SHALL write each audit record as one complete line when several broker processes run at once.

#### Scenario: Parallel processes
- **GIVEN** several broker processes writing at once
- **WHEN** the log is read
- **THEN** every line is one valid JSON record

### Requirement: Audit log viewer
The system SHALL show audit events filtered by server, caller, outcome, session, and age, as text or JSON, and SHALL be able to follow new events.

#### Scenario: Refused commands
- **GIVEN** a caller tried a command that policy refused
- **WHEN** the operator runs `agent-ssh audit --outcome blocked`
- **THEN** the output shows the attempted command and the reason

#### Scenario: Separated agent
- **GIVEN** the broker runs as its own account
- **WHEN** the agent asks for the audit log
- **THEN** the broker refuses
