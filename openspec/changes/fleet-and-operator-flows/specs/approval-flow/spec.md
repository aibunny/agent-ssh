## ADDED Requirements

### Requirement: Approvals match what was asked
The system SHALL limit an approval that answers a profile request to the arguments in that request, and SHALL show the operator the command.

#### Scenario: Arguments change after approval
- **GIVEN** an approved request for a profile with `service=web`
- **WHEN** the caller runs it with `service=db`
- **THEN** the broker refuses

### Requirement: Waiting for an answer
The system SHALL let a caller wait a limited time for the operator's answer, and SHALL let the operator answer requests as they arrive.

#### Scenario: Approved while waiting
- **GIVEN** a caller waiting for an approval
- **WHEN** the operator approves it
- **THEN** the command runs without another call

#### Scenario: Declined while waiting
- **GIVEN** a caller waiting for an approval
- **WHEN** the operator declines it
- **THEN** the caller is told, and no new request is recorded
