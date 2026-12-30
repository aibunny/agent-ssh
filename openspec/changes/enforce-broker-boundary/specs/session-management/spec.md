## ADDED Requirements

### Requirement: Session limits are enforced without a caller
The system SHALL close a session's SSH connection at its total lifetime and after its idle timeout even if no further broker command runs.

#### Scenario: Lifetime elapses
- **GIVEN** an open session with a lifetime of N seconds
- **WHEN** N seconds pass with no broker command
- **THEN** the SSH connection is closed

#### Scenario: Long command in an idle-limited session
- **GIVEN** a command running longer than the idle timeout
- **WHEN** another caller lists sessions
- **THEN** the running command is not interrupted
