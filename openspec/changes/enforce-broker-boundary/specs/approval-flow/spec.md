## ADDED Requirements

### Requirement: Operator-issued approvals
The system SHALL accept an approval only when it matches an unexpired grant for the same server and scope. Grants for a profile, a session, or an exact command SHALL work once.

#### Scenario: Invented approval
- **GIVEN** a server with `requires_approval = true`
- **WHEN** a caller supplies text that is not a grant id
- **THEN** the broker rejects the request

#### Scenario: Grant is reused
- **GIVEN** a single-use grant that has already authorised one execution
- **WHEN** a caller repeats the request
- **THEN** the broker rejects it

### Requirement: Approval for a period
The system SHALL let the operator permit a command set on one server, or on every server now in a group, for at most 8 hours, and SHALL check the grant before every command.

#### Scenario: Delegated work
- **GIVEN** a four-hour grant for the set `operate`
- **WHEN** a caller runs several commands that the set covers
- **THEN** none of them needs another approval

#### Scenario: Grant is revoked
- **GIVEN** an active grant
- **WHEN** the operator revokes it
- **THEN** the next command that needs it is refused

### Requirement: Approval requests
The system SHALL record a request when an approval is missing, return its id to the caller, and let the operator approve it by that id. It SHALL record identical requests once and SHALL limit how many can wait.

#### Scenario: Request is approved
- **GIVEN** a refused request with an id
- **WHEN** the operator approves the id and the caller repeats the request
- **THEN** the command runs

### Requirement: Sessions honour approval
The system SHALL require an approval to open a session on a protected server, and SHALL apply the server's command policy to every command in a restricted session.

#### Scenario: Restricted session on protected server
- **GIVEN** a server with `requires_approval = true` and no grant
- **WHEN** a caller opens a restricted session
- **THEN** the broker rejects the request

#### Scenario: Protected profile in a session
- **GIVEN** an approved session and a profile with `requires_approval = true`
- **WHEN** a caller runs the profile without an approval for it
- **THEN** the broker rejects the request
