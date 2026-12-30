## ADDED Requirements

### Requirement: MCP stdio server
The system SHALL serve hosts, profiles, profile execution, and sessions as MCP tools through `agent-ssh mcp`, under the same policy and audit as the CLI.

#### Scenario: Current client
- **GIVEN** a client that sends protocol version `2026-07-28` in request metadata
- **WHEN** it lists or calls tools
- **THEN** the server responds without a handshake

#### Scenario: Handshake client
- **GIVEN** a client that sends `initialize`
- **WHEN** it lists or calls tools
- **THEN** the server responds under the negotiated version

#### Scenario: Blocked call
- **GIVEN** a tool call that policy blocks
- **WHEN** the server responds
- **THEN** the result has `isError` set to true and states the reason
