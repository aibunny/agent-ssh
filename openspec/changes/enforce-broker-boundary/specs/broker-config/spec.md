## ADDED Requirements

### Requirement: Server groups
The system SHALL fill the settings a server omits from its group, and SHALL use the server's own value where both are set.

#### Scenario: Server overrides its group
- **GIVEN** a group with `user = "deploy"` and a server in it with `user = "admin"`
- **WHEN** the config is loaded
- **THEN** the server uses `admin`

#### Scenario: Server permits nothing
- **GIVEN** a server with no commands, profiles, or sessions permitted
- **WHEN** the config is loaded
- **THEN** validation fails
