## ADDED Requirements

### Requirement: Permitted file writes
The system SHALL replace a file only if its path matches a `write` rule in a command set that the server permits, with the same approval rules as commands.

#### Scenario: Path is outside the rules
- **GIVEN** the rule `/srv/app/*`
- **WHEN** a caller writes `/srv/app/../other` or `/etc/passwd`
- **THEN** the broker refuses

#### Scenario: Symlink
- **GIVEN** a permitted path that is a symlink, or whose directory is reached through one
- **WHEN** a caller writes to it
- **THEN** the file it points to does not change

#### Scenario: Audit record
- **WHEN** a caller writes a file
- **THEN** the log has the path, size, and SHA-256, and not the content
