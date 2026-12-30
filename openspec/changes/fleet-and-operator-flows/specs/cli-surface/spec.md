## ADDED Requirements

### Requirement: Import from the SSH config
The system SHALL write a config from the named hosts in an OpenSSH client config.

#### Scenario: Known hosts
- **GIVEN** an SSH config with hosts `web-1` and `*.internal`
- **WHEN** the operator runs `agent-ssh init --from-ssh-config`
- **THEN** the new config has the server `web-1`, loads without errors, and does not permit changes without approval

#### Scenario: Root login
- **GIVEN** a host with `User root`
- **WHEN** it is imported
- **THEN** it is written as a comment that explains the acknowledgement it needs
