## ADDED Requirements

### Requirement: Command sets
The system SHALL run a free-form command only when every simple command in it matches a rule in a command set the server permits, and SHALL send its own quoted copy of the matched words.

#### Scenario: Permitted pipeline
- **GIVEN** a server that allows `journalctl [-u=]` and `grep [-i] *`
- **WHEN** a caller runs `journalctl -u api | grep -i error`
- **THEN** the command runs without an approval

#### Scenario: One part is not permitted
- **GIVEN** the same server
- **WHEN** a caller runs `journalctl -u api | sh`
- **THEN** the broker refuses and names the refused part

#### Scenario: Unlisted flag
- **GIVEN** a rule `find [-name=] /srv/*`
- **WHEN** a caller runs `find /srv/app -delete`
- **THEN** the broker refuses the command

#### Scenario: Shell expansion
- **GIVEN** any command set
- **WHEN** a command contains an unquoted glob, substitution, variable, or file redirection
- **THEN** no command set permits it

### Requirement: Ask before running
The system SHALL require an active approval for a command that matches a set in `ask_commands`, even when a set in `allow_commands` also matches.

#### Scenario: Both sets match
- **GIVEN** `systemctl status *` is allowed and `systemctl status sshd` is in an ask set
- **WHEN** a caller runs `systemctl status sshd` without an approval
- **THEN** the broker refuses it and records an approval request

### Requirement: Unlisted commands
The system SHALL refuse a command that no set covers, unless the server sets `ask_unlisted`, in which case it SHALL need an approval for that exact text.

#### Scenario: Approved text is changed
- **GIVEN** an approval for one exact command
- **WHEN** a caller runs a different command
- **THEN** the broker refuses it

### Requirement: Open-ended rules
The system SHALL refuse to load a rule that lets a known shell, interpreter, or wrapper run any argument.

#### Scenario: Shell with a wildcard
- **GIVEN** the rule `bash *`
- **WHEN** the config is loaded
- **THEN** validation fails
