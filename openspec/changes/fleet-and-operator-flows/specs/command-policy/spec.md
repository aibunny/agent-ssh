## ADDED Requirements

### Requirement: More open-ended rules are refused
The system SHALL refuse a rule that lets a versioned interpreter, a wrapper, or a container command run any argument.

#### Scenario: Versioned interpreter
- **GIVEN** the rule `python3.12 *`
- **WHEN** the config is loaded
- **THEN** validation fails

#### Scenario: Shell in a container
- **GIVEN** the rule `docker exec app sh [-c=]`
- **WHEN** the config is loaded
- **THEN** validation fails
