## ADDED Requirements

### Requirement: Certificates are issued per connection
The system SHALL issue a new key and short-lived certificate for each connection to a server that uses `certificate` authentication.

#### Scenario: Local CA
- **GIVEN** a `local-ca` signer
- **WHEN** a command runs on a certificate server
- **THEN** SSH authenticates with a certificate valid for at most `cert_ttl_seconds`
- **AND** the key and certificate are deleted afterwards

#### Scenario: Unknown signer kind
- **GIVEN** a signer whose kind is not supported
- **WHEN** the configuration is validated
- **THEN** validation fails
