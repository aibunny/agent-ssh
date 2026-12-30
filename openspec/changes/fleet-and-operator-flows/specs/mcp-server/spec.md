## ADDED Requirements

### Requirement: Current policy
The MCP server SHALL apply the config as it is when each tool is called.

#### Scenario: Rule is removed
- **GIVEN** a running MCP server
- **WHEN** the operator removes a command set from a server
- **THEN** the next call that needs it is refused

### Requirement: Long work
The MCP server SHALL answer other calls while a command runs, and SHALL run a command in the background if asked.

#### Scenario: Slow command
- **GIVEN** a call that takes 5 seconds
- **WHEN** the client calls `list_hosts` after it
- **THEN** `list_hosts` is answered first

### Requirement: Short output
The MCP server SHALL return the start and end of long output and say how much it left out.

#### Scenario: Large log
- **WHEN** a command prints 1 MiB
- **THEN** the result is at most 40 KiB of output and includes the last line
