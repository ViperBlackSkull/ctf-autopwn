# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2024-02-16

### Added
- **Dashboard** - Full-featured web dashboard with real-time engagement monitoring and visualization
- **Credential Management** - Secure credential store with encryption for managing testing credentials
- **LDAP Enumeration** - LDAP enumeration task with credential-based discovery
- **SMB Credential Enumeration** - Enhanced SMB enumeration with credential-based operations
- **Interactive Review Menu** - Interactive terminal-based UI for finding review and validation
- **Evidence Archives** - Evidence archive creation for engagement portability
- **Executive Summary** - Executive summary generation for reports
- **JSON Findings Export** - Findings export to JSON format for external tool integration
- **Man Page Documentation** - Complete man page documentation for all CLI commands
- **End-to-End Demo Script** - Comprehensive demonstration script showcasing all features
- **Progress Display** - Real-time progress display during task execution
- **Verbose/Quiet Modes** - Configurable output modes for different use cases
- **Phase-Specific Execution** - Ability to run specific phases of engagement workflow
- **Dry-Run Mode** - Preview mode for engagement execution without making changes
- **Continue Flag** - Resume interrupted engagements from last state
- **Color-Coded Output** - Terminal output with severity-based color coding
- **Error Handling** - Comprehensive error handling for network unreachable and invalid CIDR
- **Test Fixtures** - Common test fixtures and mock environment for integration tests

### Changed
- **Markdown Reports** - Enhanced markdown report generator with findings table
- **Report Templates** - Improved report templates with better formatting
- **Severity Filtering** - Findings can be filtered by severity in reports
- **Engagement Commands** - Enhanced `list` and `delete` commands for engagement management
- **Configuration** - Configuration file support for persistent settings
- **Documentation** - Comprehensive architecture and CLI reference documentation

### Fixed
- **Version Consistency** - Aligned version numbers across __init__.py and pyproject.toml
- **Integration Tests** - Fixed integration test failures for validation and workflow

## [0.2.0] - 2024-02-10

### Added
- **Full CLI Implementation** - Complete command-line interface with all engagement management commands
- **Orchestrator** - Task execution orchestrator with state machine and phase management
- **Tool Integration** - Integration with nmap, crackmapexec, whatweb, ffuf, and kerbrute
- **Tool Registry** - Pre-configured tool registry with installation and availability checking
- **Tool Selector** - Autonomous tool selection based on task type and requirements
- **Tool Runner** - Async tool runner with timeout handling and subprocess execution
- **Output Parsers** - Output parsers for nmap, crackmapexec, and ffuf
- **Finding Parser** - Base finding parser with validation and confidence scoring
- **Finding Validator** - Finding validator with re-run validation capabilities
- **Learning System** - Rejection rule store and pattern matching for learned rules
- **Human Review** - Human review prompt for low-confidence findings
- **Evidence Management** - Evidence manager with integrity verification and file storage
- **Report Generation** - Multi-format report generation (JSON, HTML, Markdown, PDF)
- **Rule Management** - Commands for listing, deleting, and showing learned rules
- **Logging Configuration** - Configurable logging with multiple levels
- **Engagement Commands** - Commands for init, status, run, task, and report operations
- **Documentation** - README, CONTRIBUTING.md, and comprehensive inline documentation
- **Testing** - Unit and integration tests with 70%+ coverage requirement
- **CI/CD** - GitHub Actions workflow and pre-commit configuration
- **Development Tools** - pytest configuration, coverage reporting, and test fixtures

### Changed
- **Engagement Store** - Enhanced engagement store with schema validation
- **JSON Storage** - Improved JSON storage with file locking and corruption handling
- **Data Models** - Extended data models with additional fields and validation

### Fixed
- **Tool Installation** - Fixed tool installation for apt and pip packages
- **Error Handling** - Improved error handling for tool not found scenarios
- **Storage Issues** - Fixed storage corruption and schema error handling

## [0.1.0] - 2024-02-01

### Added
- **Project Structure** - Initial Python package structure with src, tests, and docs directories
- **Core Data Models** - Pydantic models for Engagement, Finding, Task, ToolResult, and LearnedRule
- **Engagement Context** - EngagementContext dataclass for state management
- **JSON Storage Backend** - Basic JSON storage for engagement data
- **Learning Store** - JSON storage for learned rules in user home directory
- **Tool Registry** - Initial tool registry with 5 MVP tools (nmap, crackmapexec, whatweb, ffuf, kerbrute)
- **Tool Availability** - Tool availability checking with shlex.which
- **Evidence Storage** - Evidence directory creation and file storage
- **Integrity Verification** - SHA256 hash calculation for evidence files
- **Async Tool Runner** - Basic async tool runner with subprocess execution
- **Timeout Handling** - Timeout handling for tool execution
- **Tool Installation** - Tool installation logic for apt and pip packages
- **CLI Base Structure** - Click CLI base structure with basic commands
- **Documentation** - Basic README with project information

### Fixed
- **Initial Setup** - Project setup and package configuration

[0.3.0]: https://github.com/your-org/pentest-workflow/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/your-org/pentest-workflow/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/your-org/pentest-workflow/releases/tag/v0.1.0
