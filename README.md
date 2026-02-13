# Pentest Workflow

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Development Status](https://img.shields.io/badge/status-alpha-orange.svg)](https://en.wikipedia.org/wiki/Software_release_life_cycle#Alpha)

An autonomous security testing workflow orchestration tool powered by AI.

## Overview

Pentest Workflow automates penetration testing workflows through intelligent tool selection, execution, and result parsing. It provides a comprehensive CLI for managing security engagements, running tools, tracking findings, and generating reports.

## Features

- **CLI Interface**: Full-featured command line interface with colored output
- **Engagement Management**: Create and manage penetration testing engagements
- **Tool Registry**: Pre-configured registry of security testing tools
- **Tool Runner**: Execute security tools with timeout handling
- **Evidence Management**: Capture and store tool output with integrity verification
- **Learning System**: Store and apply learned rules for future engagements
- **Report Generation**: Generate reports in multiple formats (JSON, HTML, Markdown, PDF)

### Supported Tools

The following MVP tools are pre-configured in the registry:

| Tool | Category | Install Method |
|------|----------|----------------|
| nmap | Scanner | apt |
| crackmapexec | Enumerator | pip |
| whatweb | Scanner | apt |
| ffuf | Fuzzer | apt |
| kerbrute | Enumerator | wget |

## Requirements

- Python 3.10 or higher
- Linux-based operating system (recommended)

## Installation

### Quick Start

1. Clone the repository:
   ```bash
   git clone <repository-url>
   cd pentest-workflow
   ```

2. Run the initialization script:
   ```bash
   chmod +x init.sh
   ./init.sh
   ```

3. Activate the virtual environment:
   ```bash
   source .venv/bin/activate
   ```

### Manual Installation

1. Create and activate a virtual environment:
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```

3. Install the package in development mode:
   ```bash
   pip install -e .
   ```

### Development Installation

For development with testing dependencies:
```bash
pip install -e ".[dev]"
```

## Usage

### CLI Commands

The main entry point is the `pentest-workflow` command:

```bash
pentest-workflow [OPTIONS] COMMAND [ARGS]...
```

#### Global Options

| Option | Description |
|--------|-------------|
| `-v, --verbose` | Enable verbose output |
| `-d, --debug` | Enable debug output |
| `--version` | Show the version and exit |
| `--help` | Show help message and exit |

### Initialize an Engagement

Create a new penetration testing engagement:

```bash
# Basic initialization
pentest-workflow init

# With engagement name
pentest-workflow init --name "My Engagement"

# With target scope
pentest-workflow init --name "Web App Test" --scope "192.168.1.0/24"
```

### Run Tools or Workflows

Execute security tools or full workflows:

```bash
# Run a specific tool
pentest-workflow run --tool nmap --target 192.168.1.1

# Run a specific phase
pentest-workflow run --phase recon

# Run full workflow
pentest-workflow run
```

### Check Engagement Status

View the current engagement status:

```bash
# Basic status
pentest-workflow status

# Detailed status
pentest-workflow status --detailed
```

### Generate Reports

Create engagement reports:

```bash
# Generate markdown report (default)
pentest-workflow report

# Generate JSON report
pentest-workflow report --format json

# Generate HTML report to file
pentest-workflow report --format html --output report.html

# Generate PDF report
pentest-workflow report --format pdf --output report.pdf
```

### Manage Tasks

Work with tasks within an engagement:

```bash
# List all tasks
pentest-workflow task --list

# View a specific task
pentest-workflow task TASK-001

# Assign a task to a tool
pentest-workflow task TASK-001 --assign nmap
```

## Configuration

### Environment

The tool uses the following environment variables (optional):

| Variable | Description | Default |
|----------|-------------|---------|
| `PENTEST_WORKFLOW_HOME` | Base directory for engagements | `~/.pentest-workflow` |
| `PENTEST_WORKFLOW_DEBUG` | Enable debug logging | `false` |

### Data Storage

Engagement data is stored in JSON format with file locking for concurrent access:

- **Engagements**: `~/.pentest-workflow/engagements/`
- **Learning Rules**: `~/.pentest-workflow/learning.json`
- **Evidence**: `./evidence/` (in working directory)

### Tool Installation Cache

The tool registry caches installation status checks for performance. To clear the cache:

```python
from pentest_workflow import get_registry

registry = get_registry()
registry.clear_cache()
```

## Project Structure

```
pentest-workflow/
├── src/
│   └── pentest_workflow/
│       ├── __init__.py           # Package initialization and exports
│       ├── cli.py                # CLI commands and utilities
│       ├── models.py             # Pydantic data models
│       ├── engagement_context.py # Engagement context management
│       ├── engagement_store.py   # Engagement storage
│       ├── storage.py            # JSON storage with file locking
│       ├── learning.py           # Learning store for rules
│       ├── tool_registry.py      # Tool registry and configuration
│       ├── tool_runner.py        # Tool execution
│       ├── evidence.py           # Evidence management
│       └── tools/                # Tool-specific modules
├── tests/                        # Unit tests
├── data/                         # Default data files
├── evidence/                     # Evidence storage (created at runtime)
├── requirements.txt              # Python dependencies
├── pyproject.toml                # Project configuration
├── init.sh                       # Setup script
└── README.md                     # This file
```

## Development

### Running Tests

Run the test suite with coverage:

```bash
# Run all tests
pytest

# Run with verbose output
pytest -v

# Run specific test file
pytest tests/test_cli.py

# Run with coverage report
pytest --cov=src/pentest_workflow --cov-report=html
```

### Test Coverage

The project maintains a minimum test coverage threshold of 70%. Coverage reports are generated in `htmlcov/` after running tests.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please read the contributing guidelines before submitting pull requests.

## Disclaimer

This tool is intended for authorized security testing only. Always obtain proper authorization before conducting penetration testing. The developers are not responsible for misuse of this software.
