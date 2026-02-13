# Contributing to Pentest Workflow

Thank you for your interest in contributing to Pentest Workflow! This document provides guidelines and instructions for contributing to the project.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [How to Contribute](#how-to-contribute)
- [Development Environment Setup](#development-environment-setup)
- [Running Tests](#running-tests)
- [Code Style Guidelines](#code-style-guidelines)
- [Commit Message Conventions](#commit-message-conventions)
- [Pull Request Process](#pull-request-process)
- [Reporting Bugs](#reporting-bugs)
- [Feature Requests](#feature-requests)

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](https://www.contributor-covenant.org/version/2/1/code_of_conduct/). By participating, you are expected to uphold this code. Please report unacceptable behavior to the project maintainers.

## How to Contribute

### Ways to Contribute

- **Bug Reports**: Submit detailed bug reports to help us identify and fix issues
- **Feature Requests**: Suggest new features or improvements
- **Code Contributions**: Submit pull requests for bug fixes or new features
- **Documentation**: Improve or expand the documentation
- **Testing**: Add test cases to improve code coverage

### Before You Start

1. Check existing [issues](../../issues) to see if your bug or feature has already been reported
2. If not, create an issue to discuss your proposed changes before starting work
3. Wait for feedback from maintainers before investing significant time

## Development Environment Setup

### Prerequisites

- Python 3.10 or higher
- pip (Python package installer)
- Git
- Linux-based operating system (recommended for security tools)

### Quick Setup

1. **Fork and Clone the Repository**
   ```bash
   # Fork the repository on GitHub, then clone your fork
   git clone https://github.com/YOUR_USERNAME/pentest-workflow.git
   cd pentest-workflow
   ```

2. **Run the Initialization Script**
   ```bash
   chmod +x init.sh
   ./init.sh
   ```

3. **Activate the Virtual Environment**
   ```bash
   source .venv/bin/activate
   ```

4. **Install in Development Mode**
   ```bash
   pip install -e ".[dev]"
   ```

### Manual Setup

If you prefer manual setup:

```bash
# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Upgrade pip
pip install --upgrade pip

# Install dependencies
pip install -r requirements.txt

# Install package in development mode with dev dependencies
pip install -e ".[dev]"
```

### Verify Installation

```bash
# Check that the CLI is installed
pentest-workflow --version

# Run the test suite
pytest
```

### Project Structure

Familiarize yourself with the project structure:

```
pentest-workflow/
├── src/
│   └── pentest_workflow/
│       ├── __init__.py           # Package initialization
│       ├── cli.py                # CLI commands
│       ├── models.py             # Pydantic data models
│       ├── engagement_context.py # Engagement management
│       ├── engagement_store.py   # Engagement storage
│       ├── storage.py            # JSON storage with locking
│       ├── learning.py           # Learning rules store
│       ├── tool_registry.py      # Tool registry
│       ├── tool_runner.py        # Tool execution
│       ├── evidence.py           # Evidence management
│       └── tools/                # Tool-specific modules
├── tests/                        # Unit tests
├── data/                         # Default data files
├── requirements.txt              # Dependencies
├── pyproject.toml                # Project configuration
├── init.sh                       # Setup script
├── README.md                     # Project documentation
└── CONTRIBUTING.md               # This file
```

## Running Tests

### Run All Tests

```bash
# Run the full test suite
pytest

# Run with verbose output
pytest -v

# Run with detailed output
pytest -vv
```

### Run Specific Tests

```bash
# Run a specific test file
pytest tests/test_cli.py

# Run a specific test class
pytest tests/test_models.py::TestEngagement

# Run a specific test function
pytest tests/test_storage.py::test_save_json
```

### Run with Coverage

The project maintains a minimum test coverage of 70%.

```bash
# Run tests with coverage report
pytest --cov=src/pentest_workflow --cov-report=term

# Generate HTML coverage report
pytest --cov=src/pentest_workflow --cov-report=html

# View HTML coverage report
open htmlcov/index.html  # macOS
xdg-open htmlcov/index.html  # Linux
```

### Test Requirements

- All new code must include unit tests
- Tests should be placed in the `tests/` directory
- Test files should follow the naming convention `test_*.py`
- Test functions should start with `test_`
- Maintain or improve code coverage (minimum 70%)

## Code Style Guidelines

We follow Python best practices and use the following tools for code quality:

### Formatting Tools

| Tool | Purpose | Configuration |
|------|---------|---------------|
| **black** | Code formatting | Default settings |
| **isort** | Import sorting | profile: black |
| **flake8** | Linting | max-line-length: 88 |

### Installation

```bash
pip install black isort flake8
```

### Usage

```bash
# Format code with black
black src/pentest_workflow/

# Sort imports with isort
isort src/pentest_workflow/

# Lint with flake8
flake8 src/pentest_workflow/
```

### Code Style Guidelines

1. **Line Length**: Maximum 88 characters (black default)

2. **Imports**: Use absolute imports where possible
   ```python
   # Good
   from pentest_workflow.models import Engagement

   # Avoid
   from .models import Engagement
   ```

3. **Type Hints**: Use type hints for function signatures
   ```python
   def get_engagement(self, engagement_id: str) -> Engagement:
       ...
   ```

4. **Docstrings**: Use Google-style docstrings
   ```python
   def calculate_hash(file_path: str) -> str:
       """Calculate SHA256 hash of a file.

       Args:
           file_path: Path to the file to hash.

       Returns:
           SHA256 hash as a hexadecimal string.

       Raises:
           FileNotFoundError: If the file does not exist.
       """
       ...
   ```

5. **Error Handling**: Use specific exceptions
   ```python
   # Good
   raise FileNotFoundError(f"Configuration file not found: {path}")

   # Avoid
   raise Exception("File not found")
   ```

### Pre-commit Checks

Before submitting a pull request, run:

```bash
# Format code
black src/pentest_workflow/ tests/

# Sort imports
isort src/pentest_workflow/ tests/

# Lint code
flake8 src/pentest_workflow/ tests/

# Run tests
pytest
```

## Commit Message Conventions

We follow a structured commit message format to maintain a clear project history.

### Format

```
<type>(<scope>): <subject>

[optional body]

[optional footer]
```

### Types

| Type | Description |
|------|-------------|
| `feat` | New feature |
| `fix` | Bug fix |
| `docs` | Documentation only changes |
| `style` | Code style changes (formatting, etc.) |
| `refactor` | Code refactoring without feature changes |
| `test` | Adding or modifying tests |
| `chore` | Maintenance tasks, dependency updates |

### Examples

```bash
# Feature addition
feat(cli): add --verbose flag to status command

# Bug fix
fix(storage): resolve file locking race condition

# Documentation
docs(readme): update installation instructions

# Test addition
test(evidence): add tests for hash calculation
```

### Guidelines

- Use the imperative mood ("add feature" not "added feature")
- Limit the subject line to 50 characters
- Separate subject from body with a blank line
- Use the body to explain what and why, not how
- Reference issues and pull requests in the footer

## Pull Request Process

### Before Submitting

1. **Create an Issue**: Discuss your changes with maintainers first
2. **Fork and Branch**: Create a feature branch from `main`
   ```bash
   git checkout -b feature/your-feature-name
   ```
3. **Make Changes**: Implement your changes following code style guidelines
4. **Add Tests**: Ensure all new code is tested
5. **Run Tests**: Verify all tests pass
   ```bash
   pytest
   ```
6. **Format Code**: Run black and isort
   ```bash
   black src/pentest_workflow/ tests/
   isort src/pentest_workflow/ tests/
   ```
7. **Lint Code**: Fix any flake8 issues
   ```bash
   flake8 src/pentest_workflow/ tests/
   ```

### Submitting the Pull Request

1. Push your changes to your fork
   ```bash
   git push origin feature/your-feature-name
   ```

2. Open a pull request on GitHub

3. Fill out the pull request template:
   - Description of changes
   - Related issue number
   - Type of change (bug fix, feature, etc.)
   - How to test the changes

4. Wait for review from maintainers

### Review Process

- At least one approval is required before merging
- Address all review comments
- Keep the PR up to date with the main branch
- Ensure CI checks pass

### After Approval

- Maintainers will merge your PR
- Your contribution will be acknowledged

## Reporting Bugs

### Before Reporting

1. Check existing [issues](../../issues) to avoid duplicates
2. Test with the latest version of the code
3. Try to reproduce the issue in a clean environment

### Bug Report Template

When reporting a bug, please include:

**Description**
A clear and concise description of the bug.

**Steps to Reproduce**
1. Run `pentest-workflow init --name "Test"`
2. Execute `pentest-workflow run --tool nmap`
3. See error

**Expected Behavior**
What you expected to happen.

**Actual Behavior**
What actually happened.

**Environment**
- OS: [e.g., Ubuntu 22.04]
- Python version: [e.g., 3.11.4]
- Pentest Workflow version: [e.g., 0.1.0]

**Logs/Screenshots**
If applicable, add logs or screenshots to help explain the problem.

**Additional Context**
Any other context about the problem.

## Feature Requests

### Before Requesting

1. Check existing [issues](../../issues) for similar requests
2. Consider if the feature fits the project scope
3. Think about how the feature would work

### Feature Request Template

**Is your feature request related to a problem? Please describe.**
A clear description of what the problem is.

**Describe the solution you'd like**
A clear description of what you want to happen.

**Describe alternatives you've considered**
Any alternative solutions or features you've considered.

**Additional Context**
Any other context, screenshots, or examples about the feature request.

---

## Questions?

If you have questions about contributing, feel free to:

1. Open a [discussion](../../discussions) on GitHub
2. Comment on relevant issues
3. Review the [README.md](README.md) for project overview

Thank you for contributing to Pentest Workflow!
