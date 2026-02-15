# Pentest Workflow CLI Reference

This document provides comprehensive documentation for all CLI commands and options available in Pentest Workflow.

## Table of Contents

- [Global Options](#global-options)
- [Commands](#commands)
  - [init](#init) - Initialize a new engagement
  - [run](#run) - Run the penetration testing workflow
  - [status](#status) - Show engagement status
  - [report](#report) - Generate engagement reports
  - [exec](#exec) - Execute a single task
  - [task](#task) - Manage tasks
  - [config](#config) - Manage configuration
  - [validate](#validate) - Validate findings with human review
  - [rules](#rules) - Manage learned rejection rules

---

## Global Options

These options can be used with any command and must be placed before the command name.

| Option | Short | Description |
|--------|-------|-------------|
| `--verbose` | `-v` | Enable verbose output (INFO level logging) |
| `--debug` | `-d` | Enable debug output (DEBUG level logging) |
| `--log-level` | | Set explicit log level (DEBUG, INFO, WARNING, ERROR) |
| `--log-file` | | Path to log file for persistent logging |
| `--no-color` | | Disable colored output (useful for CI/non-TTY environments) |
| `--version` | | Show version information |
| `--help` | | Show help message |

### Environment Variables

| Variable | Description |
|----------|-------------|
| `PENTEST_WORKFLOW_LOG_LEVEL` | Default log level |
| `PENTEST_WORKFLOW_LOG_FILE` | Default log file path |
| `NO_COLOR` | Disable colored output (any value disables colors) |

### Examples

```bash
# Enable verbose logging
pentest-workflow -v status

# Enable debug logging
pentest-workflow --debug run

# Set explicit log level
pentest-workflow --log-level DEBUG run

# Write logs to file
pentest-workflow --log-file /var/log/pentest.log run

# Disable colors (for CI)
pentest-workflow --no-color status
```

---

## Commands

### init

Initialize a new penetration testing engagement. Creates the directory structure and configuration files for a new engagement.

**Usage:**
```bash
pentest-workflow init [OPTIONS]
```

**Options:**

| Option | Short | Required | Default | Description |
|--------|-------|----------|---------|-------------|
| `--name` | `-n` | Yes | - | Name of the engagement |
| `--scope` | `-s` | Yes | - | Target scope in CIDR notation (e.g., 192.168.1.0/24) |
| `--type` | `-t` | No | network | Type of engagement |
| `--output-dir` | `-o` | No | ./output | Output directory for engagement files |
| `--check-tools` | | No | True | Check tool availability during initialization |
| `--no-check-tools` | | No | - | Skip tool availability check |

**Examples:**

```bash
# Basic initialization
pentest-workflow init --name "Test Engagement" --scope 192.168.1.0/24

# Short form options
pentest-workflow init -n "Internal Pentest" -s 10.0.0.0/8 -t internal

# Multiple networks (comma-separated)
pentest-workflow init -n "Multi-Network" -s "192.168.1.0/24,10.0.0.0/24"

# Skip tool checking
pentest-workflow init -n "Test" -s 10.0.0.0/24 --no-check-tools

# Custom output directory
pentest-workflow init -n "Client A" -s 172.16.0.0/16 -o /path/to/output
```

**What it does:**
1. Validates the scope (CIDR notation)
2. Creates the engagement context
3. Sets up the `.pentest_workflow` storage directory
4. Optionally checks tool availability
5. Prompts to install missing tools

---

### run

Run the penetration testing workflow for the current engagement or a specific tool.

**Usage:**
```bash
pentest-workflow run [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--tool` | `-t` | - | Specific tool to run |
| `--target` | | - | Target for the tool |
| `--phase` | `-p` | - | Testing phase (recon, scan, exploit, post) |
| `--engagement-path` | `-e` | Current dir | Path to engagement directory |
| `--stop-on-error` | | True | Stop execution on first error |
| `--continue-on-error` | | False | Continue execution even when tasks fail |
| `--save-evidence` | | True | Save evidence files for each task |
| `--dry-run` | | False | Show planned execution without running tools |
| `--yes` | `-y` | False | Skip confirmation prompt |
| `--continue` | `-c` | False | Resume from last completed task |

**Examples:**

```bash
# Run full engagement workflow
pentest-workflow run

# Run from specific engagement path
pentest-workflow run -e /path/to/engagement

# Run specific tool against target
pentest-workflow run --tool nmap --target 192.168.1.1

# Continue on errors
pentest-workflow run --continue-on-error

# Preview without executing (dry run)
pentest-workflow run --dry-run

# Skip confirmation prompt
pentest-workflow run -y

# Resume from last task (after interruption)
pentest-workflow run --continue
pentest-workflow run -c  # short form
```

**Dry Run Mode:**
- Shows all planned tasks
- Lists tools to be used
- Checks tool availability
- Estimates execution time
- No actual execution

**Continue Mode:**
- Loads previous orchestrator state
- Skips already completed tasks
- Resumes from the last phase
- Useful after interruption or failure

**Output:**
- Task progress in real-time
- Evidence file paths
- Summary with statistics
- Final status report (JSON)

---

### status

Display the current engagement status including tasks, findings, and progress.

**Usage:**
```bash
pentest-workflow status [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--detailed` | `-d` | False | Show detailed status information |

**Examples:**

```bash
# Basic status
pentest-workflow status

# Detailed status with all information
pentest-workflow status --detailed
pentest-workflow status -d
```

**Basic Status Shows:**
- Engagement name, scope, and type
- Current phase
- Task statistics (completed/total)
- Findings and hosts count
- Timeline (started, created, updated)

**Detailed Status Additional Information:**
- Configuration details
- Available phase transitions
- Discovered hosts list
- Recent findings
- Recent tasks
- Custom settings

---

### report

Generate a report of the engagement findings in various formats.

**Usage:**
```bash
pentest-workflow report [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--format` | `-f` | markdown | Output format (json, html, markdown, pdf) |
| `--output` | `-o` | stdout | Output file path |

**Examples:**

```bash
# Generate markdown report to stdout
pentest-workflow report

# Generate JSON report
pentest-workflow report --format json

# Generate HTML report to file
pentest-workflow report -f html -o report.html

# Generate PDF report
pentest-workflow report --format pdf -o engagement_report.pdf
```

**Supported Formats:**
- `markdown` - Markdown format (default)
- `json` - JSON structured data
- `html` - HTML document
- `pdf` - PDF document

---

### exec

Execute a single task based on a natural language description. The command parses the description, selects an appropriate tool, and executes it.

**Usage:**
```bash
pentest-workflow exec TASK_DESCRIPTION [OPTIONS]
```

**Arguments:**
- `TASK_DESCRIPTION` - Natural language description of the task (required)

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--target` | `-t` | - | Override target (IP, hostname, URL, or CIDR) |
| `--tool` | `-T` | - | Override tool selection |
| `--dry-run` | | False | Show what would be executed without running |
| `--save-evidence` | | True | Save evidence files |
| `--evidence-dir` | | evidence | Directory for evidence files |

**Supported Task Types:**
- Port scanning
- Network discovery
- Web enumeration
- Directory fuzzing
- SMB enumeration
- Kerberos enumeration
- Custom tasks

**Examples:**

```bash
# Scan network for SMB vulnerabilities
pentest-workflow exec "Scan network for SMB vulnerabilities"

# Enumerate web technologies
pentest-workflow exec "Enumerate web technologies on https://example.com"

# Port scan a network
pentest-workflow exec "Port scan 192.168.1.0/24"

# Directory fuzzing (dry run)
pentest-workflow exec "Fuzz directories on http://target.local" --dry-run

# Specify target override
pentest-workflow exec "Scan for SMB" --target 192.168.1.100

# Override tool selection
pentest-workflow exec "Scan ports" --target 10.0.0.1 --tool masscan

# Custom evidence directory
pentest-workflow exec "Web enum https://target.com" --evidence-dir ./my_evidence
```

**Output:**
- Tool selection information
- Command to be executed
- Tool output (stdout/stderr)
- Evidence file location
- Execution summary

---

### task

Manage tasks within an engagement.

**Usage:**
```bash
pentest-workflow task [TASK_ID] [OPTIONS]
```

**Arguments:**
- `TASK_ID` - ID of a specific task to view or modify (optional)

**Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--list` | `-l` | List all tasks |
| `--assign` | `-a` | Assign task to a tool or agent |

**Examples:**

```bash
# List all tasks
pentest-workflow task --list
pentest-workflow task -l

# View specific task
pentest-workflow task TASK-001

# Assign task to a tool
pentest-workflow task TASK-001 --assign nmap

# Assign task to an agent
pentest-workflow task TASK-002 -a agent-recon
```

---

### config

Manage configuration settings at project, user, and system levels.

**Usage:**
```bash
pentest-workflow config COMMAND [OPTIONS]
```

**Subcommands:**
- `show` - Show current configuration values
- `get` - Get a specific configuration value
- `set` - Set a configuration value
- `path` - Show configuration file paths
- `init` - Initialize a configuration file with defaults
- `reset` - Reset configuration to defaults

**Configuration Levels (priority order):**
1. Project: `./.pentest-workflow/config.yml` (highest priority)
2. User: `~/.config/pentest-workflow/config.yml`
3. System: `/etc/pentest-workflow/config.yml` (lowest priority)

#### config show

Show current configuration values.

```bash
# Show all merged configuration
pentest-workflow config show

# Show project-level configuration only
pentest-workflow config show --level project

# Show user-level configuration only
pentest-workflow config show --level user

# Output as JSON
pentest-workflow config show --format json
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--level` | `-l` | all | Configuration level (project, user, all) |
| `--format` | `-f` | yaml | Output format (yaml, json) |

#### config get

Get a specific configuration value using dot notation.

```bash
# Get a specific value
pentest-workflow config get tools.default_port_scanner

# Get nested values
pentest-workflow config get output.verbose
pentest-workflow config get engagement.max_concurrent_tasks
```

**Arguments:**
- `KEY` - Dot-notation path to configuration value

#### config set

Set a configuration value.

```bash
# Set tool preference
pentest-workflow config set tools.default_port_scanner masscan

# Set boolean value
pentest-workflow config set output.verbose true

# Set numeric value
pentest-workflow config set engagement.max_concurrent_tasks 10

# Set at user level
pentest-workflow config set logging.log_level DEBUG --level user
```

**Arguments:**
- `KEY` - Dot-notation path to configuration value
- `VALUE` - Value to set (string, number, or boolean)

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--level` | `-l` | project | Configuration level (project, user) |

#### config path

Show configuration file paths.

```bash
pentest-workflow config path
```

Shows:
- Project config path and existence status
- User config path and existence status
- System config path and existence status

#### config init

Initialize a configuration file with default values.

```bash
# Initialize project-level config
pentest-workflow config init --level project

# Initialize user-level config
pentest-workflow config init --level user
```

**Options:**

| Option | Short | Required | Description |
|--------|-------|----------|-------------|
| `--level` | `-l` | Yes | Configuration level (project, user) |

#### config reset

Reset a configuration file to default values.

```bash
# Reset project configuration
pentest-workflow config reset --level project

# Reset without confirmation
pentest-workflow config reset --level user --force
```

**Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--level` | `-l` | Configuration level (project, user) - Required |
| `--force` | `-f` | Skip confirmation prompt |

---

### validate

Validate findings with human review for low confidence scores. This interactive command reviews findings that fall below a confidence threshold.

**Usage:**
```bash
pentest-workflow validate [OPTIONS]
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--threshold` | `-t` | 0.7 | Confidence threshold for human review (0.0-1.0) |
| `--no-interactive` | `-n` | False | Auto-accept all findings without prompting |
| `--finding-id` | `-f` | - | Review a specific finding by ID |
| `--session` | `-s` | - | Resume a previous review session |

**Review Options:**
- `[a] Accept` - Confirm the finding as valid and add to engagement
- `[r] Reject` - Mark as false positive and optionally create learning rule
- `[s] Skip` - Defer the finding for later review

**Examples:**

```bash
# Review all low-confidence findings
pentest-workflow validate

# Use 80% confidence threshold
pentest-workflow validate --threshold 0.8

# Auto-accept all findings (non-interactive)
pentest-workflow validate --no-interactive

# Review specific finding
pentest-workflow validate --finding-id FIND-001

# Resume previous session
pentest-workflow validate --session review-20241201
```

**Output:**
- Findings requiring review
- Interactive prompts for each finding
- Review summary with statistics
- Learning rules created (if any)
- Session saved to file

---

### rules

Manage learned rejection rules. Rules are learned patterns from user feedback that help filter false positives.

**Usage:**
```bash
pentest-workflow rules COMMAND [OPTIONS]
```

**Subcommands:**
- `list` - List all learned rejection rules
- `show` - Show details of a specific rule
- `delete` - Delete a specific rule
- `clear` - Remove all rules
- `export` - Export rules to a JSON file
- `import` - Import rules from a JSON file

**Storage Location:**
`~/.pentest_workflow/learned_rules.json`

#### rules list

List all learned rejection rules.

```bash
# List all rules
pentest-workflow rules list

# Filter by pattern
pentest-workflow rules list --pattern "*smb*"

# Show only enabled rules
pentest-workflow rules list --enabled-only

# Output as JSON
pentest-workflow rules list --format json
```

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--pattern` | `-p` | - | Filter rules by pattern (glob) |
| `--enabled-only` | `-e` | False | Show only enabled rules |
| `--format` | `-f` | table | Output format (table, json) |

#### rules show

Show details of a specific rule.

```bash
# Show rule details
pentest-workflow rules show rule-abc123

# Output as JSON
pentest-workflow rules show rule-abc123 --format json
```

**Arguments:**
- `RULE_ID` - Unique identifier of the rule

**Options:**

| Option | Short | Default | Description |
|--------|-------|---------|-------------|
| `--format` | `-f` | text | Output format (text, json) |

#### rules delete

Delete a specific rule.

```bash
# Delete with confirmation
pentest-workflow rules delete rule-abc123

# Delete without confirmation
pentest-workflow rules delete rule-abc123 --force
```

**Arguments:**
- `RULE_ID` - Unique identifier of the rule

**Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--force` | `-f` | Skip confirmation prompt |

#### rules clear

Remove all learned rules.

```bash
# Clear all rules with confirmation
pentest-workflow rules clear

# Clear without confirmation
pentest-workflow rules clear --force
```

**Options:**

| Option | Short | Description |
|--------|-------|-------------|
| `--force` | `-f` | Skip confirmation prompt |

#### rules export

Export all rules to a JSON file.

```bash
# Export all rules
pentest-workflow rules export rules_backup.json

# Export to specific path
pentest-workflow rules export /path/to/rules.json

# Include disabled rules
pentest-workflow rules export backup.json --include-disabled
```

**Arguments:**
- `FILE` - Path to output file

**Options:**

| Option | Description |
|--------|-------------|
| `--include-disabled` | Include disabled rules in export |

#### rules import

Import rules from a JSON file.

```bash
# Import and merge with existing rules
pentest-workflow rules import rules_backup.json

# Replace all existing rules
pentest-workflow rules import rules.json --replace

# Merge and overwrite existing rules with same ID
pentest-workflow rules import rules.json --merge --overwrite

# Import without confirmation
pentest-workflow rules import rules.json --force
```

**Arguments:**
- `FILE` - Path to JSON file containing rules

**Options:**

| Option | Default | Description |
|--------|---------|-------------|
| `--merge/--replace` | merge | Merge with existing or replace all |
| `--overwrite` | False | Overwrite existing rules with same ID |
| `--force` | `-f` | Skip confirmation prompt |

---

## Output Formatting

The CLI uses consistent output formatting throughout:

### Status Indicators

| Prefix | Color | Meaning |
|--------|-------|---------|
| `[+]` | Green | Success |
| `[-]` | Red | Error |
| `[!]` | Yellow | Warning |
| `[*]` | Blue | Info |

### Color Control

Colors are automatically enabled for TTY environments. Disable with:
- `--no-color` flag
- `NO_COLOR` environment variable

---

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Invalid arguments |
| 130 | Interrupted (Ctrl+C) |

---

## See Also

- [README.md](../README.md) - Project overview
- [Configuration Guide](configuration.md) - Detailed configuration options
- [Tool Registry](tools.md) - Available security tools
