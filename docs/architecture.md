# Pentest Workflow Architecture Documentation

## Table of Contents

1. [System Overview](#system-overview)
2. [Component Diagram](#component-diagram)
3. [Core Components](#core-components)
   - [CLI Interface](#cli-interface)
   - [Orchestrator](#orchestrator)
   - [Tool Runner](#tool-runner)
   - [Tool Registry](#tool-registry)
   - [Tool Selector](#tool-selector)
   - [Finding Parser](#finding-parser)
   - [Validator](#validator)
   - [Learning Store](#learning-store)
   - [Evidence Manager](#evidence-manager)
   - [Storage Backends](#storage-backends)
4. [Data Flow](#data-flow)
5. [State Management](#state-management)
6. [Task Execution Flow](#task-execution-flow)
7. [File Structure](#file-structure)
8. [Data Models](#data-models)

---

## System Overview

Pentest Workflow is an autonomous security testing workflow orchestration tool that automates the execution of penetration testing tasks. It provides intelligent tool selection, result parsing, and finding validation through a phase-based state machine architecture.

### Key Features

- **Phase-based execution**: Tasks are organized into phases (Reconnaissance, Enumeration, Vulnerability Analysis, Exploitation, Post-Exploitation, Reporting)
- **Autonomous tool selection**: Automatically selects appropriate tools based on task type
- **Intelligent parsing**: Parses tool output to extract security findings
- **Finding validation**: Re-runs detection commands to validate findings
- **Learning from feedback**: Stores rules from rejected findings to filter false positives
- **Evidence management**: Captures and hashes evidence for integrity verification

---

## Component Diagram

```
+-----------------------------------------------------------------------------------+
|                              Pentest Workflow System                              |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|  +-----------+     +----------------+     +------------------+                   |
|  |    CLI    |---->|  Orchestrator  |---->|   Tool Runner    |                   |
|  | Interface |     |   (State       |     |   (Async         |                   |
|  +-----------+     |    Machine)    |     |    Subprocess)   |                   |
|                    +----------------+     +------------------+                   |
|                          |                        |                              |
|                          v                        v                              |
|  +------------------+   +----------------+   +------------------+                |
|  | Engagement       |<--| Engagement     |   | Tool Result      |                |
|  | Context          |   | Store          |   | (stdout/stderr)  |                |
|  +------------------+   +----------------+   +------------------+                |
|         |                      |                        |                        |
|         v                      v                        v                        |
|  +------------------+   +----------------+   +------------------+                |
|  | Configuration    |   | JSON Storage   |   | Finding Parser   |                |
|  | (Settings)       |   | (Persistence)  |   | (Nmap, FFUF,     |                |
|  +------------------+   +----------------+   |  CrackMapExec)   |                |
|                                              +------------------+                |
|                                                      |                          |
|                                                      v                          |
|  +------------------+   +----------------+   +------------------+                |
|  | Tool Registry    |   | Tool Selector  |   | Finding          |                |
|  | (nmap, ffuf,     |-->| (Auto Select   |   | Validator        |                |
|  | crackmapexec)    |   |  by Task Type) |   | (Re-run Check)   |                |
|  +------------------+   +----------------+   +------------------+                |
|                                                      |                          |
|                                                      v                          |
|  +------------------+   +----------------+   +------------------+                |
|  | Learning Store   |<--| Pattern        |   | Evidence         |                |
|  | (Rejection       |   | Matcher        |   | Manager          |                |
|  |  Rules)          |   | (False +ve)    |   | (SHA256 Hash)    |                |
|  +------------------+   +----------------+   +------------------+                |
|                                                                                   |
+-----------------------------------------------------------------------------------+

Data Flow Legend:
  ---> Direct dependency/call
  --> Data persistence
  --> Data transformation
```

---

## Core Components

### CLI Interface

**Location**: `src/pentest_workflow/cli.py`

The CLI is the primary user interface for the pentest-workflow tool, built using the Click library.

#### Responsibilities

- Parse command-line arguments
- Initialize and manage engagements
- Display progress and status information
- Handle user interactions and confirmations

#### Main Commands

| Command | Description |
|---------|-------------|
| `init` | Initialize a new engagement with scope and configuration |
| `run` | Execute the engagement workflow |
| `status` | Display current engagement status |
| `tools` | Manage and list available tools |
| `findings` | View and manage security findings |
| `rules` | Manage learned rejection rules |
| `config` | View or modify configuration |

#### Key Features

- Color-coded output using Colorama
- Dry-run mode for previewing actions
- Continue flag for resuming interrupted engagements
- Verbose and quiet output modes

---

### Orchestrator

**Location**: `src/pentest_workflow/orchestrator.py`

The Orchestrator is the central state machine that coordinates all workflow execution.

#### State Machine

```
          +--------+
          |  IDLE  |<-----------------+
          +--------+                  |
              |                       |
              v                       |
          +--------+                  |
          | RUNNING|----------------->+
          +--------+          pause   |
              |                       |
              | error                 | resume
              v                       |
          +--------+                  |
          | ERROR  |---- recover ---->+
          +--------+                  |
              |                       |
              v                       |
          +--------+                  |
          |RECOVERING|---------------->+
          +--------+                  |
              |                       |
              v                       |
          +--------+                  |
          |COMPLETED|                 |
          +--------+                  |
              |                       |
              +-----------------------+
```

#### Phase Flow

```
RECONNAISSANCE --> ENUM_UNCREDENTIALED --> ENUMERATION -->
    VULNERABILITY_ANALYSIS --> EXPLOITATION --> POST_EXPLOITATION --> REPORTING
```

#### Key Attributes

| Attribute | Type | Description |
|-----------|------|-------------|
| `state` | OrchestratorState | Current execution state (idle, running, paused, etc.) |
| `task_queue` | list[OrchestratorTask] | Queue of pending tasks |
| `completed_tasks` | set[str] | Set of completed task IDs |
| `failed_tasks` | set[str] | Set of failed task IDs |
| `context` | EngagementContext | Current engagement context |

#### Key Methods

- `add_task()`: Add a task to the queue
- `execute_task()`: Execute a single task
- `run()`: Main execution loop
- `pause()` / `resume()`: Control execution
- `recover()`: Attempt recovery from errors
- `save_state()`: Persist state to storage

---

### Tool Runner

**Location**: `src/pentest_workflow/tool_runner.py`

The Tool Runner provides async subprocess execution for security tools.

#### Features

- Async execution using asyncio subprocess
- Configurable per-tool timeouts
- Output capture (stdout/stderr)
- Tool availability checking
- Duration tracking

#### Per-Tool Timeouts

| Tool | Timeout |
|------|---------|
| echo, pwd, which | 5 seconds |
| nmap | 10 minutes |
| nikto, gobuster, nuclei | 5 minutes |
| Default | 5 minutes |

#### Key Classes

```python
class ToolTimeoutError(Exception):
    """Raised when tool execution exceeds timeout"""

class ToolNotFoundError(Exception):
    """Raised when tool is not found in PATH"""

async def run_tool(
    tool_name: str,
    args: list[str] | None = None,
    timeout: float | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> ToolResult:
    """Execute a tool and capture output"""
```

---

### Tool Registry

**Location**: `src/pentest_workflow/tool_registry.py`

The Tool Registry manages configurations for all supported security tools.

#### MVP Tools

| Tool | Install Type | Category | Description |
|------|-------------|----------|-------------|
| nmap | apt | scanner | Network discovery and security auditing |
| crackmapexec | pip | enumerator | Windows/Active Directory pentesting |
| whatweb | apt | scanner | Web technology identification |
| ffuf | apt | fuzzer | Fast web fuzzer |
| kerbrute | wget | enumerator | Kerberos pre-auth bruteforcing |

#### Tool Configuration

```python
class ToolConfig(BaseModel):
    name: str              # Tool name (command to run)
    description: str       # Brief description
    install_type: InstallType  # Installation method
    install_args: str      # Package name or URL
    check_command: str     # Command to check availability
    version_flag: str      # Flag to get version
    category: str          # Tool category
```

#### Key Methods

- `get_tool()`: Get tool configuration by name
- `is_installed()`: Check if tool is available in PATH
- `install_tool()`: Install a tool asynchronously
- `get_all_tools()`: List all registered tools

---

### Tool Selector

**Location**: `src/pentest_workflow/tools/selector.py`

The Tool Selector provides autonomous tool selection based on task type.

#### Task Type Mappings

| Task Type | Primary Tool | Fallback |
|-----------|-------------|----------|
| NETWORK_DISCOVERY | nmap | - |
| PORT_SCAN | nmap | - |
| SMB_ENUM | crackmapexec | - |
| WEB_ENUM | whatweb | - |
| DIR_FUZZ | ffuf | - |
| KERBEROS_ENUM | kerbrute | - |

#### Selection Process

1. Look up task type mapping
2. Check availability of primary tools using `shutil.which()`
3. Fall back to secondary tools if primary unavailable
4. Return tool configuration and command arguments

```python
class ToolSelectionResult:
    tool: Tool           # Selected tool configuration
    is_available: bool   # Whether tool is installed
    is_fallback: bool    # Whether using fallback tool
    command_args: dict   # Default command arguments
```

---

### Finding Parser

**Location**: `src/pentest_workflow/parsers/`

The Finding Parser system extracts security findings from tool output.

#### Parser Architecture

```
                +----------------+
                | FindingParser  | (Abstract Base)
                +----------------+
                        |
         +--------------+--------------+
         |              |              |
    +----------+  +-----------+  +------------+
    |  Nmap    |  | CrackMap  |  |   FFUF     |
    |  Parser  |  | Exec      |  |  Parser    |
    +----------+  | Parser    |  +------------+
                  +-----------+
```

#### Base Parser Features

- Format detection (JSON, XML, stdout)
- Regex utilities for pattern matching
- IP and port extraction
- Severity parsing
- Finding creation helpers

#### ParseResult Structure

```python
@dataclass
class ParseResult:
    success: bool
    findings: list[Finding]
    errors: list[str]
    warnings: list[str]
    metadata: dict[str, Any]
```

#### Available Parsers

| Parser | File | Parses Output From |
|--------|------|-------------------|
| NmapParser | `parsers/nmap_parser.py` | nmap XML/text output |
| CrackMapExecParser | `parsers/crackmapexec_parser.py` | crackmapexec output |
| FFUFParser | `parsers/ffuf_parser.py` | ffuf JSON output |

---

### Validator

**Location**: `src/pentest_workflow/validators/finding_validator.py`

The Finding Validator confirms findings by re-running detection commands.

#### Validation Process

1. Extract command from finding evidence
2. Parse command into tool name and arguments
3. Re-execute the command
4. Compare output similarity using SequenceMatcher
5. Return validation result

#### Validation Results

| Result | Description |
|--------|-------------|
| CONFIRMED | Output similarity >= 70% threshold |
| CANNOT_REPRODUCE | Output differs significantly |
| UNCERTAIN | Unable to validate (tool missing, timeout) |

#### Confidence Calculation

```python
def _calculate_confidence(similarity: float, command_success: bool) -> float:
    base_confidence = similarity
    if command_success:
        base_confidence = min(1.0, base_confidence * 1.1)
    else:
        base_confidence *= 0.8
    return max(0.0, min(1.0, base_confidence))
```

---

### Learning Store

**Location**: `src/pentest_workflow/learning/store.py`

The Learning Store manages rejection rules learned from user feedback.

#### Storage Location

```
~/.pentest_workflow/learned_rules.json
```

#### Rejection Rule Structure

```python
class RejectionRule(BaseModel):
    id: str                    # Unique rule identifier
    pattern: str               # Text pattern to match
    pattern_type: str          # 'substring', 'regex', or 'glob'
    severity: str | None       # Optional severity filter
    reason: str                # User-provided reason
    created_at: datetime       # Creation timestamp
    match_count: int           # Times rule has matched
    enabled: bool              # Whether rule is active
    source_finding_id: str     # Source finding ID
    tags: list[str]            # Categorization tags
```

#### Pattern Matching

The store supports three pattern types:

| Type | Description | Example |
|------|-------------|---------|
| substring | Case-insensitive substring match | "SMB signing" |
| regex | Regular expression match | "SMB.*enabled" |
| glob | Glob pattern match | "*signing*" |

---

### Pattern Matcher

**Location**: `src/pentest_workflow/learning/pattern_matcher.py`

The Pattern Matcher checks findings against learned rules.

#### Matching Criteria

A finding matches a rule when all specified conditions are met:

1. `finding_type`: Exact or wildcard match on finding category
2. `host_pattern`: Wildcard match on affected hosts
3. `severity`: Exact match on severity level
4. `custom_conditions`: Additional custom conditions

#### Should Skip Flow

```
+----------------+     +----------------+     +----------------+
|   Finding      |---->|  Find Matching |---->| Needs Confirm? |
|                |     |     Rules      |     +-------+--------+
+----------------+     +----------------+             |
                                                       | Yes
                              +------------------------+
                              |
                              v
                       +----------------+
                       | Prompt User    |
                       | [y/n/delete]   |
                       +-------+--------+
                               |
              +----------------+----------------+
              |                |                |
              v                v                v
         [yes]            [no]            [delete]
              |                |                |
              v                v                v
       Skip Finding    Continue      Delete Rule
       Update Counter  Normally
```

---

### Evidence Manager

**Location**: `src/pentest_workflow/evidence.py`

The Evidence Manager handles evidence directory creation and file storage.

#### Evidence Directory Structure

```
evidence/
  TASK-001/
    output.txt       # Tool stdout
    stderr.txt       # Tool stderr (if present)
    metadata.json    # Execution metadata with hashes
  TASK-002/
    ...
```

#### Metadata Structure

```json
{
  "task_id": "TASK-001",
  "tool": "nmap",
  "command": "nmap -sV 192.168.1.0/24",
  "exit_code": 0,
  "start_time": "2024-01-15T10:30:00",
  "end_time": "2024-01-15T10:32:45",
  "timeout": 600,
  "stdout_hash": "abc123...",
  "stderr_hash": "def456..."
}
```

#### Integrity Verification

- SHA256 hashing for all evidence files
- Chunked file reading for memory efficiency (64KB chunks)
- `verify_integrity()` method to detect tampering

---

### Storage Backends

**Location**: `src/pentest_workflow/storage.py`

The JSON Storage backend provides persistent storage with file locking.

#### Features

- Atomic writes using temporary files
- File locking with fcntl.flock
- Schema validation
- Corruption detection

#### Storage Locations

| Component | Location | Filename |
|-----------|----------|----------|
| Engagement Context | `{output_dir}/` | `engagement_context.json` |
| Orchestrator State | `{output_dir}/` | `orchestrator_state.json` |
| Learned Rules | `~/.pentest_workflow/` | `learned_rules.json` |

#### Thread Safety

- Exclusive locks for write operations
- Shared locks for read operations
- Atomic file replacement using os.replace()

---

## Data Flow

### Engagement Execution Flow

```
1. User runs: pentest-workflow init --scope 192.168.1.0/24
   |
   v
2. CLI creates EngagementContext with scope
   |
   v
3. CLI creates Orchestrator with context
   |
   v
4. Orchestrator saves initial state to JSONStorage
   |
   v
5. User runs: pentest-workflow run
   |
   v
6. Orchestrator enters RUNNING state
   |
   v
7. For each phase:
   |
   +---> Tool Selector selects appropriate tool
   |
   +---> Tool Runner executes tool asynchronously
   |
   +---> Tool Result captured with stdout/stderr
   |
   +---> Evidence Manager saves output with SHA256 hash
   |
   +---> Finding Parser extracts Findings from output
   |
   +---> Pattern Matcher checks against learned rules
   |
   +---> Finding Validator confirms findings (optional)
   |
   +---> Engagement Store persists findings and state
   |
   v
8. Orchestrator advances to next phase
   |
   v
9. When all phases complete: state = COMPLETED
   |
   v
10. Report generated from findings
```

### Finding Processing Flow

```
Tool Output
    |
    v
+----------------+
| Finding Parser |
+----------------+
    |
    v
Raw Findings
    |
    v
+----------------+     +----------------+
| Pattern        |---->| Match?         |-- Yes --> Skip Finding
| Matcher        |     +----------------+
+----------------+            |
                              | No
                              v
                       +----------------+
                       | Finding        |
                       | Validator      |
                       +----------------+
                              |
              +---------------+---------------+
              |               |               |
              v               v               v
         CONFIRMED     CANNOT_REPRODUCE  UNCERTAIN
              |               |               |
              v               v               v
      Add to report    Flag for review   Manual review
```

---

## State Management

### Engagement States

```python
class EngagementState(str, Enum):
    INITIALIZED = "initialized"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    ERROR = "error"
```

### Orchestrator States

```python
class OrchestratorState(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    ERROR = "error"
    RECOVERING = "recovering"
```

### Task States

```python
class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
```

### Finding States

```python
class FindingStatus(str, Enum):
    PENDING_REVIEW = "pending_review"
    CONFIRMED = "confirmed"
    REJECTED = "rejected"
    FALSE_POSITIVE = "false_positive"
```

---

## Task Execution Flow

### Task Priority

```python
class TaskPriority(int, Enum):
    CRITICAL = 0   # Highest priority
    HIGH = 1
    MEDIUM = 2
    LOW = 3        # Lowest priority
```

### Execution Algorithm

```python
async def run(self) -> dict:
    while self.state == RUNNING:
        # Get next task for current phase
        next_task = self._get_next_task()

        if next_task is None:
            # Check if phase complete
            if self.context.is_phase_complete(current_phase):
                if not self.advance_phase():
                    break  # Terminal phase
            continue

        # Execute task
        try:
            result = await self.execute_task(next_task)
            results["completed"] += 1
        except TaskExecutionError:
            results["failed"] += 1
            if next_task.priority == CRITICAL:
                self.state = ERROR
                break
```

### Phase Transition Rules

Valid transitions from each phase:

| From | To |
|------|-----|
| RECONNAISSANCE | ENUM_UNCREDENTIALED, REPORTING |
| ENUM_UNCREDENTIALED | ENUMERATION, RECONNAISSANCE, REPORTING |
| ENUMERATION | VULNERABILITY_ANALYSIS, RECONNAISSANCE, REPORTING |
| VULNERABILITY_ANALYSIS | EXPLOITATION, ENUMERATION, REPORTING |
| EXPLOITATION | POST_EXPLOITATION, VULNERABILITY_ANALYSIS, REPORTING |
| POST_EXPLOITATION | EXPLOITATION, REPORTING |
| REPORTING | (Terminal) |

---

## File Structure

```
src/pentest_workflow/
  |
  +-- __init__.py              # Package exports
  +-- cli.py                   # CLI interface (Click commands)
  +-- orchestrator.py          # State machine orchestrator
  +-- models.py                # Pydantic data models
  +-- config.py                # Application configuration
  +-- engagement_context.py    # Engagement state management
  +-- engagement_store.py      # Engagement persistence
  +-- storage.py               # JSON storage backend
  +-- tool_runner.py           # Async tool execution
  +-- tool_registry.py         # Tool configurations
  +-- evidence.py              # Evidence management
  +-- logging_config.py        # Logging configuration
  +-- learning.py              # Learning store exports
  |
  +-- parsers/
  |     +-- __init__.py
  |     +-- base.py            # Base parser class
  |     +-- nmap_parser.py     # Nmap output parser
  |     +-- crackmapexec_parser.py  # CrackMapExec parser
  |     +-- ffuf_parser.py     # FFUF output parser
  |
  +-- tools/
  |     +-- __init__.py
  |     +-- registry.py        # Tool registry implementation
  |     +-- selector.py        # Tool selection logic
  |
  +-- tasks/
  |     +-- __init__.py
  |     +-- network_discovery.py  # Network discovery task
  |     +-- port_scan.py       # Port scanning task
  |     +-- smb_enum.py        # SMB enumeration task
  |     +-- web_enum.py        # Web enumeration task
  |     +-- ffuf_enum.py       # Directory fuzzing task
  |     +-- kerberos_enum.py   # Kerberos enumeration task
  |
  +-- validators/
  |     +-- __init__.py
  |     +-- finding_validator.py  # Finding validation
  |     +-- reviewer.py        # Finding review logic
  |
  +-- learning/
        +-- __init__.py
        +-- store.py           # Rejection rule storage
        +-- pattern_matcher.py # Pattern matching logic

tests/
  +-- test_*.py                # Unit tests

docs/
  +-- architecture.md          # This document
  +-- cli.md                   # CLI documentation

evidence/                      # Evidence storage (generated)
output/                        # Output files (generated)
.pentest_workflow/             # User config and rules (generated)
```

---

## Data Models

### Core Models

```
Engagement
  |
  +-- id: str
  +-- name: str
  +-- scope: Scope
  +-- state: EngagementState
  +-- hosts_discovered: list[str]
  +-- findings: list[Finding]
  +-- tasks: list[Task]
  +-- started_at: datetime
  +-- completed_at: datetime

Finding
  |
  +-- id: str
  +-- title: str
  +-- description: str
  +-- severity: FindingSeverity
  +-- confidence: float
  +-- status: FindingStatus
  +-- affected_hosts: list[str]
  +-- evidence: Evidence
  +-- validation: Validation

Task
  |
  +-- id: str
  +-- type: TaskType
  +-- status: TaskStatus
  +-- tool: str
  +-- command: str
  +-- evidence_path: str
  +-- dependencies: list[str]

ToolResult
  |
  +-- tool: str
  +-- command: str
  +-- exit_code: int
  +-- stdout: str
  +-- stderr: str
  +-- duration_seconds: float
  +-- success: bool
```

### Supporting Models

```
Scope
  +-- networks: list[str]     # CIDR notation
  +-- excluded: list[str]     # Excluded hosts

Evidence
  +-- terminal_output: str    # Path to output file
  +-- command: str            # Command executed
  +-- sha256: str             # Hash for integrity
  +-- screenshot: str         # Optional screenshot path
  +-- raw_output: str         # Raw output content

Validation
  +-- method: ValidationMethod
  +-- result: ValidationResult
  +-- timestamp: datetime
  +-- details: str
  +-- confidence: float

LearnedRule
  +-- id: str
  +-- pattern: str
  +-- trigger: Trigger
  +-- action: RuleAction
  +-- reason: str
  +-- times_applied: int
  +-- times_correct: int

Trigger
  +-- finding_type: str
  +-- host_pattern: str
  +-- tool_output_pattern: str
  +-- severity: FindingSeverity
  +-- custom_conditions: dict
```

---

## Configuration

### Application Configuration

```python
class AppConfig(BaseModel):
    app: AppConfiguration
    tools: ToolPreferences
    output: OutputPreferences
    engagement: EngagementDefaults
    logging: LoggingConfig
```

### Default Values

| Setting | Default | Description |
|---------|---------|-------------|
| max_concurrent_tasks | 5 | Maximum parallel tasks |
| timeout_seconds | 3600 | Default task timeout |
| output_dir | ./output | Output file directory |
| evidence_dir | ./evidence | Evidence storage directory |
| auto_validate_findings | True | Auto-validate new findings |
| verbose | False | Verbose output mode |

---

## Error Handling

### Exception Hierarchy

```
Exception
  |
  +-- StorageError
  |     +-- StorageCorruptedError
  |
  +-- OrchestratorError
        +-- PhaseTransitionError
        +-- TaskExecutionError
  |
  +-- ParserError
        +-- MalformedOutputError
  |
  +-- RejectionRuleError
        +-- RejectionRuleSchemaError
  |
  +-- ToolTimeoutError
  +-- ToolNotFoundError
  +-- ConfigError
```

### Recovery Mechanism

1. **Task Retry**: Failed tasks are retried up to `max_retries` times
2. **State Recovery**: Orchestrator can recover from ERROR state
3. **Atomic Writes**: Storage uses atomic operations to prevent corruption
4. **Integrity Verification**: Evidence hashes detect tampering

---

## Extending the System

### Adding a New Tool

1. Add tool configuration to `MVP_TOOLS` in `tool_registry.py`
2. Create parser in `parsers/` directory
3. Add task type mapping in `tools/selector.py`
4. Create task handler in `tasks/` directory

### Adding a New Parser

1. Create new parser class extending `FindingParser`
2. Implement `parse()` and `can_parse()` methods
3. Register parser in `parsers/__init__.py`

### Adding a New Phase

1. Add phase to `Phase` enum in `engagement_context.py`
2. Update `VALID_PHASE_TRANSITIONS` mapping
3. Implement phase-specific logic in orchestrator

---

*Documentation generated for Pentest Workflow v0.1.0*
