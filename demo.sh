#!/bin/bash
#
# Pentest Workflow - End-to-End Demo Script
#
# This script demonstrates all MVP features of the pentest-workflow tool.
# It creates a demo engagement, runs various task types, shows findings,
# and generates reports.
#
# Usage:
#   ./demo.sh              # Run the full demo
#   ./demo.sh --clean      # Clean up demo artifacts and exit
#
# Requirements:
#   - Python 3.10+ with pentest-workflow installed
#   - Virtual environment should be activated
#
# Note: This script uses TEST-NET-1 (192.0.2.0/24) which is a safe,
# documentation-only network range that won't route to actual hosts.

set -e

# ============================================================================
# CONFIGURATION
# ============================================================================

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# Demo configuration
DEMO_NAME="Demo Engagement"
DEMO_SCOPE="192.0.2.0/24"  # TEST-NET-1 - safe for documentation
DEMO_TYPE="network"
DEMO_DIR="./demo_output"

# CLI command
CLI_CMD=".venv/bin/python -m pentest_workflow.cli"

# ============================================================================
# HELPER FUNCTIONS
# ============================================================================

print_banner() {
    echo ""
    echo -e "${CYAN}╔════════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${CYAN}║        ${BOLD}Pentest Workflow - End-to-End Demo${NC}${CYAN}                      ║${NC}"
    echo -e "${CYAN}╚════════════════════════════════════════════════════════════════╝${NC}"
    echo ""
}

print_section() {
    echo ""
    echo -e "${BLUE}══════════════════════════════════════════════════════════════════${NC}"
    echo -e "${BLUE}  ${BOLD}$1${NC}"
    echo -e "${BLUE}══════════════════════════════════════════════════════════════════${NC}"
    echo ""
}

print_step() {
    echo -e "${GREEN}[+]${NC} $1"
}

print_info() {
    echo -e "${YELLOW}[i]${NC} $1"
}

print_warning() {
    echo -e "${RED}[!]${NC} $1"
}

print_command() {
    echo -e "${CYAN}  >${NC} $1"
}

cleanup_demo() {
    print_section "Cleaning Up Demo Artifacts"
    print_step "Removing demo engagement directory..."
    rm -rf "$DEMO_DIR"
    rm -rf ".pentest_workflow"
    print_step "Demo artifacts cleaned up successfully"
    echo ""
    print_info "Demo cleanup complete. You can run './demo.sh' to start fresh."
    exit 0
}

check_prerequisites() {
    print_section "Checking Prerequisites"

    # Check if virtual environment exists
    if [ ! -d ".venv" ]; then
        print_warning "Virtual environment not found!"
        print_info "Running init.sh to set up environment..."
        ./init.sh
    fi
    print_step "Virtual environment found"

    # Check if pentest-workflow is installed
    if ! $CLI_CMD --version &> /dev/null; then
        print_warning "pentest-workflow not properly installed"
        print_info "Please run: pip install -e ."
        exit 1
    fi
    print_step "pentest-workflow CLI available"

    # Check for existing engagement
    if [ -d ".pentest_workflow" ]; then
        print_warning "An engagement already exists in this directory"
        print_info "Use './demo.sh --clean' to remove it first, or the script will overwrite"
    fi
}

# ============================================================================
# DEMO FUNCTIONS
# ============================================================================

demo_init() {
    print_section "Step 1: Initialize a New Engagement"

    print_info "The 'init' command creates a new penetration testing engagement."
    print_info "It sets up the directory structure and configuration files."
    print_info "Using TEST-NET-1 (192.0.2.0/24) - a safe, non-routable network for demos."
    echo ""

    print_command "$CLI_CMD init --name \"$DEMO_NAME\" --scope $DEMO_SCOPE --type $DEMO_TYPE --output-dir $DEMO_DIR --no-check-tools"

    $CLI_CMD init \
        --name "$DEMO_NAME" \
        --scope "$DEMO_SCOPE" \
        --type "$DEMO_TYPE" \
        --output-dir "$DEMO_DIR" \
        --no-check-tools

    print_step "Engagement initialized successfully!"
}

demo_status() {
    print_section "Step 2: Check Engagement Status"

    print_info "The 'status' command shows the current state of the engagement."
    print_info "It displays phase, progress, tasks, findings, and hosts discovered."
    echo ""

    print_command "$CLI_CMD status --detailed"

    $CLI_CMD status --detailed

    print_step "Status check complete!"
}

demo_exec_network_discovery() {
    print_section "Step 3: Network Discovery Task (Reconnaissance)"

    print_info "The 'exec' command executes a single task using natural language."
    print_info "It automatically selects the appropriate tool based on the description."
    print_info "We use --dry-run since our demo target is not a real network."
    echo ""

    print_info "Task: Discover live hosts in the target network"
    print_command "$CLI_CMD exec \"Discover live hosts on $DEMO_SCOPE\" --dry-run"

    $CLI_CMD exec "Discover live hosts on $DEMO_SCOPE" --dry-run || true

    print_step "Network discovery task demonstrated!"
}

demo_exec_port_scan() {
    print_section "Step 4: Port Scan Task (Reconnaissance)"

    print_info "Task: Scan a specific host for open ports"
    print_command "$CLI_CMD exec \"Port scan 192.0.2.1 for open services\" --dry-run"

    $CLI_CMD exec "Port scan 192.0.2.1 for open services" --dry-run || true

    print_step "Port scan task demonstrated!"
}

demo_exec_smb_enum() {
    print_section "Step 5: SMB Enumeration Task (Enumeration)"

    print_info "Task: Enumerate SMB shares on a target"
    print_command "$CLI_CMD exec \"Enumerate SMB shares on 192.0.2.10\" --dry-run"

    $CLI_CMD exec "Enumerate SMB shares on 192.0.2.10" --dry-run || true

    print_step "SMB enumeration task demonstrated!"
}

demo_exec_web_enum() {
    print_section "Step 6: Web Enumeration Task (Enumeration)"

    print_info "Task: Enumerate web technologies on a target URL"
    print_command "$CLI_CMD exec \"Enumerate web technologies on http://192.0.2.20\" --dry-run"

    $CLI_CMD exec "Enumerate web technologies on http://192.0.2.20" --dry-run || true

    print_step "Web enumeration task demonstrated!"
}

demo_exec_dir_fuzz() {
    print_section "Step 7: Directory Fuzzing Task (Enumeration)"

    print_info "Task: Fuzz for hidden directories on a web server"
    print_command "$CLI_CMD exec \"Fuzz directories on http://192.0.2.20\" --dry-run"

    $CLI_CMD exec "Fuzz directories on http://192.0.2.20" --dry-run || true

    print_step "Directory fuzzing task demonstrated!"
}

demo_exec_kerberos() {
    print_section "Step 8: Kerberos Enumeration Task (Enumeration)"

    print_info "Task: Enumerate Kerberos users on a domain"
    print_command "$CLI_CMD exec \"Enumerate Kerberos on dc.demo.local\" --dry-run"

    $CLI_CMD exec "Enumerate Kerberos on dc.demo.local" --dry-run || true

    print_step "Kerberos enumeration task demonstrated!"
}

demo_run_workflow() {
    print_section "Step 9: Run Full Workflow (Dry Run)"

    print_info "The 'run' command executes the full penetration testing workflow."
    print_info "It goes through all phases: reconnaissance, enumeration, etc."
    print_info "Using --dry-run to show what would be executed without actually running."
    echo ""

    print_command "$CLI_CMD run --dry-run -y"

    $CLI_CMD run --dry-run -y || true

    print_step "Workflow preview complete!"
}

demo_report_markdown() {
    print_section "Step 10: Generate Markdown Report"

    print_info "The 'report' command generates a comprehensive report of findings."
    print_info "Reports can be generated in markdown, JSON, HTML, or PDF formats."
    echo ""

    print_command "$CLI_CMD report --format markdown --output $DEMO_DIR/demo-report.md"

    $CLI_CMD report --format markdown --output "$DEMO_DIR/demo-report.md" || true

    if [ -f "$DEMO_DIR/demo-report.md" ]; then
        print_step "Markdown report generated: $DEMO_DIR/demo-report.md"
        echo ""
        print_info "Report preview (first 20 lines):"
        echo ""
        head -20 "$DEMO_DIR/demo-report.md" || true
    else
        print_info "Report would be generated (no findings in demo engagement)"
    fi
}

demo_report_json() {
    print_section "Step 11: Generate JSON Report"

    print_info "JSON format is useful for integrating with other tools."
    print_command "$CLI_CMD report --format json --output $DEMO_DIR/demo-report.json"

    $CLI_CMD report --format json --output "$DEMO_DIR/demo-report.json" || true

    if [ -f "$DEMO_DIR/demo-report.json" ]; then
        print_step "JSON report generated: $DEMO_DIR/demo-report.json"
        echo ""
        print_info "Report preview:"
        echo ""
        cat "$DEMO_DIR/demo-report.json" | head -30 || true
    else
        print_info "Report would be generated (no findings in demo engagement)"
    fi
}

demo_severity_filter() {
    print_section "Step 12: Report with Severity Filtering"

    print_info "The --severity option filters findings by severity level."
    print_info "Multiple severities can be specified."
    print_command "$CLI_CMD report --format markdown --severity Critical --severity High --output $DEMO_DIR/demo-critical-high.md"

    $CLI_CMD report --format markdown --severity Critical --severity High --output "$DEMO_DIR/demo-critical-high.md" || true

    print_step "Severity filtering demonstrated!"
}

demo_list_engagements() {
    print_section "Step 13: List All Engagements"

    print_info "The 'list' command shows all registered engagements."
    print_command "$CLI_CMD list"

    $CLI_CMD list || true

    print_step "Engagement listing complete!"
}

demo_summary() {
    print_section "Demo Summary"

    echo -e "${GREEN}"
    echo "  The demo has showcased the following MVP features:"
    echo ""
    echo "  1. INIT     - Create a new penetration testing engagement"
    echo "  2. STATUS   - View engagement status and progress"
    echo "  3. EXEC     - Execute individual tasks with natural language"
    echo "               - Network discovery (host discovery)"
    echo "               - Port scanning (service enumeration)"
    echo "               - SMB enumeration (Windows shares)"
    echo "               - Web enumeration (technology fingerprinting)"
    echo "               - Directory fuzzing (hidden paths)"
    echo "               - Kerberos enumeration (AD enumeration)"
    echo "  4. RUN      - Execute the full automated workflow"
    echo "  5. REPORT   - Generate findings reports"
    echo "               - Markdown format"
    echo "               - JSON format"
    echo "               - Severity filtering"
    echo "  6. LIST     - View all registered engagements"
    echo ""
    echo -e "${NC}"

    print_info "Files created in $DEMO_DIR/:"
    ls -la "$DEMO_DIR/" 2>/dev/null || print_info "  (No files - demo used dry-run mode)"

    echo ""
    print_info "To clean up demo artifacts, run: ./demo.sh --clean"
    print_info "For more information, see: README.md or --help"
}

# ============================================================================
# MAIN SCRIPT
# ============================================================================

main() {
    # Handle --clean flag
    if [ "$1" == "--clean" ]; then
        cleanup_demo
    fi

    print_banner

    # Run prerequisites check
    check_prerequisites

    echo ""
    print_info "Starting demo... (This will create a demo engagement)"
    print_info "Press Ctrl+C at any time to abort"
    echo ""
    sleep 1

    # Run demo steps
    demo_init
    demo_status
    demo_exec_network_discovery
    demo_exec_port_scan
    demo_exec_smb_enum
    demo_exec_web_enum
    demo_exec_dir_fuzz
    demo_exec_kerberos
    demo_run_workflow
    demo_report_markdown
    demo_report_json
    demo_severity_filter
    demo_list_engagements

    # Show summary
    demo_summary

    echo ""
    print_step "Demo completed successfully!"
}

# Run main function with all arguments
main "$@"
