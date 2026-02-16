# Testing Guide for Pentest Workflow

## Quick Start - Test on Your Local Network

### 1. Install Dependencies

```bash
# Activate virtual environment
source .venv/bin/activate

# Install required packages
pip install -r requirements.txt
```

### 2. Test CLI Commands

```bash
# Test help command
python -m pentest_workflow.cli --help

# Test version
python -m pentest_workflow.cli --version

# Test status (no engagement needed)
python -m pentest_workflow.cli status
```

### 3. Create a Test Engagement

```bash
# Initialize a new engagement for your local network
python -m pentest_workflow.cli init \
    --network 192.168.1.0/24 \
    --name "Local Network Test"

# Or use a single host
python -m pentest_workflow.cli init \
    --network 192.168.1.1 \
    --name "Single Host Test"
```

### 4. Run Enumeration (Safe Tests)

```bash
# Start the engagement (will run uncredentialed scans)
python -m pentest_workflow.cli run

# Check status while running
python -m pentest_workflow.cli status

# View findings
python -m pentest_workflow.cli findings
```

### 5. Generate Report

```bash
# Generate a markdown report
python -m pentest_workflow.cli report

# Export findings to JSON
python -m pentest_workflow.cli export --format json
```

### 6. Test Credential Management

```bash
# Set a master password for credential encryption
export PW_MASTER_PASSWORD="your-secure-password"

# Add a credential (use your own test credentials)
python -m pentest_workflow.cli credentials add \
    --name "Test SMB Creds" \
    --type username_password \
    --purpose smb \
    --username testuser \
    --password testpass \
    --domain TESTDOMAIN

# List credentials
python -m pentest_workflow.cli credentials list

# Add credentials via interactive mode
python -m pentest_workflow.cli credentials add --interactive
```

### 7. Start Web Dashboard

```bash
# Start the dashboard server
python -m pentest_workflow.cli dashboard --port 8000

# Or start in background
python -m pentest_workflow.cli dashboard --port 8000 --background

# Dashboard will be available at:
# http://localhost:8000
# http://127.0.0.1:8000
```

### 8. Test Dashboard with Playwright

```bash
# Install Playwright browsers
playwright install chromium

# Run dashboard tests
python -m pytest tests/test_dashboard.py -v
```

## Safe Testing Targets

### Your Own Network
- **Router**: 192.168.1.1 (or your gateway)
- **Your computer**: 192.168.1.x (your IP)
- **Test VM**: Set up a VM with vulnerabilities to test

### Home Lab
- Use old computers as test targets
- Set up a Kali VM as target
- Use Metasploitable3 for testing

## What Each Test Does

### Network Discovery
- Scans for alive hosts using ICMP
- Safe: Just ping scans

### SMB Enumeration
- Checks for SMB services (port 445)
- Identifies signing status
- Safe: Read-only operations

### Web Enumeration
- Checks for web servers (port 80, 443)
- Identifies server types
- Safe: Just HTTP headers

### Port Scanning
- Scans common ports
- Identifies open ports
- Safe: Just port connection attempts

## Safety Tips

1. **Only scan networks you own or have permission to test**
2. **Start with single host tests** before scanning whole networks
3. **Use dry-run mode** to preview what will happen:
   ```bash
   python -m pentest_workflow.cli run --dry-run
   ```
4. **Check your local firewall rules** before scanning

## Troubleshooting

### Import Errors
```bash
# Reinstall in development mode
pip install -e .
```

### Permission Denied
```bash
# Some tools require root/sudo
sudo python -m pentest_workflow.cli run
```

### Tools Not Found
```bash
# The tool installer should auto-install, but manually:
sudo apt install nmap crackmapexec
```

### Dashboard Won't Start
```bash
# Check if port is already in use
lsof -i :8000

# Use different port
python -m pentest_workflow.cli dashboard --port 8080
```

## Test Results Location

- **Engagements**: `~/.pentest-workflow/engagements/`
- **Evidence**: `~/.pentest-workflow/evidence/`
- **Credentials**: `~/.pentest-workflow/credentials.json`
- **Logs**: `~/.pentest-workflow/logs/`
- **Reports**: `output/` directory in engagement folder
