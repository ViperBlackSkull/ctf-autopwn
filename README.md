# CTF AutoPwn

Autonomous Capture The Flag challenge solver with Kali Linux tools and web dashboard.

## Features

- **Automated Challenge Classification** - Auto-detects challenge type (web, crypto, pwn, forensics, etc.)
- **Multi-Category Solvers** - Solves various CTF challenge categories:
  - Web (SQL injection, XSS, directory traversal)
  - Cryptography (encoding, ciphers, steganography)
  - Binary Exploitation (pwntools automation)
  - Reverse Engineering (binary analysis)
  - Forensics (PCAP, memory dumps, file carving)
  - OSINT (subdomain enumeration, DNS reconnaissance)
- **Real-time Progress** - WebSocket-based progress updates
- **Web Dashboard** - Submit challenges and track results via browser
- **CLI Interface** - Command-line tool for quick solving
- **Docker-based** - Portable toolkit with all Kali Linux CTF tools

## Quick Start

### Using Docker

```bash
# Build and start the services
cd generations/ctf-autopwn
docker-compose up --build

# Access the dashboard
open http://localhost:8000

# Or use the CLI
docker-compose exec ctf-autopwn ctf-autopwn "My Challenge" --file challenge.txt
```

### Using the CLI

```bash
# Solve a web challenge
ctf-autopwn "Web SQLi" --url http://challenge.example.com

# Solve a crypto challenge
ctf-autopwn "Encoded Flag" --file challenge.txt --category crypto

# Solve a remote pwn challenge
ctf-autopwn "Remote Pwn" --host pwn.ctf.example.com --port 9001

# Solve with timeout
ctf-autopwn "Slow Challenge" --file big_file.enc --timeout 1200
```

### Using the Web Dashboard

1. Navigate to http://localhost:8000
2. Fill in the challenge details:
   - Name
   - URL or file upload
   - Category (optional - auto-detected)
   - Flag format hint (optional)
3. Click "Solve Challenge"
4. Monitor real-time progress
5. View found flags

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   Web Dashboard UI                      │
└─────────────────────────────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────┐
│              CTF Solver Orchestrator                    │
│  ┌───────────────┐  ┌──────────────┐  ┌─────────────┐ │
│  │ Challenge     │  │ Tool         │  │ Flag        │ │
│  │ Classifier    │  │ Executor     │  │ Detector    │ │
│  └───────────────┘  └──────────────┘  └─────────────┘ │
└─────────────────────────────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────┐
│                  Kali Docker Container                  │
│           (CTF Tools + Execution Environment)           │
└─────────────────────────────────────────────────────────┘
```

## Supported Tools

### Web
- sqlmap, ffuf, gobuster, wfuzz, nikto, whatweb, curl

### Crypto
- john, hashcat, steghide, binwalk, exiftool, zsteg

### Pwn
- gdb, checksec, ROPgadget, pwntools

### Reverse
- radare2, objdump, strings, file

### Forensics
- volatility, tshark, foremost, binwalk

### OSINT
- theHarvester, dnsrecon, whois

## Flag Formats

The solver detects common CTF flag formats:
- `flag{...}`
- `FLAG{...}`
- `picoCTF{...}`
- `CS{...}`
- `FLAG: ...`
- And generic `NAME{...}` patterns

## API Endpoints

- `POST /api/solve` - Submit a challenge
- `GET /api/job/{job_id}` - Get job status
- `GET /api/job/{job_id}/flags` - Get found flags
- `GET /api/jobs` - List all jobs
- `POST /api/job/{job_id}/stop` - Stop a running job
- `WS /ws` - WebSocket for real-time updates

## Development

```bash
# Install dependencies
pip install -e .

# Run tests
pytest

# Run with debug logging
LOG_LEVEL=DEBUG ctf-autopwn "Test" --file test.txt
```

## Contributing

Contributions welcome! Areas for improvement:
- Additional solver implementations (pwn, reverse, forensics, OSINT)
- More tool integrations
- Improved exploit generation
- CTF platform integrations (CTFd, etc.)
- Team collaboration features

## License

MIT License - see LICENSE file for details.

## Disclaimer

This tool is intended for:
- Educational purposes
- Authorized security testing
- CTF competitions

Use responsibly and only on challenges you have permission to solve.
