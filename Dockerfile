# CTF AutoPwn - Autonomous CTF Solver
FROM kalilinux/kali-rolling:latest

LABEL maintainer="ViperBlackSkull"
LABEL description="CTF AutoPwn - Autonomous CTF Challenge Solver"

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

WORKDIR /workspace

# Install Kali tools and dependencies
RUN apt-get update && apt-get install -y \
    # Core tools
    python3 python3-pip python3-dev python3-venv \
    build-essential git curl wget \
    # Pwn tools
    gdb checksec ROPgadget pwtools \
    # Reverse tools
    radare2 objdump strings file \
    # Forensics tools
    binwalk foremost steghide exiftool tshark volatility \
    # Web tools
    sqlmap ffuf gobuster nikto whatweb burpsuite \
    # Crypto tools
    john hashcat \
    # OSINT tools
    theHarvester dnsrecon whois \
    # Network tools
    nmap netcat-openbsd socat \
    # Utilities
    jq vim nano tmux htop tree ripgrep fzf \
    && rm -rf /var/lib/apt/lists/*

# Install Python packages
RUN pip3 install --break-system-packages --no-cache-dir \
    fastapi uvicorn[standard] websockets \
    pydantic httpx aiofiles \
    beautifulsoup4 lxml requests \
    pwntools pycryptodome scapy \
    anthropic \
    && pip3 install --break-system-packages -e .

# Create workspace directories
RUN mkdir -p /workspace/tmp /workspace/tools /workspace/challenges

# Set permissions
RUN chmod 777 /workspace/tmp /workspace/challenges

ENV PYTHONPATH=/workspace/src
ENV PATH="/workspace/tools/bin:$PATH"

EXPOSE 8000

CMD ["python3", "-m", "ctf_autopwn.cli", "--help"]
