# Dockerfile for Pentest Workflow using Kali Linux
FROM kalilinux/kali-rolling:latest

# Set metadata
LABEL maintainer="ViperBlackSkull"
LABEL description="Pentest Workflow - Autonomous Security Testing Tool (Kali Linux)"

# Set environment to avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Set working directory
WORKDIR /app

# Update Kali and install system dependencies
RUN apt-get update && apt-get install -y \
    # Python and build essentials
    python3 \
    python3-pip \
    python3-dev \
    python3-venv \
    build-essential \
    libssl-dev \
    libffi-dev \
    git \
    curl \
    wget \
    # Penetration Testing Tools - Network Discovery
    nmap \
    masscan \
    # Penetration Testing Tools - SMB
    smbclient \
    samba-common-bin \
    # Penetration Testing Tools - Web (available in Kali)
    nikto \
    dirb \
    gobuster \
    # Penetration Testing Tools - LDAP
    ldap-utils \
    ldapscripts \
    # Penetration Testing Tools - Other utilities
    jq \
    tree \
    vim \
    nano \
    net-tools \
    # Additional Python packages
    python3-yaml \
    python3-requests \
    python3-click \
    python3-colorama \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
RUN pip3 install --break-system-packages --no-cache-dir --upgrade pip setuptools wheel

# Copy requirements first (for caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip3 install --break-system-packages --no-cache-dir -r requirements.txt \
    cryptography fastapi uvicorn[standard] websockets httpx pydantic

# Install additional security tools
RUN pip3 install --break-system-packages --no-cache-dir \
    fastapi \
    uvicorn[standard] \
    websockets \
    httpx \
    python-nmap \
    annotated-types \
    typing-extensions

# Copy application code
COPY src/ /app/src/
COPY pyproject.toml ./

# Install package in development mode
RUN pip3 install --break-system-packages -e .

# Create directories
RUN mkdir -p /app/output /app/evidence /root/.pentest-workflow

# Set environment variables
ENV PYTHONPATH=/app/src
ENV PW_DATA_DIR=/root/.pentest-workflow
ENV PATH="/app:${PATH}"

# Expose dashboard port
EXPOSE 8000

# Default command - show help
CMD ["python3", "-m", "pentest_workflow.cli", "--help"]
