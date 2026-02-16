# Dockerfile for Pentest Workflow
FROM python:3.14-slim

# Set metadata
LABEL maintainer="ViperBlackSkull"
LABEL description="Pentest Workflow - Autonomous Security Testing Tool"

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    nmap \
    curl \
    wget \
    git \
    build-essential \
    libssl-dev \
    libffi-dev \
    python3-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first (for caching)
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt \
    cryptography fastapi uvicorn websockets httpx

# Install security tools
RUN pip install --no-cache-dir \
    fastapi \
    uvicorn \
    websockets \
    httpx

# Copy application code
COPY src/ /app/src/
COPY pyproject.toml ./

# Install package in development mode
RUN pip install -e .

# Create directories
RUN mkdir -p /app/output /app/evidence /root/.pentest-workflow

# Set environment variables
ENV PYTHONPATH=/app/src
ENV PW_DATA_DIR=/root/.pentest-workflow

# Expose dashboard port
EXPOSE 8000

# Default command
CMD ["python", "-m", "pentest_workflow.cli", "--help"]
