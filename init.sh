#!/bin/bash

# CTF AutoPwn Development Environment Setup Script
# This script checks for Docker and starts the development services

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Function to print colored messages
print_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

print_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Print banner
echo ""
echo "=========================================="
echo "   CTF AutoPwn - Dev Environment"
echo "=========================================="
echo ""

# Check if Docker is installed
print_info "Checking for Docker installation..."
if ! command -v docker &> /dev/null; then
    print_error "Docker is not installed!"
    echo ""
    echo "To install Docker, visit: https://docs.docker.com/get-docker/"
    echo "Or on Kali/Debian: sudo apt install docker.io docker-compose"
    exit 1
fi

print_info "Docker is installed: $(docker --version)"

# Check if Docker Compose is available
if command -v docker-compose &> /dev/null; then
    print_info "Docker Compose is installed: $(docker-compose --version)"
    COMPOSE_CMD="docker-compose"
elif docker compose version &> /dev/null; then
    print_info "Docker Compose plugin is installed: $(docker compose version)"
    COMPOSE_CMD="docker compose"
else
    print_error "Docker Compose is not installed!"
    echo "Install it with: sudo apt install docker-compose"
    exit 1
fi

# Check if Docker daemon is running
print_info "Checking if Docker daemon is running..."
if ! docker info &> /dev/null; then
    print_error "Docker daemon is not running!"
    echo "Start it with: sudo systemctl start docker"
    exit 1
fi

print_info "Docker daemon is running"

# Check if docker-compose.yml exists
if [ ! -f "docker-compose.yml" ]; then
    print_warn "docker-compose.yml not found - services may not be available"
fi

echo ""
print_info "Starting CTF AutoPwn development environment..."
echo ""

# Start services if docker-compose.yml exists
if [ -f "docker-compose.yml" ]; then
    print_info "Building and starting Docker containers..."
    $COMPOSE_CMD up --build -d
    echo ""
    print_info "Services started successfully!"
    echo ""
    echo "Available services:"
    echo "  - Web Dashboard: http://localhost:8000"
    echo "  - API Docs:      http://localhost:8000/docs"
    echo ""
    print_info "To view logs, run: $COMPOSE_CMD logs -f"
    print_info "To stop services, run: $COMPOSE_CMD down"
else
    print_warn "No docker-compose.yml found"
    print_info "You can still use the Python CLI directly"
    echo ""
    echo "To install Python dependencies:"
    echo "  pip install -e ."
    echo ""
    echo "To run the CLI:"
    echo "  ctf-autopwn \"Challenge Name\" --file challenge.txt"
fi

echo ""
print_info "Development environment ready!"
echo ""
