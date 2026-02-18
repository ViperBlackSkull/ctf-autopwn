#!/bin/bash
# Quick script to run the pentest-workflow dashboard in Docker

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

echo -e "${BLUE}================================${NC}"
echo -e "${BLUE}Pentest Workflow Dashboard${NC}"
echo -e "${BLUE}================================${NC}"
echo ""

# Check if Docker is installed
if ! command -v docker &> /dev/null; then
    echo -e "${RED}Error: Docker is not installed${NC}"
    echo "Please install Docker first: https://docs.docker.com/get-docker/"
    exit 1
fi

# Check if Docker image exists
IMAGE_NAME="pentest-workflow-dashboard"
CONTAINER_NAME="pentest-dashboard"

if docker image inspect "$IMAGE_NAME" &> /dev/null; then
    echo -e "${GREEN}✓ Docker image found${NC}"
else
    echo -e "${YELLOW}Building Docker image...${NC}"
    docker build -t "$IMAGE_NAME" -f Dockerfile .
    echo -e "${GREEN}✓ Docker image built${NC}"
fi

# Stop existing container if running
if docker ps -q -f name="$CONTAINER_NAME" | grep -q .; then
    echo -e "${YELLOW}Stopping existing container...${NC}"
    docker stop "$CONTAINER_NAME" &> /dev/null || true
    docker rm "$CONTAINER_NAME" &> /dev/null || true
fi

# Run the dashboard
echo ""
echo -e "${GREEN}Starting dashboard...${NC}"
echo -e "${BLUE}Dashboard will be available at: http://localhost:8000${NC}"
echo -e "${YELLOW}Press Ctrl+C to stop${NC}"
echo ""

docker run -it --rm \
    --name "$CONTAINER_NAME" \
    -p 8000:8000 \
    -v "$(pwd)/output:/app/output" \
    -v "$(pwd)/evidence:/app/evidence" \
    -v "pentest-data:/root/.pentest-workflow" \
    -e PYTHONUNBUFFERED=1 \
    "$IMAGE_NAME" \
    python3 -m pentest_workflow.cli dashboard --host 0.0.0.0 --port 8000
