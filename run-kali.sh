#!/bin/bash
# Pentest Workflow - Kali Docker Container Manager

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Print banner
echo -e "${BLUE}╔════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BLUE}║         Pentest Workflow - Kali Linux Container           ║${NC}"
echo -e "${BLUE}╚════════════════════════════════════════════════════════════╝${NC}"
echo ""

# Function to show usage
usage() {
    echo -e "${GREEN}Usage:${NC} $0 [command]"
    echo ""
    echo -e "${YELLOW}Commands:${NC}"
    echo "  build       - Build the Kali Docker image"
    echo "  run         - Run the container in interactive mode"
    echo "  scan        - Run a network scan (requires network range)"
    echo "  dashboard   - Start the web dashboard"
    echo "  stop        - Stop all running containers"
    echo "  clean       - Remove all containers and images"
    echo "  help        - Show this help message"
    echo ""
    echo -e "${YELLOW}Examples:${NC}"
    echo "  $0 build"
    echo "  $0 run"
    echo "  $0 scan 192.168.1.0/24"
    echo "  $0 dashboard"
}

# Function to build the Docker image
build_image() {
    echo -e "${GREEN}📦 Building Kali Docker image...${NC}"
    docker-compose build
    echo -e "${GREEN}✅ Build complete!${NC}"
}

# Function to run the container interactively
run_container() {
    echo -e "${GREEN}🚀 Starting Kali container...${NC}"
    docker-compose run --rm pentest-workflow
}

# Function to run a network scan
run_scan() {
    if [ -z "$1" ]; then
        echo -e "${RED}❌ Error: Please provide a network range${NC}"
        echo -e "${YELLOW}Example: $0 scan 192.168.1.0/24${NC}"
        exit 1
    fi

    NETWORK="$1"
    echo -e "${GREEN}🔍 Scanning network: ${NETWORK}${NC}"

    docker-compose run --rm pentest-workflow bash -c "
        cd /app &&
        python3 -m pentest_workflow.cli init --name \"Network Scan\" --type network --scope \"${NETWORK}\" &&
        python3 -m pentest_workflow.cli run &&
        python3 -m pentest_workflow.cli status &&
        python3 -m pentest_workflow.cli report
    "
}

# Function to start the dashboard
start_dashboard() {
    echo -e "${GREEN}🌐 Starting dashboard on http://localhost:8000${NC}"
    docker-compose --profile dashboard up dashboard
}

# Function to stop containers
stop_containers() {
    echo -e "${YELLOW}🛑 Stopping all containers...${NC}"
    docker-compose down
    echo -e "${GREEN}✅ Containers stopped${NC}"
}

# Function to clean up everything
clean_all() {
    echo -e "${RED}⚠️  This will remove all containers and images${NC}"
    read -p "Are you sure? (y/N) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}🧹 Cleaning up...${NC}"
        docker-compose down -v --rmi all
        echo -e "${GREEN}✅ Cleanup complete${NC}"
    else
        echo -e "${YELLOW}Cancelled${NC}"
    fi
}

# Main script logic
case "${1:-help}" in
    build)
        build_image
        ;;
    run)
        run_container
        ;;
    scan)
        run_scan "$2"
        ;;
    dashboard)
        start_dashboard
        ;;
    stop)
        stop_containers
        ;;
    clean)
        clean_all
        ;;
    help|--help|-h)
        usage
        ;;
    *)
        echo -e "${RED}❌ Unknown command: $1${NC}"
        echo ""
        usage
        exit 1
        ;;
esac
