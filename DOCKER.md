# Running Pentest Workflow in Docker

## Quick Start

### 1. Build the Docker image

```bash
docker build -t pentest-workflow .
```

### 2. Run the container

```bash
# Run status command
docker run --rm --network host pentest-workflow python -m pentest_workflow.cli status

# Initialize an engagement
docker run --rm --network host -v $(pwd)/output:/app/output pentest-workflow \
    python -m pentest_workflow.cli init --name "Docker Test" --scope 192.168.1.1

# Run a scan
docker run --rm --network host -v $(pwd)/output:/app/output \
    pentest-workflow python -m pentest_workflow.cli run
```

### 3. Using Docker Compose (Recommended)

```bash
# Initialize an engagement
docker-compose run pentest-workflow python -m pentest_workflow.cli init \
    --name "Docker Test" --scope 192.168.1.0/24

# Run scan
docker-compose run pentest-workflow python -m pentest_workflow.cli run

# Check status
docker-compose run pentest-workflow python -m pentest_workflow.cli status

# Start dashboard
docker-compose --profile dashboard up dashboard
```

## Important Notes

### Network Mode
The container uses `--network host` to access your local network. This is required for network scanning.

### Privileged Mode
Some security tools require privileged mode for certain operations.

### Volumes
- `./output` - Scan results and reports
- `pentest-data` - Persistent engagement data (Docker volume)

### Environment Variables
- `PW_MASTER_PASSWORD` - Password for credential encryption (default: change this!)

## Examples

### Scan your local network

```bash
# Scan your router
docker-compose run pentest-workflow python -m pentest_workflow.cli \
    init --name "Router Scan" --scope 192.168.1.1

# Scan entire network
docker-compose run pentest-workflow python -m pentest_workflow.cli \
    init --name "Full Network" --scope 192.168.1.0/24

# Run the scan
docker-compose run pentest-workflow python -m pentest_workflow.cli run
```

### Start the web dashboard

```bash
docker-compose --profile dashboard up dashboard
```

Dashboard will be available at: http://localhost:8000

### Add credentials

```bash
docker-compose run -e PW_MASTER_PASSWORD="your-password" pentest-workflow \
    python -m pentest_workflow.cli credentials add \
    --name "Test" --type username_password \
    --purpose smb --username user --password pass
```

## Troubleshooting

### Permission denied
```bash
# Make sure output directory exists and is writable
mkdir -p output evidence
chmod 777 output evidence
```

### Network not accessible
```bash
# Make sure to use --network host
docker run --rm --network host pentest-workflow ...
```

### Tools not found in container
```bash
# Rebuild the image
docker-compose build --no-cache
```

## Cleanup

```bash
# Stop containers
docker-compose down

# Remove volumes (deletes all engagement data)
docker-compose down -v

# Remove images
docker rmi pentest-workflow
```
