"""
Playwright tests for the Pentest Workflow Dashboard.

These tests verify the web dashboard API and WebSocket functionality.
"""

import asyncio
import pytest
from playwright.async_api import async_playwright, Page, Browser
import json


@pytest.mark.asyncio
async def test_dashboard_api_root():
    """Test the dashboard API root endpoint."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/")

    assert response.status_code == 200
    data = response.json()
    assert data["name"] == "Pentest Workflow Dashboard API"
    assert data["version"] == "0.2.0"
    assert "endpoints" in data


@pytest.mark.asyncio
async def test_dashboard_status_endpoint():
    """Test the dashboard status endpoint."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/api/status")

    assert response.status_code == 200
    data = response.json()
    assert "status" in data
    assert data["status"] == "running"


@pytest.mark.asyncio
async def test_dashboard_engagements_list():
    """Test listing engagements via API."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/api/engagements")

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)


@pytest.mark.asyncio
async def test_dashboard_findings_list():
    """Test listing findings via API."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/api/findings")

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)


@pytest.mark.asyncio
async def test_dashboard_tasks_list():
    """Test listing tasks via API."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient

    client = TestClient(app)
    response = client.get("/api/tasks")

    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)


@pytest.mark.playwright
async def test_dashboard_with_browser():
    """Test the dashboard with actual Playwright browser."""
    from pentest_workflow.dashboard import app
    from fastapi.testclient import TestClient
    import threading
    import time
    from fastapi import FastAPI
    import uvicorn

    # Find available port
    import socket
    def find_free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('', 0))
            s.listen(1)
            port = s.getsockname()[1]
        return port

    port = find_free_port()
    base_url = f"http://localhost:{port}"

    # Run server in background thread
    def run_server():
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="error")

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    time.sleep(2)  # Give server time to start

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page()

        # Test API root
        response = await page.request.get(f"{base_url}/")
        assert response.ok
        data = await response.json()
        assert data["name"] == "Pentest Workflow Dashboard API"

        # Test status endpoint
        response = await page.request.get(f"{base_url}/api/status")
        assert response.ok
        data = await response.json()
        assert data["status"] == "running"

        # Test engagements endpoint
        response = await page.request.get(f"{base_url}/api/engagements")
        assert response.ok
        data = await response.json()
        assert isinstance(data, list)

        await browser.close()


@pytest.mark.playwright
async def test_dashboard_websocket_connection():
    """Test WebSocket connection to dashboard."""
    from pentest_workflow.dashboard import app
    import threading
    import time
    import socket

    def find_free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('', 0))
            s.listen(1)
            port = s.getsockname()[1]
        return port

    port = find_free_port()
    ws_url = f"ws://localhost:{port}/ws"

    # Run server in background thread
    def run_server():
        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=port, log_level="error")

    server_thread = threading.Thread(target=run_server, daemon=True)
    server_thread.start()
    time.sleep(2)  # Give server time to start

    async with async_playwright() as p:
        browser = await p.chromium.launch()
        page = await browser.new_page()

        # Connect to WebSocket
        ws = await page.evaluate_handle(f"""
            new Promise((resolve) => {{
                const ws = new WebSocket('{ws_url}');
                ws.onopen = () => resolve(ws);
                ws.onerror = (e) => console.error('WebSocket error:', e);
            }})
        """)

        # Send ping message
        await page.evaluate(f"""
            new Promise((resolve) => {{
                const ws = new WebSocket('{ws_url}');
                ws.onopen = () => {{
                    ws.send(JSON.stringify({{type: 'ping'}}));
                    ws.onmessage = (event) => {{
                        const data = JSON.parse(event.data);
                        if (data.type === 'pong') resolve(data.type);
                    }};
                }};
            }})
        """)

        await browser.close()
