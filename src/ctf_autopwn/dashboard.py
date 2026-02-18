"""
CTF AutoPwn Web Dashboard
"""

from fastapi import FastAPI, UploadFile, File, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from typing import Optional, List
import asyncio
import json
from ctf_autopwn.orchestrator import CTFSolverOrchestrator
from ctf_autopwn.solvers import Challenge, ChallengeType


app = FastAPI(title="CTF AutoPwn", version="0.1.0")
orchestrator = CTFSolverOrchestrator()


class ChallengeRequest(BaseModel):
    name: str
    url: Optional[str] = None
    host: Optional[str] = None
    port: Optional[int] = None
    category: Optional[str] = None
    flag_format: Optional[str] = None
    description: Optional[str] = None


class JobResponse(BaseModel):
    job_id: str
    status: str
    message: str


# Active jobs storage
active_jobs: dict[str, dict] = {}
websocket_connections: List[WebSocket] = []


@app.get("/", response_class=HTMLResponse)
async def index():
    """Serve the dashboard HTML."""
    return """
<!DOCTYPE html>
<html>
<head>
    <title>CTF AutoPwn</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0d1117; color: #c9d1d9; }
        .container { max-width: 1200px; margin: 0 auto; padding: 20px; }
        h1 { color: #58a6ff; margin-bottom: 20px; }
        .card { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 20px; margin-bottom: 20px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #8b949e; font-size: 14px; }
        input, select, textarea { width: 100%; padding: 8px 12px; background: #0d1117; border: 1px solid #30363d; border-radius: 6px; color: #c9d1d9; font-size: 14px; }
        input:focus, select:focus, textarea:focus { outline: none; border-color: #58a6ff; }
        button { background: #238636; color: white; border: none; padding: 10px 20px; border-radius: 6px; cursor: pointer; font-size: 14px; }
        button:hover { background: #2ea043; }
        button:disabled { background: #30363d; cursor: not-allowed; }
        .progress { height: 4px; background: #30363d; border-radius: 2px; overflow: hidden; margin-top: 10px; }
        .progress-bar { height: 100%; background: #238636; transition: width 0.3s; }
        .flags { margin-top: 20px; }
        .flag { background: #1f6feb; color: white; padding: 5px 10px; border-radius: 4px; display: inline-block; margin-right: 10px; margin-bottom: 10px; font-family: monospace; }
        .log { background: #0d1117; padding: 10px; border-radius: 6px; font-family: monospace; font-size: 12px; max-height: 300px; overflow-y: auto; margin-top: 10px; }
        .log-entry { margin-bottom: 5px; }
        .log-success { color: #238636; }
        .log-error { color: #f85149; }
        .log-info { color: #58a6ff; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🚩 CTF AutoPwn</h1>

        <div class="card">
            <h2>Submit Challenge</h2>
            <form id="challengeForm">
                <div class="form-group">
                    <label>Challenge Name</label>
                    <input type="text" id="name" required>
                </div>
                <div class="form-group">
                    <label>Challenge URL</label>
                    <input type="url" id="url" placeholder="https://">
                </div>
                <div class="form-group">
                    <label>Host</label>
                    <input type="text" id="host" placeholder="challenge.ctf.example.com">
                </div>
                <div class="form-group">
                    <label>Port</label>
                    <input type="number" id="port" placeholder="8888">
                </div>
                <div class="form-group">
                    <label>Category (optional)</label>
                    <select id="category">
                        <option value="">Auto-detect</option>
                        <option value="web">Web</option>
                        <option value="crypto">Crypto</option>
                        <option value="pwn">Pwn</option>
                        <option value="reverse">Reverse</option>
                        <option value="forensics">Forensics</option>
                        <option value="osint">OSINT</option>
                        <option value="misc">Misc</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>Flag Format (optional)</label>
                    <input type="text" id="flag_format" placeholder="flag{...}">
                </div>
                <div class="form-group">
                    <label>Description</label>
                    <textarea id="description" rows="3"></textarea>
                </div>
                <button type="submit" id="submitBtn">🔓 Solve Challenge</button>
            </form>
            <div class="progress" id="progress" style="display:none;">
                <div class="progress-bar" id="progressBar"></div>
            </div>
        </div>

        <div class="card" id="results" style="display:none;">
            <h2>Results</h2>
            <div id="flags" class="flags"></div>
            <div id="log" class="log"></div>
        </div>
    </div>

    <script>
        const ws = new WebSocket('ws://' + location.host + '/ws');
        ws.onmessage = (event) => {
            const data = JSON.parse(event.data);
            if (data.type === 'progress') {
                document.getElementById('progress').style.display = 'block';
                document.getElementById('progressBar').style.width = data.percent + '%';
                addLog(data.message, 'info');
            } else if (data.type === 'result') {
                document.getElementById('results').style.display = 'block';
                if (data.flags.length > 0) {
                    document.getElementById('flags').innerHTML = data.flags.map(f => '<span class="flag">🚩 ' + f + '</span>').join('');
                } else {
                    document.getElementById('flags').innerHTML = '<p>No flags found</p>';
                }
                document.getElementById('submitBtn').disabled = false;
            } else if (data.type === 'error') {
                addLog(data.message, 'error');
                document.getElementById('submitBtn').disabled = false;
            }
        };

        function addLog(message, type = 'info') {
            const log = document.getElementById('log');
            const entry = document.createElement('div');
            entry.className = 'log-entry log-' + type;
            entry.textContent = message;
            log.appendChild(entry);
            log.scrollTop = log.scrollHeight;
        }

        document.getElementById('challengeForm').onsubmit = async (e) => {
            e.preventDefault();
            document.getElementById('submitBtn').disabled = true;
            document.getElementById('results').style.display = 'none';
            document.getElementById('log').innerHTML = '';
            document.getElementById('progress').style.display = 'none';

            const data = {
                name: document.getElementById('name').value,
                url: document.getElementById('url').value || null,
                host: document.getElementById('host').value || null,
                port: document.getElementById('port').value ? parseInt(document.getElementById('port').value) : null,
                category: document.getElementById('category').value || null,
                flag_format: document.getElementById('flag_format').value || null,
                description: document.getElementById('description').value || null
            };

            addLog('Submitting challenge...', 'info');
            const response = await fetch('/api/solve', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            });

            const result = await response.json();
            if (result.job_id) {
                addLog('Job started: ' + result.job_id, 'success');
            } else {
                addLog('Error: ' + result.message, 'error');
                document.getElementById('submitBtn').disabled = false;
            }
        };
    </script>
</body>
</html>
    """


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint for real-time updates."""
    await websocket.accept()
    websocket_connections.append(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        websocket_connections.remove(websocket)


async def broadcast(message: dict):
    """Broadcast message to all connected clients."""
    for ws in websocket_connections:
        try:
            await ws.send_json(message)
        except:
            pass


@app.post("/api/solve")
async def solve_challenge(request: ChallengeRequest):
    """Submit a challenge for solving."""
    import uuid
    job_id = str(uuid.uuid4())[:8]

    category = None
    if request.category:
        category_map = {
            "web": ChallengeType.WEB,
            "crypto": ChallengeType.CRYPTO,
            "pwn": ChallengeType.PWN,
            "reverse": ChallengeType.REVERSE,
            "forensics": ChallengeType.FORENSICS,
            "osint": ChallengeType.OSINT,
            "misc": ChallengeType.MISC,
        }
        category = category_map.get(request.category)

    challenge = Challenge(
        name=request.name,
        url=request.url,
        host=request.host,
        port=request.port,
        category=category or ChallengeType.UNKNOWN,
        flag_format=request.flag_format
    )

    active_jobs[job_id] = {"challenge": challenge, "status": "running"}

    # Run solver in background
    asyncio.create_task(run_solver(job_id, challenge))

    return JobResponse(job_id=job_id, status="started", message="Solver started")


async def run_solver(job_id: str, challenge: Challenge):
    """Run the solver and send updates."""
    try:
        await broadcast({"type": "progress", "percent": 10, "message": "Classifying challenge..."})

        result = await orchestrator.solve(challenge)

        await broadcast({
            "type": "result",
            "job_id": job_id,
            "success": result.success,
            "flags": result.flags,
            "solver": result.solver
        })
    except Exception as e:
        await broadcast({"type": "error", "job_id": job_id, "message": str(e)})


@app.get("/api/jobs")
async def list_jobs():
    """List all jobs."""
    return {"jobs": active_jobs}


@app.get("/api/job/{job_id}")
async def get_job(job_id: str):
    """Get job status."""
    if job_id in active_jobs:
        return active_jobs[job_id]
    return {"error": "Job not found"}


async def launch_dashboard():
    """Launch the web dashboard."""
    import uvicorn
    config = uvicorn.Config(app, host="0.0.0.0", port=8000, log_level="info")
    server = uvicorn.Server(config)
    await server.serve()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
