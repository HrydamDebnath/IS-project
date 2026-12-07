"""server.py - FastAPI app (preferred) with a stdlib fallback so the demo runs anywhere.

    pip install -r requirements.txt
    uvicorn server:app --port 8000        # or:  python server.py
    open http://127.0.0.1:8000   (after building the frontend)
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from api import Service

DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
NOT_BUILT = (b"<h1>TaintGate API is running</h1><p>The React console is not built yet. Run <code>cd frontend &amp;&amp; npm install &amp;&amp; npm run build</code>, "
             b"or use <code>npm run dev</code> and open http://localhost:5173.</p>")
MIME = {".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml",
        ".map": "application/json", ".json": "application/json", ".ico": "image/x-icon", ".woff2": "font/woff2"}
SERVICE = Service()

try:
    from fastapi import FastAPI, Request
    from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
    from fastapi.staticfiles import StaticFiles

    app = FastAPI(title="TaintGate", description="Reference monitor with a forward-only key ratchet")
    if (DIST / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")

    @app.get("/")
    def index():
        index_file = DIST / "index.html"
        return FileResponse(index_file) if index_file.exists() else HTMLResponse(NOT_BUILT)

    @app.api_route("/api/{rest:path}", methods=["GET", "POST"])
    async def api(rest: str, request: Request):
        body = {}
        if request.method == "POST":
            try:
                body = await request.json()
            except Exception:
                body = {}
        status, obj = SERVICE.dispatch(request.method, "/api/" + rest, dict(request.query_params), body)
        return JSONResponse(obj, status_code=status)
except ImportError:                      # FastAPI not installed: stdlib server with identical routes
    app = None


def _stdlib_server(port: int):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class H(BaseHTTPRequestHandler):
        def _send(self, status, data, ctype="application/json"):
            raw = data if isinstance(data, bytes) else json.dumps(data).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self, method):
            u = urlparse(self.path)
            if method == "GET" and not u.path.startswith("/api/"):
                rel = "index.html" if u.path in ("/", "") else u.path.lstrip("/")
                f = (DIST / rel).resolve()
                if DIST in f.parents and f.is_file():
                    return self._send(200, f.read_bytes(), MIME.get(f.suffix, "application/octet-stream"))
                if rel == "index.html":
                    return self._send(200, NOT_BUILT, "text/html; charset=utf-8")
                return self._send(404, {"error": "not found"})
            body = {}
            if method == "POST":
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}") if n else {}
            status, obj = SERVICE.dispatch(method, u.path, dict(parse_qsl(u.query)), body)
            self._send(status, obj)

        def do_GET(self): self._handle("GET")
        def do_POST(self): self._handle("POST")
        def log_message(self, *a): pass

    srv = ThreadingHTTPServer(("127.0.0.1", port), H)
    print(f"TaintGate (stdlib fallback) on http://127.0.0.1:{port}")
    srv.serve_forever()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    if app is not None:
        import uvicorn
        uvicorn.run(app, host="127.0.0.1", port=port)
    else:
        _stdlib_server(port)
