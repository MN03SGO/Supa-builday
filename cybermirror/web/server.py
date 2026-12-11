"""Serve the web interface on loopback without exposing project files."""
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
from urllib.parse import urlsplit

from cybermirror.integrations.supabase import config

ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}


def create_server(port: int = 8765) -> ThreadingHTTPServer:
    """Create a loopback-only server using validated public Supabase settings."""
    url, key = config()
    # The configured origin is also used in CSP; reject policy delimiters.
    if not re.fullmatch(r"https://[A-Za-z0-9.-]+(?::443)?", url, re.IGNORECASE):
        from cybermirror.integrations.supabase import SupabaseError
        raise SupabaseError("SUPABASE_URL must be an HTTPS hostname for the web interface")
    assets = {path: (files("cybermirror.web").joinpath("static", name).read_bytes(), content_type)
              for path, (name, content_type) in ASSETS.items()}
    public_config = json.dumps({"url": url, "key": key}).encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        server_version = "CyberMirror"
        sys_version = ""

        def do_GET(self):
            allowed_hosts = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
            if self.headers.get("Host", "").lower() not in allowed_hosts:
                self._respond(400, b"Invalid host", "text/plain; charset=utf-8")
                return
            path = urlsplit(self.path).path
            if path == "/config.json":
                self._respond(200, public_config, "application/json; charset=utf-8")
            elif path in assets:
                self._respond(200, *assets[path])
            else:
                self._respond(404, b"Not found", "text/plain; charset=utf-8")

        def _respond(self, status: int, content: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Cross-Origin-Resource-Policy", "same-origin")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", f"default-src 'self'; connect-src 'self' {url}; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
            self.end_headers()
            self.wfile.write(content)

        def log_message(self, format, *args):
            # Do not log URLs or request headers, which may contain sensitive information.
            pass

    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    return server
