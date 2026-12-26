"""Local, read-only Linux network dashboard."""
import argparse
import errno
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


ROOT = Path(__file__).resolve().parent
KEY = secrets.token_urlsafe(32)
LOCK = threading.Lock()
CACHE = {}


def binary():
    if "UNI_BINARY" in os.environ:
        return Path(os.environ["UNI_BINARY"])
    paths = [ROOT / "target" / mode / "uni" for mode in ("release", "debug")]
    candidates = [path for path in paths if path.is_file()]
    if not candidates:
        raise RuntimeError("Build the UNI core with cargo build --locked first")
    return max(candidates, key=lambda path: path.stat().st_mtime)


def native(*args):
    try:
        proc = subprocess.run([binary(), *args, "--format", "json"], timeout=22,
                              capture_output=True, text=True)
    except subprocess.TimeoutExpired:
        raise RuntimeError("UNI collector timed out") from None
    if proc.returncode:
        raise RuntimeError(json.loads(proc.stdout or "{}").get("error", "UNI collector failed"))
    return json.loads(proc.stdout)


def traffic():
    rx = tx = 0
    for line in Path("/proc/net/dev").read_text().splitlines()[2:]:
        interface, fields = line.rsplit(":", 1)
        if interface.strip() != "lo":
            values = fields.split()
            rx += int(values[0])
            tx += int(values[8])
    return [time.monotonic(), rx, tx]


SOURCES = {name: (lambda cmd=name: native(cmd)) for name in
           ("inet", "workloads", "interfaces", "routes", "dns", "firewall", "containers",
            "vpn", "namespaces", "topology", "diagnose", "security")}
SOURCES.update(unix=lambda: native("sockets"), traffic=traffic,
               dockercheck=lambda: native("diagnose", "--target", "docker"))


def collect(name):
    with LOCK:
        if name in CACHE and time.monotonic() - CACHE[name][0] < 1:
            return CACHE[name][1]
    try:
        result = {"data": SOURCES[name](), "at": time.time()}
    except (RuntimeError, OSError, ValueError, KeyError, TypeError) as exc:
        result = {"error": str(exc) if isinstance(exc, RuntimeError) else
                  f"Cannot read {name} ({type(exc).__name__})"}
    with LOCK:
        CACHE[name] = time.monotonic(), result
    return result


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.headers.get("Host") != self.server.authority:
            return self.send_error(403)
        assets = {"/firewall.js": ("firewall.js", "text/javascript"), "/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
                  "/style.css": ("style.css", "text/css")}
        if self.path in assets:
            filename, mime = assets[self.path]
            body = (ROOT / filename).read_bytes()
        elif self.path.startswith("/api/") and self.path[5:] in SOURCES:
            if not secrets.compare_digest(self.headers.get("Authorization", "").encode(),
                                          f"Bearer {KEY}".encode()):
                return self.send_error(401)
            mime = "application/json"
            body = json.dumps(collect(self.path[5:])).encode()
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--strict-port", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    if os.geteuid() == 0:
        sys.exit("Run as a regular user, without sudo.")
    binary()
    if args.strict_port and not args.port:
        parser.error("--strict-port requires a nonzero --port")
    try:
        server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        if args.strict_port or not args.port or exc.errno != errno.EADDRINUSE:
            raise
        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        print(f"127.0.0.1:{args.port} is busy. Using 127.0.0.1:{server.server_port} instead.", file=sys.stderr)
    with server:
        server.authority = f"127.0.0.1:{server.server_port}"
        url = f"http://{server.authority}/#{KEY}"
        print("Private session link (do not share):", url, flush=True)
        if not args.no_browser:
            webbrowser.open(url)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
