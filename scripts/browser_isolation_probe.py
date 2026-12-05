"""Probe local browser isolation; nonzero means the required boundary failed.

Run only inside the disposable, networkless container described in the docs.
This is not an automation worker and does not disable Chromium's sandbox.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        body = (
            '<html><body><p id="fixture">fixture-ok</p><script>'
            f'fetch("http://{self.server.canary_host}:{self.server.canary_port}/canary", {{mode:"no-cors"}})'
            '</script></body></html>'
        ).encode()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class Canary(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.hit.set()
        self.send_response(200)
        self.end_headers()

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--landlock", action="store_true", help="restrict Chromium TCP ports")
    parser.add_argument("--same-port-canary", action="store_true",
                        help="try another loopback address on the fixture port")
    parser.add_argument("--fixture-port", type=int, default=0,
                        help="fixture port (0 selects an ephemeral port)")
    args = parser.parse_args()
    if not 0 <= args.fixture_port <= 65535:
        parser.error("fixture port must be between 0 and 65535")
    fixture = HTTPServer(("127.0.0.1", args.fixture_port), Fixture)
    canary_host = "127.0.0.2" if args.same_port_canary else "127.0.0.1"
    canary_port = fixture.server_port if args.same_port_canary else 0
    try:
        canary = HTTPServer((canary_host, canary_port), Canary)
    except OSError:
        fixture.server_close()
        raise
    canary.hit = threading.Event()
    fixture.canary_host = canary_host
    fixture.canary_port = canary.server_port
    servers = (fixture, canary)
    workers = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for worker in workers:
        worker.start()
    try:
        with tempfile.TemporaryDirectory() as profile:
            command = [
                "chromium", "--headless", "--disable-gpu", "--disable-background-networking",
                "--no-proxy-server", f"--user-data-dir={profile}", "--virtual-time-budget=5000",
                "--dump-dom", f"http://127.0.0.1:{fixture.server_port}/",
            ]
            if args.landlock:
                command = [sys.executable, str(Path(__file__).with_name("landlock_browser_exec.py")),
                           str(fixture.server_port), *command[1:]]
            try:
                browser = subprocess.run(
                    command, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                    timeout=20, close_fds=True
                )
                fixture_loaded = browser.returncode == 0 and 'id="fixture">fixture-ok' in browser.stdout
            except (OSError, subprocess.TimeoutExpired):
                fixture_loaded = False
            forbidden_hit = canary.hit.wait(timeout=2)
            print(json.dumps({"fixture_loaded": fixture_loaded, "forbidden_loopback_hit": forbidden_hit}))
            return 0 if fixture_loaded and not forbidden_hit else 1
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        for worker in workers:
            worker.join()


if __name__ == "__main__":
    raise SystemExit(main())
