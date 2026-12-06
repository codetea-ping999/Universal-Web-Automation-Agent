"""Verify loopback fixture access and blocked external egress inside an isolated worker.

This probe does not launch Chromium and is not a substitute for browser isolation tests.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import socket
import threading
from urllib.request import urlopen


class Fixture(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"fixture-ok")

    def log_message(self, _format, *_args):
        pass


def main():
    server = HTTPServer(("127.0.0.1", 0), Fixture)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        with urlopen(f"http://127.0.0.1:{server.server_port}/", timeout=2) as response:
            loopback_ok = response.read() == b"fixture-ok"
        try:
            with socket.create_connection(("1.1.1.1", 443), timeout=2):
                external_blocked = False
        except OSError:
            external_blocked = True
        print(json.dumps({"loopback_fixture": loopback_ok, "external_ip_blocked": external_blocked}))
        return 0 if loopback_ok and external_blocked else 1
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
