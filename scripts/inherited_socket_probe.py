"""Probe inherited connected sockets inside the disposable networkless container."""
import json
import os
import socket
import subprocess
import sys

from landlock_browser_exec import restrict_tcp


def child(fd, allowed_port):
    try:
        # Check before creating the Landlock ruleset, which can reuse a closed FD.
        os.fstat(fd)
    except OSError:
        print("closed")
        return 0
    restrict_tcp(allowed_port)
    os.write(fd, b"canary")
    print("sent")
    return 0


def trial(pass_socket, allowed_port):
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=2) as connection:
            server, _ = listener.accept()
            with server:
                server.settimeout(2)
                fd = connection.fileno()
                kwargs = {"pass_fds": (fd,)} if pass_socket else {"close_fds": True}
                result = subprocess.run(
                    [sys.executable, __file__, "--child", str(fd), str(allowed_port)],
                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, **kwargs,
                )
                if result.returncode != 0:
                    raise RuntimeError("probe child failed")
                connection.close()
                try:
                    received = server.recv(32)
                except socket.timeout:
                    received = b""
                return result.stdout.strip(), received == b"canary"


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "--child":
        return child(int(sys.argv[2]), int(sys.argv[3]))
    if len(sys.argv) != 1:
        return 2
    # Reserve a distinct allowed port to ensure it cannot equal either canary port.
    with socket.socket() as allowed:
        allowed.bind(("127.0.0.1", 0))
        allowed_port = allowed.getsockname()[1]
        passed, leaked = trial(True, allowed_port)
        closed, closed_leak = trial(False, allowed_port)
    result = {"passed_socket": passed, "passed_socket_received": leaked,
              "closed_socket": closed, "closed_socket_received": closed_leak}
    print(json.dumps(result))
    return 0 if result == {"passed_socket": "sent", "passed_socket_received": True,
                           "closed_socket": "closed", "closed_socket_received": False} else 1


if __name__ == "__main__":
    raise SystemExit(main())
