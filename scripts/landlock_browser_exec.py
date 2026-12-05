"""Experimental Linux-only TCP-port restriction for the local browser probe.

This is not a worker sandbox: it does not restrict UDP, IP addresses, or Unix sockets.
Use only in the separate network namespace described in core-implementation.md.
"""
import ctypes
import os
import platform
import sys


class Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64), ("handled_access_net", ctypes.c_uint64)]


class PortRule(ctypes.Structure):
    _fields_ = [("allowed_access", ctypes.c_uint64), ("port", ctypes.c_uint64)]


def restrict_tcp(port: int) -> None:
    if sys.platform != "linux" or platform.machine() not in {"x86_64", "aarch64"}:
        raise RuntimeError("Linux x86_64/arm64 is required")
    if not 1 <= port <= 65535:
        raise ValueError("invalid fixture port")
    libc = ctypes.CDLL(None, use_errno=True)

    def syscall(number, *args):
        result = libc.syscall(number, *args)
        if result < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    # These syscall numbers are shared by the two supported architectures.
    if syscall(444, 0, 0, 1) < 4:  # LANDLOCK_CREATE_RULESET_VERSION
        raise SystemExit("Landlock ABI 4 or later is required")
    connect_tcp = 1 << 1
    ruleset = Ruleset(0, connect_tcp)
    fd = syscall(444, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
    try:
        rule = PortRule(connect_tcp, port)
        syscall(445, fd, 2, ctypes.byref(rule), 0)  # LANDLOCK_RULE_NET_PORT
        if libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        syscall(446, fd, 0)
    finally:
        os.close(fd)


def main() -> None:
    if len(sys.argv) < 3:
        raise SystemExit("fixture port and browser arguments required")
    restrict_tcp(int(sys.argv[1]))
    os.execvp("chromium", ["chromium", *sys.argv[2:]])


if __name__ == "__main__":
    main()
