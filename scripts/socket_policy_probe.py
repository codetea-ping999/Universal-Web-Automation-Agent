"""Check socket creation under the experimental container seccomp profile."""
import errno
import json
import socket


def can_create(family, kind):
    try:
        with socket.socket(family, kind):
            return "allowed"
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            return "denied"
        return "unavailable"


def main():
    flags = socket.SOCK_DGRAM | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC
    checks = {
        "ipv4_udp": can_create(socket.AF_INET, flags),
        "ipv6_udp": can_create(socket.AF_INET6, flags),
        "ipv4_tcp": can_create(socket.AF_INET, socket.SOCK_STREAM),
        "unix_datagram": can_create(socket.AF_UNIX, socket.SOCK_DGRAM),
    }
    print(json.dumps(checks))
    return 0 if checks == {"ipv4_udp": "denied", "ipv6_udp": "denied", "ipv4_tcp": "allowed",
                           "unix_datagram": "allowed"} else 1


if __name__ == "__main__":
    raise SystemExit(main())
