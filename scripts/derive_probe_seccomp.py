"""Derive a narrowly scoped experimental seccomp profile, not a deployment policy."""
import argparse
import hashlib
import json
from pathlib import Path

PROFILE_SHA256 = "cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849"


def rule(names, action, args=None, **extra):
    return {"names": names, "action": action, "args": args or [],
            "includes": {}, "excludes": {}, **extra}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="verified Playwright seccomp profile")
    parser.add_argument("output", type=Path, help="new output file; never overwritten")
    args = parser.parse_args()
    raw = args.source.read_bytes()
    if hashlib.sha256(raw).hexdigest() != PROFILE_SHA256:
        parser.error("unexpected source profile hash")
    profile = json.loads(raw)
    # io_uring can create sockets without invoking socket(2); legacy socketcall
    # bypasses argument filters. Neither is needed for this probe.
    for name in ("socket", "socketcall", "io_uring_setup", "io_uring_enter", "io_uring_register"):
        candidates = [entry for entry in profile["syscalls"] if name in entry.get("names", [])
                      and entry.get("action") == "SCMP_ACT_ALLOW" and not entry.get("args")]
        if len(candidates) != 1:
            parser.error("unexpected source syscall rule")
        candidates[0]["names"].remove(name)
    profile["syscalls"].extend([
        rule(["landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self"],
             "SCMP_ACT_ALLOW"),
        rule(["clone3"], "SCMP_ACT_ERRNO", errnoRet=38),
        rule(["socket"], "SCMP_ACT_ALLOW", [{"index": 0, "value": 1, "op": "SCMP_CMP_EQ"}]),
    ])
    for family in (2, 10):  # AF_INET, AF_INET6; only SOCK_STREAM, including flags
        profile["syscalls"].append(rule(["socket"], "SCMP_ACT_ALLOW", [
            {"index": 0, "value": family, "op": "SCMP_CMP_EQ"},
            {"index": 1, "value": 15, "valueTwo": 1, "op": "SCMP_CMP_MASKED_EQ"},
        ]))
    with args.output.open("x", encoding="utf-8") as output:
        json.dump(profile, output, indent=2)
        output.write("\n")


if __name__ == "__main__":
    main()
