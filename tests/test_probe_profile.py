import hashlib
import json
import sys

import pytest

from scripts import derive_probe_seccomp as derive


def source_profile(tmp_path, monkeypatch):
    path = tmp_path / "source.json"
    raw = json.dumps({"syscalls": [{"names": ["socket", "socketcall", "io_uring_setup",
                                                  "io_uring_enter", "io_uring_register", "read"],
                                      "action": "SCMP_ACT_ALLOW", "args": []}]}).encode()
    path.write_bytes(raw)
    monkeypatch.setattr(derive, "PROFILE_SHA256", hashlib.sha256(raw).hexdigest())
    return path


def test_derive_limits_socket_rules_and_preserves_source(tmp_path, monkeypatch):
    source = source_profile(tmp_path, monkeypatch)
    before = source.read_bytes()
    output = tmp_path / "derived.json"
    monkeypatch.setattr(sys, "argv", ["derive", str(source), str(output)])
    derive.main()
    profile = json.loads(output.read_text())
    rules = profile["syscalls"]
    assert "socket" not in rules[0]["names"] and "read" in rules[0]["names"]
    assert not {"socketcall", "io_uring_setup", "io_uring_enter", "io_uring_register"} & set(rules[0]["names"])
    socket_rules = [r for r in rules if r["names"] == ["socket"]]
    assert len(socket_rules) == 3
    assert all(r["args"] for r in socket_rules)
    assert source.read_bytes() == before
    with pytest.raises(FileExistsError):
        derive.main()


def test_derive_rejects_unverified_source_without_output(tmp_path, monkeypatch):
    source = source_profile(tmp_path, monkeypatch)
    source.write_text("{}")
    output = tmp_path / "derived.json"
    monkeypatch.setattr(sys, "argv", ["derive", str(source), str(output)])
    with pytest.raises(SystemExit):
        derive.main()
    assert not output.exists()
