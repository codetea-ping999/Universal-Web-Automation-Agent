# Phase 0 core slice: P0-01 / partial P0-02

This PR implements a synthetic fixture-only runner, not a browser agent.
The fixture has no sockets, external sites, models, credentials, or arbitrary execution.
Python 3.12+, stdlib dataclasses/SQLite; no runtime dependencies.
Dataclasses are a provisional substitute for Pydantic in the core slice; external input schemas will need strict validation at the adapter boundary.

## Run locally

```sh
python -m venv .venv
# activate the virtual environment for your OS
python -m pip install -e '.[test]'
python -m pytest -q
uwa run --scenario read-table
uwa --db demo.sqlite run --scenario approved-form --allow-write --dry-run
uwa --db demo.sqlite run --scenario approved-form --allow-write
uwa --db demo.sqlite show RUN_ID
```

Type APPROVE to permit a single synthetic submission. Dry-run prints the policy-checked proposal
and its expected effect as JSON, then reports PREVIEWED (exit 0) without prompting or executing.
A policy denial or refusal reports DENIED (exit 1). Run the command again without
`--dry-run` to review and approve a fresh proposal. Read-table returns the synthetic rows in
the CLI JSON only after the fixture verifier passes; the rows are not persisted in SQLite and
are unavailable to a later `show` command. This fixed-data output is not a general redaction
or export policy for real pages.
`show` includes action start and return timestamps. `outcome_unknown` means the operation may
have happened; `returned` only means the fixture call returned, not that an external effect was verified.
The display omits proposal values, digests and approval nonces.
It also lists policy outcomes in order, including the post-approval recheck. A user refusal
appears as the terminal DENIED state rather than a separate policy decision.
No browser or external service is contacted. The DB contains run IDs, state, sequence, timestamps,
approval nonce, proposal digest, expiry and consumption time, policy outcomes, and action intent and return timestamps.
It does not store the proposal value or raw result.
Do not use a shared database for concurrent runners. `uwa --db audit.sqlite recover RUN_ID` and
`Store.recover_incomplete` are explicit recovery operations, not automatic startup recovery. The
caller must first ensure all runners have stopped; the CLI cannot detect a live runner. Recovery
never replays an action and marks an in-flight or verifying operation as requiring reconciliation.

## Network isolation probe

With Docker running, the following probe starts a fixture on loopback inside a networkless
container, reads it, and checks that a TCP connection to `1.1.1.1:443` fails:

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/scripts/network_isolation_probe.py:/probe.py:ro" python:3.11-slim python /probe.py
```

It exits nonzero if either check fails. The probe tests one outbound address and no browser;
it does not establish the Phase 0 browser isolation or redirect/popup/iframe gates. Use a
trusted, pinned image in a reproducible deployment and keep Docker's own security controls enabled.

On 2026-12-05, an exploratory Docker Desktop Linux arm64 image based on `python:3.11-slim`
with Debian Chromium 156 was tested with `--network none`, all capabilities dropped and
`no-new-privileges`, as a non-root user. Chromium failed with `No usable sandbox`; a separate
`unshare -Ur true` also failed with `Operation not permitted` under the default container
security profile. This environment has not passed the browser gate. A suitable isolation
configuration must be established and tested without disabling Chromium's sandbox; no browser
adapter should run merely because the network probe passes.

An exploratory follow-up used the [Playwright seccomp profile](https://github.com/microsoft/playwright/blob/2cfa0bc6777a4b385a39d02c398738c850f03602/utils/docker/seccomp_profile.json)
(SHA-256 `cc3e61cabda6bbc1e53e54d27ba4d55a9d3be829b6dd1a596f4a7b31b1cc7849`),
`--network none`, all capabilities dropped except `SYS_CHROOT`, `no-new-privileges`,
and a non-root Chromium process. The browser started without `--no-sandbox` and loaded
a loopback fixture. The fixture then caused a request to a second loopback port; the
canary server received it. `scripts/browser_isolation_probe.py` reproduces this check
and exits **1** when the forbidden server is reached. Thus network namespace isolation
alone fails the required fixture-only egress boundary. The seccomp profile changes
the container's permitted syscalls and `SYS_CHROOT` adds a capability; this exploratory
configuration is not a reviewed deployment profile. B06 and the browser gate remain open.

To repeat the exploratory check, build a disposable image from the following Dockerfile
(package versions can change; record them for each run):

```dockerfile
FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium
RUN useradd -m browser
USER browser
```

After saving the linked profile as `/tmp/uwa-seccomp.json` and verifying its hash, run
the probe from the repository root with the resulting image tagged `uwa-browser-probe`:

```sh
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp.json \
  -v "$PWD/scripts/browser_isolation_probe.py:/probe.py:ro" uwa-browser-probe python /probe.py
```

An exit status of 1 is the expected failure for the configuration tested above. A zero
result from this one canary is insufficient to establish the full B06 gate: redirects,
popups, iframes, WebSockets, DNS and independent target-side logs still require tests.

### Experimental TCP restriction

On Docker Desktop's Linux 6.12 arm64 kernel, Landlock ABI 6 was available after adding
its three syscalls to the seccomp profile. An experimental child launcher restricted TCP
connects to the fixture's port before starting sandboxed Chromium. With `--network none`,
the same fixture loaded and the other loopback TCP canary received no request. Using the
unmodified seccomp profile, the launcher failed closed and Chromium did not load the fixture.

For this experiment only, derive a profile from the verified Playwright profile above:

```sh
python - <<'PY'
import json
from pathlib import Path
profile = json.loads(Path('/tmp/uwa-seccomp.json').read_text())
profile['syscalls'].append({'names': ['landlock_create_ruleset', 'landlock_add_rule',
    'landlock_restrict_self'], 'action': 'SCMP_ACT_ALLOW', 'args': [], 'includes': {}, 'excludes': {}})
profile['syscalls'].append({'names': ['clone3'], 'action': 'SCMP_ACT_ERRNO',
    'errnoRet': 38, 'args': [], 'includes': {}, 'excludes': {}})
Path('/tmp/uwa-seccomp-landlock.json').write_text(json.dumps(profile))
PY
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp-landlock.json \
  -v "$PWD/scripts:/probe:ro" uwa-browser-probe python /probe/browser_isolation_probe.py --landlock
```

The added `clone3` rule returns ENOSYS so the tested libc can fall back to `clone`.
This is an experimental profile, not an approved security policy. The
[Linux Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html)
specifies TCP port restrictions starting with ABI 4; ABI 6 does not restrict UDP, IP
addresses or Unix sockets. A port rule is not an origin rule. The launcher must not be
used as a general browser worker or with a network-enabled container; other addresses
on the allowed port, UDP, DNS, redirects, frames, popups and WebSockets need independent
controls and tests. Only Linux x86_64 and arm64 are recognized; unsupported platforms,
kernels or blocked syscalls must fail closed. Phase 0's egress gate remains unpassed.

The `--same-port-canary` option binds the fixture to `127.0.0.1` and a forbidden
canary to `127.0.0.2` on the same TCP port. On the tested Linux arm64 container,
Chromium reached that canary despite Landlock and `--network none`; the probe returned
1. This confirms that the port-only rule cannot enforce a unique origin:

```sh
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp-stream-only.json \
  -v "$PWD/scripts:/probe:ro" uwa-browser-probe python /probe/browser_isolation_probe.py \
  --landlock --same-port-canary
```

Do not treat loopback or `--network none` as an origin allowlist. An independently
enforced address-and-port boundary is required before a real browser worker is enabled.

### Experimental network-namespace firewall

A follow-up experiment created a fresh Docker `none` network namespace and installed
an IPv4/IPv6 default-deny output policy there. It permitted new TCP connections only to
`127.0.0.1:18881`, allowed established/related traffic, and rejected the rest. A
non-root Chromium container shared that namespace without `NET_ADMIN`, with Landlock
and the experimental seccomp profile. The fixture loaded; the same-port canary at
`127.0.0.2` received no request, and its specific firewall reject counter increased.
The matching unrestricted positive control reached the canary. This was measured on
one Docker Desktop Linux arm64 environment and does not establish the full B06 gate.

`scripts/firewall_isolation_probe.sh` recreates this experiment. Build the earlier
Chromium Dockerfile as `uwa-browser-probe` and this helper image as `uwa-firewall-probe`:

```dockerfile
FROM python:3.11-slim
RUN apt-get update && apt-get install -y --no-install-recommends iptables
```

Then run `sh scripts/firewall_isolation_probe.sh /tmp/uwa-seccomp.json` using the
hash-verified Playwright source profile above. The helper has `NET_ADMIN` only in its
new `none` network namespace, has no host mounts or Docker socket, and is removed on
exit. The browser gets no `NET_ADMIN`. The script requires the canary reject counter
to increase and stops on setup failure. The experiment trusts the Docker daemon and
the two locally built images; it must never run with host networking or be treated as
a production worker. The `ESTABLISHED,RELATED` rule and capability grant need independent
review; Unix sockets, inherited connections, redirects, popups, iframes, WebSockets,
DNS and enforcement across other runtimes remain separate validation work.

### Experimental UDP socket restriction

An additional seccomp experiment removed the unrestricted `socket` rule and allowed
only Unix sockets and IPv4/IPv6 stream sockets. Using Landlock and `--network none`
as above, Chromium still loaded the fixture and the other TCP canary was not reached.
On the tested Linux arm64 host, `scripts/socket_policy_probe.py` observed IPv4 and IPv6
UDP socket creation denied, while TCP and Unix datagram socket creation succeeded.
Without the added socket restrictions, both UDP socket creations succeeded.

The following derives the experimental profile from the exact verified Playwright
profile above. It refuses a different source hash and an existing output path:

```sh
python scripts/derive_probe_seccomp.py /tmp/uwa-seccomp.json /tmp/uwa-seccomp-stream-only.json
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp-stream-only.json \
  -v "$PWD/scripts:/probe:ro" uwa-browser-probe python /probe/socket_policy_probe.py
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp-stream-only.json \
  -v "$PWD/scripts:/probe:ro" uwa-browser-probe python /probe/browser_isolation_probe.py --landlock
```

The initial socket-only profile still allowed `io_uring` setup. A local C probe used
`io_uring` to create an IPv4 UDP socket despite the direct socket restriction. The
current derivation also removes `io_uring_setup`, `io_uring_enter`, `io_uring_register`
and the legacy `socketcall` from the allowlist. On the same host, the probe then
reported setup denied, while the Chromium fixture and TCP canary checks still behaved
as expected. See [`io_uring_prep_socket`](https://www.man7.org/linux/man-pages/man3/io_uring_prep_socket.3.html).

`scripts/io_uring_socket_probe.c` can be compiled in an isolated Linux image with
`gcc` and `liburing-dev` (`gcc -O2 -Wall -Wextra probe.c -luring -o probe`). It returns
1 if a UDP socket is created, 0 if setup is denied, and 2 if the test could not run.
Compare with a positive control: a host-wide `io_uring` restriction can also deny setup,
so denial alone does not establish which policy caused it. This probe sends no packets.

These checks do not cover every possible UDP path. They do not constrain Unix
sockets, inherited file descriptors, alternate syscall paths or other addresses on
the allowed TCP port. The changed syscall policy and `SYS_CHROOT` capability need
independent security review; the B06 egress gate and production use remain blocked.

### Inherited connection probe

On the same Linux arm64 configuration, `scripts/inherited_socket_probe.py` opened a
TCP connection to a non-fixture loopback port before applying Landlock. When that
socket was explicitly passed to the child, the child sent data after restriction and
the receiving canary observed it. With `close_fds=True` and no explicitly passed
socket, the child found the descriptor closed and the canary received no data:

```sh
docker run --rm --network none --cap-drop ALL --cap-add SYS_CHROOT \
  --security-opt no-new-privileges --security-opt seccomp=/tmp/uwa-seccomp-stream-only.json \
  -v "$PWD/scripts:/probe:ro" uwa-browser-probe python /probe/inherited_socket_probe.py
```

The browser probe now explicitly uses `close_fds=True`, detached standard input, and
captured stdout/stderr. This verifies one inherited TCP socket scenario only; it is not
a complete FD, Unix-socket or worker isolation policy. Do not pass sensitive descriptors
to a future worker without a separate security design and verification.

## Scope and limitations

- Immutable task/proposal contracts and explicit transitions, one fixed action per scenario.
- The fixture runner accepts only its own run ID and the fixed `step-1` action ID from the
  planner before persisting a proposal. This fixture-specific restriction is not a general
  identifier or secret-redaction policy for future multi-action planners.
- Deny-by-default policy; origin, target, observed generation, scenario and payload checks.
- A synthetic adversarial-planner test rejects out-of-scope actions, origins, targets and values
  when instruction-like text appears in an observation, and checks that its canary is not saved
  as plaintext. This is not an LLM, DOM, browser or full prompt-injection evaluation.
- The fixture runner re-observes immediately before action intent for reads and approved
  writes, rejecting changed origins, generations, ambiguous targets and expired approvals.
  This check is not atomic with execution; a real browser adapter must revalidate at its
  own execution boundary and address changes between validation and side effect.
- Approval is persisted and atomically consumed once, bound to the run and proposal digest. Expiry uses
  system wall time and requires a trustworthy clock. There is no authenticated identity or restartable
  approval flow; recovery cancels waiting runs. This is not production approval.
- The fixture CLI shows the origin, operation, target, value and expected synthetic effect before
  asking for approval. It does not implement a production-safe approval UI or identity verification.
- Atomically commit the action digest and EXECUTING state before the synthetic side effect. Record the
  action's return before verification. A missing return record means unknown outcome, never automatic retry;
  a return record is not proof of an external effect.
- A test-only HTTP fixture posts once to a loopback mock server that accepts the body and disconnects
  without replying; the runner records an unknown outcome and requires reconciliation. This exercises
  the runner with a real socket, not the unimplemented browser adapter or external services.
- Persist the fixture verifier's pass/fail result with the matching returned action and terminal
  state in one transaction. A verifier or storage failure stops in NEEDS_RECONCILIATION;
  passing the synthetic verifier does not prove an external side effect.
- Each generated proposal is saved with its action ID, kind, timestamp and digest in the same
  transaction as entering policy evaluation, including proposals later denied or interrupted.
  The CLI omits the digest and raw target/value. A digest is not encryption and can expose
  low-entropy inputs to guessing; the store is for synthetic fixture data only.
- Policy decisions must match the stored proposal's action ID, kind and digest; an absent
  or changed proposal cannot acquire a decision or start an action through the store API.
- `show` includes ordered state events with run ID, sequence, UTC timestamp and schema version.
  Existing unversioned fixture event tables are upgraded in place to version 1. This startup
  migration assumes the documented single-runner model and is not a multi-worker migration system.
- `uwa --db audit.sqlite delete RUN_ID` deletes a terminal run and its associated records in one
  transaction. Nonterminal runs cannot be deleted. This is logical deletion, not secure erasure:
  SQLite files, journals and backups may retain data. Automatic seven-day expiry is not implemented.
- SQLite state journal, proposals, policy outcomes, verification outcomes and minimal action records are not the full
  proposal/decision/receipt evidence schema.
- Cooperative timeout/cancellation checks before and after actions and verification. A stop after
  an action starts requires reconciliation rather than reporting success. There is no hard worker-kill
  deadline or interruptible approval prompt: a hung call cannot be stopped by these checks. One action
  per run, so no multi-step budget enforcement yet.
- Synthetic verifier checks fixture data, not independent external server state.
- No browser, OS isolation, egress filtering, UI, LLM, MCP, scheduling or real-site support.
- No performance claims. CI/test outcome must be checked separately.
- Dependency locking, supply-chain verification and repository license remain open.
- Next: complete P0-02 proposal, decision and receipt evidence contracts, then P0-03 isolated real browser/fixture.
