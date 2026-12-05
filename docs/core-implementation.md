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
`--dry-run` to review and approve a fresh proposal. Read-table returns a verified state only;
payload export is not implemented.
`show` includes action start and return timestamps. `outcome_unknown` means the operation may
have happened; `returned` only means the fixture call returned, not that an external effect was verified.
The display omits proposal values, digests and approval nonces.
It also lists policy outcomes in order, including the post-approval recheck. A user refusal
appears as the terminal DENIED state rather than a separate policy decision.
No browser or external service is contacted. The DB contains run IDs, state, sequence, timestamps,
approval nonce, proposal digest, expiry and consumption time, policy outcomes, and action intent and return timestamps.
It does not store the proposal value or raw result.
Do not use a shared database for concurrent runners. Store.recover_incomplete is an explicit single-runner
recovery operation, not automatic CLI recovery.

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

## Scope and limitations

- Immutable task/proposal contracts and explicit transitions, one fixed action per scenario.
- Deny-by-default policy; origin, target, observed generation, scenario and payload checks.
- Approval is persisted and atomically consumed once, bound to the run and proposal digest. Expiry uses
  system wall time and requires a trustworthy clock. There is no authenticated identity or restartable
  approval flow; recovery cancels waiting runs. This is not production approval.
- Atomically commit the action digest and EXECUTING state before the synthetic side effect. Record the
  action's return before verification. A missing return record means unknown outcome, never automatic retry;
  a return record is not proof of an external effect.
- SQLite state journal, policy outcomes and minimal action records, not the full proposal/decision/receipt evidence schema.
- Cooperative timeout/cancellation before actions; no hard worker-kill deadline and no interruptible
  approval prompt. One action per run, so no multi-step budget enforcement yet.
- Synthetic verifier checks fixture data, not independent external server state.
- No browser, OS isolation, egress filtering, UI, LLM, MCP, scheduling or real-site support.
- No performance claims. CI/test outcome must be checked separately.
- Dependency locking, supply-chain verification and repository license remain open.
- Next: complete P0-02 proposal, decision and receipt evidence contracts, then P0-03 isolated real browser/fixture.
