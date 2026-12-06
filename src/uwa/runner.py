"""Single-process fixture runner. Fail closed on unexpected outcomes."""
from time import monotonic, time
from math import isfinite
from uuid import uuid4

from .domain import State, TaskSpec, TERMINAL
from .fixture import Fixture, plan, verify
from .policy import Decision, Policy
from .storage import Store


def run(store: Store, spec: TaskSpec, *, dry_run: bool = False,
        confirm=None, preview=None, clock=monotonic, approval_clock=time,
        fixture=None, cancelled=lambda: False, result_sink=None):
    run_id = uuid4().hex
    store.create(run_id)
    deadline = clock() + spec.max_seconds
    fixture = fixture if fixture is not None else Fixture(spec)
    policy = Policy(store)

    def step(state):
        store.transition(run_id, state)

    def expired_or_cancelled():
        if cancelled():
            step(State.CANCELLED)
            return True
        if clock() >= deadline:
            step(State.EXPIRED)
            return True
        return False

    def stopped_after_action():
        if cancelled() or clock() >= deadline:
            step(State.NEEDS_RECONCILIATION)
            return True
        return False

    try:
        if expired_or_cancelled():
            return run_id
        step(State.OBSERVING)
        obs = fixture.observe()
        step(State.PLANNING)
        proposal = plan(spec, run_id, obs)
        # This fixture has exactly one runner-assigned action. Do not persist
        # planner-supplied identifiers, which may target another run or leak data.
        if proposal.run_id != run_id or proposal.action_id != "step-1":
            raise ValueError("invalid proposal identity")
        store.record_proposal(proposal)
        if expired_or_cancelled():
            return run_id
        approval = None
        decision = policy.decide(spec, run_id, obs, proposal, clock())
        store.record_decision(proposal, decision)
        if dry_run:
            if decision == Decision.DENY:
                step(State.DENIED)
            elif not expired_or_cancelled():
                if preview is not None:
                    preview(proposal, decision)
                step(State.PREVIEWED)
            return run_id
        if decision == Decision.APPROVAL_REQUIRED:
            step(State.WAITING_APPROVAL)
            if confirm is None or confirm(proposal) is not True:
                step(State.DENIED)
                return run_id
            if expired_or_cancelled():
                return run_id
            approval = policy.issue(proposal, approval_clock())
            step(State.POLICY_CHECK)
            decision = policy.decide(spec, run_id, fixture.observe(), proposal, approval_clock(), approval)
            store.record_decision(proposal, decision)
        if decision != Decision.ALLOW:
            step(State.DENIED)
            return run_id
        if expired_or_cancelled():
            return run_id
        # Recheck the observation after approval as well as for read-only actions.
        # This is a synthetic fixture check, not an atomic browser operation.
        fresh = fixture.observe()
        recheck = policy.decide(spec, run_id, fresh, proposal, clock())
        expected = (Decision.APPROVAL_REQUIRED if approval is not None else Decision.ALLOW)
        approval_now = approval_clock() if approval is not None else None
        if (recheck != expected or
                (approval is not None and
                 (not isfinite(approval_now) or approval_now >= approval.expires_at))):
            store.record_decision(proposal, Decision.DENY)
            step(State.DENIED)
            return run_id
        if expired_or_cancelled():
            return run_id
        # Commit intent before execution; an absent receipt is never retried.
        store.start_action(proposal)
        result = fixture.execute(proposal)
        store.complete_action(proposal)
        if stopped_after_action():
            return run_id
        verified = verify(fixture, proposal, result)
        if stopped_after_action():
            return run_id
        store.record_verification(proposal, verified)
        if verified and result_sink is not None:
            result_sink(proposal, result)
    except (Exception, KeyboardInterrupt) as exc:
        state = store.state(run_id)
        if state in {State.EXECUTING, State.VERIFYING}:
            step(State.NEEDS_RECONCILIATION)
        elif state not in TERMINAL:
            step(State.CANCELLED if isinstance(exc, KeyboardInterrupt) else State.FAILED)
    return run_id
