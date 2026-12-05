"""Single-process fixture runner. Fail closed on unexpected outcomes."""
from time import monotonic, time
from uuid import uuid4

from .domain import State, TaskSpec, TERMINAL
from .fixture import Fixture, plan, verify
from .policy import Decision, Policy
from .storage import Store


def run(store: Store, spec: TaskSpec, *, dry_run: bool = False,
        confirm=None, preview=None, clock=monotonic, approval_clock=time,
        fixture=None, cancelled=lambda: False):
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

    try:
        if expired_or_cancelled():
            return run_id
        step(State.OBSERVING)
        obs = fixture.observe()
        step(State.PLANNING)
        proposal = plan(spec, run_id, obs)
        store.record_proposal(proposal)
        if expired_or_cancelled():
            return run_id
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
        # Commit intent before execution; an absent receipt is never retried.
        store.start_action(proposal)
        result = fixture.execute(proposal)
        store.complete_action(proposal)
        verified = verify(fixture, proposal, result)
        step(State.SUCCEEDED if verified else State.NEEDS_RECONCILIATION)
    except Exception:
        state = store.state(run_id)
        if state in {State.EXECUTING, State.VERIFYING}:
            step(State.NEEDS_RECONCILIATION)
        elif state not in TERMINAL:
            step(State.FAILED)
    return run_id
