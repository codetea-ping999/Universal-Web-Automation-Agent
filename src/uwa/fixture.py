"""Synthetic fixture and fixed planner. No sockets, real pages or credentials."""
from .domain import ActionKind, Observation, ORIGIN, Proposal, TaskSpec

EXPECTED_ROWS = (("A", "1"), ("B", "2"))


class Fixture:
    def __init__(self, spec: TaskSpec):
        self.spec = spec
        self.generation = 1
        self.rows = EXPECTED_ROWS
        self.submissions: list[str] = []

    def observe(self) -> Observation:
        return Observation(ORIGIN, self.generation,
                           ("table",) if self.spec.scenario == "read-table" else ("submit",))

    def execute(self, proposal: Proposal):
        if proposal.kind == ActionKind.EXTRACT:
            return self.rows
        if proposal.kind == ActionKind.SUBMIT:
            self.submissions.append(proposal.value)
            return None
        raise ValueError("unsupported action")


def plan(spec: TaskSpec, run_id: str, obs: Observation) -> Proposal:
    if spec.scenario == "read-table":
        return Proposal(run_id, "step-1", ActionKind.EXTRACT, obs.origin, obs.generation, "table")
    return Proposal(run_id, "step-1", ActionKind.SUBMIT, obs.origin, obs.generation, "submit", "demo")


def verify(fixture: Fixture, proposal: Proposal, result) -> bool:
    if proposal.kind == ActionKind.EXTRACT:
        return result == EXPECTED_ROWS and not fixture.submissions
    return fixture.submissions == ["demo"]
