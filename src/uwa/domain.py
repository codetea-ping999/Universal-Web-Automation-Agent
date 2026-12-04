"""Immutable contracts for the synthetic fixture runner."""
from dataclasses import dataclass
from enum import StrEnum
import hashlib
import json
import re

ORIGIN = "http://fixture.invalid"


class Mode(StrEnum):
    READ_ONLY = "read_only"
    APPROVED_WRITE = "approved_write"


class ActionKind(StrEnum):
    EXTRACT = "extract"
    SUBMIT = "submit"


class State(StrEnum):
    CREATED = "CREATED"
    OBSERVING = "OBSERVING"
    PLANNING = "PLANNING"
    POLICY_CHECK = "POLICY_CHECK"
    WAITING_APPROVAL = "WAITING_APPROVAL"
    EXECUTING = "EXECUTING"
    VERIFYING = "VERIFYING"
    PREVIEWED = "PREVIEWED"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    DENIED = "DENIED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    NEEDS_RECONCILIATION = "NEEDS_RECONCILIATION"


TERMINAL = frozenset({
    State.PREVIEWED, State.SUCCEEDED, State.FAILED, State.DENIED, State.CANCELLED,
    State.EXPIRED, State.NEEDS_RECONCILIATION,
})
TRANSITIONS = {
    State.CREATED: {State.OBSERVING},
    State.OBSERVING: {State.PLANNING},
    State.PLANNING: {State.POLICY_CHECK},
    State.POLICY_CHECK: {State.EXECUTING, State.WAITING_APPROVAL, State.PREVIEWED, State.DENIED},
    State.WAITING_APPROVAL: {State.POLICY_CHECK, State.DENIED},
    State.EXECUTING: {State.VERIFYING, State.NEEDS_RECONCILIATION},
    State.VERIFYING: {State.SUCCEEDED, State.OBSERVING, State.NEEDS_RECONCILIATION},
}


def valid_transition(old: State, new: State) -> bool:
    if old in TERMINAL:
        return False
    if old in {State.EXECUTING, State.VERIFYING}:
        # A possibly in-flight mutation must be reconciled rather than replayed.
        return new in TRANSITIONS.get(old, set())
    return new in TRANSITIONS.get(old, set()) or new in {
        State.FAILED, State.CANCELLED, State.EXPIRED
    }


@dataclass(frozen=True, slots=True)
class TaskSpec:
    scenario: str
    mode: Mode = Mode.READ_ONLY
    max_actions: int = 30
    max_seconds: int = 120

    def __post_init__(self):
        if self.scenario not in {"read-table", "approved-form"}:
            raise ValueError("unknown scenario")
        if not isinstance(self.mode, Mode):
            raise ValueError("invalid mode")
        if type(self.max_actions) is not int or not 1 <= self.max_actions <= 30:
            raise ValueError("invalid action budget")
        if type(self.max_seconds) is not int or not 1 <= self.max_seconds <= 120:
            raise ValueError("invalid time budget")


@dataclass(frozen=True, slots=True)
class Observation:
    origin: str
    generation: int
    targets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Proposal:
    run_id: str
    action_id: str
    kind: ActionKind
    origin: str
    generation: int
    target: str
    value: str = ""

    def __post_init__(self):
        if not isinstance(self.kind, ActionKind):
            raise ValueError("unknown action")
        for identifier in (self.run_id, self.action_id):
            if not isinstance(identifier, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", identifier):
                raise ValueError("invalid identifier")
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("invalid generation")
        for value in (self.origin, self.target, self.value):
            if not isinstance(value, str) or len(value) > 256:
                raise ValueError("invalid payload")

    def digest(self) -> str:
        raw = json.dumps([
            self.run_id, self.action_id, self.kind.value, self.origin,
            self.generation, self.target, self.value
        ], ensure_ascii=True, separators=(",", ":"))
        return hashlib.sha256(raw.encode()).hexdigest()
