"""Deny-by-default policy. Approval issuance is trusted local code only."""
from dataclasses import dataclass
from enum import StrEnum
from math import isfinite
from secrets import token_hex

from .domain import ActionKind, Mode, Observation, ORIGIN, Proposal, TaskSpec


class Decision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    APPROVAL_REQUIRED = "approval_required"


@dataclass(frozen=True, slots=True)
class Approval:
    digest: str
    expires_at: float
    nonce: str


class Policy:
    def __init__(self, store=None):
        self._issued: dict[str, Approval] = {}
        self._store = store

    def issue(self, proposal: Proposal, now: float, ttl: float = 60) -> Approval:
        if not isfinite(now) or not isfinite(ttl) or not 0 < ttl <= 60 or not isfinite(now + ttl):
            raise ValueError("invalid approval lifetime")
        approval = Approval(proposal.digest(), now + ttl, token_hex(16))
        if self._store is None:
            self._issued[approval.nonce] = approval
        else:
            self._store.issue_approval(proposal.run_id, approval)
        return approval

    def decide(self, spec: TaskSpec, run_id: str, obs: Observation,
               p: Proposal, now: float, approval: Approval | None = None) -> Decision:
        if not isfinite(now) or p.run_id != run_id or p.origin != ORIGIN or obs.origin != ORIGIN:
            return Decision.DENY
        if p.generation != obs.generation or obs.targets.count(p.target) != 1:
            return Decision.DENY
        if (p.kind == ActionKind.EXTRACT and spec.scenario == "read-table"
                and p.target == "table" and p.value == ""):
            return Decision.ALLOW
        if not (p.kind == ActionKind.SUBMIT and spec.scenario == "approved-form"
                and spec.mode == Mode.APPROVED_WRITE and p.target == "submit"
                and p.value == "demo"):
            return Decision.DENY
        if approval is None:
            return Decision.APPROVAL_REQUIRED
        if approval.digest != p.digest() or now >= approval.expires_at:
            return Decision.DENY
        if self._store is not None:
            if not self._store.consume_approval(run_id, approval, now):
                return Decision.DENY
        else:
            if self._issued.get(approval.nonce) != approval:
                return Decision.DENY
            del self._issued[approval.nonce]
        return Decision.ALLOW
