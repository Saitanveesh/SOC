"""Human approval workflow and audit records.

A suggested action (for example replaying one catalogue simulation in
a future approved trial) starts as a request. A different human must
approve it; the requester can never approve their own request.
Approval here only records the decision. This module executes nothing:
there is no runner, no shell and no lab control to approve into.
Every step is appended to an audit log that callers can export.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from .catalogue import Catalogue


class ApprovalError(Exception):
    """Raised when an approval rule would be broken."""


@dataclass(frozen=True)
class AuditRecord:
    timestamp: str
    actor: str
    action: str
    request_id: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ApprovalRequest:
    request_id: str
    catalogue_id: str
    description: str
    requester: str
    status: str = "pending"  # pending | approved | rejected
    decided_by: str | None = None
    decision_note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ApprovalWorkflow:
    catalogue: Catalogue
    _requests: dict[str, ApprovalRequest] = field(default_factory=dict)
    _audit: list[AuditRecord] = field(default_factory=list)
    _counter: int = 0

    def _log(self, actor: str, action: str, request_id: str, detail: str) -> None:
        self._audit.append(
            AuditRecord(
                timestamp=datetime.now(timezone.utc).isoformat(),
                actor=actor,
                action=action,
                request_id=request_id,
                detail=detail,
            )
        )

    def request(
        self, *, catalogue_id: str, description: str, requester: str
    ) -> ApprovalRequest:
        if catalogue_id not in self.catalogue:
            raise ApprovalError(
                f"{catalogue_id!r} is not in the approved catalogue; "
                f"known IDs: {', '.join(self.catalogue.ids())}"
            )
        if not requester.strip() or not description.strip():
            raise ApprovalError("requester and description must not be empty")
        self._counter += 1
        request = ApprovalRequest(
            request_id=f"REQ-{self._counter:04d}",
            catalogue_id=catalogue_id,
            description=description,
            requester=requester,
        )
        self._requests[request.request_id] = request
        self._log(requester, "requested", request.request_id, catalogue_id)
        return request

    def _decide(
        self, request_id: str, approver: str, note: str, approve: bool
    ) -> ApprovalRequest:
        request = self._requests.get(request_id)
        if request is None:
            raise ApprovalError(f"unknown request {request_id!r}")
        if request.status != "pending":
            raise ApprovalError(
                f"{request_id} is already {request.status}; decisions are final"
            )
        if not approver.strip():
            raise ApprovalError("approver must not be empty")
        if approver == request.requester:
            raise ApprovalError(
                "the requester cannot approve their own request; "
                "a second person must decide"
            )
        request.status = "approved" if approve else "rejected"
        request.decided_by = approver
        request.decision_note = note
        self._log(approver, request.status, request_id, note)
        return request

    def approve(
        self, request_id: str, *, approver: str, note: str = ""
    ) -> ApprovalRequest:
        return self._decide(request_id, approver, note, approve=True)

    def reject(
        self, request_id: str, *, approver: str, note: str = ""
    ) -> ApprovalRequest:
        return self._decide(request_id, approver, note, approve=False)

    def is_approved(self, request_id: str) -> bool:
        request = self._requests.get(request_id)
        return request is not None and request.status == "approved"

    def audit_log(self) -> list[dict]:
        return [record.to_dict() for record in self._audit]
