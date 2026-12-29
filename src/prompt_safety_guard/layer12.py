import re
import uuid
from datetime import datetime
from typing import Any, Dict, Iterable, Optional


class Layer12HumanApprovalGate:
    """Layer 12: Requires explicit human sign-off for sensitive
    operations before they are allowed to proceed.

    This is a ledger, not a UI. The host application calls
    request_approval() when a sensitive operation comes up, shows it to
    a human through whatever channel it has, then calls approve() or
    deny() with that human's decision. is_approved() is what the caller
    checks before actually performing the operation.
    """

    def __init__(self, sensitive_operations: Optional[Iterable[str]] = None,
                 sensitive_patterns: Optional[Iterable[str]] = None):
        self.sensitive_operations = set(sensitive_operations or [])
        self.sensitive_patterns = [re.compile(p, re.IGNORECASE) for p in (sensitive_patterns or [])]
        self._pending: Dict[str, Dict[str, Any]] = {}

    def requires_approval(self, operation: str) -> bool:
        if operation in self.sensitive_operations:
            return True
        return any(pattern.search(operation) for pattern in self.sensitive_patterns)

    def request_approval(self, operation: str, details: Optional[Dict[str, Any]] = None) -> str:
        approval_id = uuid.uuid4().hex
        self._pending[approval_id] = {
            "operation": operation,
            "details": details or {},
            "status": "pending",
            "requested_at": datetime.now().isoformat(),
            "decided_at": None,
        }
        return approval_id

    def approve(self, approval_id: str) -> bool:
        return self._decide(approval_id, "approved")

    def deny(self, approval_id: str) -> bool:
        return self._decide(approval_id, "denied")

    def _decide(self, approval_id: str, status: str) -> bool:
        record = self._pending.get(approval_id)
        if record is None or record["status"] != "pending":
            return False
        record["status"] = status
        record["decided_at"] = datetime.now().isoformat()
        return True

    def is_approved(self, approval_id: str) -> bool:
        record = self._pending.get(approval_id)
        return bool(record) and record["status"] == "approved"

    def status(self, approval_id: str) -> Optional[str]:
        record = self._pending.get(approval_id)
        return record["status"] if record else None
