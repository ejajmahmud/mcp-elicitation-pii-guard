"""MCP Elicitation PII Guard: audits MCP elicitation/create schemas for secrets, PII, and nesting."""
from .core import (
    ElicitationAuditReport,
    ElicitationError,
    ElicitationFinding,
    ElicitationPolicy,
    audit_elicitation_request,
    sanitize_elicitation_schema,
)

__version__ = "0.1.0"
__all__ = [
    "ElicitationAuditReport",
    "ElicitationError",
    "ElicitationFinding",
    "ElicitationPolicy",
    "audit_elicitation_request",
    "sanitize_elicitation_schema",
]
