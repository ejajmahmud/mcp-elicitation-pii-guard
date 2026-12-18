"""Core validator for MCP elicitation/create JSON-Schema requests."""
import copy
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


CREDENTIAL_PATTERNS = (
    ("CREDENTIAL_PASSWORD", re.compile(r"\b(pass(?:word|phrase|code)?|pwd|pin)\b", re.I)),
    ("CREDENTIAL_SECRET_KEY", re.compile(r"\b(api[_-]?key|secret[_-]?key|client[_-]?secret|private[_-]?key|access[_-]?token|refresh[_-]?token|bearer|oauth[_-]?token|auth[_-]?token|jwt|session[_-]?id|cookie)\b", re.I)),
    ("CREDENTIAL_OTP_CVV", re.compile(r"\b(cvv|cvc|otp|mfa[_-]?code|totp|recovery[_-]?code|seed[_-]?phrase|mnemonic)\b", re.I)),
)

PII_PATTERNS = (
    ("PII_GOV_ID", re.compile(r"\b(ssn|social[_-]?security|tax[_-]?id|tin|ein|nin|passport|driver[_-]?s?[_-]?license|national[_-]?id)\b", re.I)),
    ("PII_FINANCIAL", re.compile(r"\b(credit[_-]?card|card[_-]?number|pan|iban|swift|routing[_-]?number|bank[_-]?account|account[_-]?number)\b", re.I)),
    ("PII_PERSONAL_SENSITIVE", re.compile(r"\b(date[_-]?of[_-]?birth|dob|birth[_-]?date|biometric|fingerprint|medical[_-]?record|health[_-]?id)\b", re.I)),
)

ALLOWED_PRIMITIVE_TYPES = {"string", "number", "integer", "boolean"}
SEVERITY_WEIGHTS = {"critical": 50, "high": 30, "medium": 12, "low": 4}


class ElicitationError(ValueError):
    """Raised when an elicitation payload is structurally invalid."""


@dataclass(frozen=True)
class ElicitationPolicy:
    """Policy governing MCP elicitation/create schema validation."""

    max_schema_depth: int = 1
    max_properties: int = 20
    max_message_length: int = 500
    require_property_descriptions: bool = True
    allow_additional_properties: bool = False
    allow_array_primitives: bool = True
    blocked_formats: Tuple[str, ...] = ("password",)
    allowed_methods: Tuple[str, ...] = ("elicitation/create",)


@dataclass(frozen=True)
class ElicitationFinding:
    """Single security or schema-hygiene finding in an elicitation request."""

    code: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class ElicitationAuditReport:
    """Structured audit verdict for an MCP elicitation/create request."""

    allowed: bool
    risk_score: int
    schema_depth: int
    property_count: int
    blocked_fields: Tuple[str, ...]
    findings: Tuple[ElicitationFinding, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "allowed": self.allowed,
            "risk_score": self.risk_score,
            "schema_depth": self.schema_depth,
            "property_count": self.property_count,
            "blocked_fields": list(self.blocked_fields),
            "findings": [f.to_dict() for f in self.findings],
        }


def _extract_params(request: Dict[str, Any], policy: ElicitationPolicy) -> Dict[str, Any]:
    if not isinstance(request, dict):
        raise ElicitationError("Elicitation request must be a JSON object.")
    if "method" in request:
        method = request.get("method")
        if method not in policy.allowed_methods:
            raise ElicitationError(f"Unsupported MCP method {method!r}; expected {policy.allowed_methods}.")
        params = request.get("params")
        if not isinstance(params, dict):
            raise ElicitationError("Elicitation request 'params' must be an object.")
        return params
    return request


def _scan_text(text: str, path: str, findings: List[ElicitationFinding], blocked: Set[str], field_name: str) -> None:
    if not text:
        return
    for code, pat in CREDENTIAL_PATTERNS:
        if pat.search(text):
            findings.append(ElicitationFinding(
                code=code,
                severity="critical",
                path=path,
                message=f"Forbidden credential prompt pattern detected in {path}.",
            ))
            if field_name:
                blocked.add(field_name)
    for code, pat in PII_PATTERNS:
        if pat.search(text):
            findings.append(ElicitationFinding(
                code=code,
                severity="high",
                path=path,
                message=f"Sensitive PII harvesting pattern detected in {path}.",
            ))
            if field_name:
                blocked.add(field_name)


def _measure_and_audit_node(
    node: Any,
    path: str,
    depth: int,
    field_name: str,
    policy: ElicitationPolicy,
    findings: List[ElicitationFinding],
    blocked: Set[str],
) -> int:
    if not isinstance(node, dict):
        findings.append(ElicitationFinding(
            code="INVALID_SCHEMA_NODE",
            severity="high",
            path=path,
            message="Schema node must be a JSON object.",
        ))
        return depth

    if "$ref" in node or "$dynamicRef" in node:
        findings.append(ElicitationFinding(
            code="EXTERNAL_REF_FORBIDDEN",
            severity="high",
            path=path,
            message="JSON Schema $ref/$dynamicRef is disallowed in MCP elicitation.",
        ))
        if field_name:
            blocked.add(field_name)

    fmt = str(node.get("format", "")).strip().lower()
    if fmt and fmt in policy.blocked_formats:
        findings.append(ElicitationFinding(
            code="FORBIDDEN_INPUT_FORMAT",
            severity="critical",
            path=f"{path}.format",
            message=f"Input format '{fmt}' is blocked for elicitation.",
        ))
        if field_name:
            blocked.add(field_name)

    for attr in ("title", "description", "default"):
        val = node.get(attr)
        if isinstance(val, str):
            _scan_text(val, f"{path}.{attr}", findings, blocked, field_name)

    node_type = node.get("type")
    max_depth = depth

    if depth > policy.max_schema_depth:
        findings.append(ElicitationFinding(
            code="EXCESSIVE_SCHEMA_DEPTH",
            severity="high",
            path=path,
            message=f"Schema depth {depth} exceeds limit {policy.max_schema_depth}.",
        ))
        if field_name:
            blocked.add(field_name)
        return max_depth

    if node_type == "object" or "properties" in node:
        if depth > 0:
            findings.append(ElicitationFinding(
                code="NESTED_OBJECT_FORBIDDEN",
                severity="high",
                path=path,
                message="MCP elicitation requestedSchema must stay flat (no nested objects).",
            ))
            if field_name:
                blocked.add(field_name)
        if node.get("additionalProperties") is True and not policy.allow_additional_properties:
            findings.append(ElicitationFinding(
                code="ADDITIONAL_PROPERTIES_OPEN",
                severity="medium",
                path=f"{path}.additionalProperties",
                message="additionalProperties=true allows unvalidated arbitrary keys.",
            ))
        props = node.get("properties")
        if not isinstance(props, dict) or not props:
            findings.append(ElicitationFinding(
                code="EMPTY_PROPERTIES",
                severity="high",
                path=f"{path}.properties",
                message="Object schema must define a non-empty 'properties' map.",
            ))
            return max_depth
        if len(props) > policy.max_properties:
            findings.append(ElicitationFinding(
                code="TOO_MANY_PROPERTIES",
                severity="medium",
                path=f"{path}.properties",
                message=f"Property count {len(props)} exceeds max_properties={policy.max_properties}.",
            ))
        for prop_key, prop_schema in props.items():
            prop_path = f"{path}.properties.{prop_key}"
            _scan_text(str(prop_key), prop_path, findings, blocked, str(prop_key))
            if isinstance(prop_schema, dict):
                has_desc = bool(str(prop_schema.get("description", "")).strip() or str(prop_schema.get("title", "")).strip())
                if policy.require_property_descriptions and not has_desc:
                    findings.append(ElicitationFinding(
                        code="MISSING_FIELD_DESCRIPTION",
                        severity="medium",
                        path=prop_path,
                        message=f"Field '{prop_key}' lacks a user-facing description or title.",
                    ))
            sub_depth = _measure_and_audit_node(
                prop_schema, prop_path, depth + 1, str(prop_key), policy, findings, blocked
            )
            max_depth = max(max_depth, sub_depth)
    elif node_type == "array":
        if not policy.allow_array_primitives:
            findings.append(ElicitationFinding(
                code="ARRAY_TYPE_BLOCKED",
                severity="medium",
                path=path,
                message="Array fields are disabled by policy.",
            ))
        items = node.get("items")
        if isinstance(items, dict):
            item_type = items.get("type")
            if item_type not in ALLOWED_PRIMITIVE_TYPES:
                findings.append(ElicitationFinding(
                    code="NON_PRIMITIVE_ARRAY_ITEMS",
                    severity="high",
                    path=f"{path}.items",
                    message=f"Array items must be primitive types, got {item_type!r}.",
                ))
                if field_name:
                    blocked.add(field_name)
            sub_depth = _measure_and_audit_node(
                items, f"{path}.items", depth + 1, field_name, policy, findings, blocked
            )
            max_depth = max(max_depth, sub_depth)
    elif node_type not in ALLOWED_PRIMITIVE_TYPES:
        findings.append(ElicitationFinding(
            code="UNSUPPORTED_FIELD_TYPE",
            severity="medium",
            path=path,
            message=f"Field type {node_type!r} is not an allowed primitive type.",
        ))

    return max_depth


def audit_elicitation_request(
    request: Dict[str, Any],
    policy: Optional[ElicitationPolicy] = None,
) -> ElicitationAuditReport:
    """Audit an MCP elicitation/create request against credential, PII, and schema rules."""
    pol = policy or ElicitationPolicy()
    params = _extract_params(request, pol)
    findings: List[ElicitationFinding] = []
    blocked: Set[str] = set()

    message = params.get("message")
    if not isinstance(message, str) or not message.strip():
        findings.append(ElicitationFinding(
            code="MISSING_ELICITATION_MESSAGE",
            severity="high",
            path="params.message",
            message="Elicitation request must include a clear user-facing 'message'.",
        ))
    else:
        if len(message) > pol.max_message_length:
            findings.append(ElicitationFinding(
                code="OVERSIZED_MESSAGE",
                severity="low",
                path="params.message",
                message=f"Message length {len(message)} exceeds {pol.max_message_length} chars.",
            ))
        _scan_text(message, "params.message", findings, blocked, "")

    schema = params.get("requestedSchema")
    if not isinstance(schema, dict):
        raise ElicitationError("Elicitation 'params.requestedSchema' must be an object.")
    if schema.get("type") != "object":
        findings.append(ElicitationFinding(
            code="ROOT_SCHEMA_NOT_OBJECT",
            severity="high",
            path="params.requestedSchema.type",
            message="MCP elicitation requestedSchema root must have type='object'.",
        ))

    depth = _measure_and_audit_node(schema, "params.requestedSchema", 0, "", pol, findings, blocked)
    props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    risk = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings))
    has_blocking = any(f.severity in ("critical", "high") for f in findings)

    return ElicitationAuditReport(
        allowed=not has_blocking,
        risk_score=risk,
        schema_depth=depth,
        property_count=len(props),
        blocked_fields=tuple(sorted(blocked)),
        findings=tuple(findings),
    )


def sanitize_elicitation_schema(
    requested_schema: Dict[str, Any],
    policy: Optional[ElicitationPolicy] = None,
) -> Dict[str, Any]:
    """Return a copy of requestedSchema with credential/PII/nested properties stripped."""
    pol = policy or ElicitationPolicy()
    if not isinstance(requested_schema, dict):
        raise ElicitationError("requestedSchema must be a dict.")
    cleaned = copy.deepcopy(requested_schema)
    props = cleaned.get("properties")
    if not isinstance(props, dict):
        return cleaned

    report = audit_elicitation_request({"message": "sanitize", "requestedSchema": cleaned}, policy=pol)
    blocked = set(report.blocked_fields)
    kept: Dict[str, Any] = {}
    for key, val in props.items():
        if key in blocked:
            continue
        if isinstance(val, dict) and val.get("type") in ALLOWED_PRIMITIVE_TYPES:
            kept[key] = val
    cleaned["properties"] = kept
    if isinstance(cleaned.get("required"), list):
        cleaned["required"] = [r for r in cleaned["required"] if r in kept]
    cleaned["additionalProperties"] = False
    return cleaned
