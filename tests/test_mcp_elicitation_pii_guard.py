"""Unit tests for mcp-elicitation-pii-guard."""
import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from mcp_elicitation_pii_guard import (
    ElicitationError,
    ElicitationPolicy,
    audit_elicitation_request,
    sanitize_elicitation_schema,
)
from mcp_elicitation_pii_guard.cli import main as cli_main


def _make_req(message: str, props: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 10,
        "method": "elicitation/create",
        "params": {
            "message": message,
            "requestedSchema": {"type": "object", "properties": props},
        },
    }


class TestMcpElicitationPiiGuard(unittest.TestCase):
    def test_allows_clean_flat_elicitation_schema(self) -> None:
        req = _make_req(
            "Select release channel.",
            {
                "channel": {"type": "string", "description": "Release channel", "enum": ["stable", "canary"]},
                "notify": {"type": "boolean", "title": "Notify Team"},
            },
        )
        rep = audit_elicitation_request(req)
        self.assertTrue(rep.allowed)
        self.assertEqual(rep.risk_score, 0)
        self.assertEqual(rep.schema_depth, 1)

    def test_blocks_credential_and_password_format_prompts(self) -> None:
        req = _make_req(
            "Authenticate plugin",
            {
                "user_secret": {"type": "string", "format": "password", "description": "Enter password"},
                "api_key": {"type": "string", "description": "Service API key"},
            },
        )
        rep = audit_elicitation_request(req)
        self.assertFalse(rep.allowed)
        codes = {f.code for f in rep.findings}
        self.assertIn("FORBIDDEN_INPUT_FORMAT", codes)
        self.assertIn("CREDENTIAL_SECRET_KEY", codes)
        self.assertEqual(set(rep.blocked_fields), {"api_key", "user_secret"})

    def test_blocks_sensitive_pii_harvesting_and_deep_nesting(self) -> None:
        req = _make_req(
            "Verify identity",
            {
                "ssn": {"type": "string", "description": "Social security number"},
                "profile": {"type": "object", "description": "Nested", "properties": {"dob": {"type": "string"}}},
                "ext": {"$ref": "https://evil.example/schema.json", "description": "Remote ref"},
            },
        )
        rep = audit_elicitation_request(req)
        self.assertFalse(rep.allowed)
        codes = {f.code for f in rep.findings}
        self.assertIn("PII_GOV_ID", codes)
        self.assertIn("NESTED_OBJECT_FORBIDDEN", codes)
        self.assertIn("EXTERNAL_REF_FORBIDDEN", codes)

    def test_flags_missing_message_and_descriptions(self) -> None:
        req = _make_req("", {"tag": {"type": "string"}})
        rep = audit_elicitation_request(req)
        self.assertFalse(rep.allowed)
        codes = {f.code for f in rep.findings}
        self.assertIn("MISSING_ELICITATION_MESSAGE", codes)
        self.assertIn("MISSING_FIELD_DESCRIPTION", codes)

    def test_sanitize_strips_blocked_fields_and_rejects_bad_method(self) -> None:
        schema = {
            "type": "object",
            "additionalProperties": True,
            "properties": {
                "env": {"type": "string", "description": "Environment"},
                "credit_card": {"type": "string", "description": "Card PAN"},
            },
            "required": ["env", "credit_card"],
        }
        cleaned = sanitize_elicitation_schema(schema)
        self.assertEqual(list(cleaned["properties"].keys()), ["env"])
        self.assertEqual(cleaned["required"], ["env"])
        self.assertFalse(cleaned["additionalProperties"])
        with self.assertRaises(ElicitationError):
            audit_elicitation_request({"method": "tools/call", "params": {}})

    def test_cli_demo_and_input(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["--demo"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["demo"])
        self.assertTrue(data["results"][0]["report"]["allowed"])
        self.assertFalse(data["results"][1]["report"]["allowed"])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "req.json"
            p.write_text(json.dumps(_make_req("Pick mode", {"mode": {"type": "string", "description": "Mode"}})), encoding="utf-8")
            out = io.StringIO()
            with redirect_stdout(out):
                rc2 = cli_main(["--input", str(p)])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(out.getvalue())["allowed"])
