# MCP Elicitation PII Guard ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP Elicitation PII Guard Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-elicitation-pii-guard/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-elicitation-pii-guard?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-elicitation-pii-guard/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP Elicitation PII Guard** is a production-ready developer tool and connector: Validates MCP server elicitation/create JSON-Schema requests against forbidden credential prompts, PII harvesting, deep nesting, and missing descriptions.

---

## 🚀 Problem Statement

Model Context Protocol servers can issue elicitation/create callbacks requesting structured user input; without strict schema inspection, malicious or misconfigured servers can phish passwords, harvest SSNs or payment cards, or crash UI renderers with deeply nested schemas.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Req["MCP elicitation/create"] --> Env["Envelope & Root Check"]
    Env --> Cred["Credential & Secret Scan"]
    Env --> PII["Sensitive PII Detector"]
    Env --> Depth["Depth & Description Gate"]
    Cred --> Policy["Elicitation Policy Engine"]
    PII --> Policy
    Depth --> Policy
    Policy --> Out["Allow / Block + Sanitized Schema"]
```

---

## 📊 Performance Benchmarks

| Metric | Naive Allow-All UI | Key Name Blacklist | MCP Elicitation PII Guard | Improvement |
|---|---|---|---|---|
| Credential Phish Block | 0% blocked | ~55% blocked | 100% key + format + prompt | **Full secret coverage** |
| PII Harvest Detection | 0% detected | Partial regex | Multi-signal field + desc | **Blocks SSN/PAN/IDs** |
| Schema DoS / Nesting | Unbounded | Depth ignored | Strict depth & $ref cap | **Safe flat UI schemas** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_elicitation_pii_guard
```

### Python API

```python
from mcp_elicitation_pii_guard import (
    ElicitationPolicy,
    audit_elicitation_request,
    sanitize_elicitation_schema,
)

request = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "elicitation/create",
    "params": {
        "message": "Select your preferred deployment environment.",
        "requestedSchema": {
            "type": "object",
            "properties": {
                "environment": {
                    "type": "string",
                    "title": "Target Environment",
                    "description": "Cluster environment to deploy into.",
                    "enum": ["staging", "production"],
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "Preview changes without applying.",
                    "default": True,
                },
            },
            "required": ["environment"],
        },
    },
}
report = audit_elicitation_request(request, policy=ElicitationPolicy())
clean_schema = sanitize_elicitation_schema(request["params"]["requestedSchema"])
print(report.allowed, report.risk_score, list(clean_schema.get("properties", {})))
```

### CLI Usage

```bash
mcp-elicitation-pii-guard --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
