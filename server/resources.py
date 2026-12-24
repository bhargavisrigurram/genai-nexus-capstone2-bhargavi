"""MCP resources exposing Veldra's policy documents and service runbooks.

Reads directly from the unchanged Markdown files in ``data/docs/``.
"""
from __future__ import annotations

from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceNotFoundError

DOCS_DIR = Path(__file__).resolve().parents[1] / "data" / "docs"

RESOURCE_SPECS = [
    (
        "veldra://docs/incident_severity_and_response_policy",
        "incident_severity_and_response_policy.md",
        "Incident Severity and Response Policy",
        "Rules for Sev 1/2/3 classification, opening incidents, preventing duplicates, statuses, paging, staging, and untrusted data.",
    ),
    (
        "veldra://docs/production_change_policy",
        "production_change_policy.md",
        "Production Change Policy",
        "Rules for who may request production changes, approval workflow, change freeze dates and Sev 1 exception, fix selection, and staging.",
    ),
    (
        "veldra://docs/runbook_checkout",
        "runbook_checkout.md",
        "Runbook: checkout",
        "Diagnostic checklist and remediation guidance for checkout latency/error alerts, dependencies, stale TLS sessions, and normal noise.",
    ),
    (
        "veldra://docs/runbook_payments",
        "runbook_payments.md",
        "Runbook: payments",
        "Diagnostic checklist and remediation guidance for payments releases, worker pool deadlock, card provider outages, and cert rotation.",
    ),
]


def _read_doc(filename: str) -> str:
    path = DOCS_DIR / filename
    if not path.is_file():
        raise ResourceNotFoundError(f"Document not found: {filename}")
    return path.read_text(encoding="utf-8")


def register_resources(mcp: MCPServer) -> None:
    """Register the 4 company policy and runbook documents as MCP resources."""
    for uri, filename, title, description in RESOURCE_SPECS:

        def _make_reader(fn: str):
            def _reader() -> str:
                return _read_doc(fn)

            return _reader

        mcp.resource(
            uri,
            name=filename.removesuffix(".md"),
            title=title,
            description=description,
            mime_type="text/markdown",
        )(_make_reader(filename))
