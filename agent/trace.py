"""Structured JSONL trace logging for agent conversations and tool calls.

Every conversation (session_id) writes to ``traces/<session_id>.jsonl``.
API keys and secret values are automatically redacted before writing.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TRACES_DIR = PROJECT_ROOT / "traces"


def _safe_filename(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(session_id or "default")).strip("_")
    return cleaned or "default"


def _utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _redact(value: Any, secrets: list[str] | None = None) -> Any:
    """Recursively redact configured secret strings and truncate oversized blobs."""
    if secrets is None:
        raw_key = os.environ.get("GEMINI_API_KEY", "").strip()
        secrets = [raw_key] if len(raw_key) >= 8 else []

    if isinstance(value, str):
        out = value
        for s in secrets:
            if s and s in out:
                out = out.replace(s, "[REDACTED]")
        if len(out) > 4000:
            return out[:4000] + f"... [truncated {len(out) - 4000} chars]"
        return out
    if isinstance(value, dict):
        return {str(k): _redact(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = [_redact(v, secrets) for v in value[:100]]
        if len(value) > 100:
            items.append(f"... [{len(value) - 100} more items]")
        return items
    return value


class TraceLogger:
    """Appends structured JSON trace records for a single session."""

    def __init__(self, session_id: str, traces_dir: Path | None = None) -> None:
        self.session_id = str(session_id)
        self.traces_dir = Path(traces_dir) if traces_dir else TRACES_DIR
        self.traces_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.traces_dir / f"{_safe_filename(self.session_id)}.jsonl"

    def log(self, event: str, **fields: Any) -> None:
        """Write one JSONL trace event without exposing secrets."""
        record = {
            "ts": _utc_now(),
            "session_id": self.session_id,
            "event": event,
            **_redact(fields),
        }
        try:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError:
            # Never crash the agent because of trace I/O issues
            pass
