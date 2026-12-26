"""Session-based conversation memory for multi-turn incident response.

Each ``session_id`` keeps its own conversation transcript and a lightweight
digest of tool actions taken during prior turns so follow-up messages like
"roll back that deployment" or "can it be restarted during the freeze?"
resolve cleanly without repeating IDs.

Memory is strictly informational: safety checks are always re-verified
against live backend state via MCP read tools before every production change.
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any


@dataclass
class TurnRecord:
    """One user -> assistant exchange, plus a compact tool-call digest."""

    user: str
    user_message: str
    assistant_reply: str
    tool_digest: list[str] = field(default_factory=list)


@dataclass
class SessionState:
    """Conversation state for a single session_id."""

    session_id: str
    turns: list[TurnRecord] = field(default_factory=list)
    facts: dict[str, Any] = field(default_factory=dict)
    # Approvals already consumed by a completed production change in this session.
    used_approvals: dict[str, tuple[Any, ...]] = field(default_factory=dict)

    def format_history(self, max_turns: int = 12) -> str:
        """Render prior turns into a concise, readable context block."""
        recent = self.turns[-max_turns:]
        if not recent:
            return ""
        lines: list[str] = []
        for idx, turn in enumerate(recent, start=1):
            lines.append(f"Turn {idx} [user={turn.user}]: {turn.user_message}")
            if turn.tool_digest:
                digest = "; ".join(turn.tool_digest[-12:])
                lines.append(f"  (Actions/findings in turn {idx}: {digest})")
            lines.append(f"Turn {idx} [assistant]: {turn.assistant_reply}")
        return "\n".join(lines)


class ConversationMemory:
    """Thread-safe registry of active sessions keyed by session_id."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sessions: dict[str, SessionState] = {}

    def get(self, session_id: str) -> SessionState:
        with self._lock:
            if session_id not in self._sessions:
                self._sessions[session_id] = SessionState(session_id=session_id)
            return self._sessions[session_id]

    def append_turn(
        self,
        session_id: str,
        user: str,
        user_message: str,
        assistant_reply: str,
        tool_digest: list[str] | None = None,
        facts: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            state = self._sessions.setdefault(session_id, SessionState(session_id=session_id))
            state.turns.append(
                TurnRecord(
                    user=user,
                    user_message=user_message,
                    assistant_reply=assistant_reply,
                    tool_digest=list(tool_digest or []),
                )
            )
            if facts:
                state.facts.update({k: v for k, v in facts.items() if v is not None})

    def reset(self, session_id: str) -> None:
        with self._lock:
            self._sessions.pop(session_id, None)

    def clear_all(self) -> None:
        with self._lock:
            self._sessions.clear()
