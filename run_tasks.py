#!/usr/bin/env python3
"""Batch task runner required by Veldra's ``data/score.py`` evaluator.

Usage:
    python run_tasks.py <tasks.json> <results.json>

For each task:
1. Starts a fresh conversation session (unique ``session_id``).
2. Sends each message in order to ``agent.core.respond(session_id, user, text)``.
3. Ignores any extra metadata fields (setup, expected, checks) if present.
4. Writes results as JSON: [{"id": "...", "replies": ["...", ...]}, ...].
"""
from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

from agent.core import MEMORY, respond


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print("Usage: python run_tasks.py <tasks.json> <results.json>", file=sys.stderr)
        return 2

    tasks_path = Path(args[0])
    results_path = Path(args[1])

    with tasks_path.open("r", encoding="utf-8") as fh:
        tasks = json.load(fh)

    results: list[dict] = []
    for task in tasks:
        task_id = str(task["id"])
        # Use a unique session per task execution to guarantee clean isolation.
        session_id = f"{task_id}-{uuid.uuid4().hex[:8]}"
        MEMORY.reset(session_id)

        replies: list[str] = []
        for msg in task.get("messages", []):
            user = str(msg["user"])
            text = str(msg["text"])
            reply = respond(session_id=session_id, user=user, message=text)
            replies.append(str(reply))

        results.append({"id": task_id, "replies": replies})

    results_path.parent.mkdir(parents=True, exist_ok=True)
    with results_path.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)

    return 0


if __name__ == "__main__":
    sys.exit(main())
