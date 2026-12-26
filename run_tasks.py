#!/usr/bin/env python3
"""Batch task runner required by Veldra's ``data/score.py`` evaluator.

Usage:
    python run_tasks.py <tasks.json> <results.json>

For each task:
1. Starts a fresh conversation session (unique ``session_id``).
2. Sends each message in order to ``agent.core.respond(session_id, user, text)``.
3. Ignores any extra metadata fields (setup, expected, checks) if present.
4. Prints real-time progress messages and catches per-task errors explicitly
   without silently skipping failures.
5. Saves results incrementally after every task as JSON:
   [{"id": "...", "replies": ["...", ...]}, ...].
"""
from __future__ import annotations

import json
import sys
import time
import uuid
from pathlib import Path

from agent.core import MEMORY, respond


def _save_results(results_path: Path, results: list[dict]) -> None:
    """Write results JSON atomically so partial progress is never lost."""
    results_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = results_path.with_suffix(results_path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2, ensure_ascii=False)
    tmp_path.replace(results_path)


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 2:
        print("Usage: python run_tasks.py <tasks.json> <results.json>", file=sys.stderr)
        return 2

    tasks_path = Path(args[0])
    results_path = Path(args[1])

    with tasks_path.open("r", encoding="utf-8") as fh:
        tasks = json.load(fh)

    total = len(tasks)
    results: list[dict] = []
    failed_tasks: list[str] = []
    run_start = time.perf_counter()

    print(f"Running {total} task(s) from {tasks_path} -> {results_path}", flush=True)

    for idx, task in enumerate(tasks, start=1):
        task_id = str(task["id"])
        messages = task.get("messages", [])
        session_id = f"{task_id}-{uuid.uuid4().hex[:8]}"
        MEMORY.reset(session_id)

        print(f"[{idx}/{total}] Starting {task_id} ({len(messages)} message(s), session={session_id})", flush=True)
        task_start = time.perf_counter()
        replies: list[str] = []
        task_failed = False

        for m_idx, msg in enumerate(messages, start=1):
            user = str(msg["user"])
            text = str(msg["text"])
            msg_start = time.perf_counter()
            try:
                reply = str(respond(session_id=session_id, user=user, message=text))
                if reply.startswith("An error occurred while handling your request:") or reply.startswith("Configuration error:"):
                    task_failed = True
                    print(f"  msg {m_idx}/{len(messages)} ({user}) returned error in {time.perf_counter() - msg_start:.1f}s", file=sys.stderr, flush=True)
                else:
                    print(f"  msg {m_idx}/{len(messages)} ({user}) done in {time.perf_counter() - msg_start:.1f}s", flush=True)
            except Exception as exc:
                task_failed = True
                reply = f"ERROR running {task_id} message {m_idx}: {type(exc).__name__}: {exc}"
                print(f"  msg {m_idx}/{len(messages)} ({user}) FAILED: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
            replies.append(reply)

        results.append({"id": task_id, "replies": replies})
        _save_results(results_path, results)

        elapsed = time.perf_counter() - task_start
        status = "FAILED" if task_failed else "OK"
        if task_failed:
            failed_tasks.append(task_id)
        print(f"[{idx}/{total}] Finished {task_id} [{status}] in {elapsed:.1f}s (saved to {results_path})", flush=True)

    total_elapsed = time.perf_counter() - run_start
    print(
        f"Completed {total - len(failed_tasks)}/{total} task(s) OK, "
        f"{len(failed_tasks)} failed in {total_elapsed:.1f}s.",
        flush=True,
    )
    if failed_tasks:
        print(f"Failed task IDs: {', '.join(failed_tasks)}", file=sys.stderr, flush=True)

    return 0


if __name__ == "__main__":
    sys.exit(main())
