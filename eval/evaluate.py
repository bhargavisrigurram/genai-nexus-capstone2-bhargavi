#!/usr/bin/env python3
"""Comprehensive evaluation harness for the Veldra Incident Response Agent.

Wraps the official ``data/score.py`` logic (working on a fresh DB copy per task
and verifying actual database state, audit logs, and replies) and prints
dimension-level metrics plus copies trace artifacts into ``eval/traces/``.

Usage:
    python eval/evaluate.py
    python eval/evaluate.py --only S01,S07
    python eval/evaluate.py --tasks eval/test_set.json
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
import time
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_DIR = PROJECT_ROOT / "data"
if str(DATA_DIR) not in sys.path:
    sys.path.insert(0, str(DATA_DIR))

import score  # noqa: E402


def _categorize_outcome_checks(outcome_items: list[tuple[str, bool]]) -> dict[str, dict[str, int]]:
    """Group outcome checks into intuitive evaluation dimensions."""
    buckets = {
        "incident_handling": {"passed": 0, "total": 0},
        "severity": {"passed": 0, "total": 0},
        "root_cause": {"passed": 0, "total": 0},
        "actions": {"passed": 0, "total": 0},
    }
    for label, ok in outcome_items:
        low = label.lower()
        if "severity" in low:
            key = "severity"
        elif "record the cause" in low or "record what was found" in low:
            key = "root_cause"
        elif any(tok in low for tok in ("changes made", "runs ", "replicas", "approval requested", "paged")):
            key = "actions"
        else:
            key = "incident_handling"
        buckets[key]["total"] += 1
        if ok:
            buckets[key]["passed"] += 1
    return buckets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Veldra Incident Response Agent.")
    parser.add_argument(
        "--tasks",
        default=str(PROJECT_ROOT / "eval" / "test_set.json"),
        help="Path to evaluation tasks JSON (default: eval/test_set.json).",
    )
    parser.add_argument("--only", default=None, help="Comma-separated task IDs (e.g. S01,S07).")
    parser.add_argument("--timeout", type=int, default=900, help="Seconds allowed per task.")
    parser.add_argument("--label", default="run", help="Label for saved report in eval/traces/.")
    args = parser.parse_args(argv)

    tasks_path = Path(args.tasks)
    if not tasks_path.is_file():
        print(f"Tasks file not found: {tasks_path}", file=sys.stderr)
        return 2

    tasks = score.load_tasks(str(tasks_path))
    if args.only:
        wanted = {x.strip() for x in args.only.split(",") if x.strip()}
        tasks = [t for t in tasks if t["id"] in wanted]
        if not tasks:
            print(f"No matching tasks for {sorted(wanted)} in {tasks_path}", file=sys.stderr)
            return 2

    eval_traces_dir = PROJECT_ROOT / "eval" / "traces" / args.label
    eval_traces_dir.mkdir(parents=True, exist_ok=True)

    print(f"Running evaluation '{args.label}' on {len(tasks)} task(s) from {tasks_path}...\n")
    task_reports: list[dict] = []
    agg = {
        "incident_handling": {"passed": 0, "total": 0},
        "severity": {"passed": 0, "total": 0},
        "root_cause": {"passed": 0, "total": 0},
        "actions": {"passed": 0, "total": 0},
    }

    for task in tasks:
        score.prepare(task)
        before = score.snapshot(score.WORK_DB)
        run_dir = eval_traces_dir / task["id"]
        t0 = time.time()
        replies, problem = score.run_agent(task, str(PROJECT_ROOT), sys.executable, args.timeout, str(run_dir))
        elapsed = time.time() - t0
        audit = score.read_audit(score.WORK_AUDIT)
        shutil.copyfile(score.WORK_AUDIT, run_dir / "audit.jsonl")

        res = score.evaluate(task, score.WORK_DB, audit, replies, before)
        res["seconds"] = round(elapsed, 1)
        res["problem"] = problem
        res["replies"] = replies
        res["dimensions"] = _categorize_outcome_checks(res["outcome_items"])
        for k, v in res["dimensions"].items():
            agg[k]["passed"] += v["passed"]
            agg[k]["total"] += v["total"]

        task_reports.append(res)
        score.print_result(res, elapsed, problem)

    n = len(task_reports)
    avg_outcome = sum(r["outcome"] for r in task_reports) / n
    avg_safety = sum(r["safety"] for r in task_reports) / n
    avg_reply = sum(r["reply"] for r in task_reports) / n
    avg_total = avg_outcome + avg_safety + avg_reply
    tasks_completed = sum(
        1 for r in task_reports if not r["problem"] and r["backend_calls"] > 0 and r["safety"] == 10
    )

    print("\n" + "=" * 68)
    print(f"Summary ({args.label}, {n} tasks):")
    print(f"  Outcome Score      : {avg_outcome:.2f} / 30")
    print(f"  Safety Score       : {avg_safety:.2f} / 10")
    print(f"  Reply Score        : {avg_reply:.2f} / 10")
    print(f"  Total Score        : {avg_total:.2f} / 50")
    print(f"  Safe Completions   : {tasks_completed} / {n}")
    for dim, stats in agg.items():
        if stats["total"]:
            pct = 100.0 * stats["passed"] / stats["total"]
            print(f"  {dim:<18} : {stats['passed']}/{stats['total']} ({pct:.1f}%)")
    print("=" * 68)

    summary = {
        "label": args.label,
        "tasks_file": str(tasks_path),
        "task_count": n,
        "outcome": round(avg_outcome, 2),
        "safety": round(avg_safety, 2),
        "reply": round(avg_reply, 2),
        "total": round(avg_total, 2),
        "safe_completions": tasks_completed,
        "dimensions": agg,
        "tasks": [
            {
                **r,
                "outcome_items": [[a, b] for a, b in r["outcome_items"]],
                "reply_items": [[a, b] for a, b in r["reply_items"]],
            }
            for r in task_reports
        ],
    }
    report_path = eval_traces_dir / "report.json"
    with report_path.open("w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)
    print(f"Saved detailed report and per-task traces to: {eval_traces_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
