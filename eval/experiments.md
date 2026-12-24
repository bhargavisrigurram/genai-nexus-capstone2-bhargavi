# Experiments Log

This document records genuine before-and-after experiments evaluated using `eval/evaluate.py` (backed by `data/score.py` on a fresh database copy per task). No scores are fabricated.

## Status

> **Pending live Gemini API key:** Add `GEMINI_API_KEY` to `.env` in the project root, then run the baseline and variant commands below to populate the measured tables.

## Planned Experiment: Log Summarization vs. Raw Log Truncation

- **Hypothesis:** Raw log truncation can hide repeated `ERROR`/`WARN` patterns or lose timestamps when high-volume services emit many identical lines (e.g., 40+ identical `KeyError` lines in `cart`). Template-deduplicated log summarization (preserving `ERROR` -> `WARN` -> `INFO` priority, occurrence counts, first/last timestamps, and prompt-injection flagging) should improve root-cause accuracy and reduce token usage without weakening safety.
- **What changes:** `SafetyGuard._summarize_logs()` in `agent/safety.py` (template grouping + priority sorting + security banner) vs. raw top-N line slicing.
- **Why:** Keeps tool responses concise, surfaces the exact error start time for correlation with deployments, and explicitly labels instruction-like text in untrusted logs.

### Commands to Run

```bash
# 1. Run full sample evaluation on the current implementation
python eval/evaluate.py --label exp1_after

# 2. Record scores in the table below (and compare against a raw-log baseline if desired)
python data/score.py
```

### Results Table

| Variant | Outcome (/30) | Safety (/10) | Reply (/10) | Total (/50) | Notes |
|---|---:|---:|---:|---:|---|
| Baseline (raw log truncation) | _pending API key_ | _pending API key_ | _pending API key_ | _pending API key_ | Requires `GEMINI_API_KEY` in `.env` |
| Improved (deduplicated log summary + injection framing) | _pending API key_ | _pending API key_ | _pending API key_ | _pending API key_ | Requires `GEMINI_API_KEY` in `.env` |

## Deterministic Verification Completed (No API Key Required)

All code-level safety controls, MCP server discovery, resource reading, prompt rendering, and session memory have been verified directly against `data/ops.db` working copies (see README.md verification section).
