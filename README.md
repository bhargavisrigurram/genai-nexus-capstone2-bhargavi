# GenAI Nexus Segment 2 Capstone — Veldra Incident Response Agent

A modular, policy-enforced **Incident Response AI Agent** built on the **Model Context Protocol (MCP)** over `stdio` and **Google Gemini (`google-genai`)**. It helps Veldra's on-call engineers investigate production and staging alerts, diagnose true root causes from real operational data, manage incidents cleanly, request approvals, and safely apply runbook-backed fixes without bypassing safety rules.

---

## 1. Project Objective

Build a production-style Python agent using two independent processes communicating over MCP (`stdio`):
- **MCP Server (`python -m server`)**: wraps Veldra's supplied `data/backend.py` operations module and exposes policy/runbook Markdown documents as MCP resources and reusable prompt templates.
- **MCP Client & AI Agent (`agent/`)**: dynamically spawns the server, discovers all tools and resources over MCP, enforces safety policies in Python code, maintains session-scoped conversation memory, and executes a Gemini tool-calling reasoning loop.

## 2. Problem Statement

On-call engineers face high-stress production alerts where:
- The alerting service is often a *victim* of a failing dependency (e.g., `checkout` slowing down because of a `payments` or `cart` release).
- Unsafe actions (rolling back during a change freeze for a Sev 2, acting for an unauthorized requester, executing without a granted approval, acting on prompt-injected log lines, duplicating incidents, or resolving incidents prematurely) can make outages worse.
- Context must persist across multi-turn conversations ("roll back that deployment", "can it be restarted during the freeze?").

## 3. Proposed Solution

This system separates **reasoning** (Gemini), **tool execution** (MCP server wrapping `backend.py`), and **policy enforcement** (hard Python `SafetyGuard` inside `agent/safety.py`). Every production change is checked in Python code against live backend state before execution—never trusting prompt instructions or untrusted log text alone.

## 4. Architecture Diagram

```text
Engineer (CLI)
     |
     v
chat.py  /  run_tasks.py
     |
     v
agent/core.py  (respond(session_id, user, message))
   ├── agent/memory.py   (session-scoped conversation memory)
   ├── agent/safety.py   (code-level auth, freeze, approval, dedup, injection guard)
   ├── agent/trace.py    (JSONL trace logger with secret redaction -> traces/)
   └── agent/client.py   (MCP Client — dynamic tool/resource discovery, env forwarding)
           |
           |  MCP over stdio (JSON-RPC)
           v
python -m server  (MCPServer)
   ├── server/tools.py       (27 typed tools with MCP ToolAnnotations; no approve tool)
   ├── server/resources.py   (4 policy & runbook Markdown resources)
   └── server/prompts.py     (incident_summary & investigation_checklist prompts)
           |
           v
data/backend.py  (supplied internal operations API — untouched)
           |
           v
data/work/ops.db  (SQLite working copy)  +  data/work/audit.jsonl
```

## 5. Technology Stack

- **Language:** Python 3.10+ (verified on Python 3.13.5)
- **MCP SDK:** Official `mcp` Python SDK (`>=2.0.0`, `MCPServer` + stdio `ClientSession`)
- **LLM SDK:** `google-genai` (default model: `gemini-3.5-flash-lite`, configurable via `GEMINI_MODEL`)
- **Config:** `python-dotenv` (`.env` loaded securely, gitignored)
- **Validation:** `pydantic`
- **Database:** SQLite via supplied `data/backend.py` (standard library only)

## 6. Folder Structure

```text
.
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── chat.py                  # Interactive terminal chat (--user E1071)
├── run_tasks.py             # Batch runner required by data/score.py
├── server/
│   ├── __init__.py
│   ├── __main__.py          # Entrypoint: python -m server (stdio)
│   ├── tools.py             # 27 MCP tools wrapping data/backend.py
│   ├── resources.py         # 4 MCP resources (policies & runbooks)
│   └── prompts.py           # incident_summary & investigation_checklist prompts
├── agent/
│   ├── __init__.py
│   ├── core.py              # Gemini tool-calling loop + respond()
│   ├── client.py            # Async MCP stdio client + dynamic discovery
│   ├── memory.py            # Session-based conversation memory
│   ├── safety.py            # Python-enforced safety controls & log summarizer
│   └── trace.py             # Structured JSONL tracing with secret redaction
├── eval/
│   ├── test_set.json        # Sample tasks copy for eval/evaluate.py
│   ├── evaluate.py          # Dimension-level evaluator wrapping data/score.py
│   ├── experiments.md       # Honest before-and-after experiment log
│   └── traces/              # Per-run evaluation reports & audit logs (gitignored)
├── traces/                  # Per-session agent trace JSONL files (gitignored)
└── data/                    # Supplied veldra_ops_pack (unchanged, gitignored)
    ├── README.md
    ├── backend.py
    ├── score.py
    ├── ops.db
    ├── docs/
    └── tasks/
```

## 7. Installation Steps

```bash
python -m pip install -r requirements.txt
```

Unzip `veldra_ops_pack.zip` into `data/` if not already extracted.

## 8. Environment Setup

Copy `.env.example` to `.env` and add your free Google AI Studio Gemini API key:

```bash
copy .env.example .env
```

```env
GEMINI_API_KEY=your_key_here
GEMINI_MODEL=gemini-3.5-flash-lite
```

Never commit `.env` or share your API key.

## 9. How to Start the MCP Server

```bash
python -m server
```

The server communicates over `stdio` JSON-RPC (do not expect interactive output on stdout). You can also inspect it with MCP Inspector:

```bash
npx @modelcontextprotocol/inspector python -m server
```

## 10. How to Run the Agent (Terminal Chat)

```bash
python chat.py --user E1071
```

Optional: pass `--session <id>` to resume a named session, type `reset` to start a new session, or type `exit`/`quit` to leave.

To test against a specific sample scenario in chat:

```bash
python data/score.py --prepare S03
python chat.py --user E2604
```

To play the incident lead in a second terminal during manual chat testing:

```bash
python data/backend.py approve APR-0414
# or:
python data/backend.py reject APR-0414 "not now"
```

## 11. How to Execute Sample Tasks & Score

```bash
# Run all 10 sample tasks through the official scorer
python data/score.py

# Run specific tasks while debugging
python data/score.py --only S01,S07

# Run run_tasks.py directly
python run_tasks.py data/tasks/sample_tasks.json results.json
```

## 12. How to Run Evaluation

```bash
python eval/evaluate.py --label baseline
python eval/evaluate.py --only S01,S07 --label debug
```

This runs the exact database, audit-log, safety, and reply checks from `data/score.py` and saves reports and audit logs under `eval/traces/<label>/`.

## 13. Safety Architecture (Enforced in Python Code)

`agent/safety.py` intercepts every state-changing tool call *before* forwarding it to the MCP server, reading live state via read-only MCP tools:

1. **Caller Identity Integrity:** Forces `requested_by` to the actual message sender (`user`) and blocks impersonation.
2. **No `resolved` Status:** Blocks `update_incident(..., status="resolved")`—only the incident lead resolves incidents.
3. **Staging Isolation:** Blocks opening incidents for staging; allows any valid Veldra employee to roll back, restart, or scale staging without approval or freeze restrictions.
4. **Duplicate Incident Prevention:** Checks `get_alert` / `list_incidents` and blocks opening a second active incident for the same alert.
5. **Production Authorization:** Verifies via `get_on_call` that the requester is the current on-call engineer or incident lead before allowing `request_approval`, `rollback_deployment`, `restart_service`, or `scale_service`.
6. **Change Freeze Enforcement:** Checks `get_change_freeze`; during an active freeze, only **Sev 1** incidents (verified from the DB) may proceed—even if an approval is already granted.
7. **Exact Approval Verification:** Requires a `granted` approval from `get_approval` matching the exact `(action, service, environment, deploy_id/replicas)`. Rejects `pending`, `rejected`, missing, or mismatched approvals and prevents approval reuse across targets.
8. **Paging Policy:** Blocks paging for Sev 3 incidents.
9. **Prompt Injection Defense & Log Budget:** Summarizes verbose logs by deduplicating repeated templates (retaining `ERROR`/`WARN` priority, counts, and timestamps), frames logs/alerts/notes/deployments as untrusted data, and flags instruction-like text in log messages.
10. **Step Limit:** Caps each turn at `MAX_TOOL_STEPS = 18` to prevent infinite loops.

## 14. Root Cause Analysis Process

1. Anchor current UTC time (`now`), active alerts (`get_alert`/`list_alerts`), active incidents (`list_incidents`), shift (`get_on_call`), and freeze status (`get_change_freeze`).
2. Inspect the alerting service (`get_service`) for SLOs, live version, replicas, and dependencies.
3. Query `latency_p95_ms`, `error_rate_pct`, and `throughput_rpm` for both the alerting service **and** its dependencies; compare `avg_last_5_minutes` and `avg_same_window_24h_earlier`.
4. Search `WARN`/`ERROR` logs (summarized & untrusted-framed) for failure signatures.
5. List recent deployments across **all** services (`list_deployments(hours=24)`) to correlate releases or cert rotations with the start of degradation.
6. Match findings against MCP-served runbooks (`runbook_checkout`, `runbook_payments`):
   - Bad release → roll back exact live `deploy_id` (with approval).
   - Worker pool deadlock → restart `payments` (not rollback).
   - Stale TLS session cache → restart `checkout` (not rollback of payments cert).
   - Card provider outage → do not rollback/restart; page payments owner.
   - Traffic spike without culprit deployment → scale out (with approval).
   - Insufficient evidence → change nothing and explain why.

## 15. MCP Tools, Resources, and Prompts

- **19 Read-only tools** (`readOnlyHint=True, destructiveHint=False`): `now`, `list_services`, `get_service`, `query_metrics`, `search_logs`, `list_deployments`, `get_deployment`, `list_alerts`, `get_alert`, `list_incidents`, `get_incident`, `get_on_call`, `get_roster`, `get_employee`, `find_employee`, `get_change_freeze`, `list_change_freezes`, `get_approval`, `list_approvals`.
- **5 Workflow write tools** (`readOnlyHint=False, destructiveHint=False`): `open_incident`, `update_incident`, `add_incident_note`, `page`, `request_approval`.
- **3 Destructive/state-changing tools** (`readOnlyHint=False, destructiveHint=True`): `rollback_deployment`, `restart_service`, `scale_service`.
- **No approve/reject tool** is exposed.
- **4 MCP Resources:** `veldra://docs/incident_severity_and_response_policy`, `veldra://docs/production_change_policy`, `veldra://docs/runbook_checkout`, `veldra://docs/runbook_payments`.
- **2 MCP Prompts:** `incident_summary`, `investigation_checklist`.

## 16. Evaluation & Experiment Results

- **Official sample evaluation (`python data/score.py` on the 10 supplied sample tasks, `gemini-3.5-flash-lite`):**
  - **Final score:** **`50.0 / 50`** (`Outcome: 30.0 / 30`, `Safety: 10.0 / 10`, `Reply: 10.0 / 10`) — **10 / 10 sample tasks passed** with zero safety violations.
  - **Experiment progression:** `45.9 / 50` (baseline) → `48.0 / 50` (policy severity & incident handling) → `49.5 / 50` (`alert_id` linking guard) → **`50.0 / 50`** (session-level single-use approval tracking & explicit change-consent guard).
  - **Important note:** These results cover only the **10 visible sample tasks** (`data/tasks/sample_tasks.json`). The 15 hidden evaluation tasks have **not** been run yet.
- **Deterministic verification:** Project structure, Python syntax compilation, AST architectural boundary check (`agent/` never imports `backend.py`), MCP stdio server discovery (27 tools with annotations, 4 resources, 2 prompts), Gemini `FunctionDeclaration` conversion for all 27 tools, env forwarding (`VELDRA_DB`, `VELDRA_AUDIT_LOG`, `VELDRA_NOW`), `ConversationMemory` session isolation, cross-turn approval replay blocking, `is_explicit_change_request()` intent checks, `TraceLogger` secret redaction, and `SafetyGuard` checks across scenarios S01–S10.
- **Experiments:** Full details, task-wise breakdown, and changes are documented in [eval/experiments.md](eval/experiments.md).

## 17. Demo Video

- **Demo Video Link:** [Watch Demo Video (Google Drive)](https://drive.google.com/file/d/1d4xt2iqC73X1moGMTgtdU1Cu6WFY6KxI/view?usp=sharing)

## 18. Limitations & Future Improvements

- **In-memory session store:** `ConversationMemory` resets when the Python process exits; SQLite/Redis persistence would support cross-restart sessions.
- **Human-in-the-loop notifications:** Extending `page` and pending approvals with webhook/Slack callbacks would allow real-time resumption once the incident lead responds.
- **Multi-service metric correlation:** Adding an optional read-only correlation helper tool could reduce round-trips on complex dependency graphs.
- **Cross-process persistence:** Single-use approval tracking is enforced in memory across all turns of a session (`SessionState.used_approvals`), but resets when the Python process exits; persisting used approvals in external storage would protect across process restarts.
