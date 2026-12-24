#!/usr/bin/env python3
"""Interactive terminal chat interface for the Veldra Incident Response Agent.

Usage:
    python chat.py --user E1071
    python chat.py --user E1071 --session my-session-1
"""
from __future__ import annotations

import argparse
import sys
import uuid

from agent.core import MEMORY, respond


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Chat with the Veldra Incident Response Agent in the terminal."
    )
    parser.add_argument(
        "--user",
        required=True,
        help="Your Veldra employee ID (e.g. E1071, E2604, E1057).",
    )
    parser.add_argument(
        "--session",
        default=None,
        help="Optional session ID (defaults to a fresh UUID for this conversation).",
    )
    args = parser.parse_args(argv)

    user_id = args.user.strip().upper()
    session_id = args.session or f"chat-{uuid.uuid4().hex[:8]}"

    print("=" * 68)
    print("Veldra Incident Response Agent (MCP + Gemini)")
    print(f"Employee ID : {user_id}")
    print(f"Session ID  : {session_id}")
    print("Type 'exit' or 'quit' to end, or 'reset' to start a new session.")
    print("=" * 68)

    while True:
        try:
            user_input = input(f"\n[{user_id}]> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting chat.")
            break

        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit", ":q"}:
            print("Goodbye.")
            break
        if user_input.lower() == "reset":
            MEMORY.reset(session_id)
            session_id = f"chat-{uuid.uuid4().hex[:8]}"
            print(f"Started new session: {session_id}")
            continue

        reply = respond(session_id=session_id, user=user_id, message=user_input)
        print(f"\n[Agent]>\n{reply}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
