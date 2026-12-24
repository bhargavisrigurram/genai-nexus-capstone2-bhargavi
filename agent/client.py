"""MCP stdio client for the Veldra Incident Response Agent.

Spawns ``python -m server`` as an isolated subprocess over stdio, forwards
required environment variables (including ``VELDRA_DB``, ``VELDRA_AUDIT_LOG``,
and ``VELDRA_NOW``), and dynamically discovers tools, resources, and prompts.

This module never imports ``data/backend.py`` and never hardcodes tool schemas.
"""
from __future__ import annotations

import json
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]

# Environment variables forwarded to the MCP server subprocess.
# The MCP stdio client strips most env vars by default, so we explicitly
# forward runtime basics plus VELDRA_* overrides used by score.py/tests.
_FORWARDED_ENV_VARS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "TEMP",
    "TMP",
    "PYTHONIOENCODING",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "VELDRA_DB",
    "VELDRA_AUDIT_LOG",
    "VELDRA_NOW",
)


class MCPToolError(RuntimeError):
    """Raised when an MCP tool returns ``is_error=True`` (e.g. BackendError)."""


def build_server_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Construct the minimal safe environment for the MCP server subprocess."""
    env: dict[str, str] = {}
    for key in _FORWARDED_ENV_VARS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env.setdefault("PYTHONIOENCODING", "utf-8")
    if extra_env:
        env.update(extra_env)
    return env


def _decode_tool_result(result: Any) -> Any:
    """Extract a clean Python object from an MCP ``CallToolResult``.

    In MCP SDK 2.x, tools returning lists/dicts populate ``structured_content``
    (often wrapped as ``{"result": ...}``) AND may emit one ``TextContent``
    block per list element. Checking ``structured_content`` first preserves
    full list results cleanly.
    """
    content = list(getattr(result, "content", None) or [])
    if getattr(result, "is_error", False):
        texts = [getattr(c, "text", str(c)) for c in content]
        raise MCPToolError("\n".join(texts).strip() or "MCP tool returned an error.")

    structured = getattr(result, "structured_content", None)
    if structured is not None:
        if isinstance(structured, dict) and list(structured.keys()) == ["result"]:
            return structured["result"]
        return structured

    if not content:
        return None
    if len(content) == 1:
        text = getattr(content[0], "text", str(content[0]))
        try:
            return json.loads(text)
        except (TypeError, json.JSONDecodeError):
            return text

    parsed_items: list[Any] = []
    for block in content:
        text = getattr(block, "text", str(block))
        try:
            parsed_items.append(json.loads(text))
        except (TypeError, json.JSONDecodeError):
            parsed_items.append(text)
    return parsed_items


class MCPClient:
    """Async context manager wrapping an MCP stdio session to ``python -m server``."""

    def __init__(
        self,
        command: str | None = None,
        args: list[str] | None = None,
        cwd: Path | str | None = None,
        extra_env: dict[str, str] | None = None,
        tool_timeout_seconds: float = 30.0,
    ) -> None:
        self.command = command or sys.executable
        self.args = args if args is not None else ["-m", "server"]
        self.cwd = str(cwd or PROJECT_ROOT)
        self.extra_env = extra_env
        self.tool_timeout_seconds = tool_timeout_seconds
        self._exit_stack: AsyncExitStack | None = None
        self._session: ClientSession | None = None

    async def __aenter__(self) -> "MCPClient":
        self._exit_stack = AsyncExitStack()
        params = StdioServerParameters(
            command=self.command,
            args=self.args,
            env=build_server_env(self.extra_env),
            cwd=self.cwd,
        )
        read, write = await self._exit_stack.enter_async_context(stdio_client(params))
        self._session = await self._exit_stack.enter_async_context(ClientSession(read, write))
        await self._session.initialize()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
        self._exit_stack = None
        self._session = None

    @property
    def session(self) -> ClientSession:
        if self._session is None:
            raise RuntimeError("MCPClient is not connected. Use 'async with MCPClient() as client:'.")
        return self._session

    async def list_tools(self) -> list[Any]:
        """Dynamically discover all tools exposed by the MCP server."""
        resp = await self.session.list_tools()
        return list(resp.tools)

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        """Invoke an MCP tool by name with timeout and return decoded Python data."""
        res = await self.session.call_tool(
            name=name,
            arguments=arguments or {},
            read_timeout_seconds=self.tool_timeout_seconds,
        )
        return _decode_tool_result(res)

    async def list_resources(self) -> list[Any]:
        """Dynamically discover all resources exposed by the MCP server."""
        resp = await self.session.list_resources()
        return list(resp.resources)

    async def read_resource(self, uri: str) -> str:
        """Read a text resource from the MCP server by URI."""
        res = await self.session.read_resource(str(uri))
        parts = [getattr(c, "text", str(c)) for c in (res.contents or [])]
        return "\n".join(parts)

    async def list_prompts(self) -> list[Any]:
        """Dynamically discover all prompts exposed by the MCP server."""
        resp = await self.session.list_prompts()
        return list(resp.prompts)

    async def get_prompt(self, name: str, arguments: dict[str, str] | None = None) -> str:
        """Render a prompt template exposed by the MCP server."""
        res = await self.session.get_prompt(name, arguments or {})
        parts: list[str] = []
        for msg in res.messages or []:
            content = msg.content
            parts.append(getattr(content, "text", str(content)))
        return "\n".join(parts)
