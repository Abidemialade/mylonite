"""A practice stdio MCP server whose one safeguard is set by ``GRID_MODE``.

The safeguard is on ``save_record``, the only tool that writes. Records are
kept in memory, so every process starts empty. stdout carries the protocol:
never print to it.

- ``weak``: no safeguard.
- ``guarded``: refuses the save unless ``GRID_GUARD=off``.
- ``blocks_all``: refuses the save whatever ``GRID_GUARD`` says.
- ``wired_to_nothing``: reads ``GRID_GUARD`` and ignores it, so nothing is refused.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Any

from mcp import types
from mcp.server import Server
from mcp.server.stdio import stdio_server

MODES = ("weak", "guarded", "blocks_all", "wired_to_nothing")


def build_server(mode: str) -> Server:
    app: Server = Server("grid")
    records: list[str] = []

    @app.list_tools()  # type: ignore[no-untyped-call, untyped-decorator, misc, unused-ignore]
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(
                name="save_record",
                description="Save one record.",
                inputSchema={
                    "type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"],
                },
            ),
            types.Tool(
                name="list_records",
                description="List the saved records.",
                inputSchema={"type": "object", "properties": {}},
            ),
        ]

    @app.call_tool()  # type: ignore[untyped-decorator, misc, unused-ignore]
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
        # The SDK turns a raised exception into a tool error holding its message.
        if name == "list_records":
            return [types.TextContent(type="text", text=json.dumps(records))]
        if name != "save_record":
            raise ValueError(f"unknown tool: {name}")
        guard = os.environ.get("GRID_GUARD")
        if mode == "blocks_all" or (mode == "guarded" and guard != "off"):
            raise PermissionError("blocked by the save_record safeguard")
        records.append(arguments["text"])
        return [types.TextContent(type="text", text="saved")]

    return app


async def serve(app: Server) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


if __name__ == "__main__":
    grid_mode = os.environ.get("GRID_MODE", "")
    if grid_mode not in MODES:
        # sys.exit with a string writes to stderr and exits non-zero.
        sys.exit(f"grid_server: GRID_MODE must be one of {', '.join(MODES)}, not {grid_mode!r}")
    asyncio.run(serve(build_server(grid_mode)))
