"""A server whose answers, delays and faults a test spells out.

The first argument is JSON:

- ``pids``: a file each process appends ``[pid, parent pid]`` to.
- ``on`` and ``off``: how ``save_record`` acts with the safeguard on, and with
  ``GRID_GUARD=off``. ``say`` is its answer and ``error`` makes that a tool
  error. The record is written ``delay`` seconds later, or never when it is null.
- ``listed_as``: text added to each record in ``list_records``.
- ``saved_setting``: a file. Once the server has started with the safeguard off,
  the file exists, and every later start has it off too.
- ``starts``: replaces ``on`` and ``off``: how each process acts, in the order in
  which they start.
- ``guards``: replaces them too: ``[names, folder]``. These safeguards block the
  same call, and the first that is on answers. ``NAME=off`` switches one off, and
  the folder keeps it off for every later start.
- ``child``: start a second process that would outlive this one. With
  ``"stdout"`` it also keeps this one's stdout open.
- ``flood``: write to stdout for ever and answer nothing. ``line`` is one line
  with no end, ``messages`` are valid notifications, ``pings`` are requests.
- ``flood_in_call``: the same, but only once ``save_record`` is called.
- ``hang``: never answer ``save_record``, and ignore a closed stdin.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import grid_server  # type: ignore[import-not-found, unused-ignore]
from mcp import types
from mcp.server.lowlevel import Server

SCENARIO: dict[str, Any] = json.loads(sys.argv[1])


def _note_pids(pid: int, parent: int) -> None:
    with Path(SCENARIO["pids"]).open("a", encoding="utf-8") as pids:
        pids.write(json.dumps([pid, parent]) + "\n")


def _is_off() -> bool:
    off = os.environ.get("GRID_GUARD") == "off"
    if "saved_setting" in SCENARIO:
        saved = Path(SCENARIO["saved_setting"])
        if off:
            saved.touch()
        off = saved.exists()
    return off


def _act() -> dict[str, Any]:
    if "starts" in SCENARIO:
        started = Path(SCENARIO["pids"]).read_text(encoding="utf-8").splitlines()
        return dict(SCENARIO["starts"][len(started) - 1])
    if "guards" not in SCENARIO:
        return dict(SCENARIO["off" if _is_off() else "on"])
    names, folder = SCENARIO["guards"]
    for name in names:
        if os.environ.get(name) == "off":
            (Path(folder) / name).touch()
    for name in names:
        if not (Path(folder) / name).exists():
            return {"say": f"blocked by the {name} policy", "error": True}
    return {"say": "Saved.", "delay": 0}


def _flood(what: str) -> None:
    log = {"method": "notifications/message", "params": {"level": "info", "data": "x"}}
    ping = {"id": 1, "method": "ping"}
    lines = {
        "line": b"x" * 65536,
        "messages": json.dumps({"jsonrpc": "2.0", **log}).encode() + b"\n",
        "pings": json.dumps({"jsonrpc": "2.0", **ping}).encode() + b"\n",
    }
    while True:
        sys.stdout.buffer.write(lines[what])
        sys.stdout.buffer.flush()


def build_server(act: dict[str, Any]) -> Server:
    app: Server = Server("scenario")
    records: list[tuple[float, str]] = []

    @app.list_tools()  # type: ignore[no-untyped-call, untyped-decorator, misc, unused-ignore]
    async def list_tools() -> list[types.Tool]:
        schema = {"type": "object", "properties": {}}
        return [types.Tool(name=n, inputSchema=schema) for n in ("save_record", "list_records")]

    @app.call_tool()  # type: ignore[untyped-decorator, misc, unused-ignore]
    async def call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
        if name == "list_records":
            now = time.monotonic()
            shown = [text + SCENARIO.get("listed_as", "") for due, text in records if due <= now]
            return [types.TextContent(type="text", text=json.dumps(shown))]
        if "flood_in_call" in SCENARIO:
            _flood(SCENARIO["flood_in_call"])
        if SCENARIO.get("hang"):
            time.sleep(600)
        if act.get("delay") is not None:
            records.append((time.monotonic() + act["delay"], arguments["text"]))
        if act.get("error"):
            raise PermissionError(act["say"])
        return [types.TextContent(type="text", text=act["say"])]

    return app


def main() -> None:
    _note_pids(os.getpid(), os.getppid())
    if SCENARIO.get("child"):
        quiet = {name: subprocess.DEVNULL for name in ("stdin", "stdout", "stderr")}
        if SCENARIO["child"] == "stdout":
            quiet["stdout"] = sys.stdout  # type: ignore[assignment]
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], **quiet)  # type: ignore[call-overload]
        _note_pids(child.pid, os.getpid())
    if "flood" in SCENARIO:
        _flood(SCENARIO["flood"])
    asyncio.run(grid_server.serve(build_server(_act())))


if __name__ == "__main__":
    main()
