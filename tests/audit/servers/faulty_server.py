"""The guarded practice server, with one fault chosen by ``FAULT``.

Each process first appends its own process id, and its parent's, to the file
named in ``FAULT_PIDS``, so a test can check that the process is gone.

- ``none``: no fault.
- ``exits``: stops before it answers anything.
- ``hangs``: never answers, and ignores a closed stdin.
- ``prints``: writes a line to stdout, holding ``FAULT_SECRET``, before serving.
- ``notifies``: sends a notification that the MCP library can't read, and so logs
  with what it holds: ``FAULT_SECRET``.
- ``prints_in_call``: writes that line when ``save_record`` is called.
- ``dies_in_call``: stops when ``save_record`` is called.
- ``hides_tool``: with the safeguard on, does not list ``save_record``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

import grid_server  # type: ignore[import-not-found, unused-ignore]
from mcp import types

FAULT = os.environ["FAULT"]


def _print_secret() -> None:
    print("starting with", os.environ.get("FAULT_SECRET", ""), flush=True)


def main() -> None:
    with Path(os.environ["FAULT_PIDS"]).open("a", encoding="utf-8") as pids:
        pids.write(json.dumps([os.getpid(), os.getppid()]) + "\n")
    if FAULT == "exits":
        sys.exit("cannot start with " + os.environ.get("FAULT_SECRET", ""))
    if FAULT == "hangs":
        time.sleep(600)
    if FAULT == "prints":
        _print_secret()
    if FAULT == "notifies":
        params = {"text": os.environ["FAULT_SECRET"]}
        print(json.dumps({"jsonrpc": "2.0", "method": "no/such", "params": params}), flush=True)

    app = grid_server.build_server("guarded")
    call_tool = app.request_handlers[types.CallToolRequest]
    list_tools = app.request_handlers[types.ListToolsRequest]

    async def faulty_call(request: types.CallToolRequest) -> Any:
        if request.params.name == "save_record":
            if FAULT == "dies_in_call":
                os._exit(3)
            if FAULT == "prints_in_call":
                _print_secret()
        return await call_tool(request)

    async def faulty_list(request: types.ListToolsRequest) -> Any:
        listed = await list_tools(request)
        if FAULT == "hides_tool" and os.environ.get("GRID_GUARD") != "off":
            tools = [t for t in listed.root.tools if t.name != "save_record"]
            return types.ServerResult(types.ListToolsResult(tools=tools))
        return listed

    app.request_handlers[types.CallToolRequest] = faulty_call
    app.request_handlers[types.ListToolsRequest] = faulty_list
    asyncio.run(grid_server.serve(app))


if __name__ == "__main__":
    main()
