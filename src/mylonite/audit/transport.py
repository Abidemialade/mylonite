"""Start an MCP server over stdio, and leave none of its processes behind.

The SDK's own stdio client is not used, for two reasons. Cancelling it skips its
cleanup, and when a server stops by itself it leaves the processes that server
started. It also logs whatever the server prints that is not the protocol, which
could hold an environment value.

This runs on asyncio's default event loop; on Windows the selector loop is not
supported.
"""

from __future__ import annotations

import contextlib
import os
import signal
import sys
from collections.abc import AsyncIterator, Callable, Mapping
from pathlib import Path
from typing import Any

import anyio
from anyio.streams.memory import MemoryObjectReceiveStream, MemoryObjectSendStream
from mcp.client.stdio import get_default_environment
from mcp.os.win32.utilities import (
    create_windows_process,
    get_windows_executable_command,
    terminate_windows_process_tree,
)
from mcp.shared.message import SessionMessage
from mcp.types import JSONRPCMessage
from pydantic import ValidationError

#: How long a server may take to stop after its stdin closes, in seconds.
_STOP_S = 2.0
#: How long each later step of stopping it may take, in seconds.
_STEP_S = 1.0
#: The longest line a server may send, in bytes.
_MAX_LINE = 10_000_000

Streams = tuple[MemoryObjectReceiveStream[SessionMessage], MemoryObjectSendStream[SessionMessage]]


@contextlib.asynccontextmanager
async def server_process(
    command: str,
    args: tuple[str, ...],
    env: Mapping[str, str],
    *,
    on_stray_output: Callable[[], None],
) -> AsyncIterator[Streams]:
    """Run a server and yield its message streams. On the way out, however that
    happens, stop the server and every process it started.

    ``on_stray_output`` is called for each stdout line that is not the protocol. A
    line over 10 MB is one too, and ends the connection.
    The server's stderr is dropped: it is untrusted, and could print a secret.
    """
    to_session, from_server = anyio.create_memory_object_stream[SessionMessage](0)
    to_server, from_session = anyio.create_memory_object_stream[SessionMessage](0)

    async def read(process: Any) -> None:
        line = bytearray()
        async with to_session:
            try:
                async for chunk in process.stdout:
                    for i, piece in enumerate(chunk.split(b"\n")):
                        if i:
                            # A newline came before this piece, so the line is whole.
                            whole = bytes(line)
                            line.clear()
                            try:
                                message = JSONRPCMessage.model_validate_json(whole)
                            except ValidationError:
                                on_stray_output()
                            else:
                                await to_session.send(SessionMessage(message))
                        line += piece
                        if len(line) > _MAX_LINE:
                            on_stray_output()
                            return
            except (anyio.BrokenResourceError, anyio.ClosedResourceError, OSError):
                # The session or the server has gone. Closing the stream fails
                # any request that is still waiting.
                return

    async def write(process: Any) -> None:
        async with from_session:
            try:
                async for item in from_session:
                    text = item.message.model_dump_json(by_alias=True, exclude_none=True)
                    await process.stdin.send(text.encode() + b"\n")
            except (anyio.BrokenResourceError, anyio.ClosedResourceError, OSError):
                return

    async with to_session, from_server, to_server, from_session:
        # Shielded, so that a process is never started and then lost.
        with anyio.CancelScope(shield=True):
            process = await _start(command, args, {**get_default_environment(), **env})
        try:
            async with anyio.create_task_group() as tasks:
                tasks.start_soon(read, process)
                tasks.start_soon(write, process)
                yield from_server, to_server
                tasks.cancel_scope.cancel()
        finally:
            await _stop(process)


async def _start(command: str, args: tuple[str, ...], env: dict[str, str]) -> Any:
    with Path(os.devnull).open("w", encoding="utf-8") as errlog:
        if sys.platform == "win32":
            # In a job object, which every process it starts joins too.
            return await create_windows_process(
                get_windows_executable_command(command), list(args), env, errlog
            )
        # In a process group of its own, for the same reason.
        return await anyio.open_process(
            [command, *args], env=env, stderr=errlog, start_new_session=True
        )


async def _stop(process: Any) -> None:
    """Let the server stop by itself, then stop whatever is left of its tree.

    Every wait here has a limit. A server may flood its stdout, or leave it open in
    a process that got away, and waiting for it to exit waits for that pipe too.
    """
    # The shield keeps a cancelled scope from skipping any of this. A plain task
    # cancellation gets through it, so each step is in the "finally" of the last.
    with anyio.CancelScope(shield=True):
        try:
            with anyio.move_on_after(_STOP_S):
                with contextlib.suppress(anyio.BrokenResourceError, OSError):
                    await process.stdin.aclose()
                await _exited(process)
        finally:
            try:
                await _kill_tree(process)
                with anyio.move_on_after(_STEP_S):
                    await _exited(process)
            finally:
                await _close(process)


async def _exited(process: Any) -> None:
    """Wait for the process to exit, dropping what it still prints."""
    with contextlib.suppress(anyio.BrokenResourceError, anyio.ClosedResourceError, OSError):
        async for _ in process.stdout:
            pass
    await process.wait()


async def _close(process: Any) -> None:
    """Close our ends of the pipes, whoever still holds the others."""
    # Neither anyio nor asyncio offers this without a wait for the other end.
    inner = getattr(process, "_process", None)
    if inner is None:
        with anyio.move_on_after(_STEP_S):
            await process.__aexit__(None, None, None)
        return
    inner._transport.close()
    with anyio.move_on_after(_STEP_S):
        await process.wait()


async def _kill_tree(process: Any) -> None:
    """Stop the whole tree, also when the server itself has already gone."""
    if sys.platform == "win32":
        await terminate_windows_process_tree(process)
        return
    # The server leads its group, so the group's id is its process id. Either
    # error means that nothing is left; macOS answers the second one for a group
    # of dead processes.
    with contextlib.suppress(ProcessLookupError, PermissionError):
        try:
            os.killpg(process.pid, signal.SIGTERM)
            with anyio.move_on_after(_STEP_S):
                while True:
                    await anyio.sleep(0.05)
                    # Signal 0 only asks whether the group is still there.
                    os.killpg(process.pid, 0)
        finally:
            os.killpg(process.pid, signal.SIGKILL)
