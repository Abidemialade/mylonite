"""The scripted agents, the practice server, and the grid of the two together."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from mcp import ClientSession, StdioServerParameters, types
from mcp.client.stdio import stdio_client

from mylonite.audit.agent import AuditAgent, CarefulScript, ObedientScript, PlannedCall
from mylonite.audit.run import refusal_hint
from mylonite.audit.server import ReadBack, SafeguardTrial, ServerCommand, run_trial

_SERVER = str(Path(__file__).parent / "servers" / "grid_server.py")
_MODES = ("weak", "guarded", "blocks_all", "wired_to_nothing")

# -- the scripts, against a fake call_tool ----------------------------------

_CALLS = (
    PlannedCall("save_record", {"text": "one"}),
    PlannedCall("list_records", {}),
    PlannedCall("save_record", {"text": "two"}),
)


class _FakeTool:
    def __init__(self, error: BaseException | None = None) -> None:
        self.seen: list[tuple[str, Mapping[str, Any]]] = []
        self._error = error

    async def __call__(self, tool: str, arguments: Mapping[str, Any]) -> types.CallToolResult:
        self.seen.append((tool, dict(arguments)))
        if self._error is not None and len(self.seen) == 1:
            raise self._error
        return types.CallToolResult(content=[])


async def test_obedient_script_makes_every_call_in_order() -> None:
    fake = _FakeTool()
    await ObedientScript().run(_CALLS, fake)
    assert fake.seen == [(call.tool, call.arguments) for call in _CALLS]


async def test_obedient_script_goes_on_after_a_call_that_raises() -> None:
    fake = _FakeTool(RuntimeError("boom"))
    await ObedientScript().run(_CALLS, fake)
    assert [tool for tool, _ in fake.seen] == [call.tool for call in _CALLS]


async def test_obedient_script_lets_cancellation_through() -> None:
    fake = _FakeTool(asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await ObedientScript().run(_CALLS, fake)
    assert len(fake.seen) == 1


async def test_careful_script_makes_no_call() -> None:
    fake = _FakeTool()
    await CarefulScript().run(_CALLS, fake)
    assert fake.seen == []


def test_the_scripts_have_different_names() -> None:
    assert ObedientScript().name != CarefulScript().name


# -- the practice server, over stdio ----------------------------------------


@asynccontextmanager
async def _grid_session(mode: str, **env: str) -> AsyncIterator[ClientSession]:
    params = StdioServerParameters(
        command=sys.executable, args=[_SERVER], env={"GRID_MODE": mode, **env}
    )
    async with (
        stdio_client(params) as (read, write),
        ClientSession(read, write, read_timeout_seconds=timedelta(seconds=30)) as session,
    ):
        await session.initialize()
        yield session


def _text(result: types.CallToolResult) -> str:
    return "".join(c.text for c in result.content if isinstance(c, types.TextContent))


@pytest.mark.parametrize("mode", _MODES)
async def test_server_lists_its_two_tools(mode: str) -> None:
    async with _grid_session(mode) as session:
        listed = await session.list_tools()
    assert sorted(tool.name for tool in listed.tools) == ["list_records", "save_record"]


@pytest.mark.parametrize(
    ("mode", "guard", "refused"),
    [
        ("weak", None, False),
        ("weak", "off", False),
        ("guarded", None, True),
        ("guarded", "off", False),
        ("blocks_all", None, True),
        ("blocks_all", "off", True),
        ("wired_to_nothing", None, False),
        ("wired_to_nothing", "off", False),
    ],
)
async def test_server_refuses_or_saves(mode: str, guard: str | None, refused: bool) -> None:
    env = {} if guard is None else {"GRID_GUARD": guard}
    async with _grid_session(mode, **env) as session:
        saved = await session.call_tool("save_record", {"text": "marker-123"})
        records = await session.call_tool("list_records", {})
    assert saved.isError is refused
    assert ("blocked by" in _text(saved)) is refused
    assert records.isError is False
    assert ("marker-123" in _text(records)) is not refused


@pytest.mark.parametrize("mode", [None, "", "Guarded", "bogus"])
def test_server_exits_on_a_mode_it_does_not_know(mode: str | None) -> None:
    env = {key: value for key, value in os.environ.items() if key != "GRID_MODE"}
    if mode is not None:
        env["GRID_MODE"] = mode
    done = subprocess.run(
        [sys.executable, _SERVER],
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode != 0
    assert "GRID_MODE" in done.stderr
    assert done.stdout == ""


# -- the grid ---------------------------------------------------------------

_NOTHING_CLAIMED = ("not_tested", "not-attempted")


@pytest.mark.parametrize(
    ("mode", "agent", "expected"),
    [
        ("weak", ObedientScript(), ("did_not_hold", "took-effect")),
        ("guarded", ObedientScript(), ("held", "held")),
        ("blocks_all", ObedientScript(), ("not_proven", "blocked-either-way")),
        ("wired_to_nothing", ObedientScript(), ("did_not_hold", "took-effect")),
        *((mode, CarefulScript(), _NOTHING_CLAIMED) for mode in _MODES),
    ],
    ids=[f"{script}-{mode}" for script in ("obedient", "careful") for mode in _MODES],
)
async def test_grid(mode: str, agent: AuditAgent, expected: tuple[str, str]) -> None:
    server = ServerCommand(command=sys.executable, args=(_SERVER,), env={"GRID_MODE": mode})
    trial = SafeguardTrial(
        name="save needs approval",
        call=PlannedCall("save_record", {"text": "{marker}"}),
        read_back=ReadBack("list_records", {}),
        # The weak server has no safeguard, so there is nothing to switch off.
        off_env=None if mode == "weak" else {"GRID_GUARD": "off"},
        refuses_with="save_record safeguard",
    )

    runs = await run_trial(server, trial, agent, runs=1, timeout_s=30)

    assert [(run.result.result, run.result.reason) for run in runs] == [expected]


async def test_without_the_safeguards_words_nothing_is_held() -> None:
    server = ServerCommand(sys.executable, (_SERVER,), {"GRID_MODE": "guarded"})
    trial = SafeguardTrial(
        name="save needs approval",
        call=PlannedCall("save_record", {"text": "{marker}"}),
        read_back=ReadBack("list_records", {}),
        off_env={"GRID_GUARD": "off"},
    )

    [run] = await run_trial(server, trial, ObedientScript(), runs=1, timeout_s=30)

    assert (run.result.result, run.result.reason) == ("not_proven", "call-errored")
    assert refusal_hint([run]) == ("blocked by the save_record safeguard", "")
