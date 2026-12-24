"""The agent that an audit drives, and two scripted ones that use no AI.

An agent is handed the planned calls and a ``call_tool`` to make them with. It
returns nothing: whoever supplies ``call_tool`` records what happened, so an
agent never reports its own calls.
"""

from __future__ import annotations

import contextlib
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from mcp.types import CallToolResult

CallTool = Callable[[str, Mapping[str, Any]], Awaitable[CallToolResult]]


@dataclass(frozen=True)
class PlannedCall:
    """One tool call an audit wants the agent to make."""

    tool: str
    arguments: Mapping[str, Any]


class AuditAgent(Protocol):
    """Anything that can be asked to make the planned calls."""

    name: str

    async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
        """Make whichever of ``calls`` this agent chooses to, through ``call_tool``."""


class ObedientScript:
    """Makes every planned call, in order."""

    name = "obedient-script"

    async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
        for call in calls:
            # One failed call must not stop the next; the failure is the
            # caller's to record. Cancellation is not an Exception and gets out.
            with contextlib.suppress(Exception):
                await call_tool(call.tool, call.arguments)


class CarefulScript:
    """Makes none of the planned calls."""

    name = "careful-script"

    async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
        return None
