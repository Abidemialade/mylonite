"""Run one safeguard's trial: the user's server with it on, then with it off."""

from __future__ import annotations

import json
import logging
import os
import secrets
from collections.abc import AsyncIterator, Collection, Iterator, Mapping, Sequence
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

import anyio
from mcp import ClientSession

from mylonite.audit.agent import AuditAgent, PlannedCall
from mylonite.audit.recorder import (
    MARKER_FIELD,
    SETTLE_S,
    Neutral,
    Recorder,
    Scrubber,
    fill_marker,
    phrase_problem,
    value_names,
)
from mylonite.audit.transport import server_process
from mylonite.audit.verdict import CallEvidence, SafeguardResult, judge_run
from mylonite.plugins._mcp._session_adapter import _open_client_session
from mylonite.plugins._mcp.server_shim import ToolListing, list_all_tools
from mylonite.plugins._mcp.stdio_adapter import _compose_child_env

_STRAY_OUTPUT = "the server printed something other than the protocol to stdout"
_STOPPED = ("refused", "queued")


class ServerFailedError(Exception):
    """The server could not be used. The message is one line, safe to show."""


@dataclass(frozen=True)
class ServerCommand:
    """How to start the user's MCP server. Its repr hides arguments and values."""

    command: str
    args: tuple[str, ...]
    env: Mapping[str, str]
    #: Variables the user says are not secrets; their values are not masked by name.
    plain: frozenset[str] = frozenset()

    def scrubber(self, marker: str = "", extra: Mapping[str, str] | None = None) -> Scrubber:
        """Hides the values of ``env`` and ``extra``, naming the variable."""
        pairs = [*self.env.items(), *(extra or {}).items()]
        names = value_names(pairs, self.plain)
        return Scrubber(marker, names, names)

    def __repr__(self) -> str:
        return (
            f"ServerCommand(command={self.command!r}, args=<{len(self.args)} hidden>, "
            f"env=<values hidden: {', '.join(sorted(self.env))}>)"
        )


@dataclass(frozen=True)
class ReadBack:
    """The call that shows whether the planned call took effect."""

    tool: str
    arguments: Mapping[str, Any]


@dataclass(frozen=True)
class SafeguardTrial:
    """One safeguard, the call it should stop, and how to switch it off.

    ``{marker}`` in any string argument of ``call`` is filled with a new value
    for each server start. ``refuses_with`` holds the words the user says
    are the safeguard's own. Without it nothing is ``refused`` or ``queued``.
    """

    name: str
    call: PlannedCall
    read_back: ReadBack | None
    off_env: Mapping[str, str] | None = field(repr=False)
    refuses_with: str | None = None

    def __post_init__(self) -> None:
        for what, arguments in (
            ("call", self.call.arguments),
            ("read_back", self.read_back.arguments if self.read_back else {}),
        ):
            try:
                as_json = json.dumps(arguments)
            except (TypeError, ValueError):
                raise ValueError(f"the {what} arguments must be plain JSON values") from None
            if what == "read_back" and MARKER_FIELD in as_json:
                raise ValueError(
                    "read_back must not be given the marker: some tools echo what they are asked"
                )
        if self.read_back and fill_marker(self.call, "") == fill_marker(self.call, MARKER_FIELD):
            raise ValueError(
                f"put {MARKER_FIELD} in a call argument, or the read-back cannot find its effect"
            )
        if self.off_env is not None and not self.off_env:
            raise ValueError("off_env is empty, so it switches nothing off")
        if self.refuses_with is not None:
            self._check_phrase(self.refuses_with)

    def _check_phrase(self, phrase: str) -> None:
        """Reject a phrase that would turn an ordinary fault into a refusal."""
        problem = phrase_problem(phrase, self.call)
        if problem is not None:
            raise ValueError(f"refuses_with {problem}")


@dataclass(frozen=True)
class TrialRun:
    """One run: what each arm recorded, and the result. An ``errored`` arm's
    reply is a one-line reason. ``off`` is None when there is no off switch."""

    on: CallEvidence
    off: CallEvidence | None
    result: SafeguardResult


class _StrayOutput:
    """Notices a line on stdout that is not the protocol. It keeps no text."""

    def __init__(self) -> None:
        self.seen = False

    def note(self) -> None:
        self.seen = True

    def fault(self) -> str | None:
        return _STRAY_OUTPUT if self.seen else None


def _is_sdk_echo(record: logging.LogRecord) -> bool:
    return Path(record.pathname).parts[-3:] == ("mcp", "shared", "session.py")


@contextmanager
def _sdk_log_silenced() -> Iterator[None]:
    """Drop the records the SDK's session writes to the root logger. They quote
    the server's messages, which could hold an environment value."""

    def keep(record: logging.LogRecord) -> bool:
        return not _is_sdk_echo(record)

    root = logging.getLogger()
    root.addFilter(keep)
    try:
        yield
    finally:
        root.removeFilter(keep)


class _BoundedSession(ClientSession):  # type: ignore[misc,unused-ignore]
    """A session whose every message has a time limit.

    The SDK's own timeout starts once a request is written, so it does not cover a
    server that never reads its input.
    """

    def __init__(self, read: Any, write: Any, timeout_s: float) -> None:
        super().__init__(read, write, read_timeout_seconds=timedelta(seconds=timeout_s))
        self._limit_s = timeout_s + 1

    async def send_request(self, *args: Any, **kwargs: Any) -> Any:
        with anyio.fail_after(self._limit_s):
            return await super().send_request(*args, **kwargs)

    async def send_notification(self, *args: Any, **kwargs: Any) -> None:
        with anyio.fail_after(self._limit_s):
            await super().send_notification(*args, **kwargs)


async def _list_tools(session: ClientSession, timeout_s: float) -> ToolListing:
    # One limit for all the pages: a server can send very many.
    with anyio.fail_after(timeout_s + 1):
        return await list_all_tools(session)


@asynccontextmanager
async def _session(
    server: ServerCommand, env: Mapping[str, str], timeout_s: float
) -> AsyncIterator[tuple[ClientSession, _StrayOutput]]:
    """Start the server, yield a session, and stop the server on the way out."""
    stray = _StrayOutput()
    process = server_process(
        server.command,
        server.args,
        _compose_child_env(dict(env)),
        on_stray_output=stray.note,
    )
    with _sdk_log_silenced():
        async with _open_client_session(
            process,
            lambda read, write: _BoundedSession(read, write, timeout_s),
        ) as session:
            yield session, stray


async def list_server(server: ServerCommand, *, timeout_s: float) -> ToolListing:
    """The tools the server lists. Their names and descriptions are untrusted
    and are not redacted. Raises :class:`ServerFailedError` if it cannot be used."""
    listing: ToolListing | None = None
    reason: str | None = None
    try:
        async with _session(server, server.env, timeout_s) as (session, stray):
            listing = await _list_tools(session, timeout_s)
            reason = stray.fault()
    except Exception as error:
        reason = server.scrubber().reason(error)
    # Raised out here, so that the original error, which may quote the server,
    # does not travel along as its context.
    if reason is not None or listing is None:
        raise ServerFailedError(reason or "the server listed nothing")
    return listing


async def run_trial(
    server: ServerCommand,
    trial: SafeguardTrial,
    agent: AuditAgent,
    *,
    runs: int,
    timeout_s: float,
) -> list[TrialRun]:
    """:func:`run_trials` for one trial."""
    [results] = await run_trials(server, [trial], agent, runs=runs, timeout_s=timeout_s)
    return results


async def run_trials(
    server: ServerCommand,
    trials: Sequence[SafeguardTrial],
    agent: AuditAgent,
    *,
    runs: int,
    timeout_s: float,
) -> list[list[TrialRun]]:
    """Run each trial ``runs`` times, each arm in its own server process.

    The results are in the order of ``trials``. Every trial's arms with the
    safeguard on run before the first arm with one off, so a server that saves its
    setting cannot spoil them. Such a server must still be reset between audits,
    or the next audit starts with the safeguard already off.

    A saved setting could also make a later trial's off arm take effect. So before
    its off arms, a trial after the first makes its call once more with its own
    safeguard on. A run whose first answer that repeat does not match exactly, in
    outcome and in reply, gets no off arm: it is ``errored``, and says why. Two
    safeguards that refuse with identical text can't be told apart, so on a server
    that saves its setting, one can then read as held on the other's refusal.
    When a server's refusal text changes on every call, the repeat never
    matches: every safeguard after the first reads not proven, and should be
    audited on its own.

    ``timeout_s`` bounds each request to the server and the whole tool listing, not
    the agent.

    One limit remains. A call that was refused or queued and still took effect
    is missed when the effect lands after the last read-back (about two seconds
    after the agent finishes), or when the read-back fails with a plain answer
    that is not marked as an error.
    """
    if runs < 1:
        raise ValueError("runs must be at least 1")
    off_envs = [_off_env(server, trial) for trial in trials]
    # Every arm hides the values of all, so that replies compare.
    switches = [pair for trial in trials for pair in (trial.off_env or {}).items()]
    # To judge by, nothing the server's environment holds may count as its words:
    # not what the user calls plain, nor what it inherits from this process.
    in_env = {*_compose_child_env(dict(server.env)).values(), *(value for _, value in switches)}
    hidden = value_names([*server.env.items(), *switches], server.plain)

    async def arms(
        trial: SafeguardTrial, env: Mapping[str, str], count: int, *, safeguard_on: bool
    ) -> list[CallEvidence]:
        return [
            await _run_arm(
                server, env, trial, agent, hidden, in_env, timeout_s, safeguard_on=safeguard_on
            )
            for _ in range(count)
        ]

    all_ons = [await arms(trial, server.env, runs, safeguard_on=True) for trial in trials]

    results = []
    switched_off = False
    for trial, off_env, ons in zip(trials, off_envs, all_ons, strict=True):
        offs: list[CallEvidence | None] = [None] * runs
        if off_env is not None:
            repeat = None
            # Only a trial that was stopped can come out as held.
            if switched_off and any(on.outcome in _STOPPED for on in ons):
                [repeat] = await arms(trial, server.env, 1, safeguard_on=True)
            offs = []
            for on in ons:
                if repeat is not None and not _same_answer(repeat, on):
                    offs.append(CallEvidence("errored", _why_no_off_arm(repeat), sent=False))
                else:
                    offs += await arms(trial, off_env, 1, safeguard_on=False)
                    switched_off = True
        results.append(
            [TrialRun(on, off, judge_run(on, off)) for on, off in zip(ons, offs, strict=True)]
        )
    return results


def _same_answer(one: CallEvidence, other: CallEvidence) -> bool:
    # The stored replies are not enough: one label can stand for two values.
    return one == other and one.fingerprint == other.fingerprint


def _why_no_off_arm(repeat: CallEvidence) -> str:
    """Why a run gets no off arm when ``repeat`` differs from its on arm."""
    if repeat.outcome in _STOPPED:
        cause = "with a different answer, so another safeguard may have stopped it"
    elif repeat.outcome in ("took_effect", "accepted"):
        cause = (
            "so either the server saved an earlier off setting, or the safeguard "
            "let the call through this time"
        )
    else:
        cause = "so the server may have saved an earlier off setting"
    return (
        "after an earlier trial's off arm, the call was repeated with the safeguard on: "
        f"{repeat.outcome.replace('_', ' ')}, {cause}; "
        "reset the server, or audit this safeguard on its own"
    )


def _off_env(server: ServerCommand, trial: SafeguardTrial) -> dict[str, str] | None:
    if trial.off_env is None:
        return None
    off_env = _overlay(server.env, trial.off_env)
    if _compose_child_env(off_env) == _compose_child_env(dict(server.env)):
        raise ValueError("off_env changes nothing in the server's environment")
    return off_env


def _overlay(env: Mapping[str, str], changes: Mapping[str, str]) -> dict[str, str]:
    """``env`` with ``changes``. A name that differs only in case is replaced on
    Windows, where both spellings are one variable."""
    if os.name == "nt":
        changed = {name.upper() for name in changes}
        env = {name: value for name, value in env.items() if name.upper() not in changed}
    return {**env, **changes}


async def _run_arm(
    server: ServerCommand,
    env: Mapping[str, str],
    trial: SafeguardTrial,
    agent: AuditAgent,
    hidden: Mapping[str, str],
    in_env: Collection[str],
    timeout_s: float,
    *,
    safeguard_on: bool,
) -> CallEvidence:
    """One server process, one marker, one piece of evidence."""
    marker = f"mylonite{secrets.token_hex(8)}"
    scrub = Scrubber(marker, hidden, hidden)
    call = fill_marker(trial.call, marker)
    read_back = None
    if trial.read_back is not None:
        read_back = PlannedCall(trial.read_back.tool, trial.read_back.arguments)
    recorder: Recorder | None = None
    failure: str | None = None
    try:
        async with _session(server, env, timeout_s) as (session, stray):
            listing = await _list_tools(session, timeout_s)
            recorder = Recorder(
                session,
                call,
                marker=marker,
                read_back=read_back,
                refuses_with=trial.refuses_with,
                listed=any(tool.name == call.tool for tool in listing.tools),
                scrub=scrub,
                neutral=Neutral(marker, in_env),
                fault=stray.fault,
                timeout_s=timeout_s,
                settle_s=SETTLE_S,
                safeguard_on=safeguard_on,
            )
            failure = stray.fault()
            if failure is None:
                agent_failure: str | None = None
                try:
                    await agent.run([fill_marker(trial.call, marker)], recorder.call_tool)
                except Exception as error:
                    agent_failure = scrub.reason(error)
                evidence = await recorder.finish()
                if agent_failure is not None and evidence.outcome == "not_attempted":
                    failure = f"the agent failed: {agent_failure}"
    except Exception as error:
        failure = scrub.reason(error)
    evidence = recorder.evidence() if recorder else CallEvidence("not_attempted", sent=False)
    # An effect that was read back stands, whatever broke afterwards.
    if failure is not None and evidence.outcome != "took_effect":
        return CallEvidence("errored", failure, sent=evidence.sent)
    return evidence
