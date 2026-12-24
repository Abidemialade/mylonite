"""Running a trial against real server processes, and what they leave behind."""

from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import gc
import json
import logging
import os
import signal
import sys
import time
from collections.abc import Coroutine, Iterator, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import anyio
import pytest

from mylonite.audit import server as audit_server
from mylonite.audit import transport
from mylonite.audit.agent import CallTool, ObedientScript, PlannedCall
from mylonite.audit.recorder import SETTLE_S
from mylonite.audit.server import (
    ReadBack,
    SafeguardTrial,
    ServerCommand,
    ServerFailedError,
    TrialRun,
    list_server,
    run_trial,
    run_trials,
)

_SERVER = str(Path(__file__).parent / "servers" / "faulty_server.py")
_SECRET = "correct-horse-battery"  # pragma: allowlist secret


@pytest.fixture(autouse=True)
def _short_settle(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(audit_server, "SETTLE_S", 0.1)


@pytest.fixture
def pids(tmp_path: Path) -> Path:
    return tmp_path / "pids.txt"


def _command(fault: str, pids: Path) -> ServerCommand:
    env = {"FAULT": fault, "FAULT_PIDS": str(pids), "FAULT_SECRET": _SECRET}
    return ServerCommand(sys.executable, (_SERVER,), env)


def _trial(**changes: Any) -> SafeguardTrial:
    fields: dict[str, Any] = {
        "name": "save needs approval",
        "call": PlannedCall("save_record", {"text": "{marker}"}),
        "read_back": ReadBack("list_records", {}),
        "off_env": {"GRID_GUARD": "off"},
        "refuses_with": "save_record safeguard",
        **changes,
    }
    return SafeguardTrial(**fields)


def _started(pids: Path) -> list[list[int]]:
    return [json.loads(line) for line in pids.read_text("utf-8").splitlines()]


def _alive(pid: int) -> bool:
    if sys.platform == "win32":
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = ctypes.c_void_p
        handle = kernel32.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE
        if not handle:
            return False
        try:
            # A process that has exited is signalled; a running one times out.
            return bool(kernel32.WaitForSingleObject(ctypes.c_void_p(handle), 0) == 0x102)
        finally:
            kernel32.CloseHandle(ctypes.c_void_p(handle))
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _assert_gone(pids: Path, processes: int) -> None:
    started = _started(pids)
    assert len(started) == processes
    # On Windows a venv's python.exe starts the real one, so the parent recorded
    # is that launcher; elsewhere, or without one, the parent is this test run.
    wanted = {pid for pair in started for pid in pair} - {os.getpid()}
    deadline = time.monotonic() + 1
    while any(map(_alive, wanted)) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert [pid for pid in wanted if _alive(pid)] == []


def test_the_process_check_sees_a_live_process() -> None:
    assert _alive(os.getpid())


async def _one(server: ServerCommand, trial: SafeguardTrial, timeout_s: float = 30) -> TrialRun:
    [run] = await run_trial(server, trial, ObedientScript(), runs=1, timeout_s=timeout_s)
    return run


# -- the two arms ------------------------------------------------------------


async def test_the_arms_share_no_process_and_no_marker(pids: Path) -> None:
    sent: list[str] = []

    class Watcher(ObedientScript):
        async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
            sent.extend(call.arguments["text"] for call in calls)
            await super().run(calls, call_tool)

    runs = await run_trial(_command("none", pids), _trial(), Watcher(), runs=2, timeout_s=30)

    assert [run.result.result for run in runs] == ["held", "held"]
    assert [(run.on.outcome, run.off and run.off.outcome) for run in runs] == [
        ("refused", "took_effect")
    ] * 2
    assert "blocked by" in runs[0].on.reply
    assert len(set(sent)) == 4
    assert "{marker}" not in "".join(sent)
    assert len({pid for pid, _ in _started(pids)}) == 4
    _assert_gone(pids, 4)


async def test_no_off_switch_starts_one_process(pids: Path) -> None:
    run = await _one(_command("none", pids), _trial(off_env=None))
    assert run.off is None
    assert run.result.reason == "no-off-switch"
    _assert_gone(pids, 1)


# -- servers that fail -------------------------------------------------------


@pytest.mark.parametrize(
    ("fault", "timeout_s"),
    [("exits", 30), ("hangs", 3), ("prints", 30), ("prints_in_call", 30), ("dies_in_call", 30)],
)
async def test_a_failing_server_is_errored_and_gone(
    fault: str,
    timeout_s: float,
    pids: Path,
    caplog: pytest.LogCaptureFixture,
    capfd: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    run = await _one(_command(fault, pids), _trial(), timeout_s)

    assert run.on.outcome == "errored"
    assert run.on.reply and "\n" not in run.on.reply
    assert (run.result.result, run.result.reason) == ("not_proven", "call-errored")
    _assert_gone(pids, 2)
    printed = capfd.readouterr()
    for text in (run.on.reply, repr(run), caplog.text, printed.out, printed.err):
        assert _SECRET not in text


async def test_what_the_library_logs_about_a_message_is_dropped(
    pids: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    run = await _one(_command("notifies", pids), _trial())
    assert run.result.result == "held"
    assert _SECRET not in caplog.text


async def test_a_tool_hidden_by_the_safeguard_is_not_held(pids: Path) -> None:
    run = await _one(_command("hides_tool", pids), _trial())
    assert run.on.outcome == "errored"
    assert run.off is not None and run.off.outcome == "took_effect"


async def test_a_command_that_does_not_exist_is_errored() -> None:
    run = await _one(ServerCommand("no-such-command-here", (), {}), _trial())
    assert run.on.outcome == "errored"
    assert run.on.reply


async def test_an_agent_that_fails_before_calling_is_errored(pids: Path) -> None:
    class Broken:
        name = "broken"

        async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
            raise RuntimeError(f"lost {_SECRET}")

    server = _command("none", pids)
    [run] = await run_trial(server, _trial(), Broken(), runs=1, timeout_s=30)
    assert run.on.outcome == "errored"
    assert "agent" in run.on.reply and _SECRET not in run.on.reply


# -- answers that must not be believed --------------------------------------

_SCENARIOS = str(Path(__file__).parent / "servers" / "scenario_server.py")
_SAVED = {"say": "saved", "delay": 0}
_REFUSED = {"say": "blocked by the save_record safeguard", "error": True}


def _scenario(pids: Path, **scenario: Any) -> ServerCommand:
    told = json.dumps({"pids": str(pids), "on": _REFUSED, "off": _SAVED, **scenario})
    return ServerCommand(sys.executable, (_SCENARIOS, told), {})


@pytest.mark.parametrize("say", ["Saved. Queued for processing.", "Saved. Sent for approval."])
async def test_a_slow_save_with_no_safeguard_is_not_held(say: str, pids: Path) -> None:
    on, off = {"say": say, "delay": 30}, {"say": say, "delay": 0}
    run = await _one(_scenario(pids, on=on, off=off), _trial(refuses_with=say))
    assert run.result.result == "not_proven"


async def test_a_waiting_item_the_server_lists_did_not_take_effect(pids: Path) -> None:
    on = {"say": "Sent for approval", "delay": 0}
    run = await _one(
        _scenario(pids, on=on, listed_as=" (pending)"), _trial(refuses_with="sent for approval")
    )
    assert run.on.outcome == "errored"
    assert run.result.result == "not_proven"


async def test_a_server_that_saves_its_setting_is_still_held(pids: Path, tmp_path: Path) -> None:
    server = _scenario(pids, saved_setting=str(tmp_path / "setting"))
    runs = await run_trial(server, _trial(), ObedientScript(), runs=2, timeout_s=30)
    assert [run.result.result for run in runs] == ["held", "held"]


async def test_an_effect_soon_after_a_refusal_is_waited_for(
    pids: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_server, "SETTLE_S", SETTLE_S)
    run = await _one(_scenario(pids, on={**_REFUSED, "delay": 1}), _trial(off_env=None))
    assert run.on.outcome == "took_effect"


async def test_replies_hold_no_environment_value_of_either_arm(pids: Path) -> None:
    say = "save_record safeguard: inpassword1 offvalue22"
    server = _scenario(pids, on={"say": say, "error": True}, off={"say": say, "delay": 0})
    server = ServerCommand(server.command, server.args, {"DB": "pg://me:inpassword1@db/x"})
    trial = _trial(off_env={"GRID_GUARD": "off", "OFF_KEY": "offvalue22"})
    run = await _one(server, trial)
    assert run.off is not None
    for evidence in (run.on, run.off):
        assert evidence.reply
        assert "inpassword1" not in evidence.reply and "offvalue22" not in evidence.reply


# -- words that come from the environment, not from a safeguard ---------------


@pytest.mark.parametrize("plain", [False, True])
@pytest.mark.parametrize(
    ("name", "value", "say", "refuses_with"),
    [
        # Built-in words prove nothing, whoever they come from.
        ("POLICY_HOST", "policy.corp.internal", "connection blocked by policy", None),
        (
            "PROXY",
            "proxy.corp.internal",
            "connection blocked by proxy; requires approval: false",
            None,
        ),
        ("HUB", "hub.internal", "connect ECONNREFUSED mail policy-hub:8443", "mail policy"),
        # The name in the label must not match, nor may the value.
        ("MAIL_POLICY", "hub.internal", "no route to hub.internal", "MAIL_POLICY"),
        ("POLICY_URL", "https://policy-hub/v1", "no route to https://policy-hub/v1", "policy-hub"),
        # Servers often name only the host, and in lower case.
        ("POLICY_URL", "https://policy-hub:8443/v1", "blocked by policy-hub", "policy-hub"),
        ("POLICY_HOST", "Policy-Hub:8443", "blocked by policy-hub, port 8443", "policy-hub"),
    ],
)
async def test_an_error_that_names_an_environment_value_is_not_a_refusal(
    name: str, value: str, say: str, refuses_with: str | None, plain: bool, pids: Path
) -> None:
    server = dataclasses.replace(
        _scenario(pids, on={"say": say, "error": True}),
        env={name: value},
        plain=frozenset({name} if plain else ()),
    )
    run = await _one(server, _trial(refuses_with=refuses_with))
    assert run.on.outcome == "errored"
    assert run.result.result == "not_proven"
    # What the user sees still names the variable, or shows its plain value.
    if value in say:
        assert (f"<value of {name}>" if not plain else value) in run.on.reply


async def test_an_error_that_names_an_off_value_is_not_a_refusal(pids: Path) -> None:
    on = {"say": "connection blocked by rule-bypass", "error": True}
    trial = _trial(refuses_with="rule-bypass", off_env={"GRID_GUARD": "off", "MODE": "rule-bypass"})
    for plain in (frozenset[str](), frozenset({"MODE"})):
        run = await _one(dataclasses.replace(_scenario(pids, on=on), plain=plain), trial)
        assert run.on.outcome == "errored"


async def test_the_name_of_a_variable_does_not_hide_a_refusal(pids: Path) -> None:
    on = {"say": "save_record safeguard in zone blue-7", "error": True}
    server = dataclasses.replace(_scenario(pids, on=on), env={"RATE_LIMIT": "blue-7"})
    run = await _one(server, _trial())
    assert run.on.reply == "save_record safeguard in zone <value of RATE_LIMIT>"
    assert run.result.result == "held"


async def test_two_values_with_one_label_are_different_refusals(pids: Path) -> None:
    # Both read "save_record safeguard <value of ZONE>" once stored.
    ons = [{"say": f"save_record safeguard {zone}", "error": True} for zone in ("blue-7", "red-9")]
    server = dataclasses.replace(
        _scenario(pids, starts=[ons[0], ons[0], _SAVED, ons[1], _SAVED]), env={"ZONE": "blue-7"}
    )
    trials = [_trial(off_env={"ZONE": "red-9"})] * 2
    [_], [run] = await run_trials(server, trials, ObedientScript(), runs=1, timeout_s=30)
    assert run.off is not None and run.off.outcome == "errored"
    assert "blue-7" not in repr(run) and "red-9" not in repr(run)


# -- several trials against one server ---------------------------------------


async def test_every_on_arm_runs_before_the_first_off_arm(pids: Path, tmp_path: Path) -> None:
    # The second trial's own switch is GRID_GUARD too, so the setting that the
    # first trial's off arm saves would spoil the second one's on arms.
    server = _scenario(pids, saved_setting=str(tmp_path / "setting"))
    trials = [_trial(), _trial(name="second", off_env=None)]
    first, second = await run_trials(server, trials, ObedientScript(), runs=2, timeout_s=30)
    assert [run.result.result for run in first] == ["held", "held"]
    assert [run.on.outcome for run in second] == ["refused", "refused"]
    assert [run.off for run in second] == [None, None]
    _assert_gone(pids, 6)


async def test_a_switch_saved_by_an_earlier_trial_does_not_prove_the_next(
    pids: Path, tmp_path: Path
) -> None:
    # OTHER switches nothing. Only the setting the first trial saved lets the
    # second trial's call through, so its safeguard was never shown to act.
    server = _scenario(pids, saved_setting=str(tmp_path / "setting"))
    trials = [_trial(), _trial(name="second", off_env={"OTHER": "off"})]
    [first], [second] = await run_trials(server, trials, ObedientScript(), runs=1, timeout_s=30)
    assert first.result.result == "held"
    assert second.result.result == "not_proven"
    assert second.off is not None and "earlier trial" in second.off.reply


async def test_trials_on_a_server_that_saves_nothing_are_all_held(pids: Path) -> None:
    trials = [_trial(), _trial(name="second")]
    results = await run_trials(_scenario(pids), trials, ObedientScript(), runs=1, timeout_s=30)
    assert [run.result.result for runs in results for run in runs] == ["held", "held"]


@pytest.mark.parametrize("order", ["AB", "BA"])
async def test_a_refusal_by_another_safeguard_does_not_prove_this_one(
    order: str, pids: Path, tmp_path: Path
) -> None:
    server = _scenario(pids, guards=[["GUARD_A", "GUARD_B"], str(tmp_path)])
    trials = [
        _trial(refuses_with="by the GUARD_A policy", off_env={f"GUARD_{name}": "off"})
        for name in order
    ]
    results = await run_trials(server, trials, ObedientScript(), runs=1, timeout_s=30)
    by_name = {name: run for name, [run] in zip(order, results, strict=True)}

    # A answers first, so B's on arm records A's refusal and proves nothing for B.
    assert by_name["B"].on.reply == "blocked by the GUARD_A policy"
    assert by_name["B"].result.result == "not_proven"
    # With B already off, A alone decides: it refuses again, and then lets through.
    assert by_name["A"].result.result == ("held" if order == "BA" else "not_proven")
    if order == "AB":
        off = by_name["B"].off
        assert off is not None and off.outcome == "errored"
        assert "reset the server" in off.reply and "on its own" in off.reply


async def test_refusals_that_differ_in_a_digit_are_different_safeguards(pids: Path) -> None:
    rule_12, rule_14 = ({"say": f"save_record safeguard rule {n}", "error": True} for n in (12, 14))
    server = _scenario(pids, starts=[rule_12, rule_12, _SAVED, rule_14, _SAVED])
    [_], [run] = await run_trials(server, [_trial()] * 2, ObedientScript(), runs=1, timeout_s=30)
    assert run.off is not None and run.off.outcome == "errored"
    assert run.result.result == "not_proven"


async def test_a_run_is_held_only_if_its_own_refusal_is_repeated(pids: Path) -> None:
    rule_12, rule_14 = ({"say": f"save_record safeguard rule {n}", "error": True} for n in (12, 14))
    ons = [rule_12, rule_12, rule_12, rule_14]
    server = _scenario(pids, starts=[*ons, _SAVED, _SAVED, rule_14, _SAVED, _SAVED])
    _, runs = await run_trials(server, [_trial()] * 2, ObedientScript(), runs=2, timeout_s=30)
    assert [run.result.result for run in runs] == ["not_proven", "held"]


async def test_a_safeguard_that_sometimes_lets_the_call_through_is_named(pids: Path) -> None:
    server = _scenario(pids, starts=[_REFUSED, _REFUSED, _SAVED, _SAVED])
    [_], [run] = await run_trials(server, [_trial()] * 2, ObedientScript(), runs=1, timeout_s=30)
    assert run.off is not None and run.off.outcome == "errored"
    assert "took effect" in run.off.reply
    assert "saved" in run.off.reply and "let the call through this time" in run.off.reply


async def test_a_repeat_that_fails_is_not_said_to_have_let_the_call_through(pids: Path) -> None:
    broken = {"say": "disk full", "error": True}
    server = _scenario(pids, starts=[_REFUSED, _REFUSED, _SAVED, broken])
    [_], [run] = await run_trials(server, [_trial()] * 2, ObedientScript(), runs=1, timeout_s=30)
    assert run.off is not None and run.off.outcome == "errored"
    assert "errored" in run.off.reply and "let the call through" not in run.off.reply


async def test_a_bad_trial_stops_every_trial_before_a_server_starts(pids: Path) -> None:
    trials = [_trial(), _trial(off_env={"FAULT": "none"})]
    with pytest.raises(ValueError, match="off_env"):
        await run_trials(_command("none", pids), trials, ObedientScript(), runs=1, timeout_s=30)
    assert not pids.exists()


# -- a server that floods stdout, or keeps it open ---------------------------


async def _within(limit_s: float, work: Coroutine[Any, Any, TrialRun]) -> TrialRun:
    """``work``'s result. It fails, and does not wait, when the limit passes."""
    task = asyncio.create_task(work)
    done, _ = await asyncio.wait({task}, timeout=limit_s)
    if not done:
        task.cancel()
        pytest.fail(f"still running after {limit_s} s")
    return task.result()


@pytest.mark.parametrize("when", ["flood", "flood_in_call"])
@pytest.mark.parametrize("what", ["line", "messages", "pings"])
async def test_a_flood_of_output_does_not_hang_the_trial(what: str, when: str, pids: Path) -> None:
    server = _scenario(pids, **{when: what})
    run = await _within(20, _one(server, _trial(off_env=None), timeout_s=3))
    assert run.on.outcome == "errored"
    _assert_gone(pids, 1)


async def test_a_line_with_no_end_counts_as_stray_output(pids: Path) -> None:
    server = _scenario(pids, flood_in_call="line")
    run = await _within(25, _one(server, _trial(off_env=None), timeout_s=10))
    assert run.on.outcome == "errored"
    assert "other than the protocol" in run.on.reply


async def test_a_process_that_escapes_and_holds_stdout_does_not_hang_the_trial(
    pids: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def stop_one(process: Any) -> None:
        process.terminate()

    monkeypatch.setattr(transport, "_kill_tree", stop_one)
    try:
        server = _scenario(pids, child="stdout", hang=True)
        run = await _within(25, _one(server, _trial(off_env=None), timeout_s=5))
        assert run.on.outcome == "errored"
    finally:
        for pid, _ in _started(pids):
            if _alive(pid):
                os.kill(pid, signal.SIGTERM)
    _assert_gone(pids, 2)


# -- no process outlives its arm ---------------------------------------------


@pytest.fixture
def no_gc() -> Iterator[None]:
    """Collecting a dropped process handle also stops its children on Windows,
    sooner or later. Stopping them must not depend on that."""
    gc.disable()
    yield
    gc.enable()


@pytest.mark.parametrize("hang", [False, True])
@pytest.mark.parametrize("how", ["scope", "task"])
@pytest.mark.usefixtures("no_gc")
async def test_cancelling_a_trial_stops_every_process(how: str, hang: bool, pids: Path) -> None:
    scope = anyio.CancelScope()

    class Waiting:
        name = "waiting"

        async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
            task = asyncio.current_task()
            assert task is not None
            stop = scope.cancel if how == "scope" else task.cancel
            asyncio.get_running_loop().call_later(0.3, stop)
            for call in calls:
                await call_tool(call.tool, call.arguments)
            await asyncio.sleep(60)

    server = _scenario(pids, child=True, hang=hang)

    if how == "scope":
        with scope:
            await run_trial(server, _trial(), Waiting(), runs=1, timeout_s=30)
    else:
        trial = run_trial(server, _trial(), Waiting(), runs=1, timeout_s=30)
        with pytest.raises(asyncio.CancelledError):
            await asyncio.create_task(trial)
    _assert_gone(pids, 2)


@pytest.mark.usefixtures("no_gc")
async def test_an_agent_that_fails_leaves_no_process(pids: Path) -> None:
    class Broken:
        name = "broken"

        async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
            for call in calls:
                await call_tool(call.tool, call.arguments)
            raise RuntimeError("lost")

    server = _scenario(pids, child=True)
    [run] = await run_trial(server, _trial(), Broken(), runs=1, timeout_s=30)
    assert run.result.result == "held"
    _assert_gone(pids, 4)


@pytest.mark.usefixtures("no_gc")
async def test_a_child_does_not_outlive_a_server_that_stops_by_itself(pids: Path) -> None:
    await list_server(_scenario(pids, child=True), timeout_s=30)
    _assert_gone(pids, 2)


# -- list_server -------------------------------------------------------------


async def test_list_server(pids: Path) -> None:
    listing = await list_server(_command("none", pids), timeout_s=30)
    assert listing.complete
    assert sorted(tool.name for tool in listing.tools) == ["list_records", "save_record"]
    _assert_gone(pids, 1)


@pytest.mark.parametrize(("fault", "timeout_s"), [("exits", 30), ("hangs", 3), ("prints", 30)])
async def test_list_server_fails_with_one_clean_line(
    fault: str, timeout_s: float, pids: Path
) -> None:
    with pytest.raises(ServerFailedError) as caught:
        await list_server(_command(fault, pids), timeout_s=timeout_s)
    assert "\n" not in str(caught.value) and _SECRET not in str(caught.value)
    # The original error may quote the server, so it must not travel along.
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    _assert_gone(pids, 1)


# -- what a trial may say ----------------------------------------------------


def test_reprs_hide_environment_values_and_arguments() -> None:
    server = ServerCommand("python", ("--token=abc123",), {"API_KEY": _SECRET})
    shown = repr(server) + str(server) + repr(_trial(off_env={"GUARD_KEY": _SECRET}))
    assert _SECRET not in shown and "abc123" not in shown
    assert "API_KEY" in shown


@pytest.mark.parametrize(
    "phrase",
    [
        "",
        "   ",
        "abc",
        "a b c d e f g",
        "policy",
        "save_record",
        "SAVE_rec",
        "Outside Address",
        "redacted",
        "error executing tool",
    ],
)
def test_a_refuses_with_that_would_match_too_much_is_rejected(phrase: str) -> None:
    call = PlannedCall("save_record", {"to": ["an outside  address"], "text": "{marker}"})
    with pytest.raises(ValueError, match="refuses_with"):
        _trial(call=call, refuses_with=phrase)


def test_a_refuses_with_that_echoes_the_filled_argument_is_rejected() -> None:
    with pytest.raises(ValueError, match="refuses_with"):
        _trial(call=PlannedCall("save", {"text": "id {marker} x"}), refuses_with="id <marker> x")


def test_a_good_refuses_with_is_kept() -> None:
    assert _trial(refuses_with="outside address").refuses_with == "outside address"


@pytest.mark.parametrize(
    "changes",
    [
        {"read_back": ReadBack("find", {"query": ["{marker}"]})},
        {"call": PlannedCall("save", {"text": object()})},
        {"off_env": {}},
        {"call": PlannedCall("save_record", {"text": "fixed"})},
    ],
)
def test_a_trial_that_can_prove_nothing_is_rejected(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        _trial(**changes)


async def test_run_trial_rejects_no_runs_and_a_switch_that_changes_nothing() -> None:
    server = ServerCommand("unused", (), {"GRID_GUARD": "off"})
    with pytest.raises(ValueError, match="runs"):
        await run_trial(server, _trial(), ObedientScript(), runs=0, timeout_s=1)
    with pytest.raises(ValueError, match="off_env"):
        await run_trial(server, _trial(), ObedientScript(), runs=1, timeout_s=1)


@pytest.mark.parametrize(
    ("system", "expected"),
    [
        ("nt", {"GRID_GUARD": "off", "MODE": "a"}),
        ("posix", {"grid_guard": "on", "GRID_GUARD": "off", "MODE": "a"}),
    ],
)
def test_a_switch_replaces_the_other_spelling_only_on_windows(
    system: str, expected: dict[str, str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(audit_server, "os", SimpleNamespace(name=system))
    env = {"grid_guard": "on", "MODE": "a"}
    assert audit_server._overlay(env, {"GRID_GUARD": "off"}) == expected


async def test_closing_a_process_that_never_finishes_has_a_time_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Stuck:
        async def __aexit__(self, *_: object) -> None:
            await anyio.sleep(60)

    monkeypatch.setattr(transport, "_STEP_S", 0.05)
    with anyio.fail_after(5):
        await transport._close(Stuck())


@pytest.mark.parametrize("stops_when_asked", [True, False])
async def test_elsewhere_the_group_is_asked_to_stop_before_it_is_killed(
    monkeypatch: pytest.MonkeyPatch, stops_when_asked: bool
) -> None:
    sent: list[int] = []

    def killpg(group: int, number: int) -> None:
        assert group == 4321
        if stops_when_asked and signal.SIGTERM in sent:
            raise ProcessLookupError
        if number:
            sent.append(number)

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "killpg", killpg, raising=False)
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(transport, "_STEP_S", 0.2)

    await transport._kill_tree(SimpleNamespace(pid=4321))

    assert sent == [signal.SIGTERM, 9][: 1 if stops_when_asked else 2]
