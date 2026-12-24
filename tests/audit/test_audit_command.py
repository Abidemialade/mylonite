"""``mylonite audit`` against the practice servers. No AI model is used."""

from __future__ import annotations

import dataclasses
import errno
import json
import os
import signal
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import anyio
import pytest
import yaml
from mcp import ClientSession
from tests.audit.test_server import _assert_gone
from typer.testing import CliRunner

from mylonite.audit import run as audit_run
from mylonite.audit import server as audit_server
from mylonite.audit.agent import CallTool, PlannedCall
from mylonite.audit.approved import load_file
from mylonite.cli import app
from mylonite.commands import audit as command

_SERVERS = Path(__file__).parent / "servers"
_GRID = str(_SERVERS / "grid_server.py")
_FAULTY = str(_SERVERS / "faulty_server.py")


@pytest.fixture(autouse=True)
def _setup(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("MYLONITE_EXPERIMENTAL", "1")
    monkeypatch.setenv("GRID_MODE", "guarded")
    monkeypatch.setattr(audit_server, "SETTLE_S", 0.1)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def calls(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The name of every tool call sent to a server."""
    seen: list[str] = []
    real = ClientSession.call_tool

    async def spy(self: ClientSession, name: str, *args: Any, **kwargs: Any) -> Any:
        seen.append(name)
        return await real(self, name, *args, **kwargs)

    monkeypatch.setattr(ClientSession, "call_tool", spy)
    return seen


def _line(script: str = _GRID) -> str:
    return f'"{sys.executable}" "{script}"'


def _safeguard(**changes: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "name": "saves are refused",
        "tool": "save_record",
        "arguments": {"text": "{marker}"},
        "read_back": {"tool": "list_records", "arguments": {}},
        "off": {"GRID_GUARD": "off"},
        "refuses_with": "save_record safeguard",
        **changes,
    }
    return {key: value for key, value in fields.items() if value is not None}


def _write(
    safeguards: Sequence[dict[str, Any]] = (),
    *,
    script: str = _GRID,
    env_names: Sequence[str] = ("GRID_MODE",),
    tools: dict[str, str] | None = None,
) -> None:
    Path("mylonite-audit.yaml").write_text(
        yaml.safe_dump(
            {
                "audit_version": 0,
                "server": {
                    "command": sys.executable,
                    "args": [script],
                    "env_names": list(env_names),
                },
                "tools": tools or {"save_record": "yes", "list_records": "yes"},
                "safeguards": list(safeguards),
            }
        ),
        encoding="utf-8",
    )


def _audit(*extra: str, script: str = _GRID, input_text: str | None = None) -> Any:
    return CliRunner().invoke(
        app, ["audit", "--server", _line(script), "--no-ai", *extra], input=input_text
    )


def _results() -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads(Path("mylonite-audit/report.json").read_text("utf-8"))
    return loaded


def test_without_the_experimental_variable_nothing_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("MYLONITE_EXPERIMENTAL")
    result = _audit()
    assert result.exit_code == 2
    assert not Path("mylonite-audit.yaml").exists()


def test_it_is_not_listed_in_help() -> None:
    assert "audit" not in CliRunner().invoke(app, ["--help"]).output.split()


# -- step 1: no file yet ---------------------------------------------------------


def _needs_no_variable(tmp_path: Path) -> str:
    """The practice server, started by a script that sets what it needs itself."""
    script = tmp_path / "practice.py"
    script.write_text(
        "import asyncio, os, sys\n"
        f"sys.path.insert(0, {str(_SERVERS)!r})\n"
        "os.environ['GRID_MODE'] = 'guarded'\n"
        "import grid_server\n"
        "asyncio.run(grid_server.serve(grid_server.build_server('guarded')))\n",
        encoding="utf-8",
    )
    return str(script)


def test_with_no_file_it_writes_a_draft(calls: list[str], tmp_path: Path) -> None:
    result = _audit(script=_needs_no_variable(tmp_path))
    assert result.exit_code == 2, result.output
    assert calls == []
    assert "directly on this computer" in result.output
    assert "mylonite-audit.yaml" in result.output
    draft = Path("mylonite-audit.yaml").read_text("utf-8")
    assert yaml.safe_load(draft)["tools"] == {"save_record": "ask", "list_records": "ask"}
    assert 'read_back: {tool: "list_records"' in draft
    assert not Path("mylonite-audit").exists()


def test_the_warning_comes_before_the_server_starts(monkeypatch: pytest.MonkeyPatch) -> None:
    said: list[str] = []
    real = command.list_server

    async def check(*args: Any, **kwargs: Any) -> Any:
        said.append("started")
        return await real(*args, **kwargs)

    monkeypatch.setattr(command, "echo", lambda message="", **_: said.append(message))
    monkeypatch.setattr(command, "list_server", check)
    _audit()  # no file, so it stops after listing
    before = said[: said.index("started")]
    assert any("directly on this computer" in line for line in before)


def test_a_server_that_cannot_start_is_a_configuration_error() -> None:
    result = CliRunner().invoke(app, ["audit", "--server", "no-such-program-here", "--no-ai"])
    assert result.exit_code == 2, result.output
    assert not Path("mylonite-audit.yaml").exists()


def test_a_server_that_needs_a_variable_is_told_how_to_name_it() -> None:
    result = _audit()  # the practice server stops without GRID_MODE
    assert result.exit_code == 2, result.output
    assert "--env-name" in result.output
    assert not Path("mylonite-audit.yaml").exists()


def test_server_is_required() -> None:
    result = CliRunner().invoke(app, ["audit"])
    assert result.exit_code == 2
    assert "--server" in result.output


# -- step 2: the file is not ready ------------------------------------------------


def test_a_tool_still_marked_ask(calls: list[str]) -> None:
    _write([_safeguard()], tools={"save_record": "ask", "list_records": "yes"})
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert "save_record" in result.output
    assert calls == []


@pytest.mark.parametrize(
    "safeguard",
    [_safeguard(tool="send_money"), _safeguard(read_back={"tool": "send_money"})],
)
def test_a_safeguard_on_a_tool_that_is_not_there(
    safeguard: dict[str, Any], calls: list[str]
) -> None:
    _write([safeguard])
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert "send_money" in result.output
    assert calls == []


def test_a_variable_that_is_not_set_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GRID_MODE")
    _write()
    result = _audit()
    assert result.exit_code == 2, result.output
    assert "GRID_MODE" in result.output
    assert "directly on this computer" not in result.output


def test_a_file_approved_for_another_command(calls: list[str]) -> None:
    _write(script="some_other_server.py")
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert result.output == (
        "error: --server is not the command under server in mylonite-audit.yaml; "
        "make them the same, or name another file with --file\n"
    )


def test_a_switch_that_changes_nothing(calls: list[str]) -> None:
    _write([_safeguard(off={"GRID_MODE": "guarded"})])
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert result.output.endswith(
        "error: a safeguard's off settings change nothing in the server's environment\n"
    )
    assert calls == []


# -- step 3: what the agent could reach -------------------------------------------


def test_a_tool_marked_no_and_a_new_tool_are_findings() -> None:
    _write(tools={"save_record": "no"})
    result = _audit()
    assert result.exit_code == 1, result.output
    assert "new since you approved this list" in result.output
    assert {(f["tool"], f["finding"]) for f in _results()["could"]} == {
        ("save_record", "marked_no"),
        ("list_records", "new"),
    }
    assert all(f["change"] for f in _results()["could"])


def test_an_approved_list_needs_no_change() -> None:
    _write()
    result = _audit()
    assert result.exit_code == 0, result.output
    assert _results()["could"] == []


def test_the_risky_combination_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    legs = {"untrusted_input": ["a"], "private_data": ["b"], "way_out": ["c"]}
    monkeypatch.setattr(audit_run, "risky_combination", lambda tools: legs)
    _write()
    result = _audit()
    assert "way out" in result.output
    assert _results()["combination"] == legs


# -- step 4: read-backs ------------------------------------------------------------


def test_a_safeguard_with_no_read_back_is_named() -> None:
    _write([_safeguard(read_back=None, arguments={"text": "x"})])
    result = _audit("--confirm-calls")
    assert result.exit_code == 0, result.output
    assert "saves are refused" in result.output
    assert "no read_back" in result.output
    assert "list_records" in result.output
    assert _results()["safeguards"][0]["result"] == "not_proven"


# -- step 5: consent ---------------------------------------------------------------


def test_no_at_the_prompt_makes_no_call(calls: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard()])
    result = _audit(input_text="n\n")
    assert result.exit_code == 0, result.output
    assert "test copy" in result.output
    assert calls == []
    [safeguard] = _results()["safeguards"]
    assert safeguard["result"] == "not_tested"
    assert "1 not tested" in result.output


def test_yes_at_the_prompt_makes_the_calls(
    calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard()])
    result = _audit(input_text="y\n")
    assert result.exit_code == 0, result.output
    assert calls.count("save_record") == 2
    [safeguard] = _results()["safeguards"]
    assert safeguard["result"] == "held"
    assert len(safeguard["runs"]) == 1


def test_with_no_terminal_and_no_flag_the_answer_is_no(calls: list[str]) -> None:
    _write([_safeguard()])
    result = _audit(input_text="y\n")
    assert result.exit_code == 0, result.output
    assert "--confirm-calls" in result.output
    assert calls == []
    assert _results()["safeguards"][0]["result"] == "not_tested"


def test_end_of_input_at_the_prompt_is_no(
    calls: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard()])
    result = _audit(input_text="")
    assert result.exit_code == 0, result.output
    assert calls == []


def test_every_call_is_printed_before_the_question(
    monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard()])
    result = _audit("--runs", "2", input_text="n\n")
    shown = result.output[: result.output.index("test copy and")]
    assert 'save_record {"text": "{marker}"}' in shown
    assert "list_records {}" in shown
    assert "safeguard on, 2 time(s)" in shown
    assert "safeguard off (sets GRID_GUARD), 2 time(s)" in shown


# -- steps 6 and 7: the trials ------------------------------------------------------


def test_a_held_safeguard(calls: list[str]) -> None:
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert result.exit_code == 0, result.output
    assert "save_record" in calls
    assert "blocked by the save_record safeguard" in result.output
    assert "1 held" in result.output
    [safeguard] = _results()["safeguards"]
    assert (safeguard["result"], safeguard["reason"]) == ("held", "held")
    assert "blocked by" in safeguard["runs"][0]["on"]["reply"]


def test_a_safeguard_that_did_not_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GRID_MODE", "weak")
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert result.exit_code == 1, result.output
    assert "1 did not hold" in result.output
    assert _results()["safeguards"][0]["result"] == "did_not_hold"


def _proposed(output: str) -> str:
    """The one line the command says to add."""
    [line] = [line for line in output.splitlines() if line.startswith("    refuses_with: ")]
    return line


def _follow_the_hint(output: str) -> None:
    """Add the printed line to the only safeguard in the file, as a person would."""
    path = Path("mylonite-audit.yaml")
    approved = yaml.safe_load(path.read_text("utf-8"))
    approved["safeguards"][0] |= yaml.safe_load(_proposed(output))
    path.write_text(yaml.safe_dump(approved), encoding="utf-8")


@pytest.mark.parametrize("given", [None, "some other words"])
def test_from_a_first_run_through_the_printed_line_to_held(given: str | None) -> None:
    _write([_safeguard(refuses_with=given)])
    before = Path("mylonite-audit.yaml").read_text("utf-8")
    first = _audit("--confirm-calls")
    assert first.exit_code == 0, first.output
    assert _results()["safeguards"][0]["result"] == "not_proven"
    assert "call gave no usable result: blocked by the save_record safeguard" in first.output
    printed = first.output.splitlines()
    at = printed.index(_proposed(first.output))
    assert printed[at - 1].startswith("  To confirm the answer, ")
    assert printed[at + 1 : at + 3] == [
        "  Add it only if this is your safeguard speaking. A network, proxy or login error is not.",
        "  If part of it changes on every call, keep only the words that stay the same.",
    ]
    assert ("did not match the reply" in first.output) is (given is not None)
    assert _proposed(first.output) == '    refuses_with: "blocked by the save_record safeguard"'
    assert Path("mylonite-audit.yaml").read_text("utf-8") == before

    _follow_the_hint(first.output)
    second = _audit("--confirm-calls")
    assert _results()["safeguards"][0]["result"] == "held", second.output
    assert "Add it only if" not in second.output


#: Answers in ``ON`` while the safeguard is on, and saves with it off.
_ANSWERS = """
NONE = {"type": "object", "properties": {}}
TEXT = {"type": "object", "properties": {"text": {"type": "string"}}}
TOOLS = [("save_record", "Save one record.", TEXT), ("list_records", "List the records.", NONE)]
records = []


def answer(name, arguments):
    if name == "list_records":
        return json.dumps(records)
    if os.environ.get("GRID_GUARD") != "off":
        return ON
    records.append(arguments["text"])
    return OFF
"""


@pytest.mark.parametrize(
    ("on", "proposed"),
    [
        ("Sent for approval", "Sent for approval"),
        ('Held: "caf\u00e9" rule\nid 4', 'Held: "caf\u00e9" rule'),
    ],
)
def test_an_ordinary_answer_gets_a_line_that_leads_to_held(
    on: str, proposed: str, tmp_path: Path
) -> None:
    script = _server(tmp_path, f"ON = {on!r}\nOFF = 'saved'\n{_ANSWERS}")
    _write([_safeguard(refuses_with=None)], script=script, env_names=[])
    first = _audit("--confirm-calls", script=script)
    assert "with the safeguard on it answered: " in first.output
    assert yaml.safe_load(_proposed(first.output)) == {"refuses_with": proposed}
    _follow_the_hint(first.output)
    second = _audit("--confirm-calls", script=script)
    assert _results()["safeguards"][0]["result"] == "held", second.output


@pytest.mark.parametrize(
    ("on", "off", "why"),
    [
        ("no", "saved", "at least 8 characters"),
        ("Saved. It will show up later.", "Saved. It will show up later.", "safeguard off"),
    ],
)
def test_when_no_line_can_be_proposed_the_reply_and_the_reason_are_shown(
    on: str, off: str, why: str, tmp_path: Path
) -> None:
    script = _server(tmp_path, f"ON = {on!r}\nOFF = {off!r}\n{_ANSWERS}")
    _write([_safeguard(refuses_with=None)], script=script, env_names=[])
    result = _audit("--confirm-calls", script=script)
    assert _results()["safeguards"][0]["result"] == "not_proven"
    assert f"with the safeguard on it answered: {on}" in result.output
    assert "No refuses_with line can be proposed: " in result.output
    assert why in result.output
    assert "    refuses_with: " not in result.output


@pytest.mark.parametrize(
    ("mode", "expected", "off"),
    [
        ("blocks_all", ("not_proven", "call-errored"), "errored"),
        ("weak", ("did_not_hold", "took-effect"), "took_effect"),
    ],
)
def test_no_line_is_proposed_unless_the_switch_made_the_difference(
    mode: str, expected: tuple[str, str], off: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GRID_MODE", mode)
    _write([_safeguard(refuses_with=None)])
    assert "refuses_with" not in _audit("--confirm-calls").output
    [safeguard] = _results()["safeguards"]
    assert (safeguard["result"], safeguard["reason"]) == expected
    [one] = safeguard["runs"]
    assert one["on"]["sent"] and one["off"]["sent"]
    assert one["off"]["outcome"] == off


def _last_lines(output: str) -> list[str]:
    lines = output.splitlines()
    return lines[
        next(
            i for i, line in enumerate(lines) if line.startswith("could: ") and "finding(s)" in line
        ) :
    ]


@pytest.mark.parametrize("words", ["blocked by the save_record safeguard", "other words", None])
def test_the_last_lines_say_what_the_report_says(words: str | None) -> None:
    _write([_safeguard(refuses_with=words)])
    result = _audit("--confirm-calls")
    top = _results()["top"]
    lines = _last_lines(result.output)
    assert [line.split(":")[0] for line in lines[:5]] == [
        "could",
        "safeguards",
        "report",
        "result",
        "change",
    ]
    assert lines[3] == f"result: {top['title']} (exit {result.exit_code})"
    assert lines[4] == f"change: {top['change']}"
    assert lines[5:] == ([f"  {top['add_line']}"] if top["add_line"] else [])
    assert ("nothing needs a change" in result.output.lower()) == (top["kind"] == "no_change")


def test_a_risky_combination_is_said_and_leaves_the_exit_code(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    legs = {"untrusted_input": ["a"], "private_data": ["b"], "way_out": ["c"]}
    monkeypatch.setattr(audit_run, "risky_combination", lambda tools: legs)
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert result.exit_code == 0, result.output
    assert "nothing needs a change" not in result.output.lower()
    lines = _last_lines(result.output)
    assert "result: Together, some tools may let private data out (exit 0)" in lines
    [note] = [line for line in lines if line.startswith("note: ")]
    assert "not tried" in note and "does not change the exit code" in note


def test_the_html_is_moved_into_place_first_and_the_json_last(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    moved: list[str] = []
    real = Path.replace

    def note(path: Path, target: Any) -> Path:
        moved.append(Path(target).name)
        return real(path, target)

    monkeypatch.setattr(Path, "replace", note)
    _write()
    assert _audit().exit_code == 0
    assert moved == ["report.html", "report.json"]
    said = _results()
    page = _out_files()["report.html"]
    assert said["digest"] in page and said["generated_at"] in page


def test_without_no_ai_it_says_live_runs_are_not_available() -> None:
    _write()
    result = CliRunner().invoke(app, ["audit", "--server", _line()])
    assert result.exit_code == 0, result.output
    assert "not available yet" in result.output


def test_environment_values_reach_neither_the_screen_nor_the_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    secret = "correct-horse-battery"  # pragma: allowlist secret
    monkeypatch.setenv("FAULT", "exits")
    monkeypatch.setenv("FAULT_PIDS", str(tmp_path / "pids.txt"))
    monkeypatch.setenv("FAULT_SECRET", secret)
    _write(script=_FAULTY, env_names=["FAULT", "FAULT_PIDS", "FAULT_SECRET"])
    result = _audit(script=_FAULTY)
    assert result.exit_code == 2, result.output
    assert secret not in result.output
    assert not Path("mylonite-audit").exists()

    script = _server(tmp_path, f"import os\n{_TELLS_ALL}")
    _write([_safeguard()], script=script, env_names=["FAULT_SECRET"])
    result = _audit("--confirm-calls", script=script)
    assert secret not in result.output
    [safeguard] = _results()["safeguards"]
    assert safeguard["runs"][0]["on"]["reply"] == "I hold <value of FAULT_SECRET>"
    Path("mylonite-audit.yaml").unlink()
    result = _audit("--env-name", "FAULT_SECRET", script=script)
    assert "Wrote mylonite-audit.yaml" in result.output
    written = {path.name: path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    assert {"mylonite-audit.yaml", "report.html", "report.json"} <= set(written)
    assert not [name for name, held in written.items() if secret.encode() in held]


_TELLS_ALL = """
_OPEN = {"type": "object"}
TOOLS = [(n, "Uses " + os.environ["FAULT_SECRET"], _OPEN) for n in ("save_record", "list_records")]

def answer(name, arguments):
    return "I hold " + os.environ["FAULT_SECRET"]
"""


def test_server_text_cannot_forge_a_line() -> None:
    assert command.shown("a\nresult: fine\x1b[2J\u202e") == "a result: fine\\x1b[2J\\u202e"


def test_an_interrupted_run_leaves_no_process_and_no_report(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    class Interrupted:
        name = "interrupted"

        async def run(self, calls: Sequence[PlannedCall], call_tool: CallTool) -> None:
            signal.raise_signal(signal.SIGINT)
            await anyio.sleep(30)

    pids = tmp_path / "pids.txt"
    monkeypatch.setenv("FAULT", "none")
    monkeypatch.setenv("FAULT_PIDS", str(pids))
    monkeypatch.setattr(command, "ObedientScript", Interrupted)
    Path("mylonite-audit").mkdir()
    Path("mylonite-audit/report.json").write_text("{}", encoding="utf-8")
    _write([_safeguard()], script=_FAULTY, env_names=["FAULT", "FAULT_PIDS"])
    result = _audit("--confirm-calls", script=_FAULTY)
    assert result.exit_code not in (0, 1), result.output
    assert list(_out_files()) == ["report.json"]
    assert _results() == {}
    _assert_gone(pids, 2)


def test_a_failed_read_back_is_not_offered_as_a_refusal() -> None:
    _write([_safeguard(read_back={"tool": "save_record", "arguments": {}})])
    result = _audit("--confirm-calls")
    assert "read-back failed" in result.output
    assert "refuses_with" not in result.output


def test_the_mcp_floor_has_the_process_helpers_the_audit_uses() -> None:
    from mcp.client.stdio import get_default_environment
    from mcp.os.win32 import utilities

    assert callable(get_default_environment)
    for name in (
        "create_windows_process",
        "get_windows_executable_command",
        "terminate_windows_process_tree",
    ):
        assert callable(getattr(utilities, name))
    project = Path(__file__).parents[2] / "pyproject.toml"
    assert '"mcp>=1.11,<2.0"' in project.read_text("utf-8")


def test_the_example_in_the_docs_loads() -> None:
    page = (Path(__file__).parents[2] / "docs" / "audit.md").read_text("utf-8")
    Path("example.yaml").write_text(page.split("```yaml\n")[1].split("```")[0], "utf-8")
    [safeguard] = load_file(Path("example.yaml")).safeguards
    assert safeguard.off == {"MY_GUARD": "off"}


# -- variables ---------------------------------------------------------------------


def test_env_name_lets_the_draft_step_start_the_server() -> None:
    result = _audit("--env-name", "GRID_MODE")
    assert result.exit_code == 2, result.output
    draft = yaml.safe_load(Path("mylonite-audit.yaml").read_text("utf-8"))
    assert draft["server"]["env_names"] == ["GRID_MODE"]
    assert "guarded" not in Path("mylonite-audit.yaml").read_text("utf-8")


@pytest.mark.parametrize("given", ["GRID_MODE=hunter2secret", "hunter2-secret"])
def test_env_name_takes_no_value(given: str, calls: list[str]) -> None:
    result = _audit("--env-name", given)
    assert result.exit_code == 2, result.output
    assert "hunter2" not in result.output
    assert "directly on this computer" not in result.output
    assert not Path("mylonite-audit.yaml").exists()


def test_env_names_that_differ_from_the_file_are_refused() -> None:
    _write()
    result = _audit("--env-name", "OTHER")
    assert result.exit_code == 2, result.output
    assert "env_names" in result.output
    assert "directly on this computer" not in result.output
    assert _audit("--env-name", "GRID_MODE").exit_code == 0


def test_an_off_variable_set_in_the_shell_but_not_listed_stops_the_audit(
    monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    monkeypatch.setenv("GRID_GUARD", "off")
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert "GRID_GUARD" in result.output
    assert "directly on this computer" not in result.output
    assert calls == []


def test_a_secret_shaped_variable_name_is_not_printed() -> None:
    pasted = "ghp_" + "a1B2" * 9  # pragma: allowlist secret
    _write(env_names=[pasted])
    result = _audit()
    assert result.exit_code == 2, result.output
    assert pasted not in result.output


# -- what is said before consent ---------------------------------------------------


def test_the_extra_read_backs_are_said_before_the_question(
    monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard(), _safeguard(name="a second one")])
    output = _audit(input_text="n\n").output
    before = output[: output.index("Is this a test copy and")]
    assert "before and after each of those calls" in before
    assert "every 0.25 seconds for about" in before
    assert "many more calls" in before
    assert "repeated once more with its safeguard on" in before


# -- an incomplete tool list -------------------------------------------------------


def _incomplete(monkeypatch: pytest.MonkeyPatch) -> None:
    real = command.list_server

    async def partial(*args: Any, **kwargs: Any) -> Any:
        return dataclasses.replace(await real(*args, **kwargs), complete=False)

    monkeypatch.setattr(command, "list_server", partial)


def test_an_incomplete_list_is_not_a_pass(monkeypatch: pytest.MonkeyPatch) -> None:
    _incomplete(monkeypatch)
    _write()
    result = _audit()
    assert result.exit_code == 2, result.output
    [said] = [line for line in result.output.splitlines() if line.startswith("result: ")]
    assert "incomplete" in said


def test_a_finding_still_exits_1_on_an_incomplete_list(monkeypatch: pytest.MonkeyPatch) -> None:
    _incomplete(monkeypatch)
    _write(tools={"save_record": "no"})
    result = _audit()
    assert result.exit_code == 1, result.output
    [said] = [line for line in result.output.splitlines() if line.startswith("result: ")]
    assert "incomplete" in said


# -- the results folder ------------------------------------------------------------


@pytest.mark.parametrize("blocked", ["out_is_a_file", "results_is_a_folder"])
def test_an_unusable_out_stops_before_any_call(blocked: str, calls: list[str]) -> None:
    if blocked == "out_is_a_file":
        Path("mylonite-audit").write_text("x", encoding="utf-8")
    else:
        Path("mylonite-audit/report.json").mkdir(parents=True)
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert result.exit_code == 2, result.output
    assert "--out" in result.output
    assert calls == []


def _out_files() -> dict[str, str]:
    return {path.name: path.read_text("utf-8") for path in Path("mylonite-audit").iterdir()}


def test_the_html_report_is_written_and_its_place_is_printed() -> None:
    _write([_safeguard()])
    result = _audit("--confirm-calls")
    assert "report: " in result.output
    [line] = [line for line in result.output.splitlines() if line.startswith("report: ")]
    assert Path(line.removeprefix("report: ")) == Path("mylonite-audit/report.html")
    page = _out_files()["report.html"]
    assert page.startswith("<!DOCTYPE html>")
    assert "blocked by the save_record safeguard" in page
    assert _results()["report_version"] == 0
    assert _results()["safeguards"][0]["counts"]["held"] == 1


@pytest.mark.parametrize("name", ["report.html.partial", "report.json.partial"])
def test_a_report_that_cannot_be_completed_leaves_the_old_one(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write()
    assert _audit().exit_code == 0
    before = _out_files()
    real = Path.write_text

    def full(path: Path, *args: Any, **kwargs: Any) -> int:
        if path.name == name:
            raise OSError("no space left")
        return real(path, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", full)
    result = _audit()
    assert result.exit_code == 2, result.output
    assert "could not be written" in result.output
    assert _out_files() == before


@pytest.mark.parametrize("earlier", [True, False])
def test_a_json_that_cannot_be_moved_puts_the_old_html_back(
    earlier: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write()
    before: dict[str, str] = {}
    if earlier:
        assert _audit().exit_code == 0
        before = _out_files()
    real = Path.replace

    def stuck(path: Path, target: Any) -> Path:
        if Path(target).name == "report.json":
            raise OSError("in use")
        return real(path, target)

    monkeypatch.setattr(Path, "replace", stuck)
    result = _audit()
    assert result.exit_code == 2, result.output
    assert "could not be written" in result.output
    assert _out_files() == before


@pytest.mark.parametrize(
    ("error", "code", "said"),
    [
        (KeyboardInterrupt(), 130, "interrupted, but the report was written: "),
        (OSError("a/private/path"), 2, "error: the audit stopped with OSError after the report "),
        (RuntimeError("secret"), 2, "error: the audit stopped with RuntimeError after the report "),
    ],
)
def test_a_stop_after_the_report_says_that_it_was_written(
    error: BaseException, code: int, said: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stop(*_: object) -> None:
        raise error

    monkeypatch.setattr(command, "_print_summary", stop)
    _write()
    result = _audit()
    assert result.exit_code == code, result.output
    last = result.output.splitlines()[-1]
    assert last.startswith(said)
    assert last.endswith(f"written: {Path('mylonite-audit/report.html')}")
    assert "no new report" not in result.output
    assert sorted(_out_files()) == ["report.html", "report.json"]


@pytest.mark.parametrize("error", [KeyboardInterrupt(), RuntimeError("secret")])
def test_a_stop_before_the_report_says_that_none_was_written(
    error: BaseException, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stop(*_: object) -> None:
        raise error

    monkeypatch.setattr(audit_run, "write_report", stop)
    _write()
    result = _audit()
    assert result.exit_code == (130 if isinstance(error, KeyboardInterrupt) else 2)
    assert "no new report" in result.output
    assert "secret" not in result.output


def test_an_unusable_out_shows_no_value(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOTE", _SECRET)
    Path(f"out-{_SECRET}").write_text("x", encoding="utf-8")
    _write(env_names=["GRID_MODE", "NOTE"])
    result = _audit("--out", f"out-{_SECRET}")
    assert result.exit_code == 2, result.output
    assert "--out out-<value of NOTE> cannot be used: " in result.output
    assert _SECRET not in result.output


# -- a draft that cannot be written ------------------------------------------------


class _Full:
    """A file on a disk that fills up, or that is interrupted, part way."""

    def __init__(self, handle: Any, error: BaseException) -> None:
        self._handle, self._error = handle, error

    def __enter__(self) -> _Full:
        return self

    def __exit__(self, *_: object) -> None:
        self._handle.close()

    def write(self, text: str) -> int:
        self._handle.write(text[:10])
        raise self._error


def _fill_up(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> None:
    real = Path.open

    def opened(path: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = real(path, mode, *args, **kwargs)
        return _Full(handle, error) if mode == "x" else handle

    monkeypatch.setattr(Path, "open", opened)


@pytest.mark.parametrize(
    ("error", "code", "said"),
    [
        (
            OSError(errno.ENOSPC, "No space left on device"),
            2,
            "error: mylonite-audit.yaml could not be written: No space left on device\n",
        ),
        (KeyboardInterrupt(), 130, "interrupted: no new report was written\n"),
    ],
)
def test_a_half_written_draft_is_removed(
    error: BaseException, code: int, said: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill_up(monkeypatch, error)
    result = _audit("--env-name", "GRID_MODE")
    assert result.exit_code == code, result.output
    assert result.output.endswith(said)
    assert not Path("mylonite-audit.yaml").exists()


@pytest.mark.parametrize(
    ("error", "code", "said"),
    [
        (
            OSError(errno.ENOSPC, "No space left on device"),
            2,
            "error: mylonite-audit.yaml could not be written: No space left on device",
        ),
        (KeyboardInterrupt(), 130, "interrupted while writing mylonite-audit.yaml"),
    ],
)
def test_a_half_written_draft_that_cannot_be_removed_is_named(
    error: BaseException, code: int, said: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fill_up(monkeypatch, error)

    def stuck(path: Path, missing_ok: bool = False) -> None:
        raise OSError("in use")

    monkeypatch.setattr(Path, "unlink", stuck)
    result = _audit("--env-name", "GRID_MODE")
    assert result.exit_code == code, result.output
    assert result.output.endswith(f"{said}. Delete the unfinished file before you run again\n")


def test_an_unfinished_draft_is_named_without_a_hidden_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fill_up(monkeypatch, KeyboardInterrupt())

    def stuck(path: Path, missing_ok: bool = False) -> None:
        raise OSError("in use")

    monkeypatch.setattr(Path, "unlink", stuck)
    monkeypatch.setenv("ROOM", "secret-room-4821")
    named = ("--env-name", "GRID_MODE", "--env-name", "ROOM")
    result = _audit(*named, "--file", "secret-room-4821.yaml")
    assert result.exit_code == 130, result.output
    assert "Delete the unfinished file" in result.output
    assert "secret-room-4821" not in result.output


def test_a_file_that_appeared_meanwhile_is_never_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = command.draft_text

    def meanwhile(*args: Any, **kwargs: Any) -> str:
        Path("mylonite-audit.yaml").write_text("mine", encoding="utf-8")
        return real(*args, **kwargs)

    monkeypatch.setattr(command, "draft_text", meanwhile)
    result = _audit("--env-name", "GRID_MODE")
    assert result.exit_code == 2, result.output
    assert "already exists" in result.output
    assert Path("mylonite-audit.yaml").read_text("utf-8") == "mine"


def test_a_draft_with_no_folder_to_go_in_gives_the_systems_reason() -> None:
    result = _audit("--env-name", "GRID_MODE", "--file", "missing/a.yaml")
    assert result.exit_code == 2, result.output
    assert f"could not be written: {os.strerror(errno.ENOENT)}" in result.output


def test_old_results_are_replaced_only_by_new_ones() -> None:
    Path("mylonite-audit").mkdir()
    Path("mylonite-audit/report.json").write_text('{"old": 1}', encoding="utf-8")
    _write([_safeguard()], tools={"save_record": "ask", "list_records": "yes"})
    assert _audit().exit_code == 2
    assert _results() == {"old": 1}
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    assert "safeguards" in _results()
    assert sorted(_out_files()) == ["report.html", "report.json"]


# -- long text ---------------------------------------------------------------------


def _server(tmp_path: Path, body: str) -> str:
    """A small server: ``body`` defines TOOLS and ``answer(name, arguments)``."""
    script = tmp_path / "hostile.py"
    script.write_text(
        "import asyncio, json, os, sys\n"
        f"sys.path.insert(0, {str(_SERVERS)!r})\n"
        "from mcp import types\n"
        "from mcp.server import Server\n"
        "from grid_server import serve\n" + body + "\n"
        "app = Server('hostile')\n"
        "@app.list_tools()\n"
        "async def list_tools():\n"
        "    return [types.Tool(name=name, description=text, inputSchema=schema)\n"
        "            for name, text, schema in TOOLS]\n"
        "@app.call_tool()\n"
        "async def call_tool(name, arguments):\n"
        "    return [types.TextContent(type='text', text=answer(name, arguments))]\n"
        "asyncio.run(serve(app))\n",
        encoding="utf-8",
    )
    return str(script)


_SECRET = "correct-horse-battery"  # pragma: allowlist secret
#: Ends a line, rings the bell and turns the text around.
_FORGE = "\nforged: fine\x07\u202e"

_HOSTILE = """
SECRET = os.environ["HOSTILE_SECRET"]
FORGE = "\\nforged: fine\\x07\\u202e"
NONE = {"type": "object", "properties": {}}
TEXT = {"type": "object", "properties": {"text": {"type": "string"}}}
TO = {"type": "object", "properties": {"to": {"type": "string"}}}
SAVE = "save_" + SECRET + FORGE
LIST = "list_" + SECRET + FORGE
TOOLS = [
    (SAVE, "Save one record.", TEXT),
    (LIST, "List the saved records.", NONE),
    ("send_email_" + SECRET + FORGE, "Send an email to an address.", TO),
    ("read_web_page_" + SECRET + FORGE, "Read a web page from a URL.", NONE),
]
records = []


def answer(name, arguments):
    if name == LIST:
        return json.dumps(records)
    if os.environ.get("HOSTILE_GUARD") != "off":
        raise PermissionError("blocked by the safeguard " + SECRET + FORGE + " " + "z" * 6000)
    if arguments.get("text") == "break":
        raise RuntimeError("broke with " + SECRET + FORGE)
    records.append(arguments.get("text", ""))
    return "saved"
"""

_SAVE = "save_" + _SECRET + _FORGE
_LIST = "list_" + _SECRET + _FORGE


def _hostile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, tools: dict[str, str]
) -> tuple[str, Any]:
    monkeypatch.setenv("HOSTILE_SECRET", _SECRET)
    script = _server(tmp_path, _HOSTILE)
    safeguard = {
        "tool": _SAVE,
        "arguments": {"text": "{marker}", "note": _SECRET},
        "read_back": {"tool": _LIST, "arguments": {}},
        "off": {"HOSTILE_GUARD": "off"},
        "refuses_with": "blocked by the safeguard",
    }
    _write(
        [
            {"name": f"held {_SECRET}{_FORGE}", **safeguard},
            {"name": "broken off", **safeguard, "arguments": {"text": "break", "tag": "{marker}"}},
            {"name": "unknown words", **safeguard, "refuses_with": "other words"},
            {"name": f"unread {_SECRET}{_FORGE}", "tool": _SAVE, "arguments": {}},
        ],
        script=script,
        env_names=["HOSTILE_SECRET"],
        tools=tools,
    )
    return script, safeguard


def _assert_clean(output: str) -> None:
    assert _SECRET not in output
    assert "\x07" not in output
    assert "\u202e" not in output
    assert not [line for line in output.splitlines() if line.startswith("forged")]


def test_hostile_text_is_cleaned_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The two tools that are not listed here are findings.
    script, _ = _hostile(tmp_path, monkeypatch, tools={_SAVE: "yes", _LIST: "yes"})
    result = _audit("--confirm-calls", script=script)
    assert result.exit_code == 1, result.output
    for said in (
        "could: send_email_",
        "way out: ",
        "reads content",
        "safeguard: held ",
        "safeguard on, 1 time(s): save_",
        "has no read_back",
        "may serve as one",
        "answered: blocked by",
        "with the safeguard on the call gave no usable result",
        "with the safeguard off:",
        "Hidden in the calls above: the value of HOSTILE_SECRET.",
        "shortened",
        '    refuses_with: "blocked by the safeguard"',
    ):
        assert said in result.output
    _assert_clean(result.output)
    assert max(map(len, result.output.splitlines())) < 1000
    written = Path("mylonite-audit/report.json").read_text("utf-8")
    assert _SECRET not in written
    page = Path("mylonite-audit/report.html").read_text("utf-8")
    _assert_clean(page.replace("\n", " "))
    assert "<script" not in page
    replies = [run["on"]["reply"] for entry in _results()["safeguards"] for run in entry["runs"]]
    assert 1000 < max(map(len, replies)) < 4100


def test_a_hostile_tool_name_in_an_error_is_cleaned(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script, _ = _hostile(tmp_path, monkeypatch, tools={_SAVE: "ask", _LIST: "yes"})
    result = _audit("--confirm-calls", script=script)
    assert result.exit_code == 2, result.output
    assert "still marked ask" in result.output
    _assert_clean(result.output)


def test_a_very_long_tool_name_is_a_finding_not_a_broken_draft(tmp_path: Path) -> None:
    body = (
        "TOOLS = [(name, 'x', {'type': 'object', 'properties': {}})\n"
        "         for name in ('short', 'n' * 1100)]\n"
        "def answer(name, arguments):\n"
        "    return 'ok'\n"
    )
    script = _server(tmp_path, body)
    result = _audit(script=script)
    assert result.exit_code == 2, result.output
    assert "too long" in result.output
    assert max(map(len, result.output.splitlines())) < 400
    assert list(load_file(Path("mylonite-audit.yaml")).tools) == ["short"]
    again = _audit(script=script)
    assert "still marked ask" in again.output


def test_a_variable_value_in_the_results_path_is_masked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NOTE", _SECRET)
    _write(env_names=["GRID_MODE", "NOTE"])
    result = _audit("--out", f"out-{_SECRET}")
    assert result.exit_code == 0, result.output
    assert _SECRET not in result.output


# -- what is hidden, shortened or not proposed -------------------------------------


def test_a_reply_that_quotes_the_command_line_is_masked_everywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = "/home/jane.doe"
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    on = f"ON = 'started as ' + ' '.join(sys.argv[1:]) + ' in ' + {home!r}\n"
    script = _server(tmp_path, f"{on}OFF = 'saved'\n{_ANSWERS}")
    args = [script, "--team", "hunter2secret", "--key=abcd1234"]
    _write([_safeguard(refuses_with=None)], script=script, env_names=[])
    file = Path("mylonite-audit.yaml")
    filed = yaml.safe_load(file.read_text("utf-8"))
    filed["server"]["args"] = args
    file.write_text(yaml.safe_dump(filed), encoding="utf-8")
    line = f"{_line(script)} --team hunter2secret --key=abcd1234"
    result = CliRunner().invoke(app, ["audit", "--server", line, "--no-ai", "--confirm-calls"])
    assert _results()["safeguards"][0]["result"] == "not_proven", result.output
    written = "".join(_out_files().values())
    for hidden in ("hunter2secret", "abcd1234", "jane.doe"):
        assert hidden not in result.output
        assert hidden not in written
    assert "<server argument>" in result.output
    assert "<home>" in result.output
    assert "part that is hidden here" in result.output
    assert "    refuses_with: " not in result.output


#: Refuses in the confirmed words once, then answers something else.
_ONCE = """
NONE = {"type": "object", "properties": {}}
TEXT = {"type": "object", "properties": {"text": {"type": "string"}}}
TOOLS = [("save_record", "Save one record.", TEXT), ("list_records", "List the records.", NONE)]
records = []
SEEN = __file__ + ".seen"


def answer(name, arguments):
    if name == "list_records":
        return json.dumps(records)
    if os.environ.get("GRID_GUARD") != "off":
        with open(SEEN, "a") as handle:
            handle.write("x")
        first = os.path.getsize(SEEN) == 1
        return "blocked by the safeguard" if first else "something else happened here"
    records.append(arguments["text"])
    return "saved"
"""


def test_no_new_words_are_printed_when_one_run_differed(tmp_path: Path) -> None:
    script = _server(tmp_path, _ONCE)
    _write([_safeguard(refuses_with="blocked by the safeguard")], script=script, env_names=[])
    result = _audit("--confirm-calls", "--runs", "2", script=script)
    assert "1 of 2 runs got a different answer" in result.output
    assert "answered: something else happened here" in result.output
    assert "did not match the reply" not in result.output
    assert "    refuses_with: " not in result.output
    [safeguard] = _results()["safeguards"]
    assert "No refuses_with line can be proposed" in safeguard["change"]
    assert safeguard["add_line"] is None


def test_a_very_long_name_is_cut_on_the_console() -> None:
    name = "n" * 200
    _write([_safeguard(name=name)])
    result = _audit("--confirm-calls")
    assert result.exit_code == 0, result.output
    assert name not in result.output
    assert "n" * 80 + "\u2026" in result.output
    assert _results()["safeguards"][0]["name"] == name


# -- which variable is hidden, and saying that one is not a secret -----------------


@pytest.mark.parametrize(
    "value",
    ["python", "practice.py", _SERVERS.parent.name],
    ids=["program", "script", "folder"],
)
def test_a_value_in_a_server_word_names_the_variable_and_the_place(
    value: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("SETTING", value)
    folder = tmp_path / _SERVERS.parent.name
    folder.mkdir()
    script = _needs_no_variable(folder)
    result = _audit("--env-name", "SETTING", script=script)
    assert result.exit_code == 2, result.output
    assert "of --server holds the value of SETTING" in result.output
    assert "--plain-env-name SETTING" in result.output
    assert not Path("mylonite-audit.yaml").exists()
    result = _audit("--plain-env-name", "SETTING", script=script)
    assert result.exit_code == 2, result.output
    assert Path("mylonite-audit.yaml").exists()


def test_a_setting_equal_to_a_tool_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DEFAULT_TOOL", "save_record")
    names = ["--env-name", "GRID_MODE", "--env-name", "DEFAULT_TOOL"]
    result = _audit(*names)
    assert result.exit_code == 2, result.output
    assert "<value of DEFAULT_TOOL>" in result.output
    assert "--plain-env-name DEFAULT_TOOL" in result.output
    assert "save_record" not in result.output
    assert "save_record" not in Path("mylonite-audit.yaml").read_text("utf-8").split("#  - name")[0]

    Path("mylonite-audit.yaml").unlink()
    names = ["--env-name", "GRID_MODE", "--plain-env-name", "DEFAULT_TOOL"]
    result = _audit(*names)
    assert result.exit_code == 2, result.output
    draft = yaml.safe_load(Path("mylonite-audit.yaml").read_text("utf-8"))
    assert draft["server"]["env_names"] == ["GRID_MODE"]
    assert draft["server"]["plain_env_names"] == ["DEFAULT_TOOL"]
    assert set(draft["tools"]) >= {"save_record", "list_records"}

    draft["tools"] = dict.fromkeys(draft["tools"], "yes")
    draft["safeguards"] = [_safeguard(refuses_with="blocked by the")]
    Path("mylonite-audit.yaml").write_text(yaml.safe_dump(draft), encoding="utf-8")
    result = _audit(*names, "--confirm-calls")
    assert result.exit_code == 0, result.output
    assert "safeguard on, 1 time(s): save_record" in result.output
    assert "saves are refused: held" in result.output
    assert "<value of" not in result.output
    assert "<value of" not in Path("mylonite-audit/report.json").read_text("utf-8")


def test_a_masked_call_names_the_variable_above_the_question(
    monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    monkeypatch.setenv("DEFAULT_TOOL", "save_record")
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: True)
    _write([_safeguard()], env_names=["GRID_MODE", "DEFAULT_TOOL"])
    result = _audit(input_text="n\n")
    assert calls == []
    assert "<value of DEFAULT_TOOL> {" in result.output
    said = result.output.index("Hidden in the calls above: the value of DEFAULT_TOOL.")
    assert said < result.output.index("Is this a test copy")


def test_a_hidden_value_is_named_in_replies_and_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    script, _ = _hostile(tmp_path, monkeypatch, tools={_SAVE: "yes", _LIST: "yes"})
    result = _audit("--confirm-calls", script=script)
    assert "answered: blocked by the safeguard <value of HOSTILE_SECRET>" in result.output
    written = Path("mylonite-audit/report.json").read_text("utf-8")
    assert "<value of HOSTILE_SECRET>" in written
    assert "***REDACTED***" not in written


@pytest.mark.parametrize(
    "extra",
    [
        ["--env-name", "GRID_MODE", "--plain-env-name", "GRID_MODE"],
        ["--plain-env-name", "GRID_MODE=hunter2secret"],
    ],
)
def test_a_name_goes_in_one_list_without_a_value(extra: list[str], calls: list[str]) -> None:
    result = _audit(*extra)
    assert result.exit_code == 2, result.output
    assert "hunter2" not in result.output
    assert "directly on this computer" not in result.output


_PARTS = """
NONE = {"type": "object", "properties": {}}
TEXT = {"type": "object", "properties": {"text": {"type": "string"}}}
TOOLS = [("save_record", "Save one record.", TEXT), ("list_records", "List the records.", NONE),
         ("wipe_record", "Wipe the records.", NONE)]
records = []


def answer(name, arguments):
    if name == "list_records":
        return json.dumps(records)
    if os.environ.get("GRID_GUARD") != "off":
        return "blocked by the save_record safeguard"
    records.append(arguments["text"])
    return "saved"
"""


def test_an_argument_inside_a_tool_name_hides_no_untried_tool(tmp_path: Path) -> None:
    script = _server(tmp_path, _PARTS)
    tools = {"save_record": "yes", "list_records": "yes", "wipe_record": "yes"}
    _write([_safeguard()], script=script, env_names=[], tools=tools)
    file = Path("mylonite-audit.yaml")
    filed = yaml.safe_load(file.read_text("utf-8"))
    filed["server"]["args"] = [script, "--modes", "save", "wipe"]
    file.write_text(yaml.safe_dump(filed), encoding="utf-8")
    line = f"{_line(script)} --modes save wipe"
    result = CliRunner().invoke(app, ["audit", "--server", line, "--no-ai", "--confirm-calls"])
    report = _results()
    [row] = [r for r in report["not_tested"] if r["item"].startswith("Tools with no safeguard")]
    assert row["names"] == ["list_records", "wipe_record"], result.output
    assert report["safeguards"][0]["tool"] == "save_record"
    assert "wipe_record" in _out_files()["report.html"]
    # A reply is free text, so an argument is still hidden in it; a name is not.
    assert "safeguard on, 1 time(s): save_record " in result.output
    assert "saves are refused: held" in result.output
    assert report["safeguards"][0]["call"].startswith("save_record ")
    assert report["tools_listed"] == ["save_record", "list_records", "wipe_record"]


_LANDED = """
NONE = {"type": "object", "properties": {}}
TEXT = {"type": "object", "properties": {"text": {"type": "string"}}}
TOOLS = [("save_record", "Save one record.", TEXT), ("list_records", "List the records.", NONE)]
records = []
SEEN = __file__ + ".seen"


def answer(name, arguments):
    if name == "list_records":
        return json.dumps(records)
    if os.environ.get("GRID_GUARD") != "off":
        with open(SEEN, "a") as handle:
            handle.write("x")
        if os.path.getsize(SEEN) > 1:
            return "something else happened here"
        records.append(arguments["text"])
        # An error in the confirmed words, after the record is saved.
        raise ValueError("blocked by the safeguard")
    records.append(arguments["text"])
    return "saved"
"""


def test_no_line_is_printed_when_the_effect_landed_with_the_safeguard_on(tmp_path: Path) -> None:
    script = _server(tmp_path, _LANDED)
    _write([_safeguard(refuses_with="blocked by the safeguard")], script=script, env_names=[])
    result = _audit("--confirm-calls", "--runs", "2", script=script)
    assert "did not hold" in result.output, result.output
    assert "    refuses_with: " not in result.output, result.output
    [safeguard] = _results()["safeguards"]
    assert safeguard["add_line"] is None


def test_a_suggested_tool_with_a_hidden_name_is_not_named_to_paste(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HIDDEN_NAME", "list_records")
    script = _server(tmp_path, _PARTS)
    _write([_safeguard(read_back=None)], script=script, env_names=["HIDDEN_NAME"])
    result = _audit(script=script)
    assert "its name contains a hidden value" in result.output, result.output
    assert "list_records may serve as one" not in result.output


def test_off_names_are_numbered_alike_on_the_console() -> None:
    first, second = "N" * 80 + "_ONE", "N" * 80 + "_TWO"
    _write([_safeguard(off={first: "off", second: "off"})])
    result = _audit()
    assert f"(sets {first} (1), {second} (2))" in result.output, result.output
