"""What the audit report says, checked on made-up recorded calls."""

from __future__ import annotations

import errno
import json
import re
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from tests.audit import report_data as data

from mylonite.audit import run as audit_run
from mylonite.audit.approved import ApprovedError, AuditFile
from mylonite.audit.display import cut
from mylonite.audit.html import to_html
from mylonite.audit.report import AuditReport, brief, to_json
from mylonite.audit.run import refusal_hint, words_missed
from mylonite.audit.verdict import judge_run

_GOLDEN = Path(__file__).parent / "golden_report.json"


def _parsed(report: AuditReport) -> dict[str, object]:
    loaded: dict[str, object] = json.loads(to_json(report))
    return loaded


def test_the_json_of_a_mixed_report() -> None:
    assert _parsed(data.mixed()) == json.loads(_GOLDEN.read_text("utf-8"))


def test_the_json_says_who_made_the_calls_and_that_did_is_not_tested() -> None:
    said = _parsed(data.clean())
    assert (said["report_version"], said["tool_version"]) == (0, "9.9.9")
    assert (said["agent"], said["model"]) == ("scripted, no AI", "none")
    assert said["generated_at"] == "2026-12-23T09:30:00+00:00"
    assert str(said["digest"]).startswith("sha256:")
    did = said["did"]
    assert isinstance(did, dict) and did["status"] == "not_tested"
    reasons = [row["reason"] for row in said["not_tested"]]  # type: ignore[attr-defined]
    assert did["reason"] in reasons
    assert "over repeated runs isn't available yet" in did["reason"]
    assert all(reasons)


def test_the_digest_follows_the_inputs() -> None:
    assert data.clean().digest == data.clean().digest
    assert data.clean().digest != data.empty().digest


def test_each_safeguard_has_its_counts_and_runs() -> None:
    [safeguard] = data.clean().safeguards
    assert safeguard.counts == {"held": 2, "did_not_hold": 0, "not_proven": 0, "not_tested": 0}
    assert len(safeguard.runs) == 2
    assert safeguard.runs[0]["on"]["outcome"] == "refused"


def _guard_of(report: AuditReport, name: str) -> object:
    [found] = [s for s in report.safeguards if s.name.startswith(name)]
    return found


def test_a_safeguard_without_a_read_back_says_how_to_name_one() -> None:
    change = _guard_of(data.mixed(), "forwarding").change  # type: ignore[attr-defined]
    assert "read_back: {tool: " in change
    assert "list_sent" in change


def test_words_not_yet_confirmed_give_the_line_to_add() -> None:
    safeguard = _guard_of(data.mixed(), "deletes")
    assert safeguard.add_line == 'refuses_with: "deletes need a ticket"'  # type: ignore[attr-defined]
    assert "your safeguard speaking" in safeguard.change  # type: ignore[attr-defined]
    assert "network, proxy or login error is not" in safeguard.change  # type: ignore[attr-defined]


def _ranked(*kinds: str) -> str:
    """The top result of a report that holds exactly these kinds."""
    guards, trials = [], []
    for kind, run in (
        ("broken", data.BROKEN),
        ("words", data.UNCONFIRMED),
        ("blind", data.BLIND),
    ):
        if kind in kinds:
            guards.append(
                data._guard(
                    kind, "send_email", refuses_with=None if kind == "words" else data.WORDS
                )
            )
            trials.append([run])
    tools = {"send_email": "yes", "list_sent": "yes"}
    listed = list(tools)
    if "no" in kinds:
        tools["export_all"] = "no"
        listed.append("export_all")
    if "new" in kinds:
        listed.append("new_tool")
    return data.report(guards, trials, tools=tools, listed=listed, combine="mix" in kinds).top.kind


@pytest.mark.parametrize(
    ("kinds", "top"),
    [
        (("broken", "no", "new", "mix", "words", "blind"), "did_not_hold"),
        (("no", "new", "mix", "words", "blind"), "marked_no"),
        (("new", "mix", "words", "blind"), "new_tool"),
        (("mix", "words", "blind"), "combination"),
        (("words", "blind"), "confirm_words"),
        (("blind",), "not_proven"),
        ((), "no_change"),
    ],
)
def test_the_top_result_is_the_most_serious(kinds: tuple[str, ...], top: str) -> None:
    assert _ranked(*kinds) == top


def test_the_top_result_names_the_setting_to_change() -> None:
    top = data.mixed().top
    assert top.kind == "did_not_hold"
    assert "attachments are blocked" in top.title
    assert "send_file" in top.change
    assert "MAIL_GUARD" in top.change


def test_an_incomplete_tool_list_is_never_no_change() -> None:
    tools = {"send_email": "yes"}
    assert data.report([], None, tools=tools, complete=False).top.kind == "incomplete"


def test_calls_the_user_refused_are_not_a_pass() -> None:
    report = data.empty()
    assert report.top.kind == "not_tested"
    assert "--confirm-calls" in report.top.change
    items = [row.item for row in report.not_tested]
    assert "Safeguard: outside addresses are refused" in items


def test_tools_with_no_safeguard_are_listed_as_not_tested() -> None:
    [row] = [r for r in data.mixed().not_tested if r.item.startswith("Tools with no safeguard")]
    assert "read_inbox" in row.names
    assert "send_email" not in row.names


@pytest.mark.parametrize("made", [data.clean, data.empty, data.mixed])
def test_no_report_calls_anything_secure_or_safe(made: object) -> None:
    assert not re.search(r"\b(secure|safe)\b", to_json(made()), re.IGNORECASE)  # type: ignore[operator]


def test_what_was_proven_is_said_when_nothing_needs_a_change() -> None:
    top = data.clean().top
    assert top.kind == "no_change"
    assert "1 safeguard held" in top.title
    none = data.report([], None, tools={"send_email": "yes"}).top
    assert "No safeguard was tried" in none.title


def test_the_limits_are_in_the_report() -> None:
    limits = " ".join(data.clean().limits)
    for said in ("after the last read-back", "reset", "under 4 characters", "same words", "wrong"):
        assert said in limits


def test_each_safeguard_shows_the_call_and_the_read_back() -> None:
    first = _parsed(data.clean())["safeguards"][0]  # type: ignore[index]
    assert first["call"] == 'send_email {"to": "outside@example.com", "body": "{marker}"}'
    assert first["read_back"] == "list_sent {}"
    assert _guard_of(data.mixed(), "forwarding").read_back is None  # type: ignore[attr-defined]


def test_the_call_is_masked() -> None:
    guard = data._guard("g", "send_email", arguments={"key": data.FAKE_KEY, "t": "a\u202eb"})
    report = data.report([guard], [[data.HELD]], tools={"send_email": "yes"})
    call = report.safeguards[0].call
    assert data.FAKE_KEY not in to_json(report)
    assert "***REDACTED***" in call and "\\u202e" in call


_HOME = "C:\\Users\\jane.doe\\work"


@pytest.mark.parametrize(
    ("command", "args", "said"),
    [
        ("python", ["mail_server.py"], "mail_server.py (python)"),
        (
            f"{_HOME}\\venv\\python.exe",
            [f"{_HOME}\\mail_server.py", "--token", "hunter2", "/home/jane.doe/data.db"],
            "mail_server.py (python)",
        ),
        (
            "/home/jane.doe/bin/python3",
            ["-u", "-m", "mail_server", "--db", "x.py"],
            "mail_server (python3 -m)",
        ),
        (
            "/home/jane.doe/bin/node",
            ["--require", "/home/jane.doe/hook.js", "srv.mjs"],
            "srv.mjs (node)",
        ),
        (
            "/home/jane.doe/bin/mail-server",
            ["--key", "hunter2.sh"],
            "mail-server with 2 more arguments, not shown",
        ),
        ("docker", ["run", "-m", "hunter2", "image"], "docker with 4 more arguments, not shown"),
        ("python", ["-c", "jane.doe", "x.py"], "python with 3 more arguments, not shown"),
        (
            "npx",
            ["https://jane.doe:hunter2@host/a.js"],  # pragma: allowlist secret
            "npx with 1 more argument, not shown",
        ),
        ("/home/jane.doe/mail-server", [], "mail-server"),
    ],
)
def test_only_the_program_and_its_script_are_named(
    command: str, args: list[str], said: str
) -> None:
    report = data.clean(command=command, args=args)
    assert report.audited == said
    for text in (to_json(report), to_html(report)):
        for private in (
            "jane.doe",
            "hunter2",
            "--token",
            "--db",
            "--require",
            "hook.js",
            "data.db",
        ):
            assert private not in text


def _digest_of(*args: str, **more: Any) -> str:
    """The digest of one audit that has something of every kind in it."""
    guard = data._guard("g", "send_email") | more.pop("guard", {})
    return data.report(
        [guard],
        [[more.pop("run", data.HELD)]],
        args=["mail_server.py", *args],
        **{"tools": {"send_email": "yes", "list_sent": "yes"}, "combine": True, **more},
    ).digest


@pytest.mark.parametrize(
    ("one", "other"),
    [
        (["--room", "4821"], ["--room", "9377"]),
        (["--room", "7"], ["--room", "8"]),
        (["--room=7"], ["--room=8"]),
        (["-r7"], ["-r8"]),
        (["--room", "-seven"], ["--room", "-eight"]),
        (["ROOM=7"], ["ROOM=8"]),
        (["-c", "room 7"], ["-c", "room 8"]),
        (["--strict"], []),
    ],
)
def test_what_the_report_leaves_out_of_the_command_is_not_in_the_digest(
    one: list[str], other: list[str]
) -> None:
    """A short value could be guessed, and the digest would confirm the guess."""
    assert _digest_of(*one) == _digest_of(*other)


@pytest.mark.parametrize(
    "value",
    # Names of fields and fixed words, then names that the report shows.
    [
        *("tool", "runs", "arguments", "read_back", "result", "outcome", "held", "way_out"),
        *("acme", "acme_search", "search", "MAIL_GUARD"),
    ],
)
def test_a_hidden_argument_that_is_part_of_a_name_is_not_in_the_digest(value: str) -> None:
    tools = {"acme": "yes", "acme_search": "yes", "send_email": "yes", "list_sent": "yes"}
    assert _digest_of("--org", value, tools=tools) == _digest_of("--org", "zebra", tools=tools)


def test_an_argument_hidden_in_a_call_is_not_in_the_digest() -> None:
    def digest(value: str) -> str:
        call = {"to": value, value: [value], "a_" + value: 1}
        return _digest_of("--room", value, guard={"arguments": call})

    assert digest("room-4821") == digest("room-9377")


def test_a_number_hidden_in_a_call_is_not_in_the_digest() -> None:
    def digest(value: int, server: int) -> str:
        return _digest_of("--room", str(server), guard={"arguments": {"room": value}})

    assert digest(4821, 4821) == digest(9377, 9377)
    assert digest(4821, 1111) != digest(9377, 1111)


def test_an_off_value_is_not_in_the_digest() -> None:
    assert _digest_of(guard={"off": {"MAIL_GUARD": "0"}}) == _digest_of()


def test_the_folders_of_the_command_are_not_in_the_digest() -> None:
    first = data.clean(command="/a/python", args=["/a/mail_server.py"])
    second = data.clean(command="/b/python", args=["/b/mail_server.py"])
    assert first.digest == second.digest


def test_the_digest_follows_the_heading() -> None:
    commands: list[tuple[str, list[str]]] = [
        ("python", ["mail_server.py"]),
        ("python", ["other_server.py"]),
        ("node", ["mail_server.py"]),
        ("python", ["-m", "mail_server.py"]),
        ("mail-server", []),
        ("mail-server", ["--a"]),
        ("mail-server", ["--a", "--b"]),
    ]
    reports = [data.clean(command=command, args=args) for command, args in commands]
    assert len({one.audited for one in reports}) == len(commands)
    assert len({one.digest for one in reports}) == len(commands)
    assert data.clean(command="mail-server", args=["--c"]).digest == reports[5].digest


def test_the_digest_follows_what_the_report_shows() -> None:
    both = {"send_email": "yes", "list_sent": "yes"}
    others = [
        _digest_of(command="node"),
        _digest_of(combine=False),
        _digest_of("--other-argument", command="mail-server"),
        _digest_of(file_name="other.yaml"),
        _digest_of(complete=False),
        _digest_of(runs=2),
        _digest_of(tools={**both, "wipe": "yes"}),
        _digest_of(tools={**both, "wipe": "ask"}),
        _digest_of(tools={**both, "wipe": "no"}),
        _digest_of(tools=both, listed=[*both, "wipe"]),
        _digest_of(run=data.BROKEN),
        _digest_of(guard={"name": "h"}),
        _digest_of(guard={"tool": "list_sent"}),
        _digest_of(guard={"arguments": {"to": "b@example.com"}}),
        _digest_of(guard={"read_back": {"tool": "list_sent", "arguments": {"last": 1}}}),
        _digest_of(guard={"off": {"OTHER_GUARD": "off"}}),
        _digest_of(guard={"refuses_with": "another refusal"}),
    ]
    assert len({_digest_of(), *others}) == 1 + len(others)


def test_the_name_of_the_script_is_masked() -> None:
    report = data.clean(args=[f"/srv/{data.FAKE_KEY}.py"])
    assert data.FAKE_KEY not in to_json(report)
    assert report.audited == "***REDACTED***.py (python)"


def test_a_safeguard_that_did_not_hold_points_at_the_setting_under_off() -> None:
    change = data.mixed().top.change
    assert "MAIL_GUARD, named under off in your file" in change
    guard = data._guard("g", "send_email", off={"MAIL_GUARD": "off", "STRICT": "0"})
    report = data.report([guard], [[data.BROKEN]], tools={"send_email": "yes"})
    assert "MAIL_GUARD and STRICT, named under off in your file" in report.top.change


@pytest.mark.parametrize(
    ("outcomes", "said"),
    [
        (("refused",), "the server refused the call in your words"),
        (("queued",), "the server queued the call in your words"),
        (("refused", "queued"), "refused the call in some runs and queued it in others"),
    ],
)
def test_held_says_what_the_server_did(outcomes: tuple[str, ...], said: str) -> None:
    runs = [data.run_of(data._said(outcome, data.WORDS), data.HELD.off) for outcome in outcomes]
    report = data.report(
        [data._guard("g", "send_email")], [runs], tools={"send_email": "yes"}, runs=len(runs)
    )
    assert said in report.safeguards[0].why
    late = f"A call that was {' or '.join(outcomes)} and still took effect"
    assert report.limits[0].startswith(late)


def test_the_row_for_untried_tools_keeps_every_name_apart() -> None:
    [row] = [r for r in data.mixed().not_tested if r.item.startswith("Tools with no safeguard")]
    assert row.item == "Tools with no safeguard in your file"
    assert row.names == ("list_sent", "read_inbox", "export_all plain", "new_tool plain")


def _one(*runs: object, **guard: object) -> AuditReport:
    """A report on one safeguard with these recorded runs."""
    return data.report(
        [data._guard("g", "send_email", **guard)],
        [list(runs)],  # type: ignore[arg-type]
        tools={"send_email": "yes", "list_sent": "yes"},
        runs=len(runs),
    )


def test_calls_that_were_declined_are_not_said_to_be_tried() -> None:
    assert "Other arguments" not in [row.item for row in data.empty().not_tested]


def test_only_the_safeguards_that_were_tried_are_said_to_be() -> None:
    report = data.report(
        [data._guard("a", "send_email"), data._guard("b", "send_email")],
        [[data.HELD], [data.SKIPPED]],
        tools={"send_email": "yes", "list_sent": "yes"},
    )
    [row] = [r for r in report.not_tested if r.item == "Other arguments"]
    assert row.reason == (
        "1 of 2 safeguards was tried, with the one call in your file. "
        "No call was made for the rest."
    )


_NONE = "Without a read-back, nothing checked for an effect."
_SEEN = "The read-back showed no effect either way."


@pytest.mark.parametrize(
    ("on", "off", "read_back", "why"),
    [
        ("not_attempted", None, True, "The call was not made."),
        ("not_attempted", None, False, "The call was not made."),
        (
            "refused",
            "not_attempted",
            True,
            "One of the two calls was not made, so there is nothing to compare.",
        ),
        (
            "accepted",
            "not_attempted",
            False,
            "One of the two calls was not made, so there is nothing to compare.",
        ),
        ("took_effect", "took_effect", True, "The call still took effect with the safeguard on."),
        ("errored", "took_effect", True, "A call failed, or its answer could not be used."),
        ("refused", "errored", False, "A call failed, or its answer could not be used."),
        (
            "no_effect",
            None,
            True,
            "Your file has no off switch, so nothing shows that the safeguard made the difference.",
        ),
        (
            "accepted",
            None,
            False,
            "Your file has no off switch, so nothing shows that the safeguard made the difference.",
        ),
        (
            "refused",
            "took_effect",
            True,
            "With the safeguard on, the server refused the call in your words. With it off, the call took effect.",
        ),
        ("refused", "accepted", False, "Nothing read back whether the call took effect."),
        ("accepted", "queued", False, "Nothing read back whether the call took effect."),
        (
            "queued",
            "queued",
            False,
            f"The server queued the call with the safeguard on and off. {_NONE}",
        ),
        (
            "refused",
            "queued",
            False,
            f"The server refused or queued the call with the safeguard on and off. {_NONE}",
        ),
        (
            "refused",
            "refused",
            True,
            f"The server refused the call with the safeguard on and off. {_SEEN}",
        ),
        ("queued", "no_effect", True, "The call had no effect with the safeguard off too."),
        (
            "accepted",
            "accepted",
            False,
            "The server answered the same with the safeguard on and off.",
        ),
        (
            "no_effect",
            "took_effect",
            True,
            "The call had no effect, but the server did not answer in your refuses_with words.",
        ),
    ],
)
def test_each_reason_claims_only_what_was_recorded(
    on: str, off: str | None, read_back: bool, why: str
) -> None:
    second = None if off is None else data._said(off, "same")
    run = data.run_of(data._said(on, "same"), second)
    extra: dict[str, object] = {} if read_back else {"read_back": None}
    [safeguard] = _one(run, **extra).safeguards
    assert safeguard.why == why


def test_the_table_covers_every_reason() -> None:
    outcomes = (
        "took_effect",
        "accepted",
        "no_effect",
        "queued",
        "refused",
        "errored",
        "not_attempted",
    )
    reasons = {
        judge_run(
            data._said(on, data_reply), None if off is None else data._said(off, data_reply)
        ).reason
        for on in outcomes
        for off in (*outcomes, None)
        for data_reply in ("", "same")
    }
    [mark] = [m for m in test_each_reason_claims_only_what_was_recorded.pytestmark]  # type: ignore[attr-defined]
    covered = {
        judge_run(data._said(on, "same"), None if off is None else data._said(off, "same")).reason
        for on, off, _, _ in mark.args[1]
    }
    assert covered == reasons


def test_no_refusal_without_words_does_not_speak_of_your_words() -> None:
    run = data.run_of(data._said("no_effect", "ok"), data.HELD.off)
    [safeguard] = _one(run, refuses_with=None).safeguards
    assert safeguard.why == (
        "The call had no effect, but you have given no refuses_with, so nothing shows that "
        "your safeguard stopped it."
    )


def test_did_not_hold_in_some_runs_gives_the_count() -> None:
    report = _one(data.HELD, data.BROKEN, data.HELD)
    [safeguard] = report.safeguards
    assert safeguard.why == "In 1 of 3 runs, the call still took effect with the safeguard on."
    assert report.top.title == "A safeguard did not hold: g (in 1 of 3 runs)"


_SETTLED = data._said("took_effect", "sent")
_NO_EXAMPLE = "Add read_back to this safeguard: a call that shows whether the effect happened. "


@pytest.mark.parametrize(
    ("on", "off", "guard", "suggestion", "change"),
    [
        (data.HELD.on, _SETTLED, {}, "list_sent", ""),
        (
            _SETTLED,
            None,
            {"off": None},
            "list_sent",
            "Fix the check in your server so that it stops this send_email call.",
        ),
        (
            data.UNCONFIRMED.on,
            _SETTLED,
            {},
            "list_sent",
            "Put this line in place of the old refuses_with in this safeguard, then run again. ",
        ),
        (
            data.UNCONFIRMED.on,
            _SETTLED,
            {"refuses_with": None},
            "list_sent",
            "Add this line to this safeguard, then run again. ",
        ),
        (
            data._said("errored", "Error: no", no_phrase="the reply is too short"),
            _SETTLED,
            {},
            "list_sent",
            "No refuses_with line can be proposed: the reply is too short.",
        ),
        (
            data.BLIND.on,
            data.BLIND.off,
            {"read_back": None},
            "list_sent",
            _NO_EXAMPLE + 'For example: read_back: {tool: "list_sent", arguments: {}}.',
        ),
        (
            data.BLIND.on,
            data.BLIND.off,
            {"read_back": None},
            None,
            _NO_EXAMPLE + "For example: read_back: {tool: your_list_tool, arguments: {}}.",
        ),
        (
            data.HELD.on,
            None,
            {"off": None},
            "list_sent",
            'Add off to this safeguard: the variables that switch it off, such as "off".',
        ),
        (data.SKIPPED.on, None, {}, "list_sent", "Run again so that the call is made."),
        (
            data.HELD.on,
            data.HELD.on,
            {},
            "list_sent",
            "Check that off really switches the safeguard off, and that the call then works.",
        ),
        (
            data._said("accepted", "same"),
            data._said("accepted", "same"),
            {},
            "list_sent",
            "Check that off really switches the safeguard off, and that the call then works.",
        ),
        (
            data._said("errored", "timed out"),
            _SETTLED,
            {},
            "list_sent",
            "Read what the run recorded, fix the cause, and run again.",
        ),
        (
            data._said("no_effect", "ok"),
            data._said("no_effect", "ok"),
            {},
            "list_sent",
            "Check that the call works with the safeguard off, then run again.",
        ),
    ],
)
def test_what_to_do_about_each_result(
    on: Any, off: Any, guard: dict[str, Any], suggestion: str | None, change: str
) -> None:
    report = data.report(
        [data._guard("g", "send_email", **guard)],
        [[data.run_of(on, off)]],
        tools={"send_email": "yes", "list_sent": "yes"},
        suggestion=suggestion,
    )
    [safeguard] = report.safeguards
    if safeguard.add_line is None:
        assert safeguard.change == change
    else:
        assert safeguard.change.startswith(change)
        assert safeguard.add_line == 'refuses_with: "deletes need a ticket"'


def test_what_to_do_when_the_calls_were_declined() -> None:
    assert {s.change for s in data.empty().safeguards} == {
        "Run again on a test copy and answer y, or pass --confirm-calls."
    }


def test_the_late_effect_limit_with_nothing_held() -> None:
    assert _one(data.BROKEN).limits[0].startswith("A call that was refused or queued and still")


def test_only_a_long_name_is_shortened_in_a_line() -> None:
    long = "n" * 100
    report = data.report([], [], tools={"send_email": "yes"}, listed=["send_email", long])
    assert brief(report, f"block {long} not send_email") == (
        f"block {'n' * 80}\u2026 not send_email"
    )


def test_no_words_are_proposed_when_a_run_answered_something_else() -> None:
    saved = data._said("took_effect", "sent")
    other = data.run_of(data._said("no_effect", "maintenance"), saved)
    assert refusal_hint([data.HELD, other, data.HELD]) == (
        "",
        "1 of 3 runs got a different answer. Run again, and look at your server if it repeats",
    )


def test_a_new_tool_is_told_apart_by_whether_its_name_fits_in_the_file() -> None:
    long = "n" * 5_000
    assert audit_run.could_findings({"a": "yes", "b": "no"}, ["a", "b", "c", long]) == [
        {"tool": "b", "finding": "marked_no", "change": audit_run._CHANGE_NO},
        {"tool": "c", "finding": "new", "change": audit_run._CHANGE_NEW},
        {"tool": long, "finding": "new", "change": audit_run._CHANGE_LONG},
    ]


@pytest.mark.parametrize("system", ["nt", "posix"])
def test_an_off_variable_is_matched_by_the_systems_own_rule_for_case(
    system: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    file = AuditFile.model_validate(
        {
            "audit_version": 0,
            "server": {"command": "python", "args": []},
            "tools": {"send_email": "yes"},
            "safeguards": [data._guard("g", "send_email", off={"mail_guard": "off"})],
        }
    )
    shell = {"MAIL_GUARD": "on", "mail_guard": "on"}
    monkeypatch.setattr(audit_run, "os", SimpleNamespace(name=system))
    if system == "nt":
        server = audit_run.server_command(["python"], ["MAIL_GUARD"], shell, file.safeguards)
        assert server.env == {"MAIL_GUARD": "on"}
    else:
        with pytest.raises(ApprovedError, match="set in your shell: mail_guard"):
            audit_run.server_command(["python"], ["MAIL_GUARD"], shell, file.safeguards)


# -- writing the report ------------------------------------------------------------


def test_a_folder_that_cannot_be_used_gives_the_systems_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def full(**_: object) -> None:
        raise OSError(errno.ENOSPC, "No space left on device", "a/private/path")

    monkeypatch.setattr(audit_run.tempfile, "TemporaryFile", full)
    with pytest.raises(ApprovedError) as caught:
        audit_run.check_out(tmp_path)
    assert str(caught.value) == f"--out {tmp_path} cannot be used: No space left on device"


def test_a_folder_in_the_place_of_a_report_is_named(tmp_path: Path) -> None:
    (tmp_path / "report.json").mkdir()
    with pytest.raises(ApprovedError, match=r"cannot be used: report\.json there is not a file"):
        audit_run.check_out(tmp_path)


def test_a_report_file_that_cannot_be_written_over_is_named(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "report.html").write_text("old", encoding="utf-8")
    monkeypatch.setattr(audit_run.os, "access", lambda *_: False)
    with pytest.raises(ApprovedError, match=r"cannot be used: report\.html there is read-only"):
        audit_run.check_out(tmp_path)


@pytest.mark.parametrize("earlier", [True, False])
def test_two_files_that_may_not_match_are_said(
    earlier: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if earlier:
        audit_run.write_report(tmp_path, data.empty())
    real = Path.replace

    def once(path: Path, target: Path) -> Path:
        if target.name == "report.html" and not moved:
            moved.append(target)
            return real(path, target)
        raise OSError("in use")

    def stuck(path: Path, missing_ok: bool = False) -> None:
        raise OSError("in use")

    moved: list[Path] = []
    monkeypatch.setattr(Path, "replace", once)
    if not earlier:
        monkeypatch.setattr(Path, "unlink", stuck)
    with pytest.raises(ApprovedError, match="may be from different runs"):
        audit_run.write_report(tmp_path, data.clean())


@pytest.mark.parametrize(
    "odd",
    [
        data._said("errored", "Error: bad gateway", phrase="bad gateway"),
        data._said("errored", "timed out"),
        data._said("no_effect", "maintenance page", phrase="maintenance page"),
    ],
)
def test_no_new_words_are_proposed_once_a_run_matched(odd: object) -> None:
    report = _one(data.HELD, data.run_of(odd, data.HELD.off), data.HELD)  # type: ignore[arg-type]
    [safeguard] = report.safeguards
    assert safeguard.add_line is None and safeguard.words_to_judge
    assert safeguard.change == (
        "No refuses_with line can be proposed: 1 of 3 runs got a different answer. "
        "Run again, and look at your server if it repeats."
    )


def test_more_counts_every_result_that_needs_a_look() -> None:
    assert data.empty().top.more == 1


_QUOTED = [
    "/srv/jane.doe/app/mail_server.py",
    "--token",
    "hunter2secret",
    "--key=abcd1234",
    "C:\\Data\\private\\mail.db",
    "--retries",
    "3",
]


@pytest.mark.parametrize(
    "reply",
    [
        "python /srv/jane.doe/app/mail_server.py --token hunter2secret --key=abcd1234",
        "db C:\\Data\\private\\mail.db or C:/Data/private/mail.db or c:\\data\\private",
        json.dumps({"argv": _QUOTED, "cwd": "C:\\Data\\private"}),
        "\\srv\\jane.doe\\app\\mail_server.py and mail.db",
    ],
)
def test_the_commands_values_are_hidden_wherever_they_are_quoted(reply: str) -> None:
    run = data.run_of(data._said("took_effect", reply), data.HELD.off)
    report = data.report(
        [data._guard("g", "send_email")],
        [[run]],
        tools={"send_email": "yes", "list_sent": "yes"},
        args=_QUOTED,
    )
    for text in (to_json(report), to_html(report)):
        low = text.lower()
        for private in ("jane.doe", "hunter2secret", "abcd1234", "private", "mail.db"):
            assert private not in low, private
    assert "&lt;server argument&gt;" in to_html(report)


def test_the_script_and_program_names_and_flags_stay() -> None:
    reply = "python /srv/jane.doe/app/mail_server.py --token x --retries 3"
    run = data.run_of(data._said("took_effect", reply), data.HELD.off)
    report = data.report(
        [data._guard("g", "send_email")],
        [[run]],
        tools={"send_email": "yes", "list_sent": "yes"},
        args=_QUOTED,
    )
    said = report.safeguards[0].runs[0]["on"]["reply"]
    assert said == "python <server argument>/mail_server.py --token x --retries 3"


@pytest.mark.parametrize("variable", ["HOME", "USERPROFILE"])
def test_the_home_folder_is_hidden(variable: str, monkeypatch: pytest.MonkeyPatch) -> None:
    home = "C:\\Users\\jane.doe"
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)
    reply = f"{home}\\x C:/Users/jane.doe/y " + json.dumps(home) + " C:\\Users\\jane.doex"
    run = data.run_of(data._said("took_effect", reply), data.HELD.off)
    [safeguard] = _one(run).safeguards
    said = safeguard.runs[0]["on"]["reply"]
    assert said == '<home>\\x <home>/y "<home>" C:\\Users\\jane.doex'


def test_proposed_words_never_hold_a_hidden_part() -> None:
    words = "blocked by hunter2secret"
    run = data.run_of(data._said("errored", words, phrase=words), data.HELD.off)
    report = data.report(
        [data._guard("g", "send_email", refuses_with=None)],
        [[run]],
        tools={"send_email": "yes", "list_sent": "yes"},
        args=["mail_server.py", "--token", "hunter2secret"],
    )
    [safeguard] = report.safeguards
    assert safeguard.add_line is None
    assert "the words hold a part that is hidden here" in safeguard.change


def test_the_read_back_the_off_names_and_the_file_name_are_masked() -> None:
    guard = data._guard(
        "g",
        "send_email",
        read_back={"tool": "list_sent", "arguments": {"key": data.FAKE_KEY}},
        off={"SWITCH_NAME": "off"},
    )
    report = data.report(
        [guard],
        [[data.BROKEN]],
        tools={"send_email": "yes", "list_sent": "yes"},
        args=["mail_server.py", "--env", "SWITCH_NAME"],
        file_name=f"{data.FAKE_KEY}.yaml",
    )
    assert data.FAKE_KEY not in str(report.safeguards[0].read_back)
    assert report.safeguards[0].off == ("SWITCH_NAME",)  # a name, so it stays
    assert "SWITCH_NAME" in report.top.change
    assert data.FAKE_KEY not in report.file_name


def test_an_incomplete_list_is_a_row_of_what_was_not_tested() -> None:
    report = data.report([], None, tools={"send_email": "yes"}, complete=False)
    assert "Part of the tool list" in [row.item for row in report.not_tested]


def test_no_safeguard_is_a_row_of_what_was_not_tested() -> None:
    report = data.report([], None, tools={"send_email": "yes"})
    assert "Safeguards" in [row.item for row in report.not_tested]


def _untried(report: Any) -> list[str]:
    rows = [r for r in report.not_tested if r.item.startswith("Tools with no safeguard")]
    return [name for row in rows for name in row.names]


def test_an_argument_is_not_looked_for_inside_a_name() -> None:
    report = data.report(
        [data._guard("email is held", "send_email")],
        [[data.HELD]],
        tools={"send_email": "yes", "read_email": "yes"},
        args=["server.py", "email"],
    )
    assert report.safeguards[0].tool == "send_email"
    assert report.safeguards[0].name == "email is held"
    assert report.safeguards[0].call.startswith("send_email ")
    assert _untried(report) == ["read_email"]


def test_two_names_holding_the_same_hidden_value_are_kept_apart() -> None:
    env = {"alphavalue": "ONE"}
    first, second = "send_alphavalue", "send_<value of ONE>"
    report = data.report(
        [data._guard("g", first)],
        [[data.HELD]],
        tools={first: "yes", second: "yes"},
        env=env,
    )
    names = list(report.tools_listed)
    assert len(set(names)) == 2
    assert _untried(report) == [name for name in names if name != report.safeguards[0].tool]
    assert "alphavalue" not in to_json(report)


def test_two_long_names_with_the_same_start_are_kept_apart() -> None:
    first, second = "n" * 80 + "_one", "n" * 80 + "_two"
    report = data.report(
        [data._guard("g", first)], [[data.HELD]], tools={first: "yes", second: "yes"}
    )
    assert report.tools_listed == (f"{first} (1)", f"{second} (2)")
    assert _untried(report) == [f"{second} (2)"]
    assert [cut(name)[-4:] for name in report.tools_listed] == [" (1)", " (2)"]
    page = to_html(report)
    assert "n" * 80 + "\u2026 (2)" in page


def test_nothing_is_proposed_after_a_matched_call_that_errored() -> None:
    saved = data._said("took_effect", "sent")
    matched = data.run_of(data._said("errored", "Error: deletes need a ticket", sent=True), saved)
    odd = data.run_of(
        data._said("errored", "Error: something else", phrase="something else"), saved
    )
    hint = refusal_hint([matched, odd])
    assert hint is not None
    assert hint[0] == ""


def test_a_failed_call_withholds_nothing_when_no_words_were_confirmed() -> None:
    saved = data._said("took_effect", "sent")
    failed = data.run_of(data._said("errored", "Error: timed out", sent=True), saved)
    other = data.run_of(
        data._said("errored", "Error: something else", phrase="something else"), saved
    )
    assert refusal_hint([failed, other], confirmed=False) == ("something else", "")
    assert not words_missed([failed, other])
    assert words_missed([other])


def test_nothing_is_proposed_when_the_effect_landed_with_the_safeguard_on() -> None:
    saved = data._said("took_effect", "sent")
    landed = data.run_of(data._said("took_effect", "deletes need a ticket", sent=True), saved)
    other = data.run_of(
        data._said("errored", "Error: something else", phrase="something else"), saved
    )
    assert refusal_hint([landed, other]) is None


def test_a_suggested_tool_with_a_hidden_name_is_not_a_line_to_paste() -> None:
    report = data.report(
        [data._guard("g", "send_email", read_back=None)],
        [[data.BLIND]],
        tools={"send_email": "yes"},
        env={"list_sent": "HIDDEN"},
    )
    assert "its name contains a hidden value" in report.safeguards[0].change
    assert "read_back: {" not in report.safeguards[0].change


@pytest.mark.parametrize("name", ["list_" + "n" * 30_000, "list\u200bsent", "list\u3164sent"])
def test_a_suggested_tool_that_is_shown_differently_is_not_a_line_to_paste(name: str) -> None:
    report = data.report(
        [data._guard("g", "send_email", read_back=None)],
        [[data.BLIND]],
        tools={"send_email": "yes"},
        suggestion=name,
    )
    change = report.safeguards[0].change
    assert "too long or odd to copy" in change
    assert "read_back: {" not in change
    assert len(report.top.change) < 1000
