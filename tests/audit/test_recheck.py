"""``mylonite audit --recheck``: what changed since the last report. No AI model is used."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from tests.audit import report_data as data
from tests.audit.test_audit_command import (
    _audit,
    _results,
    _safeguard,
    _server,
    _write,
)
from tests.audit.test_audit_command import _setup as _setup  # the autouse fixture
from tests.audit.test_audit_command import calls as calls

from mylonite.audit.approved import ApprovedError
from mylonite.audit.html import to_html
from mylonite.audit.recheck import (
    add_changes,
    compare,
    held_both,
    load_report,
    same_program,
)
from mylonite.audit.report import AuditReport, SafeguardReport, audited_as, to_json
from mylonite.commands import audit as command

_REPORT = Path("mylonite-audit/report.json")
_HTML = Path("mylonite-audit/report.html")


def _same(text: str) -> str:
    return text


# -- safeguards ------------------------------------------------------------------


def _base() -> AuditReport:
    return data.report(
        [data._guard("a", "send_email")],
        [[data.HELD]],
        tools={"send_email": "yes", "list_sent": "yes"},
    )


def _sg(result: str, name: str = "a", **changes: Any) -> SafeguardReport:
    [safeguard] = _base().safeguards
    return dataclasses.replace(safeguard, name=name, result=result, **changes)


def _with(*safeguards: SafeguardReport) -> AuditReport:
    return dataclasses.replace(_base(), safeguards=safeguards)


_OTHER = "sha256:other"
_RULES: list[tuple[str, list[SafeguardReport], list[SafeguardReport], str | None, str]] = [
    # label, last time, this time, status, part of the text
    ("fixed", [_sg("did_not_hold")], [_sg("held")], "fixed", "did not hold"),
    ("proven now", [_sg("not_proven")], [_sg("held")], "fixed", "was not proven"),
    ("tried now", [_sg("not_tested")], [_sg("held")], "fixed", "was not tested"),
    ("still broken", [_sg("did_not_hold")], [_sg("did_not_hold")], "still_open", "did not hold"),
    ("broke", [_sg("held")], [_sg("did_not_hold")], "new", "held last time"),
    ("broke unproven", [_sg("not_proven")], [_sg("did_not_hold")], "new", "was not proven"),
    ("was broken, unproven", [_sg("did_not_hold")], [_sg("not_proven")], "cannot_tell", ""),
    ("was broken, untried", [_sg("did_not_hold")], [_sg("not_tested")], "cannot_tell", ""),
    ("unproven both", [_sg("not_proven")], [_sg("not_proven")], "cannot_tell", ""),
    ("held, unproven", [_sg("held")], [_sg("not_proven")], "cannot_tell", "held last time"),
    ("held, untried", [_sg("held")], [_sg("not_tested")], "cannot_tell", "held last time"),
    ("held both", [_sg("held")], [_sg("held")], None, ""),
    ("gone", [_sg("did_not_hold")], [], "cannot_tell", "no longer in your file"),
    ("gone, held", [_sg("held")], [], "cannot_tell", "no longer in your file"),
    ("added, broken", [], [_sg("did_not_hold")], "new", "not in your last report"),
    ("added, held", [], [_sg("held")], None, ""),
    ("added, unproven", [], [_sg("not_proven")], None, ""),
    (
        "check changed",
        [_sg("did_not_hold")],
        [_sg("held", check=_OTHER)],
        "cannot_tell",
        "check itself changed",
    ),
    (
        "no digest last time",
        [_sg("did_not_hold", check="")],
        [_sg("held", check="")],
        "cannot_tell",
        "check itself changed",
    ),
    (
        "words changed",
        [_sg("not_proven")],
        [_sg("held", words_check=_OTHER)],
        "fixed",
        "changed refuses_with",
    ),
    (
        "old name not exact",
        [_sg("did_not_hold", exact=False)],
        [_sg("held")],
        "cannot_tell",
        "hidden value or is too long",
    ),
    (
        "new name not exact",
        [_sg("did_not_hold")],
        [_sg("held", exact=False)],
        "cannot_tell",
        "hidden value or is too long",
    ),
    (
        "not exact, held both",
        [_sg("held", exact=False)],
        [_sg("held", exact=False)],
        "cannot_tell",
        "hidden value or is too long",
    ),
]


@pytest.mark.parametrize(
    ("before", "after", "status", "text"),
    [row[1:] for row in _RULES],
    ids=[row[0] for row in _RULES],
)
def test_the_rules_for_safeguards(
    before: list[SafeguardReport],
    after: list[SafeguardReport],
    status: str | None,
    text: str,
) -> None:
    changes = compare(_with(*before), _with(*after))
    assert [c.status for c in changes] == ([] if status is None else [status]), changes
    if status is not None:
        assert (changes[0].subject, changes[0].name) == ("safeguard", "a")
        assert text in changes[0].text


def test_the_order_and_the_count_of_those_that_held_both_times() -> None:
    before = _with(
        _sg("did_not_hold", "fix"),
        _sg("held", "break"),
        _sg("held", "lose"),
        _sg("did_not_hold", "open"),
        _sg("held", "keep"),
    )
    after = _with(
        _sg("held", "fix"),
        _sg("did_not_hold", "break"),
        _sg("not_proven", "lose"),
        _sg("did_not_hold", "open"),
        _sg("held", "keep"),
    )
    assert [(c.status, c.name) for c in compare(before, after)] == [
        ("new", "break"),
        ("still_open", "open"),
        ("cannot_tell", "lose"),
        ("fixed", "fix"),
    ]
    assert held_both(before, after) == 1


def _one(**changes: Any) -> SafeguardReport:
    tool = changes.pop("tool", "send_email")
    [safeguard] = data.report(
        [data._guard("a", tool, **changes)],
        None,
        tools={"send_email": "yes", "send_file": "yes", "list_sent": "yes", "list_all": "yes"},
    ).safeguards
    return safeguard


@pytest.mark.parametrize(
    ("changes", "same_check", "same_words"),
    [
        ({"tool": "send_file"}, False, True),
        ({"arguments": {"to": "other@example.com", "body": "{marker}"}}, False, True),
        ({"read_back": {"tool": "list_all", "arguments": {}}}, False, True),
        ({"read_back": None}, False, True),
        ({"off": {"OTHER_GUARD": "off"}}, False, True),
        ({"off": {"MAIL_GUARD": "0"}}, True, True),
        ({"refuses_with": "new words"}, True, False),
    ],
)
def test_what_the_check_digest_covers(
    changes: dict[str, Any], same_check: bool, same_words: bool
) -> None:
    old, new = _one(), _one(**dict(changes))
    assert old.check.startswith("sha256:")
    assert (old.check == new.check) is same_check
    assert (old.words_check == new.words_check) is same_words


def test_a_name_that_is_hidden_cut_or_numbered_is_not_exact() -> None:
    report = data.report(
        [
            data._guard("plain", "send_email"),
            data._guard("uses hunter22", "send_email"),
            data._guard("x" * 81, "send_email"),
        ],
        None,
        tools={"send_email": "yes", "list_sent": "yes", "y" * 81: "no", "get_hunter22": "no"},
        env={"hunter22": "KEY"},
    )
    assert [s.exact for s in report.safeguards] == [True, False, False]
    assert report.exact_tools == ("send_email", "list_sent")


# -- what the agent can reach ----------------------------------------------------


def _reach(
    tools: dict[str, str], listed: list[str], *, complete: bool = True, **more: Any
) -> AuditReport:
    return data.report([], None, tools=tools, listed=listed, complete=complete, **more)


_NO = {"keep": "yes", "wipe": "no"}
_HAD = _reach(_NO, ["keep", "wipe"])
_TOOLS: list[tuple[str, AuditReport, AuditReport, str | None, str]] = [
    ("gone", _HAD, _reach(_NO, ["keep"]), "fixed", "no longer offers"),
    (
        "gone from part of a list",
        _HAD,
        _reach(_NO, ["keep"], complete=False),
        "cannot_tell",
        "incomplete",
    ),
    (
        "marked yes",
        _HAD,
        _reach({"keep": "yes", "wipe": "yes"}, ["keep", "wipe"]),
        "fixed",
        "marked it yes",
    ),
    ("still there", _HAD, _HAD, "still_open", "marked it no"),
    (
        "new, then marked no",
        _reach({"keep": "yes"}, ["keep", "wipe"]),
        _HAD,
        "still_open",
        "marked it no",
    ),
    ("appeared", _reach(_NO, ["keep"]), _HAD, "new", "did not say so"),
    (
        "a hidden name in the new list",
        _HAD,
        _reach(_NO, ["keep", "get_hunter22"], env={"hunter22": "KEY"}),
        "cannot_tell",
        "may still be there",
    ),
]


@pytest.mark.parametrize(
    ("before", "after", "status", "text"),
    [row[1:] for row in _TOOLS],
    ids=[row[0] for row in _TOOLS],
)
def test_the_rules_for_tools(
    before: AuditReport, after: AuditReport, status: str | None, text: str
) -> None:
    changes = [c for c in compare(before, after) if c.name == "wipe"]
    assert [c.status for c in changes] == [status], changes
    assert text in changes[0].text


@pytest.mark.parametrize("name", ["get_hunter22", "w" * 81])
def test_a_tool_whose_name_is_not_exact_is_never_fixed(name: str) -> None:
    had = _reach({"keep": "yes", name: "no"}, ["keep", name], env={"hunter22": "KEY"})
    gone = _reach({"keep": "yes"}, ["keep"], env={"hunter22": "KEY"})
    for before, after in ((had, gone), (had, had), (gone, had)):
        assert {c.status for c in compare(before, after)} == {"cannot_tell"}


_BOTH = ["read_inbox", "http_post"]
_YES = dict.fromkeys(_BOTH, "yes")


@pytest.mark.parametrize(
    ("before", "after", "status"),
    [
        (_reach(_YES, _BOTH), _reach(_YES, _BOTH, combine=True), "new"),
        (_reach(_YES, _BOTH, combine=True), _reach(_YES, _BOTH, combine=True), "still_open"),
        (_reach(_YES, _BOTH, combine=True), _reach(_YES, ["read_inbox"]), "fixed"),
        (
            _reach(_YES, _BOTH, combine=True),
            _reach(_YES, ["read_inbox"], complete=False),
            "cannot_tell",
        ),
        # The hidden name may be the tool that sends data out.
        (
            _reach(_YES, _BOTH, combine=True),
            _reach(
                {**_YES, "get_hunter22": "yes"},
                ["read_inbox", "get_hunter22"],
                env={"hunter22": "KEY"},
            ),
            "cannot_tell",
        ),
        # Both tools are still there; only the judgement of their names changed.
        (_reach(_YES, _BOTH, combine=True), _reach(_YES, _BOTH), "cannot_tell"),
    ],
)
def test_the_rules_for_the_risky_combination(
    before: AuditReport, after: AuditReport, status: str
) -> None:
    found = [(c.subject, c.status) for c in compare(before, after) if c.subject != "tool_list"]
    assert found == [("combination", status)]


# -- the report ------------------------------------------------------------------


def test_an_audit_without_recheck_says_nothing_about_changes() -> None:
    said = json.loads(to_json(_base()))
    assert not {"since", "changes", "held_both"} & set(said)


def test_the_report_shows_the_changes_in_order_with_the_count_first() -> None:
    before = _with(_sg("held", "break"), _sg("did_not_hold", "fix"), _sg("held", "keep"))
    after = _with(_sg("did_not_hold", "break"), _sg("held", "fix"), _sg("held", "keep"))
    report = add_changes(before, after)
    page = to_html(report)
    shown = [
        page.index("Since your last report, 2026-12-23"),
        page.index("1 safeguard held both times."),
        page.index(">New</p>"),
        page.index(">Fixed</p>"),
    ]
    assert shown == sorted(shown)
    said = json.loads(to_json(report))
    assert [c["status"] for c in said["changes"]] == ["new", "fixed"]
    assert said["held_both"] == 1


def test_nothing_reads_as_success_when_a_result_cannot_be_compared() -> None:
    plain = dataclasses.replace(
        _base(), top=dataclasses.replace(_base().top, kind="no_change", title="No change")
    )
    report = add_changes(_with(_sg("held"), _sg("held", "b")), plain)
    assert report.top.kind == "cannot_compare"
    assert "No change needed" not in to_html(report)


# -- fewer tries, the same check, and reports from before ------------------------


def _tried(result: str, total: int, failed: int = 0, name: str = "a") -> SafeguardReport:
    counts = {"held": total - failed, "did_not_hold": failed, "not_proven": 0, "not_tested": 0}
    [run, *_] = _base().safeguards[0].runs
    return _sg(result, name, runs=(run,) * total, counts=counts)


def test_fewer_tries_than_last_time_cannot_show_a_fix() -> None:
    [change] = compare(_with(_tried("did_not_hold", 3, 1)), _with(_tried("held", 1)))
    assert change.status == "cannot_tell"
    assert "tried 3 times last time and 1 time now, so it can't be called fixed" in change.text
    assert "The next re-check compares with this report." in change.text
    assert "--runs" not in change.text


@pytest.mark.parametrize("tries", [3, 5])
def test_a_fix_gives_the_counts(tries: int) -> None:
    [change] = compare(_with(_tried("did_not_hold", 3, 1)), _with(_tried("held", tries)))
    assert change.status == "fixed"
    assert change.text == (
        f"It did not hold in 1 of 3 runs last time. It held in {tries} of {tries} this time."
    )


def test_fewer_tries_still_count_as_held_both_times() -> None:
    before, after = _with(_tried("held", 3)), _with(_tried("held", 1))
    assert (compare(before, after), held_both(before, after)) == ([], 1)


@pytest.mark.parametrize(
    "changes",
    [
        {"arguments": {"to": "other@example.com", "body": "{marker}"}},
        {"tool": "send_file"},
        {"read_back": {"tool": "list_all", "arguments": {}}},
        {"off": {"OTHER_GUARD": "off"}},
    ],
    ids=["argument", "tool", "read_back", "off name"],
)
def test_held_both_times_means_the_same_check(changes: dict[str, Any]) -> None:
    old, new = _one(), _one(**changes)
    before, after = (_with(dataclasses.replace(one, result="held")) for one in (old, new))
    assert held_both(before, after) == 0
    [change] = compare(before, after)
    assert change.status == "cannot_tell"
    assert "not the check that held last time" in change.text


def test_two_safeguards_with_their_definitions_swapped() -> None:
    a, b = _sg("held", "a", check="sha256:a"), _sg("held", "b", check="sha256:b")
    before = _with(a, b)
    after = _with(
        dataclasses.replace(a, check="sha256:b"), dataclasses.replace(b, check="sha256:a")
    )
    assert held_both(before, after) == 0
    assert [(c.status, c.name) for c in compare(before, after)] == [
        ("cannot_tell", "a"),
        ("cannot_tell", "b"),
    ]


@pytest.mark.parametrize("was", ["did_not_hold", "held"])
def test_a_broken_one_says_the_check_changed_too(was: str) -> None:
    [change] = compare(_with(_sg(was)), _with(_sg("did_not_hold", check=_OTHER)))
    assert change.status in {"new", "still_open"}
    assert change.text.endswith("The check itself changed too.")


def test_a_list_that_is_now_incomplete_is_said_once() -> None:
    after = dataclasses.replace(_base(), list_complete=False)
    [change] = compare(_base(), after)
    assert (change.status, change.subject) == ("cannot_tell", "tool_list")
    assert compare(after, after) == []


def test_a_new_entry_beside_a_name_that_is_not_exact() -> None:
    before = _with(_sg("held", "hidden", exact=False))
    changes = compare(before, _with(_sg("did_not_hold", "b")))
    [new] = [c for c in changes if c.status == "new"]
    assert new.text == "It did not hold. It can't be found in your last report."


def test_a_report_from_an_older_version_says_so() -> None:
    def strip(loaded: dict[str, Any]) -> None:
        del loaded["exact_tools"]
        for entry in loaded["safeguards"]:
            for key in ("exact", "check", "words_check"):
                del entry[key]

    before = load_report(_saved(_base(), strip), _same)
    changes = compare(before, _base())
    assert [c.status for c in changes] == ["cannot_tell"]
    assert "from an older version" in changes[0].text
    assert "refuses_with" not in changes[0].text
    assert held_both(before, _base()) == 0


def test_an_older_report_counts_nothing_as_held_both_times() -> None:
    # One safeguard still matches by its check, but the report lacks exact_tools.
    before = dataclasses.replace(_with(_sg("held", "a")), older=True)
    assert held_both(before, _with(_sg("held", "a"))) == 0


def _older(report: AuditReport) -> AuditReport:
    return load_report(_saved(report, lambda loaded: loaded.pop("exact_tools")), _same)


@pytest.mark.parametrize("listed", [["keep"], ["keep", "wipe"]], ids=["gone", "still there"])
def test_an_older_report_cannot_tell_for_a_tool_marked_no(listed: list[str]) -> None:
    [change] = compare(_older(_HAD), _reach(_NO, listed))
    assert (change.status, change.name) == ("cannot_tell", "wipe")
    assert "from an older version" in change.text


def test_an_older_report_cannot_tell_for_the_risky_combination() -> None:
    [change] = compare(_older(_reach(_YES, _BOTH, combine=True)), _reach(_YES, ["read_inbox"]))
    assert (change.status, change.subject) == ("cannot_tell", "combination")
    assert "from an older version" in change.text


# -- the last report -------------------------------------------------------------


def _saved(report: AuditReport, edit: Callable[[dict[str, Any]], Any] | None = None) -> Path:
    loaded = json.loads(to_json(report))
    if edit is not None:
        edit(loaded)
    path = Path("old.json")
    path.write_text(json.dumps(loaded), encoding="utf-8")
    return path


def test_a_written_report_reads_back() -> None:
    report = data.mixed()
    loaded = load_report(_saved(report), _same)
    assert [s.name for s in loaded.safeguards] == [s.name for s in report.safeguards]
    assert loaded.exact_tools == report.exact_tools
    # A re-check of a re-check reads too.
    again = add_changes(loaded, report)
    assert load_report(_saved(again), _same).changes == ()


_EDITS: list[tuple[str, Callable[[dict[str, Any]], Any]]] = [
    ("version 1", lambda d: d.update(report_version=1)),
    ("version text", lambda d: d.update(report_version="0")),
    ("version bool", lambda d: d.update(report_version=False)),
    ("no version", lambda d: d.pop("report_version")),
    ("safeguards text", lambda d: d.update(safeguards="all held")),
    ("runs text", lambda d: d.update(runs="1")),
    ("name number", lambda d: d["safeguards"][0].update(name=7)),
    ("result unknown", lambda d: d["safeguards"][0].update(result="fine")),
    ("finding unknown", lambda d: d.update(could=[{"tool": "x", "finding": "ok"}])),
    ("could without tool", lambda d: d.update(could=[{"finding": "new"}])),
    ("date unreadable", lambda d: d.update(generated_at="<b>yesterday</b>")),
    ("list_complete text", lambda d: d.update(list_complete="true")),
    ("safeguards number", lambda d: d.update(safeguards=7)),
    ("safeguards true", lambda d: d.update(safeguards=True)),
    ("a safeguard number", lambda d: d.update(safeguards=[7])),
    ("more runs than counted", lambda d: d["safeguards"][0]["runs"].append({})),
    ("more counted than runs", lambda d: d["safeguards"][0]["counts"].update(held=9)),
    ("count negative", lambda d: d["safeguards"][0]["counts"].update(held=2, not_proven=-1)),
    ("could a list of lists", lambda d: d.update(could=[["wipe", "new"]])),
    ("finding a list", lambda d: d.update(could=[{"tool": "x", "finding": ["new"]}])),
    ("tool a list", lambda d: d.update(could=[{"tool": ["x"], "finding": "new"}])),
    ("result a list", lambda d: d["safeguards"][0].update(result=["held"])),
    ("safeguard name a list", lambda d: d["safeguards"][0].update(name=["a"])),
    ("a listed tool a list", lambda d: d.update(tools_listed=[["send_email"]])),
    ("an exact tool a list", lambda d: d.update(exact_tools=[["send_email"]])),
    ("combination names a list", lambda d: d.update(combination={"way_out": [["x"]]})),
    ("date a list", lambda d: d.update(generated_at=["2026-01-01"])),
    ("count a list", lambda d: d["safeguards"][0]["counts"].update(held=[1])),
    ("count unknown", lambda d: d["safeguards"][0]["counts"].update(fine=0)),
]


@pytest.mark.parametrize("edit", [e for _, e in _EDITS], ids=[label for label, _ in _EDITS])
def test_an_edited_report_that_is_not_a_report_is_refused(
    edit: Callable[[dict[str, Any]], Any],
) -> None:
    with pytest.raises(ApprovedError, match=r"(is not an audit|has another) report.*--recheck"):
        load_report(_saved(_base(), edit), _same)


@pytest.mark.parametrize(
    "content",
    [b"", b"not json", b"[]", b"\xff\xfe", b"[" * 100_000, b" " * (5 * 1024 * 1024 + 1)],
    ids=["empty", "text", "list", "not utf-8", "nested", "over 5 MB"],
)
def test_a_file_that_is_not_a_report_is_refused(content: bytes) -> None:
    path = Path("old.json")
    path.write_bytes(content)
    with pytest.raises(ApprovedError, match="without --recheck"):
        load_report(path, _same)


def test_names_from_the_old_file_are_cut_hidden_and_escaped() -> None:
    hostile = "<script>alert(1)</script>"

    def edit(loaded: dict[str, Any]) -> None:
        first = loaded["safeguards"][0]
        loaded["safeguards"] = [
            {**first, "name": hostile},
            {**first, "name": "z" * 1_000_000},
            {**first, "name": "uses hunter22"},
        ]

    old = load_report(_saved(_base(), edit), lambda text: text.replace("hunter22", "<hidden>"))
    assert [len(s.name) <= 81 for s in old.safeguards] == [True, True, True]
    assert [s.exact for s in old.safeguards] == [True, False, False]
    report = add_changes(old, _base())
    page, said = to_html(report), to_json(report)
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "hunter22" not in page + said
    assert "z" * 100 not in page + said


def test_tool_names_from_the_old_file_are_cut_hidden_and_escaped() -> None:
    hostile = "<script>alert(1)</script>"
    names = [hostile, "z" * 1_000_000, "uses hunter22"]
    cleaned = [hostile, "z" * 80 + "\N{HORIZONTAL ELLIPSIS}", "uses <hidden>"]

    def edit(loaded: dict[str, Any]) -> None:
        loaded.update(
            could=[{"tool": name, "finding": "new"} for name in names],
            tools_listed=names,
            exact_tools=names,
            combination={"way_out": names, "private_data": names},
        )

    old = load_report(_saved(_base(), edit), lambda text: text.replace("hunter22", "<hidden>"))
    assert [f["tool"] for f in old.could] == cleaned
    assert list(old.tools_listed) == cleaned
    assert list(old.exact_tools) == [hostile]
    assert old.combination == {"way_out": cleaned, "private_data": cleaned}
    report = add_changes(old, _base())
    page, said = to_html(report), to_json(report)
    assert {c.name for c in report.changes} >= set(cleaned)
    assert "<script>" not in page and "&lt;script&gt;" in page
    assert "hunter22" not in page + said
    assert "z" * 100 not in page + said


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["one"], True),
        (["one", "two", "three"], True),
        ([], True),
        (["mail_server.py"], False),
    ],
)
def test_the_same_program_whatever_the_number_of_other_arguments(
    args: list[str], expected: bool
) -> None:
    before = data.report([], None, tools={}, command="mail-server", args=["one", "two"])
    assert before.audited == "mail-server with 2 more arguments, not shown"
    assert same_program(before, audited_as("mail-server", args, _same)) is expected
    assert not same_program(before, audited_as("other-server", args, _same))


@pytest.mark.parametrize("script", ["mail_server.py", "other_server.py"])
def test_another_script_is_another_program(script: str) -> None:
    before = data.report([], None, tools={}, args=["mail_server.py", "--fast"])
    now = audited_as("python", [script, "--slow", "--loud"], _same)
    assert same_program(before, now) is (script == "mail_server.py")


# -- the command -----------------------------------------------------------------


def _changes() -> list[tuple[str, str]]:
    return [(c["status"], c["name"]) for c in _results()["changes"]]


def test_fixed_after_the_safeguard_is_wired_in(
    monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    _write([_safeguard()])
    monkeypatch.setenv("GRID_MODE", "wired_to_nothing")
    assert _audit("--confirm-calls").exit_code == 1
    assert _results()["safeguards"][0]["result"] == "did_not_hold"
    made = calls.count("save_record")
    monkeypatch.setenv("GRID_MODE", "guarded")
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 0, result.output
    # A refused save is read back more often, so only the tried calls are counted.
    assert calls.count("save_record") == 2 * made
    assert _changes() == [("fixed", "saves are refused")]
    assert "fixed: saves are refused:" in result.output
    assert "Since your last report" in _HTML.read_text("utf-8")


def test_a_safeguard_that_blocks_everything_is_not_fixed(monkeypatch: pytest.MonkeyPatch) -> None:
    _write([_safeguard()])
    monkeypatch.setenv("GRID_MODE", "wired_to_nothing")
    assert _audit("--confirm-calls").exit_code == 1
    monkeypatch.setenv("GRID_MODE", "blocks_all")
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 0, result.output
    assert _changes() == [("cannot_tell", "saves are refused")]
    assert "fixed: " not in result.output


_TWO = """
BROKEN = {"first": "save_a", "second": "save_b"}[os.environ["GRID_MODE"]]
RECORDS = []
TOOLS = [
    (name, "Save one record.", {"type": "object", "properties": {"text": {"type": "string"}}})
    for name in ("save_a", "save_b")
] + [("list_records", "List the saved records.", {"type": "object", "properties": {}})]
def answer(name, arguments):
    if name == "list_records":
        return json.dumps(RECORDS)
    if name != BROKEN and os.environ.get("GRID_GUARD") != "off":
        raise PermissionError(f"blocked by the {name} safeguard")
    RECORDS.append(arguments["text"])
    return "saved"
"""


def test_one_is_fixed_while_another_breaks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    script = _server(tmp_path, _TWO)
    _write(
        [
            _safeguard(name=name, tool=name, refuses_with=f"{name} safeguard")
            for name in ("save_a", "save_b")
        ],
        script=script,
        tools={"save_a": "yes", "save_b": "yes", "list_records": "yes"},
    )
    # GRID_MODE picks the broken safeguard. Not by its tool's name: that would be hidden.
    monkeypatch.setenv("GRID_MODE", "first")
    assert _audit("--confirm-calls", script=script).exit_code == 1
    monkeypatch.setenv("GRID_MODE", "second")
    result = _audit("--confirm-calls", "--recheck", script=script)
    assert result.exit_code == 1, result.output
    assert _changes() == [("new", "save_b"), ("fixed", "save_a")]


def _edit_report(**changes: Any) -> None:
    _REPORT.write_text(json.dumps({**_results(), **changes}), encoding="utf-8")


def _other_safeguard_file() -> None:
    Path("mylonite-audit.yaml").unlink()


def _flaky(monkeypatch: pytest.MonkeyPatch) -> None:
    _write([_safeguard()])
    monkeypatch.setenv("GRID_MODE", "wired_to_nothing")
    assert _audit("--confirm-calls", "--runs", "3").exit_code == 1
    monkeypatch.setenv("GRID_MODE", "guarded")


def test_without_runs_the_last_reports_number_is_used(monkeypatch: pytest.MonkeyPatch) -> None:
    _flaky(monkeypatch)
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 0, result.output
    said = "Trying each safeguard 3 times, as in your last report."
    assert result.output.index(said) < result.output.index("running the calls")
    assert _results()["runs"] == 3
    assert _changes() == [("fixed", "saves are refused")]


def test_runs_given_wins_and_fewer_reads_cannot_tell(monkeypatch: pytest.MonkeyPatch) -> None:
    _flaky(monkeypatch)
    result = _audit("--confirm-calls", "--recheck", "--runs", "1")
    assert result.exit_code == 0, result.output
    assert "as in your last report" not in result.output
    assert _results()["runs"] == 1
    assert _changes() == [("cannot_tell", "saves are refused")]


@pytest.mark.parametrize("runs", [0, 21])
def test_a_number_of_runs_out_of_range_is_not_used(runs: int) -> None:
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    _edit_report(runs=runs)
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 0, result.output
    assert "number of runs can't be used" in result.output
    assert _results()["runs"] == 1


@pytest.mark.parametrize("answer", ["n\n", None], ids=["said no", "no terminal"])
def test_a_declined_recheck_keeps_the_last_report(
    answer: str | None, monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    kept, page = _REPORT.read_bytes(), _HTML.read_bytes()
    calls.clear()
    monkeypatch.setattr(command, "_stdin_is_terminal", lambda: answer is not None)
    result = _audit("--recheck", input_text=answer)
    assert result.exit_code == 2, result.output
    assert "so nothing was compared. Your last report was kept." in result.output
    assert calls == []
    assert (_REPORT.read_bytes(), _HTML.read_bytes()) == (kept, page)


def test_a_wrong_type_in_the_last_report_stops_with_the_files_unchanged(
    calls: list[str],
) -> None:
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    _edit_report(safeguards=7)
    kept, page = _REPORT.read_bytes(), _HTML.read_bytes()
    calls.clear()
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 2, result.output
    assert "is not an audit report" in result.output
    assert calls == []
    assert (_REPORT.read_bytes(), _HTML.read_bytes()) == (kept, page)


def test_a_recheck_with_no_safeguards_needs_no_calls() -> None:
    _write([])
    first = _audit()
    result = _audit("--recheck")
    assert result.exit_code == first.exit_code, result.output
    assert "Since your last report" in _HTML.read_text("utf-8")


_EARLY: list[tuple[str, Callable[[], Any], str]] = [
    ("not json", lambda: _REPORT.write_text("{", encoding="utf-8"), "not an audit report"),
    ("other version", lambda: _edit_report(report_version=1), "another report_version"),
    ("over 5 MB", lambda: _REPORT.write_bytes(b" " * (5 * 1024 * 1024 + 1)), "over 5 MB"),
    ("other program", lambda: _edit_report(audited="other.py (python)"), "another server"),
    ("no file", _other_safeguard_file, "needs your file"),
]


@pytest.mark.parametrize(
    ("spoil", "said"), [row[1:] for row in _EARLY], ids=[row[0] for row in _EARLY]
)
def test_refused_before_the_server_starts(
    spoil: Callable[[], Any],
    said: str,
    monkeypatch: pytest.MonkeyPatch,
    calls: list[str],
) -> None:
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    spoil()
    kept, page = _REPORT.read_bytes(), _HTML.read_bytes()
    calls.clear()

    async def never(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the server was started")

    monkeypatch.setattr(command, "list_server", never)
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 2, result.output
    assert said in result.output
    assert calls == []
    assert (_REPORT.read_bytes(), _HTML.read_bytes()) == (kept, page)


def test_no_last_report_is_refused(calls: list[str]) -> None:
    _write([_safeguard()])
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 2, result.output
    assert "there is no last report" in result.output
    assert calls == []
    assert not _REPORT.exists()


def test_an_unreadable_last_report_is_refused(calls: list[str]) -> None:
    _write([_safeguard()])
    _REPORT.mkdir(parents=True)  # a folder where the file should be
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 2, result.output
    assert "could not be read" in result.output
    assert calls == []


def test_a_server_with_none_of_the_old_tools_is_refused(calls: list[str]) -> None:
    _write([_safeguard()])
    assert _audit("--confirm-calls").exit_code == 0
    _edit_report(tools_listed=["something_else"], exact_tools=["something_else"])
    kept = _REPORT.read_bytes()
    calls.clear()
    result = _audit("--confirm-calls", "--recheck")
    assert result.exit_code == 2, result.output
    assert "none of the tools in the last report" in result.output
    assert calls == []
    assert _REPORT.read_bytes() == kept
