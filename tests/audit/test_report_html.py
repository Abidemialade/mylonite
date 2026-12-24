"""The HTML report: nothing from outside becomes markup, and the order of the page."""

from __future__ import annotations

import html
from html.parser import HTMLParser
from itertools import pairwise

import pytest
from tests.audit import report_data as data

from mylonite.audit.html import to_html, visible
from mylonite.audit.report import to_json


class _Page(HTMLParser):
    def __init__(self, text: str) -> None:
        super().__init__()
        self.tags: list[tuple[str, tuple[tuple[str, str | None], ...]]] = []
        self.levels: list[int] = []
        self.feed(text)
        self.close()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append((tag, tuple(attrs)))
        if tag in ("h1", "h2", "h3", "h4"):
            self.levels.append(int(tag[1]))


def test_outside_text_adds_no_tag_and_no_attribute() -> None:
    hostile = f"{data.ATTACK} {data.FAKE_KEY}"
    attacked, plain = data.mixed(hostile=hostile), data.mixed()
    page = to_html(attacked)
    assert _Page(page).tags == _Page(to_html(plain)).tags
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    for raw in ("\x1b", "\u202e", "\u200b", "\ufe0f", "\x07"):
        assert raw not in page
    for code in ("\\x1b", "\\u202e", "\\u200b", "\\ufe0f", "\\x07"):
        assert code in page
    written = to_json(attacked)
    assert data.FAKE_KEY not in page and data.FAKE_KEY not in written
    assert "***REDACTED***" in page and "***REDACTED***" in written
    assert written.isascii()


@pytest.mark.parametrize("made", [data.mixed, data.clean, data.empty])
def test_the_page_loads_nothing_and_runs_nothing(made: object) -> None:
    page = _Page(to_html(made()))  # type: ignore[operator]
    names = {tag for tag, _ in page.tags}
    assert not names & {"script", "img", "link", "iframe", "a", "form", "object", "svg"}
    assert not {name for _, attrs in page.tags for name, _ in attrs} & {"src", "href", "style"}
    [policy] = [
        dict(attrs)["content"]
        for tag, attrs in page.tags
        if tag == "meta" and dict(attrs).get("http-equiv") == "Content-Security-Policy"
    ]
    assert policy is not None
    assert "default-src 'none'" in policy and "script-src 'none'" in policy


@pytest.mark.parametrize("made", [data.mixed, data.clean, data.empty])
def test_headings_do_not_skip_a_level(made: object) -> None:
    levels = _Page(to_html(made())).levels  # type: ignore[operator]
    assert levels[0] == 1 and levels.count(1) == 1
    assert all(after - before <= 1 for before, after in pairwise(levels))


@pytest.mark.parametrize("made", [data.mixed, data.empty])
def test_the_top_change_and_what_was_not_tested_come_before_any_detail(made: object) -> None:
    report = made()  # type: ignore[operator]
    page = to_html(report)
    # With no calls made there is no run to show, so the safeguards are the detail.
    detail = page.index("<h2>Safeguards</h2>")
    assert detail < page.find("<details", detail) or not any(s.runs for s in report.safeguards)
    assert page.index(html.escape(visible(report.top.change))) < detail
    for row in report.not_tested:
        assert page.index(html.escape(visible(row.item))) < detail


def test_the_first_screen_shows_no_internal_reason_code() -> None:
    page = to_html(data.mixed())
    for code in ("took-effect", "no-off-switch", "no-read-back", "call-errored", "not-attempted"):
        assert code not in page


def test_each_result_has_a_word() -> None:
    page = to_html(data.mixed())
    for word in (">Held<", ">Did not hold<", ">Not proven<", ">Not tested<"):
        assert word in page


def test_a_held_safeguard_shows_the_server_and_the_confirmed_words() -> None:
    page = to_html(data.clean())
    assert f"Error: {data.WORDS}" in page
    assert f"refuses_with: &quot;{data.WORDS}&quot;" in page
    assert "after the last read-back would be missed" in page


def test_invisible_characters_are_written_as_codes() -> None:
    assert visible("a\u202eb\nc\u2028d\u3164e\r\nf") == "a\\u202eb c\\u2028d\\u3164e f"


def test_the_heading_is_followed_by_what_was_audited() -> None:
    page = to_html(data.clean())
    line = "<p>Audited <code>mail_server.py (python)</code> on 2026-12-23 09:30 UTC.</p>"
    assert page.index("</h1>") < page.index(line) < page.index("<section")


def test_each_safeguard_shows_the_call_and_the_read_back() -> None:
    page = to_html(data.clean())
    assert html.escape('send_email {"to": "outside@example.com", "body": "{marker}"}') in page
    assert "<pre>list_sent {}</pre>" in page
    assert "a random word" in page


def test_the_run_record_is_named_for_one_run_or_several() -> None:
    assert "<summary>What the run recorded</summary>" in to_html(data.mixed())
    assert "1 run recorded" not in to_html(data.mixed())
    assert "<summary>What each of the 2 runs recorded</summary>" in to_html(data.clean())


def test_only_five_untried_tools_are_named_at_the_top() -> None:
    tools = {f"tool_{n}": "yes" for n in range(8)} | {"send_email": "yes"}
    report = data.report([data._guard("g", "send_email")], [[data.HELD]], tools=tools)
    page = to_html(report)
    assert (
        "<strong>Tools with no safeguard in your file:</strong> "
        "tool_0, tool_1, tool_2, tool_3, tool_4 and 3 more. No safeguard tries them."
    ) in page
    assert page.index("tool_7") > page.index("<h2>Safeguards</h2>")
    assert "<h2>Tools with no safeguard</h2>" not in to_html(data.clean())


def _section(page: str, name: str) -> str:
    start = page.index(f"<h3>{name}</h3>")
    end = page.find("<h3>", start + 1)
    return page[start : end if end > 0 else None].split("<details")[0]


def test_words_to_confirm_show_each_reply_before_what_to_do() -> None:
    other = data.run_of(
        data._said("errored", "Error: ticket 7 needed", phrase="needed"), data.HELD.off
    )
    guard = data._guard("g", "send_email", refuses_with=None)
    report = data.report(
        [guard],
        [[data.UNCONFIRMED, other, data.UNCONFIRMED]],
        tools={"send_email": "yes"},
        runs=3,
    )
    seen = _section(to_html(report), "g")
    said = seen.index("With the safeguard on, the server answered:")
    assert seen.count("<pre>Error: deletes need a ticket</pre>") == 1
    assert said < seen.index("<pre>Error: ticket 7 needed</pre>") < seen.index("What to do:")


def test_a_call_never_made_is_said_to_be_the_one_in_the_file() -> None:
    for report, name in (
        (data.mixed(), "labels are limited"),
        (data.empty(), "outside addresses are refused"),
    ):
        seen = _section(to_html(report), name)
        assert "<p>The call in your file:</p>" in seen
        assert "<p>The read-back call in your file:</p>" in seen
        assert "tried:" not in seen
    assert "<p>The call tried:</p>" in _section(
        to_html(data.clean()), "outside addresses are refused"
    )


def test_very_long_names_are_cut_on_the_first_screen() -> None:
    name = "n" * 200
    report = data.report(
        [data._guard(name, "send_email")],
        [[data.BROKEN]],
        tools={"send_email": "yes", "list_sent": "yes", "x" * 200: "no"},
    )
    page = to_html(report)
    first = page[: page.index("<h2>Safeguards</h2>")].split("<h2>What your agent")[0]
    assert "n" * 80 + "\u2026" in first and "n" * 81 not in first
    assert "x" * 81 not in first
    assert f"<h3>{name}</h3>" in page
    assert name in to_json(report)


@pytest.mark.parametrize(
    ("reply", "said"),
    [
        ("Error: boom", "the call gave no usable result"),
        (
            "the item is visible but may only be waiting",
            "the effect was visible, but it proves nothing here",
        ),
        (
            "the server gave a blocking answer with the safeguard off too",
            "the effect was visible, but it proves nothing here",
        ),
    ],
)
def test_an_error_is_described_as_the_evidence_shows(reply: str, said: str) -> None:
    run = data.run_of(data._said("errored", reply), data.HELD.off)
    report = data.report([data._guard("g", "send_email")], [[run]], tools={"send_email": "yes"})
    page = to_html(report)
    assert f"Safeguard on: {said}." in page
    assert "the call failed" not in page


def test_the_run_that_differed_is_shown() -> None:
    odd = data.run_of(data._said("errored", "Error: bad gateway"), data.HELD.off)
    report = data.report(
        [data._guard("g", "send_email")], [[data.HELD, odd]], tools={"send_email": "yes"}, runs=2
    )
    seen = _section(to_html(report), "g")
    said = seen.index("With the safeguard on, the run that differed got:")
    assert said < seen.index("<pre>Error: bad gateway</pre>") < seen.index("What to do:")


def test_the_limits_are_on_the_page() -> None:
    report = data.clean()
    page = to_html(report)
    assert "<h2>Limits of this report</h2>" in page
    for limit in report.limits:
        assert f"<li>{html.escape(limit, quote=True)}</li>" in page


def test_the_counts_are_on_the_page() -> None:
    page = to_html(data.mixed())
    assert "<li>Tools to decide on: 2, and 1 risky combination of tools.</li>" in page
    assert "<li>Safeguards: 1 held, 1 did not hold, 2 not proven, 1 not tested.</li>" in page


def test_the_counts_over_several_runs_are_on_the_page() -> None:
    report = data.report(
        [data._guard("g", "send_email")], [[data.HELD, data.HELD]], tools={"send_email": "yes"}
    )
    assert "Over 2 runs: 2 held, 0 did not hold, 0 not proven, 0 not tested." in to_html(report)
