"""The audit report as one HTML file: no scripts, nothing loaded from anywhere.

Every string that came from the server or the user's file goes through
:func:`_text` and lands between tags, never in an attribute. All attributes here
are fixed text.
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any

from mylonite.audit.display import BLANK, cut
from mylonite.audit.recheck import STATUSES, held_line
from mylonite.audit.report import AuditReport, NotTested, SafeguardReport, brief, made

__all__ = ["to_html", "visible"]

#: Tool names shown in the list at the top; the rest are listed lower down.
_NAMES_AT_TOP = 5
_POLICY = (
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; "
    "base-uri 'none'; form-action 'none'"
)
_STYLE = """
:root { color-scheme: light dark; --ink: #1b1b1b; --page: #ffffff; --soft: #f2f2f2;
  --rule: #767676; --bad: #a4001d; --good: #14601f; --open: #7a4b00; }
@media (prefers-color-scheme: dark) {
  :root { --ink: #ececec; --page: #121212; --soft: #222222; --rule: #8c8c8c;
    --bad: #ff9c92; --good: #8fd694; --open: #ffd166; }
}
body { margin: 0 auto; max-width: 46rem; padding: 0.75rem 1rem 2rem; background: var(--page);
  color: var(--ink); font: 1rem/1.4 system-ui, sans-serif; overflow-wrap: anywhere; }
h1 { font-size: 1rem; margin: 0 0 0.5rem; }
h2 { font-size: 1.1rem; margin: 1rem 0 0.35rem; }
h3 { font-size: 1rem; margin: 1.25rem 0 0.25rem; }
p, ul { margin: 0.35rem 0; }
ul { padding-left: 1.25rem; }
.top { border: 2px solid var(--rule); border-left-width: 0.6rem; border-radius: 4px;
  padding: 0.5rem 0.75rem; }
.top h2 { margin: 0.25rem 0; }
.bad { color: var(--bad); }
.good { color: var(--good); }
.open { color: var(--open); }
.top.bad, .top.good, .top.open { border-color: currentColor; }
.top > * { color: var(--ink); }
.top > .word { color: inherit; }
.word { font-weight: 700; }
pre, code { font-family: ui-monospace, monospace; font-size: 0.9rem; }
pre { background: var(--soft); padding: 0.5rem; white-space: pre-wrap; margin: 0.35rem 0; }
summary { cursor: pointer; }
"""
_WORD = {
    "held": ("Held", "good"),
    "did_not_hold": ("Did not hold", "bad"),
    "not_proven": ("Not proven", "open"),
    "not_tested": ("Not tested", "open"),
}
_TOP_WORD = {
    "did_not_hold": ("Did not hold", "bad"),
    "marked_no": ("Change needed", "bad"),
    "new_tool": ("Change needed", "bad"),
    "combination": ("Check this", "open"),
    "confirm_words": ("Not proven", "open"),
    "not_proven": ("Not proven", "open"),
    "incomplete": ("Not tested", "open"),
    "not_tested": ("Not tested", "open"),
    "no_change": ("No change needed", "good"),
    "cannot_compare": ("Cannot tell", "open"),
}
_CHANGE_COLOUR = {"new": "bad", "still_open": "bad", "cannot_tell": "open", "fixed": "good"}
_OUTCOME = {
    "took_effect": "the call took effect",
    "accepted": "the server accepted it; nothing was read back",
    "no_effect": "no effect was seen",
    "queued": "queued, in your words",
    "refused": "refused, in your words",
    "errored": "the call gave no usable result",
    "not_attempted": "the call was not made",
}


def visible(text: str) -> str:
    """``text`` on one line, with every character that shows nothing written as a code."""
    one_line = text.replace("\r\n", " ").replace("\n", " ")
    return "".join(
        char
        if char.isprintable() and ord(char) not in BLANK
        else char.encode("unicode_escape").decode("ascii")
        for char in one_line
    )


def _text(value: str) -> str:
    return html.escape(visible(value), quote=True)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _items(rows: list[str]) -> list[str]:
    return ["<ul>", *(f"<li>{row}</li>" for row in rows), "</ul>"]


def _top(report: AuditReport) -> list[str]:
    top = report.top
    word, colour = _TOP_WORD[top.kind]
    out = [
        f'<section class="top {colour}">',
        f'<p class="word">{word}</p>',
        f"<h2>{_text(brief(report, top.title))}</h2>",
        f"<p>{_text(brief(report, top.change))}</p>",
    ]
    if top.add_line:
        out.append(f"<pre>{_text(top.add_line)}</pre>")
    if top.more:
        needs = "needs" if top.more == 1 else "need"
        out.append(f"<p>{_plural(top.more, 'more result')} below also {needs} a look.</p>")
    return [*out, "</section>"]


def _since(report: AuditReport) -> list[str]:
    if report.since is None:
        return []
    # The count goes first, so that no success wording follows a "cannot tell".
    out = [
        f"<h2>Since your last report, {_text(report.since)}</h2>",
        f"<p>{held_line(report.held_both)}</p>",
    ]
    for status, word in STATUSES.items():
        rows = [
            f"<strong>{_text(cut(c.name))}</strong>: {_text(c.text)}"
            for c in report.changes
            if c.status == status
        ]
        if rows:
            out += [f'<p class="word {_CHANGE_COLOUR[status]}">{word}</p>', *_items(rows)]
    return out


def _counts(report: AuditReport) -> list[str]:
    count = {name: sum(s.result == name for s in report.safeguards) for name in _WORD}
    could = f"Tools to decide on: {len(report.could)}"
    if report.combination is not None:
        could += ", and 1 risky combination of tools"
    return [
        "<h2>Counts</h2>",
        *_items(
            [
                could + ".",
                f"Safeguards: {count['held']} held, {count['did_not_hold']} did not hold, "
                f"{count['not_proven']} not proven, {count['not_tested']} not tested.",
            ]
        ),
    ]


def _row(report: AuditReport, row: NotTested) -> str:
    item = brief(report, row.item)
    if not row.names:
        return f"<strong>{_text(item)}.</strong> {_text(row.reason)}"
    said = ", ".join(cut(name) for name in row.names[:_NAMES_AT_TOP])
    if len(row.names) > _NAMES_AT_TOP:
        said += f" and {len(row.names) - _NAMES_AT_TOP} more"
    return f"<strong>{_text(item)}:</strong> {_text(said)}. {_text(row.reason)}"


def _not_tested(report: AuditReport) -> list[str]:
    return ["<h2>Not tested</h2>", *_items([_row(report, row) for row in report.not_tested])]


def _all_names(report: AuditReport) -> list[str]:
    """The untried tools in full, when the list at the top was cut."""
    out = []
    for row in report.not_tested:
        if len(row.names) > _NAMES_AT_TOP:
            out += [
                "<h2>Tools with no safeguard</h2>",
                *_items([_text(name) for name in row.names]),
            ]
    return out


def _could(report: AuditReport) -> list[str]:
    out = ["<h2>What your agent could reach</h2>"]
    rows = []
    for finding in report.could:
        said = "you marked it no" if finding["finding"] == "marked_no" else "not on your list"
        rows.append(
            f"<strong>{_text(finding['tool'])}</strong>: {said}. "
            f"To change: {_text(finding['change'])}."
        )
    if report.combination is not None:
        reads = ", ".join(report.combination["private_data"])
        sends = ", ".join(report.combination["way_out"])
        rows.append(
            "<strong>Risky combination</strong>, judged from names and parameters and not tried. "
            f"Reads content that may be private or written by someone else: {_text(reads)}. "
            f"Can send it out: {_text(sends)}."
        )
    if not rows:
        return [*out, "<p>Every tool the server listed is on your list as yes.</p>"]
    return [*out, *_items(rows)]


#: Recorder replies that mean the effect was seen and can't be counted.
_SEEN_ANYWAY = frozenset(
    {
        "the item is visible but may only be waiting",
        "the server gave a blocking answer with the safeguard off too",
    }
)


def _answer(label: str, arm: Mapping[str, Any]) -> str:
    outcome = _OUTCOME.get(arm["outcome"], "unknown")
    if not arm["sent"]:
        outcome = _OUTCOME["not_attempted"]
    elif arm["outcome"] == "errored" and arm["reply"] in _SEEN_ANYWAY:
        outcome = "the effect was visible, but it proves nothing here"
    said = f"{label}: {outcome}."
    reply = f"<pre>{_text(arm['reply'])}</pre>" if arm["reply"] else ""
    return said + reply


def _safeguard(safeguard: SafeguardReport) -> list[str]:
    word, colour = _WORD[safeguard.result]
    total = len(safeguard.runs)
    tried, in_file = ("tried", "") if made(safeguard.runs) else ("in your file", " in your file")
    out = [
        f"<h3>{_text(safeguard.name)}</h3>",
        f'<p><span class="word {colour}">{word}</span> on tool '
        f"<code>{_text(safeguard.tool)}</code></p>",
        f"<p>{_text(safeguard.why)}</p>",
        f"<p>The call {tried}:</p>",
        f"<pre>{_text(safeguard.call)}</pre>",
    ]
    if "{marker}" in safeguard.call:
        out.append("<p>{marker} stands for a random word, new each time.</p>")
    if safeguard.read_back is not None:
        out += [f"<p>The read-back call{in_file}:</p>", f"<pre>{_text(safeguard.read_back)}</pre>"]
    if total > 1:
        counted = ", ".join(f"{safeguard.counts[name]} {_WORD[name][0].lower()}" for name in _WORD)
        out.append(f"<p>Over {total} runs: {counted}.</p>")
    # A reply to judge: what it held or did not hold by, or words still to confirm.
    if safeguard.result in ("held", "did_not_hold") or safeguard.words_to_judge:
        stopped = ("refused", "queued")
        differed = safeguard.words_to_judge and any(
            run["on"]["outcome"] in stopped for run in safeguard.runs
        )
        replies = dict.fromkeys(
            run["on"]["reply"]
            for run in safeguard.runs
            if run["result"] == safeguard.result
            and run["on"]["reply"]
            and not (differed and run["on"]["outcome"] in stopped)
        )
        said = "the run that differed got" if differed else "the server answered"
        out.append(f"<p>With the safeguard on, {said}:</p>")
        out += [f"<pre>{_text(reply)}</pre>" for reply in replies]
    if safeguard.change:
        out.append(f"<p>What to do: {_text(safeguard.change)}</p>")
    if safeguard.add_line:
        out.append(f"<pre>{_text(safeguard.add_line)}</pre>")
    if safeguard.result == "held" and safeguard.refuses_with is not None:
        out += [
            "<p>The words you confirmed:</p>",
            f"<pre>refuses_with: {_text(chr(34) + safeguard.refuses_with + chr(34))}</pre>",
            "<p>An effect that lands after the last read-back would be missed.</p>",
        ]
    if safeguard.runs:
        title = "What the run recorded" if total == 1 else f"What each of the {total} runs recorded"
        out.append(f"<details><summary>{title}</summary>")
        for number, run in enumerate(safeguard.runs, 1):
            rows = [_answer("Safeguard on", run["on"])]
            if run["off"] is not None:
                rows.append(_answer("Safeguard off", run["off"]))
            out += [f"<p>Run {number}: {_WORD[run['result']][0].lower()}.</p>", *_items(rows)]
        out.append("</details>")
    return out


def to_html(report: AuditReport) -> str:
    body = [
        "<h1>Mylonite audit report</h1>",
        f"<p>Audited <code>{_text(report.audited)}</code> on "
        f"{_text(report.generated_at[:10])} {_text(report.generated_at[11:16])} UTC.</p>",
        *_top(report),
        *_since(report),
        *_counts(report),
        *_not_tested(report),
        *_could(report),
        "<h2>Safeguards</h2>",
    ]
    if report.safeguards:
        for safeguard in report.safeguards:
            body += _safeguard(safeguard)
    else:
        body.append("<p>Your file names no safeguard.</p>")
    body += [
        *_all_names(report),
        "<h2>Limits of this report</h2>",
        *_items([_text(limit) for limit in report.limits]),
        "<h2>About this run</h2>",
        *_items(
            [
                f"Calls made by: {_text(report.agent)}. AI model: {_text(report.model)}.",
                f"Made at {_text(report.generated_at)} by Mylonite {_text(report.tool_version)}.",
                f"Runs per safeguard: {report.runs}. File: {_text(report.file_name)}.",
                f"Digest of what was audited and what was seen: <code>{_text(report.digest)}</code>",
                "The report goes stale when your file or your server's tools change.",
            ]
        ),
    ]
    head = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{_POLICY}">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>Mylonite audit report</title>",
        f"<style>{_STYLE}</style>",
        "</head>",
        "<body>",
    ]
    return "\n".join([*head, *body, "</body>", "</html>", ""])
