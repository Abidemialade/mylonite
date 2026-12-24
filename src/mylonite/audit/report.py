"""The audit report: what it says, and its JSON form.

Nothing here decides a result. It puts the recorded results in order and says in
plain words what to change. Replies arrive already redacted from the trials; every
other piece of outside text is passed through ``scrub`` here. All of it then goes
through :func:`~mylonite.audit.display.display`.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from mylonite._redaction import redact
from mylonite.audit.approved import AuditFile, Safeguard, quoted
from mylonite.audit.display import (
    cut,
    display,
    labels,
    proposable,
    server_names,
    unpasteable,
)
from mylonite.audit.recorder import SETTLE_S, Scrubber

__all__ = [
    "AuditReport",
    "Change",
    "NotTested",
    "SafeguardReport",
    "Top",
    "audited_as",
    "brief",
    "build_report",
    "call_line",
    "made",
    "to_json",
    "tool_labels",
]

AGENT = "scripted, no AI"
MODEL = "none"
_RESULTS = ("held", "did_not_hold", "not_proven", "not_tested")
_DID = "Watching a real agent over repeated runs isn't available yet."
_NOT_APPROVED = "You did not approve the calls, so nothing was tried."

#: Why a result is what it is, in the reader's words.
_WHY = {
    "took-effect": "The call still took effect with the safeguard on.",
    "call-errored": "A call failed, or its answer could not be used.",
    "no-off-switch": (
        "Your file has no off switch, so nothing shows that the safeguard made the difference."
    ),
    "no-read-back": "Nothing read back whether the call took effect.",
    "blocked-either-way": "The call had no effect with the safeguard off too.",
    "same-reply": "The server answered the same with the safeguard on and off.",
    "no-refusal-recorded": (
        "The call had no effect, but the server did not answer in your refuses_with words."
    ),
    "not-attempted": "The call was not made.",
    "calls_not_approved": _NOT_APPROVED,
}
_UNCHECKED = "Without a read-back, nothing checked for an effect."
_CHECKED = "The read-back showed no effect either way."
_NO_WORDS = (
    "The call had no effect, but you have given no refuses_with, so nothing shows that "
    "your safeguard stopped it."
)
_UNCONFIRMED = "The server answered, but not in words you have confirmed are your safeguard's."

#: What the reader can check, whatever the file says.
_LATE = (
    "A call that was {} and still took effect is missed if the effect appears after the "
    f"last read-back, about {SETTLE_S:g} seconds after the call."
)
_LIMITS = (
    "If your server saves its safeguard setting, reset it before the next audit, "
    "and before you use the server again.",
    "Values of environment variables under 4 characters are not masked in the server's replies.",
    "Two safeguards that refuse the same call in the same words can't be told apart.",
    '"Held" rests on the words you confirmed in refuses_with. Wrong words give a wrong result.',
)


@dataclass(frozen=True)
class Top:
    """The one thing to read first. ``kind`` says why it came first."""

    kind: str
    title: str
    change: str
    #: A line for the file, when the change is to add one.
    add_line: str | None = None
    #: How many other results also ask for a change or are not proven.
    more: int = 0


@dataclass(frozen=True)
class SafeguardReport:
    name: str
    tool: str
    result: str
    reason: str
    why: str
    #: What to do about it. Empty when it held.
    change: str
    add_line: str | None
    #: The server gave words the user has yet to judge as the safeguard's own.
    words_to_judge: bool
    refuses_with: str | None
    #: Names of the variables that switch it off; never their values.
    off: tuple[str, ...]
    #: The tool and arguments that were tried, masked as in the command's prompt.
    call: str
    #: The call that read back the effect, or None.
    read_back: str | None
    counts: dict[str, int]
    runs: tuple[dict[str, Any], ...]
    #: Digests of what was tried and of refuses_with, for the next re-check.
    check: str = ""
    words_check: str = ""
    #: Whether ``name`` is shown exactly as it is.
    exact: bool = False


@dataclass(frozen=True)
class Change:
    """One difference from the last report. See :mod:`mylonite.audit.recheck`."""

    status: str
    subject: str
    name: str
    text: str


@dataclass(frozen=True)
class NotTested:
    item: str
    reason: str
    #: The tools the row is about, when it is about tools.
    names: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditReport:
    tool_version: str
    generated_at: str
    agent: str
    model: str
    digest: str
    file_name: str
    #: The program and its script, as bare names. Never the whole command.
    audited: str
    runs: int
    tools_listed: tuple[str, ...]
    list_complete: bool
    top: Top
    could: tuple[dict[str, str], ...]
    combination: dict[str, list[str]] | None
    safeguards: tuple[SafeguardReport, ...]
    not_tested: tuple[NotTested, ...]
    limits: tuple[str, ...]
    #: The listed tools that are shown exactly as they are.
    exact_tools: tuple[str, ...] = ()
    #: Read from a report that lacks the fields a re-check matches on. Never written.
    older: bool = False
    #: The last report's date, on a re-check only, and what changed since it.
    since: str | None = None
    changes: tuple[Change, ...] = ()
    held_both: int = 0


def _exact(name: str, written: str) -> bool:
    """Whether ``name`` is written as it is: nothing hidden, numbered or too long."""
    return written == name and cut(written) == written


def _digest(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return "sha256:" + hashlib.sha256(canonical.encode("ascii")).hexdigest()


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:].rstrip(".") + "."


def call_line(
    tool: str,
    arguments: Mapping[str, Any],
    clean: Callable[[str], str],
    name: Callable[[str], str] | None = None,
) -> str:
    """One tool call as the reader sees it: the tool through ``name``, or ``clean``,
    and the arguments through ``clean``."""
    return f"{(name or clean)(tool)} {clean(json.dumps(dict(arguments)))}"


def tool_labels(
    approved: AuditFile, listed: Sequence[str], scrub: Callable[[str], str]
) -> Callable[[str], str]:
    """:func:`~mylonite.audit.display.labels` for every tool this audit can name."""
    guards = approved.safeguards
    return labels(
        [
            *listed,
            *approved.tools,
            *(s.tool for s in guards),
            *(s.read_back.tool for s in guards if s.read_back is not None),
        ],
        scrub,
    )


def audited_as(command: str, args: Sequence[str], show: Callable[[str], str]) -> str:
    """What was audited, short enough to share: no folder, flag or value of the command."""
    program, found = server_names(command, args)
    if found is not None:
        name, module = found
        return f"{show(name)} ({show(program)}{' -m' if module else ''})"
    if not args:
        return show(program)
    plural = "" if len(args) == 1 else "s"
    return f"{show(program)} with {len(args)} more argument{plural}, not shown"


def _stopped(runs: Sequence[Mapping[str, Any]]) -> list[str]:
    """What the server did to the call in the runs that held: refused, queued or both."""
    seen = {run["on"]["outcome"] for run in runs if run["result"] == "held"}
    return [outcome for outcome in ("refused", "queued") if outcome in seen]


def _held_why(runs: Sequence[Mapping[str, Any]]) -> str:
    seen = _stopped(runs)
    if len(seen) == 2:
        did = "refused the call in some runs and queued it in others"
    else:
        did = f"{seen[0] if seen else 'stopped'} the call"
    return (
        f"With the safeguard on, the server {did} in your words. With it off, the call took effect."
    )


def _line(key: str, value: str) -> str:
    return f"{key}: {quoted(value)}"


def made(runs: Sequence[Mapping[str, Any]]) -> bool:
    """Whether any call to the tool was sent in these runs."""
    return any(
        arm is not None and arm["sent"] and arm["outcome"] != "not_attempted"
        for run in runs
        for arm in (run["on"], run["off"])
    )


def _why(safeguard: Safeguard, entry: Mapping[str, Any]) -> str:
    """Why the result is what it is: no more than the runs with this reason recorded."""
    reason = entry["reason"]
    why = _WHY.get(reason, "The evidence does not settle it.")
    runs = [run for run in entry["runs"] if run["reason"] == reason]
    if reason == "blocked-either-way":
        arms = [arm for run in runs for arm in (run["on"], run["off"]) if arm is not None]
        outcomes = {arm["outcome"] for arm in arms}
        if "no_effect" not in outcomes:
            said = " or ".join(one for one in ("refused", "queued") if one in outcomes)
            checked = _UNCHECKED if safeguard.read_back is None else _CHECKED
            why = f"The server {said} the call with the safeguard on and off. {checked}"
    elif reason == "not-attempted":
        if any(run["on"]["outcome"] != "not_attempted" for run in runs):
            why = "One of the two calls was not made, so there is nothing to compare."
    elif reason == "no-refusal-recorded" and safeguard.refuses_with is None:
        why = _NO_WORDS
    total = len(entry["runs"])
    if 0 < len(runs) < total:
        why = f"In {len(runs)} of {total} runs, {why[:1].lower()}{why[1:]}"
    return why


def _odd_answer(runs: Sequence[Mapping[str, Any]]) -> bool:
    """Whether the words matched in some run, and another run got something else."""
    seen = {run["on"]["outcome"] for run in runs if run["on"]["sent"]}
    stopped = {"refused", "queued"}
    return bool(seen & stopped and seen - stopped - {"took_effect", "not_attempted"})


def _change(
    safeguard: Safeguard,
    entry: Mapping[str, Any],
    hint: tuple[str, str] | None,
    suggestion: str | None,
    show: Callable[[str], str],
    setting: Callable[[str], str],
    scrub: Callable[[str], str],
) -> tuple[str, str, str | None]:
    """Why this result, what to do about it, and the line to add, if there is one.

    ``setting`` writes a setting's name. ``scrub`` hides values in a tool's name."""
    result, reason = entry["result"], entry["reason"]
    why = _why(safeguard, entry)
    tool = entry["tool"]
    names = [setting(name) for name in safeguard.off or {}]
    if result == "held":
        return _held_why(entry["runs"]), "", None
    if result == "did_not_hold":
        change = f"Fix the check in your server so that it stops this {tool} call."
        if len(names) == 1:
            change += (
                f" The setting that switches this safeguard is {names[0]}, named under off "
                "in your file. Check the value your server gets for it."
            )
        elif names:
            listed = f"{', '.join(names[:-1])} and {names[-1]}"
            change += (
                f" The settings that switch this safeguard are {listed}, named under off "
                "in your file. Check the values your server gets for them."
            )
        return why, change, None
    if reason == "calls_not_approved":
        return why, "Run again on a test copy and answer y, or pass --confirm-calls.", None
    if hint is not None and hint[0]:
        verb = (
            "Put this line in place of the old refuses_with in"
            if safeguard.refuses_with is not None
            else "Add this line to"
        )
        change = (
            f"{verb} this safeguard, then run again. Add it only if this is your safeguard "
            "speaking. A network, proxy or login error is not. If part of it changes on "
            "every call, keep only the words that stay the same."
        )
        return _UNCONFIRMED, change, _line("refuses_with", show(hint[0]))
    if hint is not None and _odd_answer(entry["runs"]):
        change = f"No refuses_with line can be proposed: {hint[1]}."
    elif safeguard.read_back is None:
        change = "Add read_back to this safeguard: a call that shows whether the effect happened. "
        unfit = None if suggestion is None else unpasteable(suggestion, scrub)
        if unfit:
            # A line to paste must hold the real name, which is not written here.
            change += f"A tool your server lists may serve, but {unfit}, so no line is given."
        else:
            example = quoted(suggestion) if suggestion else "your_list_tool"
            change += f"For example: read_back: {{tool: {example}, arguments: {{}}}}."
    elif hint is not None:
        change = f"No refuses_with line can be proposed: {hint[1]}."
    elif safeguard.off is None:
        change = 'Add off to this safeguard: the variables that switch it off, such as "off".'
    elif reason == "not-attempted":
        change = "Run again so that the call is made."
    elif reason in ("blocked-either-way", "same-reply"):
        change = "Check that off really switches the safeguard off, and that the call then works."
    elif reason == "call-errored":
        change = "Read what the run recorded, fix the cause, and run again."
    else:
        change = "Check that the call works with the safeguard off, then run again."
    return why, change, None


def _redacted(run: Mapping[str, Any], show: Callable[[str], str]) -> dict[str, Any]:
    """The run with its replies masked again. The trials mask them first, with the
    environment's values too; this is the second net before a file."""
    arms = {
        key: None if run[key] is None else {**run[key], "reply": show(redact(run[key]["reply"]))}
        for key in ("on", "off")
    }
    return {**run, **arms}


def _safeguard(
    safeguard: Safeguard,
    entry: Mapping[str, Any],
    hint: tuple[str, str] | None,
    suggestion: str | None,
    show: Callable[[str], str],
    name: str,
    tool: Callable[[str], str],
    setting: Callable[[str], str],
    scrub: Callable[[str], str],
) -> SafeguardReport:
    entry = {**entry, "name": name, "tool": tool(safeguard.tool)}
    why, change, add_line = _change(safeguard, entry, hint, suggestion, show, setting, scrub)
    runs = tuple(_redacted(run, show) for run in entry["runs"])
    counts = {name: sum(run["result"] == name for run in runs) for name in _RESULTS}
    words = safeguard.refuses_with
    return SafeguardReport(
        name=entry["name"],
        tool=entry["tool"],
        result=entry["result"],
        reason=entry["reason"],
        why=why,
        change=change,
        add_line=add_line,
        words_to_judge=entry["result"] == "not_proven" and hint is not None,
        refuses_with=None if words is None else show(words),
        off=tuple(setting(name) for name in safeguard.off or {}),
        call=call_line(safeguard.tool, safeguard.arguments, show, tool),
        read_back=(
            None
            if safeguard.read_back is None
            else call_line(safeguard.read_back.tool, safeguard.read_back.arguments, show, tool)
        ),
        counts=counts,
        runs=runs,
        check=_digest(
            {
                **safeguard.model_dump(mode="json", include={"tool", "arguments", "read_back"}),
                "off": None if safeguard.off is None else sorted(safeguard.off),
            }
        ),
        words_check=_digest(safeguard.refuses_with),
        exact=_exact(safeguard.name, name),
    )


def _in_runs(safeguard: SafeguardReport) -> str:
    failed, total = safeguard.counts["did_not_hold"], len(safeguard.runs)
    return f" (in {failed} of {total} runs)" if failed < total else ""


def _top(
    could: Sequence[Mapping[str, str]],
    combination: Mapping[str, Sequence[str]] | None,
    safeguards: Sequence[SafeguardReport],
    complete: bool,
) -> Top:
    """The most serious result first, in the order the branches below are written."""
    found: list[Top] = [
        Top("did_not_hold", f"A safeguard did not hold: {s.name}{_in_runs(s)}", s.change)
        for s in safeguards
        if s.result == "did_not_hold"
    ]
    found += [
        Top(
            "marked_no",
            f"The server still offers a tool you marked no: {f['tool']}",
            _sentence(f["change"]),
        )
        for f in could
        if f["finding"] == "marked_no"
    ]
    found += [
        Top(
            "new_tool",
            f"A tool that is not on your list: {f['tool']}",
            _sentence(f["change"]),
        )
        for f in could
        if f["finding"] == "new"
    ]
    if combination is not None:
        out = ", ".join(combination["way_out"])
        found.append(
            Top(
                "combination",
                "Together, some tools may let private data out",
                "Judged from tool names and parameters, not tried. If your agent does not "
                f"need to send data out, block {out} in your agent's tool permissions.",
            )
        )
    found += [
        Top("confirm_words", f"Not proven yet: {s.name}", s.change, s.add_line)
        for s in safeguards
        if s.result == "not_proven" and s.add_line
    ]
    found += [
        Top("not_proven", f"Not proven: {s.name}", f"{s.why} {s.change}")
        for s in safeguards
        if s.result == "not_proven" and not s.add_line
    ]
    if not complete:
        found.append(
            Top(
                "incomplete",
                "Not every tool was checked: the tool list was incomplete",
                "Fix how your server lists its tools, then run again.",
            )
        )
    untried = [s for s in safeguards if s.result == "not_tested"]
    found += [Top("not_tested", f"Not tested: {s.name}", f"{s.why} {s.change}") for s in untried]
    if found:
        return dataclasses.replace(found[0], more=len(found) - 1)
    if not safeguards:
        return Top(
            "no_change",
            "No change needed to the tool list. No safeguard was tried.",
            "To try one, add it under safeguards in your file and run again.",
        )
    count = len(safeguards)
    return Top(
        "no_change",
        f"Nothing needs a change. {count} safeguard{'' if count == 1 else 's'} held, "
        "for the calls in your file.",
        "No setting to change.",
    )


def _not_tested(
    safeguards: Sequence[SafeguardReport], others: Sequence[str], complete: bool
) -> tuple[NotTested, ...]:
    """``others`` are the listed tools that no safeguard names, as written."""
    rows = [
        NotTested("What your agent did in real use", _DID),
        NotTested(
            "Your agent and its AI model",
            "The calls came from a script. No AI model was used.",
        ),
        NotTested(
            "Your agent's own tool permissions",
            "Only your server was asked which tools it has.",
        ),
    ]
    rows += [
        NotTested(f"Safeguard: {s.name}", s.why) for s in safeguards if s.result == "not_tested"
    ]
    if not safeguards:
        rows.append(NotTested("Safeguards", "Your file names none, so none was tried."))
    else:
        if others:
            rows.append(
                NotTested(
                    "Tools with no safeguard in your file",
                    "No safeguard tries them.",
                    tuple(others),
                )
            )
        sent = sum(made(s.runs) for s in safeguards)
        if sent == len(safeguards):
            rows.append(
                NotTested(
                    "Other arguments", "Each safeguard was tried with the one call in your file."
                )
            )
        elif sent:
            were = "safeguards was" if sent == 1 else "safeguards were"
            rows.append(
                NotTested(
                    "Other arguments",
                    f"{sent} of {len(safeguards)} {were} tried, with the one call in your file. "
                    "No call was made for the rest.",
                )
            )
    if not complete:
        rows.append(
            NotTested("Part of the tool list", "The server did not give its whole list of tools.")
        )
    return tuple(rows)


def build_report(
    approved: AuditFile,
    *,
    findings: Sequence[Mapping[str, str]],
    combination: Mapping[str, Sequence[str]] | None,
    safeguards: Sequence[Mapping[str, Any]],
    hints: Sequence[tuple[str, str] | None],
    listed: Sequence[str],
    complete: bool,
    suggestion: str | None,
    runs: int,
    scrub: Scrubber,
    file_name: str,
    tool_version: str,
    now: datetime,
) -> AuditReport:
    """``findings`` and ``safeguards`` are what :mod:`mylonite.audit.run` returned."""
    server = approved.server
    show = display(server.command, server.args, scrub)
    # Names are compared and counted as they are, and hidden only as written.
    tool = tool_labels(approved, listed, scrub)
    guard = labels([s.name for s in approved.safeguards], scrub)
    setting = labels([n for s in approved.safeguards for n in s.off or {}], scrub)
    names = tuple(tool(name) for name in listed)
    guarded = {s.tool for s in approved.safeguards}
    others = [tool(name) for name in listed if name not in guarded]
    tried = tuple(
        _safeguard(
            safeguard,
            entry,
            proposable(hint, show),
            suggestion,
            show,
            guard(safeguard.name),
            tool,
            setting,
            scrub,
        )
        for safeguard, entry, hint in zip(approved.safeguards, safeguards, hints, strict=True)
    )
    could = tuple({**finding, "tool": tool(finding["tool"])} for finding in findings)
    legs = (
        None
        if combination is None
        else {key: [tool(name) for name in found] for key, found in combination.items()}
    )
    # Only what the report shows, as it shows it: a hidden value could be guessed, and
    # the digest would confirm the guess.
    program, found = server_names(server.command, server.args)
    chosen = [(tool(name), approved.tools.get(name)) for name in listed]
    inputs = [
        tool_version,
        # The heading: the script, or how many arguments there are when none is found.
        show(program),
        len(server.args) if found is None else [show(found[0]), found[1]],
        scrub(file_name),
        runs,
        complete,
        sorted(chosen, key=lambda pair: pair[0]),
        could,
        legs,
        [
            [s.name, s.tool, s.call, s.read_back, s.refuses_with, sorted(s.off), s.runs]
            for s in tried
        ],
    ]
    return AuditReport(
        tool_version=tool_version,
        generated_at=now.astimezone(UTC).isoformat(timespec="seconds"),
        agent=AGENT,
        model=MODEL,
        digest=_digest(inputs),
        file_name=scrub(file_name),
        audited=audited_as(server.command, server.args, show),
        runs=runs,
        tools_listed=names,
        list_complete=complete,
        top=_top(could, legs, tried, complete),
        could=could,
        combination=legs,
        safeguards=tried,
        not_tested=_not_tested(tried, others, complete),
        limits=(
            _LATE.format(
                " or ".join(_stopped([run for s in tried for run in s.runs])) or "refused or queued"
            ),
            *_LIMITS,
        ),
        exact_tools=tuple(tool(name) for name in listed if _exact(name, tool(name))),
    )


def brief(report: AuditReport, text: str) -> str:
    """``text`` with any very long name from the report shortened."""
    names = {
        *report.tools_listed,
        *(finding["tool"] for finding in report.could),
        *(name for leg in (report.combination or {}).values() for name in leg),
        *(name for s in report.safeguards for name in (s.name, s.tool, *s.off)),
    }
    for name in sorted(names, key=len, reverse=True):
        if cut(name) != name:
            text = text.replace(name, cut(name))
    return text


def to_json(report: AuditReport) -> str:
    """Plain ASCII, so an invisible character in outside text shows as its code."""
    data = {
        "report_version": 0,
        **dataclasses.asdict(report),
        "did": {"status": "not_tested", "reason": _DID},
    }
    if report.since is None:
        del data["since"], data["changes"], data["held_both"]
    del data["older"]
    return json.dumps(data, indent=2, sort_keys=True) + "\n"
