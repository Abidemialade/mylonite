"""What changed since the last report, for ``mylonite audit --recheck``.

:func:`compare` reads two reports and nothing else. It says "fixed" only for what
this run showed: when the two can't be matched with certainty, the answer is
"cannot_tell". :func:`load_report` reads the last report, which may have been
edited, so every name in it is cleaned before it can be shown.
"""

from __future__ import annotations

import dataclasses
import json
import re
from collections.abc import Callable, Sequence
from datetime import datetime
from pathlib import Path

from pydantic import TypeAdapter

from mylonite.audit.approved import ApprovedError
from mylonite.audit.display import NAME_SHOWN, cut
from mylonite.audit.report import AuditReport, Change, SafeguardReport, Top

__all__ = [
    "STATUSES",
    "add_changes",
    "compare",
    "held_both",
    "held_line",
    "load_report",
    "same_program",
    "shares_no_tool",
]

#: The order they are shown in, and the words for each.
STATUSES = {
    "new": "New",
    "still_open": "Still open",
    "cannot_tell": "Cannot tell",
    "fixed": "Fixed",
}
_MAX_BYTES = 5 * 1024 * 1024
#: How much of a name from the old file is looked at before it is cut.
_READ = 2000
_AGAIN = "Run mylonite audit without --recheck."
_COMBINATION = "Risky combination of tools"
_WAS = {
    "held": "held",
    "did_not_hold": "did not hold",
    "not_proven": "was not proven",
    "not_tested": "was not tested",
}
_HIDDEN = (
    "Its name contains a hidden value or is too long, so it can't be matched with the last report."
)
_WORDS_CHANGED = " You changed refuses_with since then."
_CHECK_CHANGED = " The check itself changed too."
_OLDER = "Your last report is from an older version of Mylonite, so it can't be matched."
_UNFOUND = "It can't be found in your last report."
_NOT_FOUND = "It can't be found in your file: a name is hidden or too long, so it can't be matched."
_ARGUMENTS = re.compile(r" with \d+ more arguments?, not shown$")


# -- safeguards ----------------------------------------------------------------------


def _by_name(report: AuditReport) -> dict[str, SafeguardReport]:
    """The safeguards that can be matched: an exact name that stands for one of them."""
    names = [s.name for s in report.safeguards]
    return {s.name: s for s in report.safeguards if s.exact and names.count(s.name) == 1}


def _times(count: int) -> str:
    return f"{count} time{'' if count == 1 else 's'}"


def _same_check(old: SafeguardReport, new: SafeguardReport) -> bool:
    return bool(old.check) and old.check == new.check


def _fixed(old: SafeguardReport, new: SafeguardReport) -> str:
    """What the runs showed last time and this time."""
    last = f"It {_WAS[old.result]} last time."
    if old.result == "did_not_hold":
        total = len(old.runs)
        failed = old.counts.get("did_not_hold", 0)
        last = f"It did not hold in {failed} of {total} run{'' if total == 1 else 's'} last time."
    return f"{last} It held in {new.counts.get('held', 0)} of {len(new.runs)} this time."


def _safeguard(
    old: SafeguardReport | None, new: SafeguardReport, unfound: bool
) -> tuple[str, str] | None:
    """The status and text for one safeguard of this run, or None for no entry.
    ``unfound``: the last report has names that could not be matched."""
    broken = new.result == "did_not_hold"
    if old is None:
        if not broken:
            return None
        where = _UNFOUND if unfound else "It was not in your last report."
        return "new", f"It did not hold. {where}"
    was = _WAS[old.result]
    words = _WORDS_CHANGED if old.words_check != new.words_check else ""
    if broken:
        if not _same_check(old, new):
            words += _CHECK_CHANGED
        if old.result == "did_not_hold":
            return "still_open", f"It did not hold last time, and it did not hold this time.{words}"
        return "new", f"It did not hold this time. It {was} last time.{words}"
    if new.result == "held":
        if old.result == "held":
            if _same_check(old, new):
                return None
            return "cannot_tell", (
                "It held this time, but the check itself changed, so this is not the check that "
                f"held last time.{words}"
            )
        if not _same_check(old, new):
            return "cannot_tell", (
                "The check itself changed: its tool, arguments, read_back or off names are not "
                f"the ones from last time, when it {was}.{words}"
            )
        if len(new.runs) < len(old.runs):
            # Fewer tries can miss what shows only now and then.
            return "cannot_tell", (
                f"It {was} last time. It was tried {_times(len(old.runs))} last time and "
                f"{_times(len(new.runs))} now, so it can't be called fixed on fewer tries. The "
                f"next re-check compares with this report.{words}"
            )
        return "fixed", f"{_fixed(old, new)}{words}"
    now = "is not proven" if new.result == "not_proven" else "was not tested"
    if old.result == "held":
        return "cannot_tell", (
            f"It held last time. This time it {now}, so nothing shows that it still does.{words}"
        )
    return "cannot_tell", f"It {was} last time, and this time it {now}.{words}"


def _safeguards(before: AuditReport, after: AuditReport) -> list[Change]:
    old, new = _by_name(before), _by_name(after)
    out: list[Change] = []

    def add(status: str, name: str, text: str) -> None:
        out.append(Change(status=status, subject="safeguard", name=name, text=text))

    # A last-report name that is matched to nothing, because it isn't exact.
    unsure = {s.name for s in before.safeguards if s.name not in old}
    for safeguard in after.safeguards:
        name = safeguard.name
        if name not in new or name in unsure or before.older:
            now = " It did not hold this time." if safeguard.result == "did_not_hold" else ""
            add("cannot_tell", name, (_OLDER if before.older else _HIDDEN) + now)
            continue
        entry = _safeguard(old.get(name), safeguard, bool(unsure))
        if entry is not None:
            add(entry[0], name, entry[1])
    # Cut as the loaded names are, so one long name is not listed twice.
    named = {cut(s.name) for s in after.safeguards}
    hidden_now = len(new) < len(after.safeguards)
    for safeguard in before.safeguards:
        if safeguard.name in named:
            continue
        if before.older:
            add("cannot_tell", safeguard.name, _OLDER)
        elif safeguard.name in unsure or hidden_now:
            add("cannot_tell", safeguard.name, _NOT_FOUND)
        else:
            add("cannot_tell", safeguard.name, "It is no longer in your file.")
    return out


def held_both(before: AuditReport, after: AuditReport) -> int:
    """The safeguards that held last time and this time, matched by name."""
    if before.older:
        return 0
    old, new = _by_name(before), _by_name(after)
    return sum(
        s.result == "held" and old[name].result == "held" and _same_check(old[name], s)
        for name, s in new.items()
        if name in old
    )


# -- what the agent can reach --------------------------------------------------------


def _all_exact(report: AuditReport) -> bool:
    """Whether every listed tool is shown as it is, so that a missing name is missing."""
    return set(report.tools_listed) <= set(report.exact_tools)


def _tools(before: AuditReport, after: AuditReport) -> list[Change]:
    old = {f["tool"]: f["finding"] for f in before.could}
    new = {f["tool"]: f["finding"] for f in after.could}
    out: list[Change] = []

    def add(status: str, name: str, text: str) -> None:
        out.append(Change(status=status, subject="tool", name=name, text=text))

    for name, kind in new.items():
        offered = (
            "you marked it no, and the server offers it"
            if kind == "marked_no"
            else "the server offers it, and it is not on your list"
        )
        if name not in after.exact_tools or (name in old and name not in before.exact_tools):
            why = _OLDER if before.older and name in after.exact_tools else _HIDDEN
            add("cannot_tell", name, f"{why} This time {offered}.")
        elif name in old:
            add("still_open", name, f"It was reported last time too. Now {offered}.")
        else:
            said = "Your last report did not say so."
            if not set(old) | set(before.tools_listed) <= set(before.exact_tools):
                said = _OLDER if before.older else _UNFOUND
            add("new", name, f"{offered[0].upper()}{offered[1:]}. {said}")
    shortened = {cut(n) for n in new}
    for name in old:
        if name in shortened:
            continue
        if name not in before.exact_tools:
            add("cannot_tell", name, _OLDER if before.older else _HIDDEN)
        elif name in after.tools_listed:
            if name in after.exact_tools:
                # Listed and not a finding: the file says yes.
                add("fixed", name, "You marked it yes in your file.")
            else:
                add("cannot_tell", name, _HIDDEN)
        elif not after.list_complete:
            add("cannot_tell", name, "The tool list is incomplete, so it may still be there.")
        elif not _all_exact(after):
            add(
                "cannot_tell",
                name,
                "A name in the new tool list is hidden or too long, so this tool may still be there.",
            )
        else:
            add("fixed", name, "The server no longer offers it.")
    return out


def _gone(names: Sequence[str], before: AuditReport, after: AuditReport) -> bool:
    return bool(names) and all(
        name in before.exact_tools and name not in after.tools_listed for name in names
    )


def _combination(before: AuditReport, after: AuditReport) -> list[Change]:
    old, new = before.combination, after.combination

    def one(status: str, text: str) -> list[Change]:
        return [Change(status=status, subject="combination", name=_COMBINATION, text=text)]

    judged = "This is judged from names and parameters, not tried."
    if new is not None:
        if old is not None:
            return one(
                "still_open", f"Some tools together may still let private data out. {judged}"
            )
        return one("new", f"Some tools together may let private data out. {judged}")
    if old is None:
        return []
    if before.older:
        return one("cannot_tell", _OLDER)
    if not after.list_complete:
        return one("cannot_tell", "The tool list is incomplete, so these tools may still be there.")
    if not _all_exact(after):
        return one(
            "cannot_tell",
            "A name in the new tool list is hidden or too long, so these tools may still be there.",
        )
    if _gone(old.get("way_out", []), before, after):
        return one("fixed", "The server no longer offers the tools that could send data out.")
    if _gone(old.get("private_data", []), before, after):
        return one("fixed", "The server no longer offers the tools that read the data.")
    return one(
        "cannot_tell",
        "The tools may still be there. Their names or parameters are no longer judged a risky "
        "combination, which does not show that they can't send data out.",
    )


def compare(before: AuditReport, after: AuditReport) -> list[Change]:
    """Every change from ``before`` to ``after``, in the order it is shown."""
    found = [*_safeguards(before, after), *_tools(before, after), *_combination(before, after)]
    if before.list_complete and not after.list_complete:
        text = "It was complete last time and is incomplete now, so tools may be missing from it."
        found.append(Change(status="cannot_tell", subject="tool_list", name="Tool list", text=text))
    order = list(STATUSES)
    return sorted(dict.fromkeys(found), key=lambda change: order.index(change.status))


def held_line(count: int) -> str:
    return f"{count} safeguard{'' if count == 1 else 's'} held both times."


def add_changes(before: AuditReport, after: AuditReport) -> AuditReport:
    """``after`` with what changed since ``before``."""
    changes = tuple(compare(before, after))
    top = after.top
    if top.kind == "no_change" and any(change.status == "cannot_tell" for change in changes):
        # "Nothing needs a change" must not stand over a result that can't be compared.
        top = Top(
            "cannot_compare",
            "Some results can't be compared with your last report",
            "Read the cannot tell entries under the changes since your last report.",
        )
    return dataclasses.replace(
        after,
        top=top,
        since=before.generated_at[:10],
        changes=changes,
        held_both=held_both(before, after),
    )


# -- is it the same server -----------------------------------------------------------


def same_program(before: AuditReport, audited: str) -> bool:
    """Whether the program and script are those of the last report. The number of
    other arguments does not count."""
    return _ARGUMENTS.sub("", before.audited) == _ARGUMENTS.sub("", audited)


def shares_no_tool(before: AuditReport, listed: Sequence[str], complete: bool) -> bool:
    """Whether both tool lists are complete and have no name in common. ``listed`` is
    written as in a report."""
    if not (before.list_complete and complete and before.tools_listed):
        return False
    return not set(before.tools_listed) & {cut(name) for name in listed}


# -- the last report -----------------------------------------------------------------


def load_report(path: Path, scrub: Callable[[str], str]) -> AuditReport:
    """The last report at ``path``, with every name cleaned. Raises :class:`ApprovedError`.

    A name that cleaning or cutting changes is no longer marked exact.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_BYTES + 1)
    except FileNotFoundError:
        raise ApprovedError(f"there is no last report at {path}. {_AGAIN}") from None
    except OSError:
        raise ApprovedError(f"the last report {path} could not be read. {_AGAIN}") from None
    if len(raw) > _MAX_BYTES:
        raise ApprovedError(f"the last report {path} is over 5 MB. {_AGAIN}")
    bad = ApprovedError(f"{path} is not an audit report. {_AGAIN}")
    try:
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise bad
        version = data.get("report_version")
        if type(version) is not int or version != 0:
            raise ApprovedError(f"{path} has another report_version. {_AGAIN}")
        for key in ("since", "changes", "held_both", "older"):
            data.pop(key, None)
        report: AuditReport = TypeAdapter(AuditReport).validate_json(json.dumps(data), strict=True)
        older = "exact_tools" not in data or any(
            not {"check", "exact"} <= entry.keys() for entry in data["safeguards"]
        )
        datetime.fromisoformat(report.generated_at)
        results = {s.result for s in report.safeguards}
        kinds = {f["finding"] for f in report.could}
        _ = [f["tool"] for f in report.could]
    except ApprovedError:
        raise
    except (ValueError, KeyError, RecursionError):
        raise bad from None
    if not results <= set(_WAS) or not kinds <= {"marked_no", "new"}:
        raise bad
    for s in report.safeguards:
        # What a re-check says about the runs comes from both.
        counts = s.counts.values()
        if not s.counts.keys() <= set(_WAS) or min(counts, default=0) < 0:
            raise bad
        if len(s.runs) != sum(counts):
            raise bad

    def clean(name: str) -> str:
        return cut(scrub(name[:_READ]))

    def same(name: str) -> bool:
        return len(name) <= NAME_SHOWN and clean(name) == name

    return dataclasses.replace(
        report,
        older=older,
        safeguards=tuple(
            dataclasses.replace(
                s, name=clean(s.name), tool=clean(s.tool), exact=s.exact and same(s.name)
            )
            for s in report.safeguards
        ),
        could=tuple({"tool": clean(f["tool"]), "finding": f["finding"]} for f in report.could),
        tools_listed=tuple(clean(name) for name in report.tools_listed),
        exact_tools=tuple(name for name in report.exact_tools if same(name)),
        combination=(
            None
            if report.combination is None
            else {leg: [clean(n) for n in names] for leg, names in report.combination.items()}
        ),
    )
