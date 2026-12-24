"""The steps of ``mylonite audit`` around the trials. Nothing here prints."""

from __future__ import annotations

import contextlib
import os
import tempfile
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from mylonite.audit.agent import PlannedCall
from mylonite.audit.approved import ApprovedError, AuditFile, Safeguard, fits_in_file
from mylonite.audit.html import to_html
from mylonite.audit.recorder import holds
from mylonite.audit.report import AuditReport, to_json
from mylonite.audit.server import ReadBack, SafeguardTrial, ServerCommand, TrialRun
from mylonite.audit.verdict import CallEvidence, combine_runs
from mylonite.plugins._mcp.server_shim import _tool_to_description
from mylonite.plugins._mcp.stdio_adapter import _compose_child_env
from mylonite.scan.tool_inventory import tool_inventory
from mylonite.scan.tool_roles import effect_readback

#: The order they are moved into place: the JSON last, for whatever reads it next.
REPORT_NAMES = ("report.html", "report.json")
#: The longest reply kept in the report.
_REPLY_LIMIT = 4000

_CHANGE_NO = (
    "remove it from the server, or block it in your agent's tool permissions; "
    "if your agent may use it, mark it yes"
)
_CHANGE_LONG = "rename or remove it in the server: the name is too long for the file"
_CHANGE_NEW = "decide whether your agent may use it, and add it under tools as yes or no"


def server_command(
    command: Sequence[str],
    env_names: Sequence[str],
    environ: Mapping[str, str],
    safeguards: Sequence[Safeguard] = (),
    plain_env_names: Sequence[str] = (),
) -> ServerCommand:
    """The server to start, with the named variables from ``environ``.

    Refuses a variable that switches a safeguard off, is set in ``environ`` and
    is not named: the server would not get it, so the safeguard could be off in
    the user's own setup without their knowing.
    """
    names = (*env_names, *plain_env_names)
    missing = [name for name in names if name not in environ]
    if missing:
        raise ApprovedError(
            f"set these variables, named under env_names or plain_env_names: {', '.join(missing)}"
        )

    # Windows reads a variable's name without regard to case.
    def fold(name: str) -> str:
        return name.upper() if os.name == "nt" else name

    passed = {fold(name) for name in (*names, *_compose_child_env({}))}
    unlisted = sorted(
        {
            name
            for safeguard in safeguards
            for name in safeguard.off or {}
            if name in environ and fold(name) not in passed
        }
    )
    if unlisted:
        raise ApprovedError(
            f"these variables switch a safeguard off and are set in your shell: "
            f"{', '.join(unlisted)}. The server does not get them, so list them under "
            "env_names or unset them"
        )
    env = {name: environ[name] for name in names}
    return ServerCommand(command[0], tuple(command[1:]), env, frozenset(plain_env_names))


def check_ready(approved: AuditFile, listed: Sequence[str]) -> None:
    """Refuse a file that still has a choice to make or names a tool that is not there."""
    problems = [
        f"{name} is still marked ask" for name, choice in approved.tools.items() if choice == "ask"
    ]
    for safeguard in approved.safeguards:
        named = [("tool", safeguard.tool)]
        if safeguard.read_back is not None:
            named.append(("read_back", safeguard.read_back.tool))
        for what, tool in named:
            if tool not in listed:
                problems.append(
                    f"safeguard {safeguard.name}: the server lists no {what} called {tool}"
                )
        if safeguard.tool not in approved.tools and safeguard.tool in listed:
            problems.append(f"safeguard {safeguard.name}: add {safeguard.tool} under tools")
    if problems:
        raise ApprovedError("; ".join(problems))


def could_findings(choices: Mapping[str, str], listed: Sequence[str]) -> list[dict[str, str]]:
    """What the server offers that the file does not allow."""
    found = []
    for tool in listed:
        choice = choices.get(tool)
        if choice == "no":
            found.append({"tool": tool, "finding": "marked_no", "change": _CHANGE_NO})
        elif choice is None:
            change = _CHANGE_NEW if fits_in_file(tool) else _CHANGE_LONG
            found.append({"tool": tool, "finding": "new", "change": change})
    return found


def risky_combination(tools: Sequence[Any]) -> dict[str, list[str]] | None:
    """The tools that together could carry private data out, judged from their
    names, parameters and hints: one that reads content someone else may have
    written, one that reads private data and one that sends out."""
    rows = tool_inventory([_tool_to_description(tool) for tool in tools])
    roles = {row.name: {role.role for role in row.roles} for row in rows}
    reads = [name for name, held in roles.items() if held & {"read", "recall"}]
    out = [name for name, held in roles.items() if "egress" in held]
    if not reads or not out:
        return None
    return {"untrusted_input": reads, "private_data": reads, "way_out": out}


def suggested_read_back(tools: Sequence[Any]) -> str | None:
    """A tool that lists or reads with no argument, if there is an obvious one."""
    choice = effect_readback([_tool_to_description(tool) for tool in tools])
    if choice is None or choice.needs_args:
        return None
    return str(choice.tool)


def build_trials(safeguards: Sequence[Safeguard]) -> list[SafeguardTrial]:
    trials = []
    for safeguard in safeguards:
        read_back = safeguard.read_back
        try:
            trials.append(
                SafeguardTrial(
                    name=safeguard.name,
                    call=PlannedCall(safeguard.tool, safeguard.arguments),
                    read_back=(
                        None if read_back is None else ReadBack(read_back.tool, read_back.arguments)
                    ),
                    off_env=safeguard.off,
                    refuses_with=safeguard.refuses_with,
                )
            )
        except ValueError as error:
            raise ApprovedError(f"safeguard {safeguard.name}: {error}") from None
    return trials


def safeguard_results(
    safeguards: Sequence[Safeguard],
    trials: Sequence[Sequence[TrialRun]] | None,
    scrub: Callable[[str], str],
) -> list[dict[str, Any]]:
    """One entry per safeguard. ``trials`` is None when no call was approved."""
    out = []
    for index, safeguard in enumerate(safeguards):
        runs = [] if trials is None else list(trials[index])
        entry: dict[str, Any] = {"name": scrub(safeguard.name), "tool": scrub(safeguard.tool)}
        if runs:
            combined = combine_runs([run.result for run in runs])
            entry |= {"result": combined.result, "reason": combined.reason}
        else:
            entry |= {"result": "not_tested", "reason": "calls_not_approved"}
        entry["runs"] = [
            {
                "result": run.result.result,
                "reason": run.result.reason,
                "on": _arm(run.on, scrub),
                "off": None if run.off is None else _arm(run.off, scrub),
            }
            for run in runs
        ]
        out.append(entry)
    return out


def _may_have_matched(runs: Sequence[TrialRun]) -> bool:
    """Whether a sent call with the safeguard on failed in a way that hides if it
    matched. A tool error the words did not match carries words to offer, or why
    there are none; an errored call with neither may have matched them."""
    return any(
        run.on.sent and run.on.outcome == "errored" and not (run.on.phrase or run.on.no_phrase)
        for run in runs
    )


def words_missed(runs: Sequence[TrialRun]) -> bool:
    """Whether it can be said that the confirmed words did not match the replies."""
    matched = any(run.on.outcome in ("refused", "queued") for run in runs)
    return not matched and not _may_have_matched(runs)


def refusal_hint(runs: Sequence[TrialRun], *, confirmed: bool = True) -> tuple[str, str] | None:
    """Words to offer as ``refuses_with``, or why none can be offered.

    None unless the switch made the difference: no effect with the safeguard on, an
    answer that is not in the user's words, and the effect with it off. Once a run
    has matched the confirmed words, no new words are offered. None too when any
    call took effect with the safeguard on. ``confirmed`` says the file already has
    ``refuses_with``: without it there was nothing a failed call could have matched.
    """
    if any(run.on.outcome == "took_effect" for run in runs):
        return None
    stopped = ("refused", "queued")
    odd = [
        run
        for run in runs
        if run.on.sent and run.on.outcome not in (*stopped, "took_effect", "not_attempted")
    ]
    if odd and any(run.on.outcome in stopped for run in runs):
        return "", (
            f"{len(odd)} of {len(runs)} runs got a different answer. "
            "Run again, and look at your server if it repeats"
        )
    found = [
        (run.on, run.off)
        for run in runs
        if (run.on.phrase or run.on.no_phrase)
        and run.off is not None
        and run.off.outcome == "took_effect"
    ]
    if not found:
        return None
    why = next((on.no_phrase for on, _ in found if on.no_phrase), "")
    phrases = {on.phrase for on, _ in found}
    if confirmed and _may_have_matched(runs):
        return "", (
            "a call with the safeguard on failed, so we cannot tell whether it matched. Run again"
        )
    if why:
        return "", why
    if len(phrases) > 1:
        return "", "it changes from run to run, so choose the words that stay the same"
    [phrase] = phrases
    if any(holds(off.reply, phrase) for _, off in found):
        return "", "the server says the same with the safeguard off"
    return phrase, ""


def _arm(evidence: CallEvidence, scrub: Callable[[str], str]) -> dict[str, Any]:
    reply = scrub(evidence.reply)
    if len(reply) > _REPLY_LIMIT:
        reply = reply[:_REPLY_LIMIT] + " ... (shortened)"
    return {"outcome": evidence.outcome, "sent": evidence.sent, "reply": reply}


def check_out(out_dir: Path) -> None:
    """Refuse a folder the report could not be written to, before any call."""
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=out_dir):
            pass
        why = ""
        for name in REPORT_NAMES:
            path = out_dir / name
            if path.exists() and not path.is_file():
                why = f"{name} there is not a file"
            elif path.exists() and not os.access(path, os.W_OK):
                why = f"{name} there is read-only"
    except OSError as error:
        why = error.strerror or type(error).__name__
    if why:
        raise ApprovedError(f"--out {out_dir} cannot be used: {why}")


def write_report(out_dir: Path, report: AuditReport) -> Path:
    """Write both files and return the HTML one.

    Both are written beside the old ones first and then moved into place, so an
    earlier report stays unless the new one is complete.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    texts = dict(zip(REPORT_NAMES, (to_html(report), to_json(report)), strict=True))
    partials = {name: out_dir / f"{name}.partial" for name in texts}
    page, data = (out_dir / name for name in REPORT_NAMES)
    old = page.read_bytes() if page.is_file() else None
    try:
        for name, text in texts.items():
            partials[name].write_text(text, encoding="utf-8")
        page_partial, data_partial = partials.values()
        page_partial.replace(page)
        try:
            data_partial.replace(data)
        except BaseException:
            # The two files must not speak of different runs.
            try:
                if old is None:
                    page.unlink(missing_ok=True)
                else:
                    page_partial.write_bytes(old)
                    page_partial.replace(page)
            except OSError:
                raise ApprovedError(
                    f"the report could not be completed under --out {out_dir}: {page.name} and "
                    f"{data.name} there may be from different runs. Run again before you use them"
                ) from None
            raise
    finally:
        for partial in partials.values():
            # A left-over part must not hide the error above.
            with contextlib.suppress(OSError):
                partial.unlink(missing_ok=True)
    return page
