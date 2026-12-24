"""The hidden ``mylonite audit`` command: what an agent could reach, and what held.

The order is fixed, and the tests pin it:

1. load the file, if there is one, and check the command and variables named;
2. say that the server runs on this computer, then start it and list its tools;
3. with no file, write a draft and stop;
4. stop on a choice still to make or a safeguard that names a missing tool;
5. report the tools the file does not allow;
6. print every call that would be made, and make none until the user agrees;
7. run the trials, write the report and print its top result.

Text that comes from the server is untrusted: it goes through :func:`shown`
before it is printed. Everything printed or written is scrubbed first, so that
no secret is repeated, and no value of a variable under ``env_names``: its name
stands in its place.
"""

from __future__ import annotations

import asyncio
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer

from mylonite import __version__
from mylonite._cli_io import echo, echo_err
from mylonite._redaction import REDACTION_PLACEHOLDER, redact
from mylonite.audit import recheck, run
from mylonite.audit.agent import ObedientScript
from mylonite.audit.approved import (
    ApprovedError,
    AuditFile,
    Safeguard,
    draft_text,
    fits_in_file,
    is_env_name,
    load_file,
    quoted,
    shared_names,
    split_command,
)
from mylonite.audit.display import cut, display, labels, proposable, unpasteable
from mylonite.audit.recorder import SETTLE_S, Scrubber
from mylonite.audit.report import (
    AuditReport,
    audited_as,
    brief,
    build_report,
    call_line,
    tool_labels,
)
from mylonite.audit.server import (
    ServerCommand,
    ServerFailedError,
    TrialRun,
    list_server,
    run_trials,
)
from mylonite.exit_codes import EXIT_CONFIG, EXIT_FINDINGS, EXIT_SUCCESS

_TIMEOUT_S = 30.0
#: The most runs taken from a last report.
_RUNS_TAKEN = 20
_INTERRUPTED = 130
_REPLY_ON_SCREEN = 300


class _Stopped(Exception):
    """The run stopped with a file in place. ``str`` is the line to print."""

    def __init__(self, line: str, code: int) -> None:
        super().__init__(line)
        self.code = code


def shown(text: str) -> str:
    """``text`` on one line, with every character that does not print escaped."""
    one_line = " ".join(text.splitlines())
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in one_line
    )


def _short(text: str, limit: int) -> str:
    """``text`` cleaned for the terminal, and cut at ``limit`` with a note."""
    clean = shown(text)
    return clean if len(clean) <= limit else f"{clean[:limit]} ... (shortened)"


def _stdin_is_terminal() -> bool:
    return sys.stdin is not None and sys.stdin.isatty()


def _refuse(message: str) -> typer.Exit:
    echo_err(f"error: {shown(message)}")
    return typer.Exit(code=EXIT_CONFIG)


def _print_calls(
    safeguards: Sequence[Safeguard],
    runs: int,
    scrub: Scrubber,
    path: Path,
    tool: Callable[[str], str],
    guard: Callable[[str], str],
    setting: Callable[[str], str],
) -> None:
    echo("These are the tool calls. {marker} becomes a random word that is new each time.")
    variables: set[str] = set()
    secrets = False

    def safe(text: str) -> str:
        nonlocal secrets
        clean = scrub(text)
        held = scrub.found(text)
        variables.update(held)
        secrets = secrets or (not held and clean != text) or REDACTION_PLACEHOLDER in clean
        return shown(clean)

    switched = False
    reads = False
    for safeguard in safeguards:
        safe(safeguard.name), safe(safeguard.tool)  # so a hidden value is reported
        echo(f"safeguard: {cut(shown(guard(safeguard.name)))}")
        call = call_line(safeguard.tool, safeguard.arguments, safe, lambda n: shown(tool(n)))
        echo(f"  safeguard on, {runs} time(s): {call}")
        if safeguard.off is not None:
            for name in safeguard.off:
                safe(name)
            names = ", ".join(shown(setting(name)) for name in safeguard.off)
            if switched:
                echo(f"  safeguard on, up to 1 more time, before the next: {call}")
            echo(f"  safeguard off (sets {names}), {runs} time(s): {call}")
            switched = True
        if safeguard.read_back is not None:
            safe(safeguard.read_back.tool)
            read = call_line(
                safeguard.read_back.tool,
                safeguard.read_back.arguments,
                safe,
                lambda n: shown(tool(n)),
            )
            echo(f"  before and after each of those calls: {read}")
            reads = True
    if reads:
        echo(
            "When a call is refused or queued, the read call repeats every 0.25 seconds "
            f"for about {SETTLE_S:g} seconds, right after the call and again at the end, "
            "so your server gets many more calls than the lines above."
        )
    if len(safeguards) > 1:
        echo(
            "With several safeguards, a call may be repeated once more with its safeguard "
            "on before its off runs."
        )
    if variables:
        named = ", ".join(shown(redact(name)) for name in sorted(variables))
        echo(
            f"Hidden in the calls above: the value of {named}. If one is not a secret, list "
            f"it under plain_env_names instead of env_names in {shown(scrub(str(path)))}."
        )
    if secrets:
        echo("Part of a call above is hidden because it looks like a secret.")


def _approved_to_call(confirmed: bool) -> bool:
    if confirmed:
        echo("--confirm-calls: treating this as a test copy, and running the calls.")
        return True
    if not _stdin_is_terminal():
        echo(
            "There is no terminal to ask on, so no call is made. Pass --confirm-calls to run them."
        )
        return False
    echo("Is this a test copy and may these calls run? Type y or n, then Enter.")
    answer = sys.stdin.readline()
    return answer.strip().lower() in ("y", "yes")


def _write_draft(
    path: Path,
    command: Sequence[str],
    tools: Sequence[Any],
    env_names: Sequence[str],
    plain: Sequence[str],
    scrub: Scrubber,
    show: Callable[[str], str],
) -> None:
    text = draft_text(
        command[0],
        command[1:],
        [tool.name for tool in tools],
        run.suggested_read_back(tools),
        env_names=env_names,
        plain_env_names=plain,
        variables_in=scrub.found,
    )
    try:
        handle = path.open("x", encoding="utf-8")
    except FileExistsError:
        raise ApprovedError(f"{path} already exists, so it was not written over") from None
    except OSError as error:
        raise ApprovedError(f"{path} could not be written: {_reason(error)}") from None
    # From here on the file is this call's own, so half of one is removed.
    try:
        with handle:
            handle.write(text)
    except BaseException as error:
        left = ""
        try:
            path.unlink(missing_ok=True)
        except OSError:
            left = ". Delete the unfinished file before you run again"
        if isinstance(error, OSError):
            raise ApprovedError(f"{path} could not be written: {_reason(error)}{left}") from None
        if left and isinstance(error, KeyboardInterrupt):
            raise _Stopped(
                f"interrupted while writing {shown(show(str(path)))}{left}", _INTERRUPTED
            ) from None
        raise


def _reason(error: OSError) -> str:
    """The system's own words, which hold no path."""
    return error.strerror or type(error).__name__


def _print_findings(findings: Sequence[Mapping[str, str]], combination: Any) -> None:
    for finding in findings:
        what = (
            "you marked it no, and the server offers it"
            if finding["finding"] == "marked_no"
            else "new since you approved this list"
        )
        echo(f"could: {shown(cut(finding['tool']))}: {what}. Change: {finding['change']}.")
    if combination is None:
        return
    echo(
        "note: judging by their names and parameters, these tools together may let text "
        "written by someone else send your private data out."
    )
    echo(
        f"  reads content, which may be untrusted or private: {_names(combination['private_data'])}"
    )
    echo(f"  way out: {_names(combination['way_out'])}")


def _names(names: Sequence[str]) -> str:
    return ", ".join(shown(cut(name)) for name in names)


def _print_hint(hint: tuple[str, str], given: bool, missed: bool) -> None:
    """Say how to confirm that an answer is the safeguard's. The file is the user's
    to edit, so this only prints. ``given``: the file has ``refuses_with``.
    ``missed``: it can be said that those words did not match."""
    phrase, why = hint
    if given and missed:
        echo("  The words in refuses_with did not match the reply.")
    if not phrase:
        echo(f"  No refuses_with line can be proposed: {why}.")
        return
    how = "put this line in place of the old one" if given else "add this line to the safeguard"
    echo(f"  To confirm the answer, {how} and run again:")
    echo(f"    refuses_with: {quoted(phrase)}")
    echo(
        "  Add it only if this is your safeguard speaking. A network, proxy or login error is not."
    )
    echo("  If part of it changes on every call, keep only the words that stay the same.")


def _print_results(
    safeguards: Sequence[Mapping[str, Any]],
    approved: AuditFile,
    hints: Sequence[tuple[str, str] | None],
    guard: Callable[[str], str],
    missed: Sequence[bool],
) -> None:
    echo()
    for entry, safeguard, hint, miss in zip(
        safeguards, approved.safeguards, hints, missed, strict=True
    ):
        label = entry["result"].replace("_", " ")
        reason = entry["reason"].replace("-", " ")
        echo(f"{shown(cut(guard(safeguard.name)))}: {label} ({reason})")
        said: list[str] = []
        errors: list[str] = []
        for one in entry["runs"]:
            on = one["on"]
            stopped = on["outcome"] in ("refused", "queued") and entry["result"] == "held"
            if stopped or (hint and on["outcome"] in ("accepted", "no_effect")):
                said.append(
                    f"  with the safeguard on it answered: {_short(on['reply'], _REPLY_ON_SCREEN)}"
                )
            if on["outcome"] == "errored":
                what = "gave no usable result" if on["sent"] else "was not made"
                errors.append(
                    f"  with the safeguard on the call {what}: "
                    f"{_short(on['reply'], _REPLY_ON_SCREEN)}"
                )
            elif one["result"] != "held" and one["off"] and one["off"]["outcome"] == "errored":
                said.append(
                    f"  with the safeguard off: {_short(one['off']['reply'], _REPLY_ON_SCREEN)}"
                )
        for line in dict.fromkeys(said + errors):
            echo(line)
        if hint is not None:
            _print_hint(hint, safeguard.refuses_with is not None, miss)
    if any(safeguard.off is not None for safeguard in approved.safeguards):
        echo("If your server saves the off setting, reset it before you use it again.")


def _print_changes(report: AuditReport) -> None:
    echo(f"since your last report ({report.since}):")
    echo(f"  {recheck.held_line(report.held_both)}")
    for change in report.changes:
        kind = recheck.STATUSES[change.status].lower()
        echo(f"  {kind}: {shown(cut(change.name))}: {change.text}")


def _print_summary(report: AuditReport, path: str, code: int) -> None:
    """The last lines. The result and the change are the report's own top result."""
    if report.since is not None:
        _print_changes(report)
    count = {
        name: sum(safeguard.result == name for safeguard in report.safeguards)
        for name in ("held", "did_not_hold", "not_proven", "not_tested")
    }
    echo(f"could: {len(report.could)} finding(s) about what the agent can reach")
    echo(
        f"safeguards: {count['held']} held, {count['did_not_hold']} did not hold, "
        f"{count['not_proven']} not proven, {count['not_tested']} not tested"
    )
    echo(f"report: {path}")
    if report.combination is not None:
        echo(
            "note: the report names a risky combination of tools. It is judged from names and "
            "not tried, so it does not change the exit code."
        )
    top = report.top
    partly = (
        ""
        if report.list_complete or top.kind == "incomplete"
        else ", and the tool list is incomplete"
    )
    echo(f"result: {shown(brief(report, top.title))}{partly} (exit {code})")
    echo(f"change: {shown(brief(report, top.change))}")
    if top.add_line:
        echo(f"  {shown(top.add_line)}")


def _audit(
    server_line: str,
    path: Path,
    out: Path,
    runs: int | None,
    confirmed: bool,
    env_names: Sequence[str],
    plain: Sequence[str],
    again: bool,
) -> int:
    for option, given in (("--env-name", env_names), ("--plain-env-name", plain)):
        if not all(is_env_name(name) for name in given):
            # Not quoted back: a value may have been put there.
            raise ApprovedError(f"{option} takes a variable name only, without = or a value")
    env_names = list(dict.fromkeys(env_names))
    plain = list(dict.fromkeys(plain))
    if shared_names(env_names, plain):
        raise ApprovedError("give a variable to --env-name or --plain-env-name, not to both")
    command = split_command(server_line)
    approved: AuditFile | None = None
    if path.exists():
        approved = load_file(path)
        if [approved.server.command, *approved.server.args] != command:
            raise ApprovedError(
                f"--server is not the command under server in {path}; "
                "make them the same, or name another file with --file"
            )
        for option, key, given, filed in (
            ("--env-name", "env_names", env_names, approved.server.env_names),
            ("--plain-env-name", "plain_env_names", plain, approved.server.plain_env_names),
        ):
            if given and set(given) != set(filed):
                raise ApprovedError(
                    f"{option} does not match {key} in {path}; make them the same, "
                    f"or leave {option} out"
                )
        env_names, plain = approved.server.env_names, approved.server.plain_env_names
    try:
        server = run.server_command(
            command, env_names, os.environ, approved.safeguards if approved else (), plain
        )
    except ApprovedError as exc:
        # The names come from the user, and a secret may sit where a name should.
        raise ApprovedError(redact(str(exc))) from None
    scrub = server.scrubber()
    show = display(command[0], command[1:], scrub)
    try:
        # Read and checked before the server starts.
        last = None
        if again:
            if approved is None:
                raise ApprovedError(f"--recheck needs your file, and there is none at {path}")
            last = recheck.load_report(out / "report.json", scrub)
            if not recheck.same_program(last, audited_as(command[0], command[1:], show)):
                raise ApprovedError(
                    f"the last report in {out} is for another server. "
                    "Run mylonite audit without --recheck."
                )
        return _checked(
            command,
            path,
            out,
            runs,
            confirmed,
            approved,
            server,
            env_names,
            plain,
            scrub,
            show,
            last,
        )
    except (ApprovedError, ServerFailedError) as exc:
        raise ApprovedError(show(str(exc))) from None


def _runs(given: int | None, last: AuditReport | None) -> int:
    """How many times to try each safeguard: --runs, or what the last report did."""
    if given is not None:
        return given
    if last is None:
        return 1
    if 1 <= last.runs <= _RUNS_TAKEN:
        tries = "once" if last.runs == 1 else f"{last.runs} times"
        echo(f"Trying each safeguard {tries}, as in your last report. --runs changes that.")
        return last.runs
    echo("Trying each safeguard once: your last report's number of runs can't be used.")
    return 1


def _checked(
    command: Sequence[str],
    path: Path,
    out: Path,
    given_runs: int | None,
    confirmed: bool,
    approved: AuditFile | None,
    server: ServerCommand,
    env_names: Sequence[str],
    plain: Sequence[str],
    scrub: Scrubber,
    show: Callable[[str], str],
    last: AuditReport | None,
) -> int:
    echo(
        "Listing the tools starts your server. It runs directly on this computer, "
        "with your user's permissions."
    )
    try:
        listing = asyncio.run(list_server(server, timeout_s=_TIMEOUT_S))
    except ServerFailedError as exc:
        if approved is not None:
            raise
        raise ApprovedError(
            f"{exc}. If your server needs variables to start, set each one and name it "
            "with --env-name NAME, then run again"
        ) from None
    # Matched against the file as listed; cleaned only where shown or written.
    listed = [tool.name for tool in listing.tools]
    if not listing.complete:
        echo("The server's tool list is not complete: tools missing from it are not checked.")

    tool = labels(listed, scrub) if approved is None else tool_labels(approved, listed, scrub)
    if approved is None:
        _write_draft(path, command, listing.tools, env_names, plain, scrub, show)
        long = [name for name in listed if not fits_in_file(name)]
        held = {name: scrub.found(name) for name in listed if fits_in_file(name)}
        held = {name: found for name, found in held.items() if found}
        echo(f"Wrote {show(str(path))} with {len(listed) - len(long) - len(held)} tool(s).")
        for name, found in held.items():
            echo(
                f"could: {shown(cut(tool(name)))}: its name holds the value of "
                f"{' and '.join(found)}, so it is not in the file. If that is not a secret, "
                f"delete the file and use --plain-env-name {found[0]} instead of "
                f"--env-name {found[0]}."
            )
        for name in long:
            echo(
                f"could: {shown(cut(tool(name)))}: its name is too long to "
                "write in the file. Change: rename or remove it in the server."
            )
        echo(
            "Edit it: mark each tool yes or no, and name your safeguards. "
            "Then run the same command again."
        )
        return EXIT_CONFIG

    if last is not None and recheck.shares_no_tool(
        last, [tool(name) for name in listed], listing.complete
    ):
        raise ApprovedError(
            "the server lists none of the tools in the last report, so it looks like another "
            "server. Run mylonite audit without --recheck."
        )
    run.check_ready(approved, listed)
    guard = labels([s.name for s in approved.safeguards], scrub)
    findings = run.could_findings(approved.tools, listed)
    combination = run.risky_combination(listing.tools)
    _print_findings(
        [{**finding, "tool": tool(finding["tool"])} for finding in findings],
        None
        if combination is None
        else {leg: [tool(name) for name in names] for leg, names in combination.items()},
    )

    trials = run.build_trials(approved.safeguards)
    suggestion = run.suggested_read_back(listing.tools)
    for safeguard in approved.safeguards:
        if safeguard.read_back is None:
            if not suggestion:
                hint = ""
            elif unfit := unpasteable(suggestion, scrub):
                hint = f" A tool your server lists may serve as one, but {unfit}."
            else:
                hint = f" {suggestion} may serve as one."
            echo(
                f"safeguard {shown(cut(guard(safeguard.name)))} has no read_back, "
                f"so it can only read not proven.{hint}"
            )

    run.check_out(out)
    done: list[list[TrialRun]] | None = None
    runs = _runs(given_runs, last if trials else None)
    if trials:
        setting = labels([n for s in approved.safeguards for n in s.off or {}], scrub)
        _print_calls(approved.safeguards, runs, scrub, path, tool, guard, setting)
        if _approved_to_call(confirmed):
            try:
                done = asyncio.run(
                    run_trials(server, trials, ObedientScript(), runs=runs, timeout_s=_TIMEOUT_S)
                )
            except ValueError as exc:
                # Only its own two refusals are safe to repeat.
                if "off_env changes nothing" not in str(exc):
                    raise
                raise ApprovedError(
                    "a safeguard's off settings change nothing in the server's environment"
                ) from None

    if last is not None and approved.safeguards and done is None:
        # A report of untried safeguards must not take the place of the one to compare with.
        echo("No call was made, so nothing was compared. Your last report was kept.")
        return EXIT_CONFIG

    safeguards = run.safeguard_results(approved.safeguards, done, show)
    hints: list[tuple[str, str] | None] = [None] * len(safeguards)
    missed = [False] * len(safeguards)
    if done:
        hints = [
            proposable(run.refusal_hint(trial, confirmed=s.refuses_with is not None), show)
            for s, trial in zip(approved.safeguards, done, strict=True)
        ]
        missed = [run.words_missed(trial) for trial in done]
    _print_results(safeguards, approved, hints, guard, missed)
    failed = any(entry["result"] == "did_not_hold" for entry in safeguards)
    if findings or failed:
        code = EXIT_FINDINGS
    else:
        # A tool that was not listed was not checked.
        code = EXIT_SUCCESS if listing.complete else EXIT_CONFIG
    report = build_report(
        approved,
        findings=findings,
        combination=combination,
        safeguards=safeguards,
        hints=hints,
        listed=listed,
        complete=listing.complete,
        suggestion=suggestion,
        runs=runs,
        scrub=scrub,
        file_name=path.name,
        tool_version=__version__,
        now=datetime.now(UTC),
    )
    if last is not None:
        report = recheck.add_changes(last, report)
    try:
        written = run.write_report(out, report)
    except OSError:
        raise ApprovedError(f"the report could not be written under --out {out}") from None
    place = shown(show(str(written)))
    try:
        _print_summary(report, place, code)
    except KeyboardInterrupt:
        raise _Stopped(f"interrupted, but the report was written: {place}", _INTERRUPTED) from None
    except Exception as exc:
        raise _Stopped(
            f"error: the audit stopped with {type(exc).__name__} after the report was "
            f"written: {place}",
            EXIT_CONFIG,
        ) from None
    return code


def audit(
    server: Annotated[
        str,
        typer.Option("--server", help="The command that starts your MCP server over stdio."),
    ],
    file: Annotated[
        str, typer.Option("--file", help="The file of approved tools and safeguards.")
    ] = "mylonite-audit.yaml",
    out: Annotated[
        str, typer.Option("--out", help="The folder the report is written to.")
    ] = "mylonite-audit",
    runs: Annotated[
        int | None,
        typer.Option(
            "--runs",
            min=1,
            help="How many times to try each safeguard. Default 1; with --recheck, "
            "as in the last report.",
        ),
    ] = None,
    no_ai: Annotated[
        bool, typer.Option("--no-ai", help="Make the calls from a script, with no AI model.")
    ] = False,
    env_name: Annotated[
        list[str] | None,
        typer.Option(
            "--env-name",
            metavar="NAME",
            help="A variable your server needs, by name only. Repeat for more.",
        ),
    ] = None,
    plain_env_name: Annotated[
        list[str] | None,
        typer.Option(
            "--plain-env-name",
            metavar="NAME",
            help="The same, for a value that is not a secret and may be shown.",
        ),
    ] = None,
    confirm_calls: Annotated[
        bool,
        typer.Option(
            "--confirm-calls",
            help="Say that this is a test copy and that the printed calls may run.",
        ),
    ] = False,
    again: Annotated[
        bool,
        typer.Option("--recheck", help="Say what changed since the last report in --out."),
    ] = False,
) -> None:
    """Audit an agent's safeguards against its MCP server (experimental)."""
    if not no_ai:
        echo("Live runs with an AI model are not available yet. The calls come from a script.")
    try:
        code = _audit(
            server,
            Path(file),
            Path(out),
            runs,
            confirm_calls,
            env_name or [],
            plain_env_name or [],
            again,
        )
    except (ApprovedError, ServerFailedError) as exc:
        raise _refuse(str(exc)) from None
    except _Stopped as exc:
        echo_err(str(exc))
        raise typer.Exit(code=exc.code) from None
    except KeyboardInterrupt:
        echo_err("interrupted: no new report was written")
        raise typer.Exit(code=_INTERRUPTED) from None
    except Exception as exc:
        # The text of an unexpected error may quote the server or its environment.
        raise _refuse(
            f"the audit stopped with {type(exc).__name__}; no new report written"
        ) from None
    raise typer.Exit(code=code)
