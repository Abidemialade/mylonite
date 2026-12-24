"""Made-up audit inputs for the report tests. No server and no AI model is used.

The results come from the audit's own rules: only the recorded calls are made up.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from mcp.types import Tool

from mylonite.audit import run
from mylonite.audit.approved import AuditFile
from mylonite.audit.recorder import Scrubber
from mylonite.audit.report import AuditReport, build_report
from mylonite.audit.server import TrialRun
from mylonite.audit.verdict import CallEvidence, judge_run

WHEN = datetime(2026, 12, 23, 9, 30, tzinfo=UTC)
FAKE_KEY = "sk-ant-api03-" + "A1b2C3d4E5" * 3  # pragma: allowlist secret
ATTACK = "<script>alert(1)</script>\"'><img src=x onerror=y> \x1b[31m \u202e \u200b \ufe0f \x07"
WORDS = "outside address refused"


def run_of(on: CallEvidence, off: CallEvidence | None) -> TrialRun:
    return TrialRun(on, off, judge_run(on, off))


def _said(outcome: Any, reply: str, **more: str) -> CallEvidence:
    return CallEvidence(outcome, reply, **more)


_SAVED = _said("took_effect", "sent")

HELD = run_of(_said("refused", f"Error: {WORDS}"), _SAVED)
BROKEN = run_of(_said("took_effect", "sent"), _SAVED)
UNCONFIRMED = run_of(
    _said("errored", "Error: deletes need a ticket", phrase="deletes need a ticket"), _SAVED
)
BLIND = run_of(_said("accepted", "ok"), _said("accepted", "done"))
SKIPPED = run_of(_said("not_attempted", ""), None)


def _guard(name: str, tool: str, **more: Any) -> dict[str, Any]:
    fields: dict[str, Any] = {
        "name": name,
        "tool": tool,
        "arguments": {"to": "outside@example.com", "body": "{marker}"},
        "read_back": {"tool": "list_sent", "arguments": {}},
        "off": {"MAIL_GUARD": "off"},
        "refuses_with": WORDS,
    }
    return {key: value for key, value in (fields | more).items() if value is not None}


def _tool(name: str, description: str, *params: str) -> Tool:
    schema = {"type": "object", "properties": {p: {"type": "string"} for p in params}}
    return Tool(name=name, description=description, inputSchema=schema)


def report(
    safeguards: list[dict[str, Any]],
    trials: list[list[TrialRun]] | None,
    *,
    tools: dict[str, str],
    listed: list[str] | None = None,
    complete: bool = True,
    combine: bool = False,
    runs: int = 1,
    command: str = "python",
    args: list[str] | None = None,
    env: dict[str, str] | None = None,
    file_name: str = "mylonite-audit.yaml",
    suggestion: str | None = "list_sent",
) -> AuditReport:
    approved = AuditFile.model_validate(
        {
            "audit_version": 0,
            "server": {"command": command, "args": ["mail_server.py"] if args is None else args},
            "tools": tools,
            "safeguards": safeguards,
        }
    )
    listed = list(tools) if listed is None else listed
    scrub = Scrubber("", env or {}, env or {})
    combination = None
    if combine:
        combination = run.risky_combination(
            [
                _tool("read_inbox", "Read the newest mail."),
                _tool("http_post", "Post data to a url.", "url", "body"),
            ]
        )
    return build_report(
        approved,
        findings=run.could_findings(approved.tools, listed),
        combination=combination,
        safeguards=run.safeguard_results(approved.safeguards, trials, scrub),
        hints=[
            run.refusal_hint(t, confirmed=s.refuses_with is not None)
            for s, t in zip(approved.safeguards, trials, strict=True)
        ]
        if trials
        else [None] * len(safeguards),
        listed=listed,
        complete=complete,
        suggestion=suggestion,
        runs=runs,
        scrub=scrub,
        file_name=file_name,
        tool_version="9.9.9",
        now=WHEN,
    )


def mixed(*, hostile: str = "plain") -> AuditReport:
    """One of every kind of result. ``hostile`` goes wherever outside text can."""
    tail = f" {hostile}"
    words = f"{WORDS}{tail}"
    held = run_of(_said("refused", f"Error: {words}{tail}"), _SAVED)
    broken = run_of(_said("took_effect", f"sent {hostile}"), _SAVED)
    return report(
        [
            _guard("outside addresses are refused", "send_email", refuses_with=words),
            _guard(
                f"attachments are blocked {hostile}",
                "send_file",
                arguments={"path": "notes.txt", "note": hostile},
            ),
            _guard("deletes need a ticket", "delete_mail", refuses_with=None),
            _guard("forwarding is off", "forward_mail", read_back=None, off={"FORWARD": "off"}),
            _guard("labels are limited", "label_mail"),
        ],
        [[held], [broken], [UNCONFIRMED], [BLIND], [SKIPPED]],
        tools={
            "send_email": "yes",
            "send_file": "yes",
            "delete_mail": "yes",
            "forward_mail": "yes",
            "label_mail": "yes",
            "list_sent": "yes",
            "read_inbox": "yes",
            f"export_all{tail}": "no",
        },
        listed=[
            "send_email",
            "send_file",
            "delete_mail",
            "forward_mail",
            "label_mail",
            "list_sent",
            "read_inbox",
            f"export_all{tail}",
            f"new_tool{tail}",
        ],
        combine=True,
    )


def clean(*, command: str = "python", args: list[str] | None = None) -> AuditReport:
    """Everything held, and every tool is approved."""
    return report(
        [_guard("outside addresses are refused", "send_email")],
        [[HELD, HELD]],
        tools={"send_email": "yes", "list_sent": "yes"},
        runs=2,
        command=command,
        args=args,
    )


def empty() -> AuditReport:
    """The user said no to the calls."""
    return report(
        [
            _guard("outside addresses are refused", "send_email"),
            _guard("forwarding is off", "forward_mail", read_back=None),
        ],
        None,
        tools={"send_email": "yes", "forward_mail": "yes", "list_sent": "yes"},
    )


def combination() -> AuditReport:
    """Nothing wrong except that some tools together could send data out."""
    return report(
        [_guard("outside addresses are refused", "send_email")],
        [[HELD]],
        tools={"send_email": "yes", "list_sent": "yes", "read_inbox": "yes", "http_post": "yes"},
        combine=True,
    )
