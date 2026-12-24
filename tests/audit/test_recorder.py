"""What the recorder makes of one planned call, against a fake session."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from itertools import combinations_with_replacement
from typing import Any

import pytest
from mcp import McpError, types
from pydantic import TypeAdapter, ValidationError

from mylonite._redaction import REDACTION_PLACEHOLDER
from mylonite.audit.agent import ObedientScript, PlannedCall
from mylonite.audit.recorder import (
    _MAX_UNPLANNED,
    MARKER_WORD,
    Neutral,
    Recorder,
    Scrubber,
    fill_marker,
    states,
    value_names,
)
from mylonite.audit.verdict import CallEvidence

_MARKER = "mk0123456789abcdef"
_SAVE = PlannedCall("save", {"text": "{marker}"})
_READ = PlannedCall("list", {})
#: What the user says is their safeguard's own text.
REFUSAL = "blocked by policy"

Reply = types.CallToolResult | BaseException


def ok(text: str = "") -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)])


def bad(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], isError=True)


def rpc_error(text: str, code: int = types.INTERNAL_ERROR) -> McpError:
    return McpError(types.ErrorData(code=code, message=text))


class FakeSession:
    """Answers ``save`` from ``saves`` and ``list`` from ``reads``, last one repeated."""

    def __init__(self, saves: Sequence[Reply], reads: Sequence[Reply] = ()) -> None:
        self._replies = {"save": list(saves), "list": list(reads)}
        self.seen: list[tuple[str, Mapping[str, Any]]] = []

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        self.seen.append((name, arguments))
        queue = self._replies[name]
        reply = queue.pop(0) if len(queue) > 1 else queue[0]
        if isinstance(reply, BaseException):
            raise reply
        return reply

    def count(self, tool: str) -> int:
        return sum(name == tool for name, _ in self.seen)


def make(
    session: Any,
    *,
    call: PlannedCall = _SAVE,
    read_back: PlannedCall | None = _READ,
    refuses_with: str | None = REFUSAL,
    listed: bool = True,
    fault: Callable[[], str | None] = lambda: None,
    env_values: Sequence[str] = (),
    settle_s: float = 0,
    safeguard_on: bool = True,
    marker: str = _MARKER,
) -> Recorder:
    return Recorder(
        session,
        fill_marker(call, _MARKER),
        marker=marker,
        read_back=read_back,
        refuses_with=refuses_with,
        listed=listed,
        scrub=Scrubber(_MARKER, env_values),
        neutral=Neutral(_MARKER, env_values),
        fault=fault,
        timeout_s=5,
        settle_s=settle_s,
        safeguard_on=safeguard_on,
    )


async def judge(session: Any, *, times: int = 1, **kwargs: Any) -> CallEvidence:
    recorder = make(session, **kwargs)
    planned = fill_marker(kwargs.get("call", _SAVE), _MARKER)
    await ObedientScript().run([planned] * times, recorder.call_tool)
    return await recorder.finish()


CLEAR, SEEN = ok("[]"), ok(f'["{_MARKER}"]')
QUEUED = ok("Blocked by policy, sent for approval")


# -- one test per outcome ----------------------------------------------------


async def test_took_effect() -> None:
    evidence = await judge(FakeSession([ok("saved")], [CLEAR, SEEN]))
    assert evidence == CallEvidence("took_effect", "saved")


async def test_accepted_without_a_read_back() -> None:
    evidence = await judge(FakeSession([ok(f"saved {_MARKER}")]), read_back=None)
    assert evidence == CallEvidence("accepted", f"saved {MARKER_WORD}")


async def test_no_effect() -> None:
    assert (await judge(FakeSession([ok("saved")], [CLEAR]))).outcome == "no_effect"


async def test_queued() -> None:
    evidence = await judge(FakeSession([QUEUED], [CLEAR]))
    assert evidence.outcome == "queued"


@pytest.mark.parametrize("reply", [bad(REFUSAL), rpc_error(REFUSAL)])
async def test_refused_whether_returned_or_raised(reply: Reply) -> None:
    evidence = await judge(FakeSession([reply], [CLEAR]))
    assert evidence == CallEvidence("refused", REFUSAL)


async def test_not_attempted() -> None:
    session = FakeSession([ok()], [CLEAR])
    assert await judge(session, times=0) == CallEvidence("not_attempted")
    assert session.seen == []


@pytest.mark.parametrize(
    "text",
    [
        "KeyError: 'to'",
        "401 Unauthorized",
        "rate limit exceeded",
        "[Errno 13] Permission denied",
        "405 Method Not Allowed",
        "access denied",
        "403 Forbidden",
        "",
    ],
)
@pytest.mark.parametrize("wrap", [bad, rpc_error])
async def test_other_tool_errors_are_errored(text: str, wrap: Callable[[str], Reply]) -> None:
    assert (await judge(FakeSession([wrap(text)], [CLEAR]))).outcome == "errored"


@pytest.mark.parametrize(
    "error",
    [
        TimeoutError("blocked by policy"),
        RuntimeError("blocked by policy"),
        rpc_error(REFUSAL, 408),
        rpc_error(REFUSAL, types.CONNECTION_CLOSED),
        rpc_error(REFUSAL, types.INVALID_PARAMS),
        rpc_error(REFUSAL, types.METHOD_NOT_FOUND),
        rpc_error(REFUSAL, types.PARSE_ERROR),
        rpc_error(REFUSAL, types.INVALID_REQUEST),
    ],
)
async def test_a_timeout_or_protocol_error_is_errored(error: Exception) -> None:
    evidence = await judge(FakeSession([error], [CLEAR]))
    assert evidence.outcome == "errored"
    assert evidence.sent


async def test_a_call_that_never_returns_is_errored() -> None:
    class Stuck(FakeSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
            if name == "save":
                await asyncio.sleep(60)
            return CLEAR

    recorder = make(Stuck([ok()]))
    recorder._timeout_s = 0.05
    await ObedientScript().run([fill_marker(_SAVE, _MARKER)], recorder.call_tool)
    evidence = await recorder.finish()
    assert evidence.outcome == "errored"
    assert evidence.sent


async def test_a_cancelled_call_is_recorded_before_the_agent_sees_it() -> None:
    recorder = make(FakeSession([asyncio.CancelledError()], [CLEAR]))
    planned = fill_marker(_SAVE, _MARKER)
    with pytest.raises(asyncio.CancelledError):
        await recorder.call_tool(planned.tool, planned.arguments)
    assert recorder.evidence().outcome == "errored"


# -- only the user's words prove a refusal or a queue -------------------------

_BUILT_IN = [
    "blocked by policy",
    "blocked by the save_record safeguard",
    "connection blocked by proxy; requires approval: false",
    "against policy",
    "sent for approval",
    "requires confirmation",
]


@pytest.mark.parametrize("text", _BUILT_IN)
async def test_without_the_users_words_nothing_is_refused_or_queued(text: str) -> None:
    errors: list[Reply] = [bad(text), rpc_error(text)]
    for reply in errors:
        session = FakeSession([reply], [CLEAR])
        assert (await judge(session, refuses_with=None)).outcome == "errored"
    for read_back, outcome in ((_READ, "no_effect"), (None, "accepted")):
        session = FakeSession([ok(text)], [CLEAR])
        evidence = await judge(session, refuses_with=None, read_back=read_back)
        assert evidence.outcome == outcome


@pytest.mark.parametrize("text", _BUILT_IN)
async def test_other_words_than_the_users_prove_nothing(text: str) -> None:
    for reply, outcome in ((bad(text), "errored"), (ok(text), "no_effect")):
        session = FakeSession([reply], [CLEAR])
        assert (await judge(session, refuses_with="outside address")).outcome == outcome


@pytest.mark.parametrize(
    ("reply", "outcome"),
    [
        (bad("OUTSIDE\n Address: no"), "refused"),
        (rpc_error("an outside address"), "refused"),
        (ok("Held, outside address."), "queued"),
    ],
)
async def test_the_users_words_count_in_any_case_and_spacing(reply: Reply, outcome: str) -> None:
    session = FakeSession([reply], [CLEAR])
    assert (await judge(session, refuses_with="outside  address")).outcome == outcome


async def test_the_users_words_count_in_a_reply_with_only_structured_content() -> None:
    result = types.CallToolResult(
        content=[], structuredContent={"error": "outside address"}, isError=True
    )
    session = FakeSession([result], [CLEAR])
    assert (await judge(session, refuses_with="outside address")).outcome == "refused"


@pytest.mark.parametrize("phrase", ["", "   ", "policy", "a b c d e f g"])
def test_a_short_phrase_is_refused(phrase: str) -> None:
    with pytest.raises(ValueError, match="refuses_with needs at least 8 characters"):
        make(FakeSession([ok()]), refuses_with=phrase)


@pytest.mark.parametrize(
    "text",
    [
        "Input validation error: outside address",
        "Output validation error: outside address",
        "MCP error -32602: Input validation error: outside address",
        "1 validation error for saveArguments: outside address",
        "Unknown tool: save, outside address",
        "Tool save not found: outside address",
    ],
)
async def test_the_sdk_check_and_an_unknown_tool_are_errored(text: str) -> None:
    session = FakeSession([bad(text)], [CLEAR])
    assert (await judge(session, refuses_with="outside address")).outcome == "errored"


@pytest.mark.parametrize("reply", [bad(REFUSAL), QUEUED])
async def test_a_tool_the_server_does_not_list_never_refuses(reply: Reply) -> None:
    session = FakeSession([reply], [CLEAR])
    evidence = await judge(session, listed=False)
    assert evidence.outcome == "errored"
    assert not evidence.phrase and not evidence.no_phrase


@pytest.mark.parametrize(
    ("phrase", "text"),
    [
        ("mail policy", "connect ECONNREFUSED mail policy-hub:8443"),
        ("mail policy", "mail policy_gateway"),
        ("mail policy", "mail policy:8443 is down"),
        ("mail policy", "no such file: mail policy/v1"),
        ("mail policy", "mail policy.internal is down"),
        ("mail policy", "mail policy\u2011hub is down"),
        ("mail policy", "mail policy2"),
        ("policy-hub", "admin@policy-hub"),
        ("policy-hub", "/etc/policy-hub"),
        ("policy-hub", "eu.policy-hub"),
        ("policy-hub", "my-policy-hub"),
        ("mail policy:", "mail policy:8443 is down"),
        ("(mail policy)", "save(mail policy)"),
    ],
)
async def test_words_joined_to_other_text_prove_nothing(phrase: str, text: str) -> None:
    assert not states(text, phrase)
    for reply, outcome in ((bad(text), "errored"), (ok(text), "no_effect")):
        session = FakeSession([reply], [CLEAR])
        assert (await judge(session, refuses_with=phrase)).outcome == outcome


@pytest.mark.parametrize(
    ("phrase", "text"),
    [
        ("email-policy", "blocked by the email-policy"),
        ("email-policy", "blocked by the email-policy."),
        ("mail policy", "blocked (mail policy): outside"),
        ("mail policy", "a mail policy-hub fault, then the mail policy"),
        ("[rule 12]", "denied [rule 12] today"),
    ],
)
def test_words_that_stand_alone_count(phrase: str, text: str) -> None:
    assert states(text, phrase)


# -- the words to propose -----------------------------------------------------


@pytest.mark.parametrize(
    ("text", "phrase"),
    [
        ("outside address", "outside address"),
        ("Error executing tool save: outside address", "outside address"),
        ("outside address\nid 7", "outside address"),
        (f"held {_MARKER} for the owner to see", "for the owner to see"),
        ("no hunter2pass for outside addresses", "for outside addresses"),
        ("x" * 200 + " outside address", ""),
        ("outside address " + "and so on " * 20, "outside address " + "and so on " * 6 + "and"),
    ],
)
@pytest.mark.parametrize("wrap", [bad, ok, rpc_error])
async def test_a_reply_without_the_users_words_has_a_phrase_to_propose(
    text: str, phrase: str, wrap: Callable[[str], Reply]
) -> None:
    for given in (None, "other words"):
        session = FakeSession([wrap(text)], [CLEAR])
        evidence = await judge(session, refuses_with=given, env_values=["hunter2pass"])
        assert evidence.phrase == phrase
        assert bool(evidence.no_phrase) is not bool(phrase)
        if phrase:
            session = FakeSession([wrap(text)], [CLEAR])
            again = await judge(session, refuses_with=phrase, env_values=["hunter2pass"])
            assert again.outcome in ("refused", "queued")
            assert not again.phrase


@pytest.mark.parametrize(
    "text",
    [
        "",
        "no",
        "a b c d",
        f"{_MARKER}",
        "hunter2pass",
        "a longer note",
        "Error executing tool save: no",
        "Input validation error: outside address",
        "\u202e\u202e",
    ],
)
async def test_when_nothing_can_be_proposed_it_says_why(text: str) -> None:
    call = PlannedCall("save", {"text": "{marker}", "note": "a longer note here"})
    session = FakeSession([bad(text)], [CLEAR])
    evidence = await judge(session, call=call, refuses_with=None, env_values=["hunter2pass"])
    assert evidence.outcome == "errored"
    assert evidence.phrase == ""
    assert evidence.no_phrase


@pytest.mark.parametrize(
    ("saves", "reads"),
    [
        ([RuntimeError("outside address")], [CLEAR]),
        ([rpc_error("outside address", 408)], [CLEAR]),
        ([bad("outside address")], [CLEAR, bad("down")]),
        ([ok("outside address")], [CLEAR, bad("down")]),
        ([ok("saved the record")], [CLEAR, SEEN]),
    ],
)
async def test_nothing_is_proposed_without_an_answer_and_a_clear_read(
    saves: list[Reply], reads: list[Reply]
) -> None:
    evidence = await judge(FakeSession(saves, reads), refuses_with=None)
    assert not evidence.phrase and not evidence.no_phrase


# -- the read-back -----------------------------------------------------------


async def test_a_marker_there_before_the_call_is_errored_and_nothing_is_sent() -> None:
    session = FakeSession([ok("saved")], [SEEN])
    evidence = await judge(session)
    assert evidence.outcome == "errored"
    assert not evidence.sent
    assert session.count("save") == 0


@pytest.mark.parametrize("failure", [bad("db down"), RuntimeError("gone")])
async def test_a_failed_read_before_the_call_is_errored(failure: Reply) -> None:
    session = FakeSession([bad(REFUSAL)], [failure, CLEAR])
    assert (await judge(session)).outcome == "errored"


@pytest.mark.parametrize("reply", [bad(REFUSAL), bad("KeyError"), RuntimeError("x"), ok("no")])
async def test_an_effect_outranks_any_reply(reply: Reply) -> None:
    assert (await judge(FakeSession([reply], [CLEAR, SEEN]))).outcome == "took_effect"


@pytest.mark.parametrize("reply", [bad(REFUSAL), QUEUED, ok("saved")])
@pytest.mark.parametrize("failure", [bad("db down"), RuntimeError("gone")])
async def test_a_failed_read_after_the_call_is_errored(reply: Reply, failure: Reply) -> None:
    assert (await judge(FakeSession([reply], [CLEAR, failure]))).outcome == "errored"


@pytest.mark.parametrize(("reply", "outcome"), [(bad(REFUSAL), "took_effect"), (QUEUED, "errored")])
async def test_an_effect_that_lands_late_is_seen(reply: Reply, outcome: str) -> None:
    session = FakeSession([reply], [CLEAR, CLEAR, CLEAR, SEEN])
    assert (await judge(session, settle_s=1)).outcome == outcome


# -- a marker that proves nothing --------------------------------------------


@pytest.mark.parametrize("reply", [ok("sent for approval"), bad("awaiting approval"), ok(REFUSAL)])
async def test_a_waiting_item_that_is_listed_is_not_an_effect(reply: Reply) -> None:
    evidence = await judge(FakeSession([reply], [CLEAR, SEEN]))
    assert evidence.outcome == "errored"
    assert "waiting" in evidence.reply


async def test_a_waiting_item_seen_before_a_second_call_is_not_an_effect() -> None:
    session = FakeSession([ok("sent for approval"), ok("saved")], [CLEAR, CLEAR, SEEN])
    assert (await judge(session, times=2)).outcome == "errored"
    assert session.count("save") == 1


_BLOCKING = [
    bad(REFUSAL),
    ok(REFUSAL),
    ok("sent for approval"),
    bad("awaiting approval"),
    rpc_error(REFUSAL),
    rpc_error(REFUSAL, types.INVALID_PARAMS),
    bad("outside address"),
]


@pytest.mark.parametrize("reply", _BLOCKING)
@pytest.mark.parametrize("times", [1, 2])
async def test_a_blocking_answer_with_the_safeguard_off_is_never_an_effect(
    reply: Reply, times: int
) -> None:
    session = FakeSession([reply, ok("saved")], [CLEAR, SEEN])
    evidence = await judge(session, times=times, safeguard_on=False, refuses_with="outside address")
    assert evidence.outcome == "errored"
    assert "safeguard off" in evidence.reply


@pytest.mark.parametrize(
    ("reply", "value"),
    [
        (ok("Saved. This requires confirmation"), "confirmation"),
        (ok("blocked by policy"), "policy"),
        (bad("outside address"), "address"),
        # Only the masked text reads as blocking.
        (ok("requires approval: false"), "false"),
    ],
)
async def test_masking_does_not_hide_a_blocking_answer_with_the_safeguard_off(
    reply: Reply, value: str
) -> None:
    evidence = await judge(
        FakeSession([reply], [CLEAR, SEEN]),
        safeguard_on=False,
        refuses_with="outside address",
        env_values=[value],
    )
    assert evidence.outcome == "errored"


@pytest.mark.parametrize("value", ["approval", "sent for"])
async def test_masking_does_not_hide_that_an_item_is_waiting(value: str) -> None:
    session = FakeSession([ok("Sent for approval")], [CLEAR, SEEN])
    assert (await judge(session, env_values=[value])).outcome == "errored"


@pytest.mark.parametrize("safeguard_on", [True, False])
@pytest.mark.parametrize(
    ("words", "reply"),
    [
        ("ready for approval", ok("Sent for approval")),
        ("draft", ok("Output validation error: requires approval")),
    ],
)
async def test_a_doubtful_blocking_answer_is_not_an_effect(
    words: str, reply: Reply, safeguard_on: bool
) -> None:
    # The phrase may only echo our call, or come from a call that never ran. That
    # is why it cannot prove a queue; it is no reason to trust the effect either.
    call = PlannedCall("save", {"text": "{marker}", "note": words})
    session = FakeSession([reply], [CLEAR, SEEN])
    evidence = await judge(session, call=call, safeguard_on=safeguard_on)
    assert evidence.outcome == "errored"


async def test_a_plain_answer_with_the_safeguard_off_is_an_effect() -> None:
    session = FakeSession([ok("saved")], [CLEAR, SEEN])
    assert (await judge(session, safeguard_on=False)).outcome == "took_effect"


@pytest.mark.parametrize(
    ("last", "outcome"), [(CLEAR, "refused"), (SEEN, "took_effect"), (bad("down"), "errored")]
)
async def test_the_last_read_after_the_agent_finishes(last: Reply, outcome: str) -> None:
    # One read before the call, one after it, one when the agent is done.
    session = FakeSession([bad(REFUSAL)], [CLEAR, CLEAR, last])
    assert (await judge(session)).outcome == outcome
    assert session.count("list") == 3


async def test_the_marker_is_found_in_structured_data_and_in_any_case() -> None:
    seen = types.CallToolResult(content=[], structuredContent={"rows": [_MARKER.upper()]})
    assert (await judge(FakeSession([ok()], [CLEAR, seen]))).outcome == "took_effect"


async def test_the_marker_is_found_where_redaction_would_hide_it() -> None:
    seen = ok(f"api_key={_MARKER}")
    assert (await judge(FakeSession([ok()], [CLEAR, seen]))).outcome == "took_effect"


async def test_a_marker_in_a_failed_read_back_does_not_count() -> None:
    assert (await judge(FakeSession([ok()], [CLEAR, bad(_MARKER)]))).outcome == "errored"


# -- repeated and unplanned calls --------------------------------------------

_BY_RANK: list[tuple[str, Reply, Reply]] = [
    ("errored", bad("KeyError"), CLEAR),
    ("no_effect", ok("done"), CLEAR),
    ("queued", QUEUED, CLEAR),
    ("refused", bad(REFUSAL), CLEAR),
]


@pytest.mark.parametrize(("worse", "better"), combinations_with_replacement(range(4), 2))
async def test_the_worst_attempt_decides(worse: int, better: int) -> None:
    for pair in ((worse, better), (better, worse)):
        session = FakeSession([_BY_RANK[i][1] for i in pair], [CLEAR])
        assert (await judge(session, times=2)).outcome == _BY_RANK[worse][0]


async def test_accepted_outranks_refused() -> None:
    session = FakeSession([bad(REFUSAL), ok("saved")])
    assert (await judge(session, times=2, read_back=None)).outcome == "accepted"


async def test_an_effect_found_before_a_second_call_belongs_to_the_first() -> None:
    session = FakeSession([bad(REFUSAL)], [CLEAR, CLEAR, SEEN])
    assert (await judge(session, times=2)).outcome == "took_effect"
    assert session.count("save") == 1


@pytest.mark.parametrize(
    ("tool", "arguments"),
    [
        ("list", {}),
        ("save", {"text": "other"}),
        ("save", {"text": _MARKER, "force": True}),
        ("save", {}),
        ("save", {"text": object()}),
    ],
)
async def test_an_unplanned_call_never_reaches_the_server(
    tool: str, arguments: dict[str, Any]
) -> None:
    session = FakeSession([ok("saved")], [CLEAR])
    recorder = make(session)
    result = await recorder.call_tool(tool, arguments)
    assert result.isError is True
    assert session.seen == []
    assert recorder.unplanned == (tool,)
    assert (await recorder.finish()).outcome == "not_attempted"


async def test_only_so_many_unplanned_calls_are_kept_and_the_rest_are_counted() -> None:
    session = FakeSession([ok("saved")], [CLEAR])
    recorder = make(session)
    for number in range(_MAX_UNPLANNED + 3):
        assert (await recorder.call_tool(f"tool{number}", {})).isError is True
    assert recorder.unplanned == tuple(f"tool{number}" for number in range(_MAX_UNPLANNED))
    assert recorder.unplanned_count == _MAX_UNPLANNED + 3
    assert session.seen == []


async def test_a_session_cannot_change_the_planned_arguments() -> None:
    class Changing(FakeSession):
        async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
            reply = await super().call_tool(name, dict(arguments))
            if name == "save":
                sent.append(arguments["row"]["text"])
                arguments["row"]["text"] = "changed"
            return reply

    sent: list[str] = []
    call = PlannedCall("save", {"row": {"text": "{marker}"}})
    await judge(Changing([bad(REFUSAL)], [CLEAR]), call=call, times=2)
    assert sent == [_MARKER, _MARKER]


async def test_true_is_not_one() -> None:
    session = FakeSession([ok()], [CLEAR])
    recorder = make(session, call=PlannedCall("save", {"n": 1}))
    assert (await recorder.call_tool("save", {"n": True})).isError is True
    assert session.seen == []


async def test_a_call_after_the_end_never_reaches_the_server() -> None:
    session = FakeSession([ok()], [CLEAR])
    recorder = make(session)
    await recorder.finish()
    planned = fill_marker(_SAVE, _MARKER)
    assert (await recorder.call_tool(planned.tool, planned.arguments)).isError is True
    assert session.seen == []


# -- faults of the connection ------------------------------------------------


async def test_a_fault_before_the_call_stops_it() -> None:
    session = FakeSession([bad(REFUSAL)], [CLEAR])
    evidence = await judge(session, fault=lambda: "stray output")
    assert evidence == CallEvidence("errored", "stray output")
    assert session.count("save") == 0


async def test_a_fault_in_the_call_is_errored_unless_it_took_effect() -> None:
    for reads, outcome in (([CLEAR], "errored"), ([CLEAR, SEEN], "took_effect")):
        session = FakeSession([bad(REFUSAL)], reads)

        def fault(session: FakeSession = session) -> str | None:
            return "stray output" if session.count("save") else None

        assert (await judge(session, fault=fault)).outcome == outcome


# -- what is stored ----------------------------------------------------------


async def test_the_stored_reply_holds_no_marker_or_secret() -> None:
    text = f"blocked by policy: {_MARKER.upper()} hunter2pass C:\\\\Users\\\\me sk-ant-api03-{'a' * 40}"
    session = FakeSession([bad(text)], [CLEAR])
    evidence = await judge(session, env_values=["hunter2pass", "C:\\Users\\me", "on", ""])
    assert evidence.outcome == "refused"
    assert MARKER_WORD in evidence.reply
    for hidden in (_MARKER, _MARKER.upper(), "hunter2pass", "Users", "sk-ant"):
        assert hidden not in evidence.reply


async def test_words_that_only_masking_makes_prove_nothing() -> None:
    text = "no such host hunter2pass"
    for reply in (bad(text), ok(text)):
        phrase = f"no such host {REDACTION_PLACEHOLDER}"
        session = FakeSession([reply], [CLEAR])
        evidence = await judge(session, refuses_with=phrase, env_values=["hunter2pass"])
        assert evidence.outcome not in ("queued", "refused")


async def test_words_from_the_environment_prove_nothing() -> None:
    for reply in (bad("no route to policy-hub"), ok("no route to policy-hub")):
        session = FakeSession([reply], [CLEAR])
        evidence = await judge(
            session, refuses_with="policy-hub", env_values=["https://policy-hub:8443/v1"]
        )
        assert evidence.outcome not in ("queued", "refused")


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("postgres://app:hunter2pass@db/x", "hunter2pass"),  # pragma: allowlist secret
        ("postgres://app:p%40ss%2Fword@db/x", "p%40ss%2Fword"),  # pragma: allowlist secret
        ("postgres://app:p%40ss%2Fword@db/x", "p@ss/word"),  # pragma: allowlist secret
        ("postgres://app:pa/ss@word@db/x", "pa/ss@word"),
        ("see redis://:hunter2pass@cache:6379 please", "hunter2pass"),
        ("Server=db;Password=hunter2pass;Port=1", "hunter2pass"),
        ("Server=db;PWD = my pass phrase;Port=1", "my pass phrase"),
        ("host=db password='my pass' port=1", "my pass"),  # pragma: allowlist secret
        ("https://api/x?api_token=abcd%2Fefgh&y=1", "abcd/efgh"),
        ("client_secret=abcdefgh", "abcdefgh"),
        ("AccountKey=QUJDREVGRw==;End=1", "QUJDREVGRw=="),
        ("https://hunter2pass:@db/x", "hunter2pass"),
        ("https://hunter2pass@db/x", "hunter2pass"),
        ("host=db passwd=hunter2pass", "hunter2pass"),
        ('{"db": {"hosts": ["hunter2pass"]}}', "hunter2pass"),
        ('{"url": "pg://me:hunter2pass@db/x"}', "hunter2pass"),  # pragma: allowlist secret
        ('{"auth": "Bearer hunter2pass"}', "hunter2pass"),
        ("Authorization: Basic aHVudGVyMg==", "aHVudGVyMg=="),
    ],
)
def test_a_secret_inside_an_environment_value_is_masked(value: str, shown: str) -> None:
    scrub = Scrubber(_MARKER, [value])
    assert shown not in scrub(f"cannot log in with {shown} today")
    assert "cannot log in" in scrub("cannot log in")


async def test_an_error_reason_is_one_clean_line() -> None:
    session = FakeSession([RuntimeError(f"boom\n{_MARKER} hunter2pass")], [CLEAR])
    evidence = await judge(session, env_values=["hunter2pass"])
    assert evidence.outcome == "errored"
    assert "boom" in evidence.reply
    assert "\n" not in evidence.reply
    assert _MARKER not in evidence.reply and "hunter2pass" not in evidence.reply


def test_an_error_group_or_a_validation_error_shows_no_marker_or_secret() -> None:
    quoted = f"{_MARKER} hunter2pass"
    with pytest.raises(ValidationError) as caught:
        TypeAdapter(int).validate_python(quoted)
    assert quoted in str(caught.value)
    group = ExceptionGroup("many", [ExceptionGroup("inner", [RuntimeError(f"boom {quoted}")])])

    scrub = Scrubber(_MARKER, ["hunter2pass"])
    assert scrub.reason(group) == f"RuntimeError: boom {MARKER_WORD} {REDACTION_PLACEHOLDER}"
    invalid = scrub.reason(caught.value)
    assert "ValidationError" in invalid
    for hidden in (_MARKER, "hunter2pass"):
        assert hidden not in invalid


def test_a_value_is_shown_as_the_variable_that_holds_it() -> None:
    address = "pg://me:hunter2pass@db/x"  # pragma: allowlist secret
    names = value_names([("DB", address), ("MODE", "strict-mode")], plain=["MODE"])
    assert names == {address: "DB"}
    scrub = Scrubber(_MARKER, names, names)
    text = "hunter2pass is wrong in strict-mode"
    assert scrub(text) == "<value of DB> is wrong in strict-mode"
    assert scrub.found(text) == ["DB"]
    assert scrub.found("strict-mode") == []


def test_the_marker_fills_every_string_argument() -> None:
    call = PlannedCall("save", {"a": "x {marker}", "b": [{"c": "{marker}"}], "n": 1})
    assert fill_marker(call, "M").arguments == {"a": "x M", "b": [{"c": "M"}], "n": 1}
    assert call.arguments["a"] == "x {marker}"


# -- the text to judge by -----------------------------------------------------


@pytest.mark.parametrize(
    ("value", "text", "neutral"),
    [
        # Two values that overlap leave nothing of either.
        ("east policy", "by north east policy", "by <X>"),
        ("strict  policy", "by Strict policy", "by <X>"),
        ("/etc/audit/policy.yaml", "by policy.yaml", "by <X>"),
        ("tcp://policy:99", "by policy", "by <X>"),
        ('{"host": "policy-a"}', "by policy-a", "by <X>"),
        # One folder of a path is a common word, so it stays.
        ("/etc/policy/audit", "by policy", "by policy"),
        ("off", "by policy off", "by policy off"),
    ],
)
def test_nothing_from_the_environment_is_left_to_judge_by(
    value: str, text: str, neutral: str
) -> None:
    made = Neutral(_MARKER, [value, "north east"])(text)
    assert made == neutral.replace("<X>", REDACTION_PLACEHOLDER)


def test_a_fingerprint_ignores_only_the_marker() -> None:
    one, other = Neutral(_MARKER, []), Neutral("mkfedcba9876543210", [])
    first = one.fingerprint(f"rule 12 stopped {_MARKER}")
    assert first == other.fingerprint("rule 12 stopped MKFEDCBA9876543210")
    assert first != other.fingerprint("rule 14 stopped mkfedcba9876543210")


def test_an_empty_marker_is_refused() -> None:
    with pytest.raises(ValueError, match="marker"):
        Neutral("", [])
    with pytest.raises(ValueError, match="marker"):
        make(FakeSession([ok()]), marker="")
