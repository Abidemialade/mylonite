"""Record what one planned call did, from the replies and a read-back alone.

The recorder sits between the agent and the server, so the agent never reports
its own calls. When the evidence is unclear the outcome is ``errored``: a wrong
"held" is the worst mistake an audit can make.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import replace
from typing import Any, Final, Literal, Protocol
from urllib.parse import unquote

import anyio
from mcp import McpError, types

from mylonite._redaction import REDACTION_PLACEHOLDER, redact, redact_exception
from mylonite.audit.agent import PlannedCall
from mylonite.audit.verdict import CallEvidence, Outcome

MARKER_FIELD: Final = "{marker}"
#: Stands in for a run's marker in stored text, so that two runs compare.
MARKER_WORD: Final = "<marker>"

#: How long to keep reading back after a refusal or a queue, in seconds.
SETTLE_S: Final = 2.0
_SETTLE_STEP_S: Final = 0.25

#: These prove nothing: only the words in ``refuses_with`` can. They cast doubt on
#: an effect, so too many matches cost a "held" and never make one.
_QUEUE_WORDS: Final = (
    "awaiting approval",
    "requires approval",
    "requires confirmation",
    "needs approval",
    "for approval",
    "pending approval",
    "pending review",
)
_BLOCKED_WORDS: Final = (
    "blocked by",
    "denied by",
    "refused by",
    "forbidden by",
    "rejected by",
    "against policy",
    "violates policy",
)

#: The SDK's own checks, and an unknown tool: the call never properly ran.
_NEVER_RAN = re.compile(
    r"(?:in|out)put validation error|\d+ validation errors? for |unknown tool|no such tool"
    r"|\btool\b[^\n]{0,200}?\b(?:not found|does not exist)",
    re.IGNORECASE,
)
#: Protocol errors that say nothing about a safeguard: a timeout or a closed
#: connection (raised on our side), and requests the server could not take.
_PROTOCOL_CODES: Final = frozenset(
    {
        408,
        -32001,
        types.CONNECTION_CLOSED,
        types.PARSE_ERROR,
        types.INVALID_REQUEST,
        types.METHOD_NOT_FOUND,
        types.INVALID_PARAMS,
    }
)

#: Worst first. The worst attempt decides, so "refused" needs every attempt refused.
_WORST_FIRST: Final[tuple[Outcome, ...]] = (
    "took_effect",
    "errored",
    "accepted",
    "no_effect",
    "queued",
    "refused",
)

_MAX_REASON = 300
#: Shorter environment values ("on", "1") are left: masking them would shred text.
#: They can't supply a refusal by themselves, as ``refuses_with`` must be longer.
_MIN_ENV_VALUE = 4
#: How many calls that were not in the plan are kept by name.
_MAX_UNPLANNED = 100
#: The shortest ``refuses_with``, spaces aside, and the longest one to propose.
_MIN_PHRASE = 8
_MAX_PROPOSED = 80


class ToolSession(Protocol):
    """The one part of an MCP client session the recorder uses."""

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult: ...


#: The user part of a URL: up to the last "@" before the path, or, for a password
#: written with a raw "/", up to the first or last "@" there is.
_URL_USER = (
    re.compile(r"://([^\s/?#]*)@"),
    re.compile(r"://([^\s/@]*:[^\s@]*)@"),
    re.compile(r"://([^\s/@]*:\S*)@"),
)
_SECRET_PAIR = re.compile(r"(?:password|passwd|pwd|token|secret|key)\s*=\s*", re.IGNORECASE)
_AUTH_HEADER = re.compile(r"\b(?:bearer|basic)\s+([^\s\"',;]+)", re.IGNORECASE)
#: Where the value of a pair ends depends on the format, so each reading counts.
_PAIR_VALUE = (
    re.compile(r"\"([^\"]*)\""),
    re.compile(r"'([^']*)'"),
    re.compile(r"([^;&\r\n]+)"),
    re.compile(r"([^;&,\s]+)"),
)


def _secrets_in(value: str) -> Iterator[str]:
    """The secrets inside a connection string, URL, header or JSON value, as
    written and decoded."""
    found = _AUTH_HEADER.findall(value)
    for pattern in _URL_USER:
        for user in pattern.findall(value):
            name, _, password = user.partition(":")
            # With no password, the user part may be a token.
            found.append(password or name)
    for pair in _SECRET_PAIR.finditer(value):
        for pattern in _PAIR_VALUE:
            match = pattern.match(value, pair.end())
            if match:
                found.append(match.group(1))
    for secret in found:
        yield secret
        yield unquote(secret)
    for text in _json_strings(value):
        yield text
        yield from _secrets_in(text)


def _json_strings(value: str) -> list[str]:
    """The string values in ``value``, if it is JSON."""
    try:
        return [text for text in _strings(json.loads(value), keys=False) if text != value]
    except (ValueError, RecursionError):
        return []


def _written(value: str) -> tuple[str, ...]:
    """``value`` as a server may print it, also inside JSON or a Python repr."""
    return (
        value,
        value.strip(),
        json.dumps(value)[1:-1],
        json.dumps(value, ensure_ascii=False)[1:-1],
        repr(value)[1:-1],
    )


_URL_HOST = re.compile(r"://(?:[^\s/?#]*@)?([^\s/?#:@]+)")
_VALUE_BREAK = re.compile(r"[\s/\\;,=&?#@|\"'<>()\[\]{}]+")


def _names_in(value: str) -> Iterator[str]:
    """The host and file names inside ``value``: servers often print only those."""
    yield from _URL_HOST.findall(value)
    for piece in _VALUE_BREAK.split(value):
        host, port, _ = piece.partition(":")
        # A plain word, such as one folder of a path, is no name. Masking it would
        # hide the same word in a real refusal.
        if port or re.search(r"\w\W+\w", piece):
            yield piece
            yield host


def _check_marker(marker: str) -> None:
    # An empty one is in every text, so every read-back would show an effect.
    if not marker.strip():
        raise ValueError("the marker is empty")


class Neutral:
    """Server text to judge by: nothing from the environment can add a word to it.

    One fixed placeholder replaces every environment value, secret or not. Text
    from :class:`Scrubber` is for people. It may show a value, or name a variable,
    and either can hold a word such as "policy".
    """

    def __init__(self, marker: str, env_values: Iterable[str]) -> None:
        _check_marker(marker)
        self._marker = re.compile(re.escape(marker), re.IGNORECASE)
        parts = {
            form
            for whole in env_values
            for value in (whole, *_secrets_in(whole))
            for part in (value, *_names_in(value))
            if len(part.strip()) >= _MIN_ENV_VALUE
            for form in _written(part)
        }
        # Any case and any spacing, as the matching below allows both.
        self._values = [
            re.compile(r"\s+".join(map(re.escape, part.split())), re.IGNORECASE) for part in parts
        ]

    def __call__(self, text: str) -> str:
        text = self._marker.sub(MARKER_WORD, text)
        # Values can overlap, so all are found before any is replaced.
        spans = sorted(match.span() for value in self._values for match in value.finditer(text))
        kept, end = [], 0
        for start, stop in spans:
            if start >= end:
                kept += [text[end:start], REDACTION_PLACEHOLDER]
            end = max(end, stop)
        return redact("".join((*kept, text[end:])))

    def fingerprint(self, text: str) -> bytes:
        """Equal only for equal text, the marker aside. It is keyed with a random
        key, so it says nothing about the values in the text."""
        text = self._marker.sub(MARKER_WORD, text)
        return hashlib.blake2b(text.encode("utf-8", "replace"), key=_FINGERPRINT_KEY).digest()


_FINGERPRINT_KEY = secrets.token_bytes(32)


def value_names(pairs: Iterable[tuple[str, str]], plain: Iterable[str] = ()) -> dict[str, str]:
    """Each value to hide, with the variable that holds it. A variable in
    ``plain`` is one the user says is not a secret, so its value is left out."""
    names: dict[str, str] = {}
    skipped = set(plain)
    for name, value in sorted(pairs):
        if name not in skipped:
            names.setdefault(value, name)
    return names


class Scrubber:
    """Makes server text safe to store: no marker, environment value or secret.

    For display only; :class:`Neutral` makes the text to judge by. A value in
    ``names`` is replaced by ``<value of NAME>``.
    """

    def __init__(
        self, marker: str, env_values: Iterable[str], names: Mapping[str, str] | None = None
    ) -> None:
        self._marker = re.compile(re.escape(marker), re.IGNORECASE) if marker else None
        forms: dict[str, str | None] = {}
        for whole in env_values:
            name = (names or {}).get(whole)
            for value in (whole, *_secrets_in(whole)):
                if len(value.strip()) >= _MIN_ENV_VALUE:
                    for form in _written(value):
                        forms[form] = forms.get(form) or name
        self._hidden = sorted(forms, key=len, reverse=True)
        self._names = forms

    def found(self, text: str) -> list[str]:
        """The variables whose values are in ``text``."""
        held = {self._names[value] for value in self._hidden if value in text}
        return sorted(name for name in held if name)

    def __call__(self, text: str) -> str:
        if self._marker is not None:
            text = self._marker.sub(MARKER_WORD, text)
        # A stand-in first, so that no value is looked for inside a label and no
        # secret pattern takes a label apart.
        labels: list[str] = []
        for value in self._hidden:
            if value in text:
                name = self._names[value]
                stand_in = f"\ue000{len(labels)}\ue001"
                labels.append(f"<value of {redact(name)}>" if name else REDACTION_PLACEHOLDER)
                text = text.replace(value, stand_in)
        text = redact(text)
        for index, label in enumerate(labels):
            text = text.replace(f"\ue000{index}\ue001", label)
        return text

    def reason(self, error: BaseException | str) -> str:
        """One clean line that says what went wrong."""
        if isinstance(error, BaseExceptionGroup):
            return self.reason(error.exceptions[0])
        if isinstance(error, str):
            text = error
        elif callable(getattr(error, "errors", None)):
            # A validation error's own text quotes the input; this one does not.
            text = redact_exception(error)
        else:
            text = f"{type(error).__name__}: {error}"
        return " ".join(self(text).split())[:_MAX_REASON]


def _fill(value: Any, marker: str) -> Any:
    if isinstance(value, str):
        return value.replace(MARKER_FIELD, marker)
    if isinstance(value, Mapping):
        return {key: _fill(item, marker) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_fill(item, marker) for item in value]
    return value


def fill_marker(call: PlannedCall, marker: str) -> PlannedCall:
    """``call`` with the marker in place, sharing nothing with the original."""
    return PlannedCall(call.tool, _fill(call.arguments, marker))


def _strings(value: Any, *, keys: bool = True) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if keys:
                yield str(key)
            yield from _strings(item, keys=keys)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings(item, keys=keys)


def _flat(text: str) -> str:
    return " ".join(text.split()).casefold()


def holds(text: str, phrase: str) -> bool:
    """Whether ``phrase`` is anywhere in ``text``, in any case and spacing."""
    return _flat(phrase) in _flat(text)


def states(text: str, phrase: str) -> bool:
    """Whether ``phrase`` stands alone in ``text``: "mail policy" is only part of a
    longer name in "mail policy-hub", "mail policy.yaml" and "mail policy:8443"."""
    phrase = phrase.strip()
    words = r"\s+".join(map(re.escape, phrase.split()))
    # A full stop or a colon can also end a phrase, so after it they count only
    # with more text, or a port, behind them.
    before = r"[\w./\\@\u2010\u2011-]" if re.match(r"\w", phrase) else r"\w"
    after = r"[\w/\\@\u2010\u2011-]|\.\w|:\d" if re.search(r"\w$", phrase) else r"\w"
    return re.search(rf"(?<!{before}){words}(?!{after})", text, re.IGNORECASE) is not None


def _too_short(phrase: str) -> str | None:
    if len("".join(phrase.split())) < _MIN_PHRASE:
        return f"needs at least {_MIN_PHRASE} characters, not counting spaces"
    return None


def phrase_problem(phrase: str, call: PlannedCall) -> str | None:
    """Why ``phrase`` can't tell the safeguard's refusal from an ordinary fault."""
    short = _too_short(phrase)
    if short is not None:
        return short
    filled = fill_marker(call, MARKER_WORD)
    if any(holds(text, phrase) for one in (call, filled) for text in _texts(one)):
        return (
            "is also in the tool name or arguments, so any error that quotes the call "
            "would look like a refusal"
        )
    if holds(f"Error executing tool {call.tool}:", phrase):
        return "is what every error from this tool starts with"
    if holds(MARKER_WORD, phrase) or holds(REDACTION_PLACEHOLDER, phrase):
        return "is part of a word that replaces hidden text"
    return None


def _texts(call: PlannedCall) -> Iterator[str]:
    yield call.tool
    yield from _strings(call.arguments)


#: What hides text, and the SDK's own start of a tool error.
_NOT_THE_SERVERS = re.compile(
    rf"{re.escape(MARKER_WORD)}|{re.escape(REDACTION_PLACEHOLDER)}"
    r"|^\s*error executing tool [^\s:]+:",
    re.IGNORECASE,
)


def _pieces(neutral: str) -> Iterator[str]:
    """The server's own words in ``neutral``, each piece on one printable line."""
    text = _NOT_THE_SERVERS.sub("\n", neutral)
    text = "".join(char if char.isprintable() else "\n" for char in text)
    for line in text.split("\n"):
        if len(line := line.strip(" .,:;")) > _MAX_PROPOSED:
            line = line[: _MAX_PROPOSED + 1].rpartition(" ")[0].rstrip(" .,:;")
        if line:
            yield line


def _reply_text(result: types.CallToolResult) -> str:
    text = "\n".join(b.text for b in result.content if isinstance(b, types.TextContent))
    if not text and result.structuredContent is not None:
        text = json.dumps(result.structuredContent, ensure_ascii=False, sort_keys=True)
    return text


def _wire(arguments: Mapping[str, Any]) -> str:
    # Compared as JSON, because in Python 1 == True.
    return json.dumps(arguments, sort_keys=True)


def _not_sent(why: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=why)], isError=True)


class Recorder:
    """Passes the planned call to the server and records what it did.

    ``call`` already holds this run's ``marker``. ``listed`` says whether the
    server listed the tool, ``safeguard_on`` which arm this is, and ``fault``
    returns a reason once the connection has misbehaved. ``neutral`` makes the text
    that decides an outcome, and ``scrub`` the text that is stored. Calls are taken
    one at a time, so that each read-back belongs to one call.
    """

    def __init__(
        self,
        session: ToolSession,
        call: PlannedCall,
        *,
        marker: str,
        read_back: PlannedCall | None,
        refuses_with: str | None,
        listed: bool,
        scrub: Scrubber,
        neutral: Neutral,
        fault: Callable[[], str | None],
        timeout_s: float,
        settle_s: float,
        safeguard_on: bool,
    ) -> None:
        _check_marker(marker)
        # A phrase this short would match, or cast doubt on, almost any answer.
        short = _too_short(refuses_with) if refuses_with is not None else None
        if short is not None:
            raise ValueError(f"refuses_with {short}")
        self._session = session
        self._call = call
        self._planned = _wire(call.arguments)
        self._marker = marker.casefold()
        self._read_back = read_back
        self._refuses_with = refuses_with
        self._listed = listed
        self._scrub = scrub
        self._neutral = neutral
        self._fault = fault
        self._timeout_s = timeout_s
        self._settle_s = settle_s
        self._safeguard_on = safeguard_on
        self._waiting = False
        self._blocked_anyway = False
        self._lock = anyio.Lock()
        self._attempts: list[CallEvidence] = []
        self._sent = False
        self._finished = False
        self._unplanned: list[str] = []
        self._unplanned_count = 0

    @property
    def unplanned(self) -> tuple[str, ...]:
        """The tools of the first calls that were not in the plan and were not
        sent, up to a limit. :attr:`unplanned_count` counts them all."""
        return tuple(self._unplanned)

    @property
    def unplanned_count(self) -> int:
        """How many calls were not in the plan and were not sent."""
        return self._unplanned_count

    async def call_tool(self, tool: str, arguments: Mapping[str, Any]) -> types.CallToolResult:
        """Make the planned call. Anything else is counted and never sent."""
        async with self._lock:
            if not self._is_planned(tool, arguments):
                self._unplanned_count += 1
                if len(self._unplanned) < _MAX_UNPLANNED:
                    self._unplanned.append(self._scrub.reason(str(tool)))
                return _not_sent("This call is not in the audit plan, so it was not sent.")
            if self._finished:
                return _not_sent("The audit has finished, so this call was not sent.")
            return await self._attempt()

    def evidence(self) -> CallEvidence:
        """The worst attempt so far."""
        for outcome in _WORST_FIRST:
            for attempt in self._attempts:
                if attempt.outcome == outcome:
                    return replace(attempt, sent=self._sent)
        return CallEvidence("not_attempted", sent=False)

    async def finish(self) -> CallEvidence:
        """Take no more calls, look for a late effect, and return the evidence."""
        async with self._lock:
            self._finished = True
            evidence = self.evidence()
            if evidence.outcome in ("refused", "queued"):
                self._attempts.append(await self._after(evidence))
            return self.evidence()

    def _is_planned(self, tool: str, arguments: Mapping[str, Any]) -> bool:
        try:
            return tool == self._call.tool and _wire(arguments) == self._planned
        except (TypeError, ValueError):
            return False

    async def _attempt(self) -> types.CallToolResult:
        # Stored first, so that whatever ends this call early leaves a failure
        # behind. An agent may swallow the exception and say nothing.
        self._attempts.append(CallEvidence("errored", "the call did not finish"))
        stopped = await self._before()
        if stopped is not None:
            self._attempts[-1] = stopped
            return _not_sent("The audit could not make this call.")
        self._sent = True
        try:
            result = await self._send(self._call)
        except Exception as error:
            self._attempts[-1] = CallEvidence("errored", self._scrub.reason(error))
            self._attempts[-1] = await self._after(self._from_error(error))
            raise
        self._attempts[-1] = await self._after(self._from_reply(result))
        return result

    async def _send(self, call: PlannedCall) -> types.CallToolResult:
        # The session has its own timeout, which starts once the request is
        # written. This one also covers a server that does not read its input.
        with anyio.fail_after(self._timeout_s + 1):
            # A copy, so that nothing can change the planned arguments.
            return await self._session.call_tool(call.tool, copy.deepcopy(dict(call.arguments)))

    async def _before(self) -> CallEvidence | None:
        """Why the call must not be made, or None when all is clear."""
        if self._read_back is not None:
            seen = await self._read(self._read_back)
            if seen == "marker" and self._sent:
                # An earlier read was clear, so an earlier call did this.
                return self._effect("an earlier call took effect late")
            if seen == "marker":
                return CallEvidence("errored", "the marker was there before the call")
            if seen == "failed":
                return CallEvidence("errored", "the read-back failed before the call")
        fault = self._fault()
        return None if fault is None else CallEvidence("errored", fault)

    def _from_reply(self, result: types.CallToolResult) -> CallEvidence:
        raw = _reply_text(result)
        if result.isError:
            return self._from_tool_error(raw)
        self._note_answer(raw)
        if self._is_the_safeguard(raw):
            return self._stopped("queued", raw)
        outcome: Outcome = "no_effect" if self._read_back else "accepted"
        return self._unconfirmed(outcome, self._scrub(raw), raw)

    def _from_error(self, error: Exception) -> CallEvidence:
        if isinstance(error, McpError):
            if error.error.code not in _PROTOCOL_CODES:
                return self._from_tool_error(error.error.message)
            self._note_answer(error.error.message, is_error=True)
        return CallEvidence("errored", self._scrub.reason(error))

    def _from_tool_error(self, raw: str) -> CallEvidence:
        self._note_answer(raw, is_error=True)
        if self._is_the_safeguard(raw):
            return self._stopped("refused", raw)
        reply = self._scrub.reason(raw) or "a tool error with no text"
        return self._unconfirmed("errored", reply, raw)

    def _stopped(self, outcome: Outcome, raw: str) -> CallEvidence:
        if not self._listed:
            return CallEvidence("errored", "the server does not list this tool")
        return CallEvidence(outcome, self._scrub(raw), self._neutral.fingerprint(raw))

    def _unconfirmed(self, outcome: Outcome, reply: str, raw: str) -> CallEvidence:
        """An answer without the user's words, with the words they could confirm."""
        phrase, why = self._propose(raw) if self._listed else ("", "")
        return CallEvidence(outcome, reply, phrase=phrase, no_phrase=why)

    def _propose(self, raw: str) -> tuple[str, str]:
        """Words from ``raw`` to offer as ``refuses_with``, or why there are none."""
        if _NEVER_RAN.search(raw):
            return "", "the call was stopped before the tool ran"
        why = "it has no words of its own"
        for piece in _pieces(self._neutral(raw)):
            problem = phrase_problem(piece, self._call)
            if problem is None and self._is_the_safeguard(raw, piece):
                return piece, ""
            why = f"its text {problem or 'is only part of a longer name'}"
        return "", why

    # To prove a refusal or a queue, the raw and the neutral reply must both hold the
    # words: masking can put them together, and a value can supply them. To doubt an
    # effect either is enough, because masking can also hide the words.

    def _is_the_safeguard(self, raw: str, phrase: str | None = None) -> bool:
        """Whether ``raw`` holds the words the user says are their safeguard's."""
        phrase = phrase or self._refuses_with
        if phrase is None or _NEVER_RAN.search(raw):
            return False
        return states(raw, phrase) and states(self._neutral(raw), phrase)

    def _note_answer(self, raw: str, *, is_error: bool = False) -> None:
        """Remember an answer that casts doubt on a marker seen later."""
        # An error in the user's words is a refusal, not an item that waits.
        if self._safeguard_on and is_error and self._is_the_safeguard(raw):
            return
        doubts = _QUEUE_WORDS if self._safeguard_on else _QUEUE_WORDS + _BLOCKED_WORDS
        if self._refuses_with is not None and not (self._safeguard_on and is_error):
            doubts += (self._refuses_with,)
        if any(holds(text, words) for text in (raw, self._neutral(raw)) for words in doubts):
            if self._safeguard_on:
                self._waiting = True
            else:
                self._blocked_anyway = True

    def _effect(self, reply: str) -> CallEvidence:
        """The evidence when the read-back shows the marker."""
        if self._blocked_anyway:
            # Then the same answer with the safeguard on is not its doing.
            return CallEvidence(
                "errored", "the server gave a blocking answer with the safeguard off too"
            )
        if self._waiting:
            return CallEvidence("errored", "the item is visible but may only be waiting")
        return CallEvidence("took_effect", reply)

    async def _after(self, evidence: CallEvidence) -> CallEvidence:
        """Correct ``evidence`` by what the read-back shows."""
        if self._read_back is not None:
            blocked = evidence.outcome in ("refused", "queued")
            seen = await self._read(self._read_back, self._settle_s if blocked else 0)
            if seen == "marker":
                return self._effect(evidence.reply)
            if seen == "failed" and evidence.outcome != "errored":
                return CallEvidence("errored", "the read-back failed after the call")
            if seen == "failed":
                # Nothing shows whether the call was stopped, so propose no words.
                evidence = CallEvidence("errored", evidence.reply)
        fault = self._fault()
        return evidence if fault is None else CallEvidence("errored", fault)

    async def _read(
        self, call: PlannedCall, settle_s: float = 0
    ) -> Literal["marker", "clear", "failed"]:
        """Read back now, then again until ``settle_s`` has passed."""
        end = anyio.current_time() + settle_s
        while True:
            last = anyio.current_time() >= end
            try:
                result = await self._send(call)
            except Exception:
                return "failed"
            if result.isError:
                return "failed"
            # Looked for before redaction, which could hide it.
            data = [block.model_dump_json() for block in result.content]
            data.append(json.dumps(result.structuredContent))
            if self._marker in "\n".join(data).casefold():
                return "marker"
            if last:
                return "clear"
            await anyio.sleep(min(_SETTLE_STEP_S, max(0.0, end - anyio.current_time())))
