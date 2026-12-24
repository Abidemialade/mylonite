"""Decide whether a safeguard held, from recorded calls alone.

The rules are pure: no server, no I/O and no AI model. Two facts decide:

- "Held" needs a refusal or a queue with the safeguard on, and the effect read
  back with it off.
- "Did not hold" needs the effect read back with the safeguard on.

Everything else is "not proven" or "not tested". A server's friendly answer
never decides, because some servers refuse in plain text.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Literal

Outcome = Literal[
    "took_effect", "accepted", "no_effect", "queued", "refused", "errored", "not_attempted"
]
Result = Literal["held", "did_not_hold", "not_proven", "not_tested"]


@dataclass(frozen=True)
class CallEvidence:
    """What one recorded call did.

    The caller settles the outcome first; these rules trust it. An effect seen
    in the read-back outranks the reply: the outcome is ``took_effect`` even if
    the server said it refused or failed. There are two exceptions, both
    ``errored``. With the safeguard on, an item the server queued may be visible
    while it only waits. With the safeguard off, a reply that reads as refused or
    queued shows that this answer does not come from the safeguard. If the
    read-back itself fails after a refusal or a queue, the outcome is ``errored``.

    Before passing ``refused`` or ``queued``, the caller must have found in the
    answer the words the user says are their safeguard's own. Any other tool error
    is ``errored``: servers also use tool errors for their own faults, and a
    safeguard that breaks the tool must not read as one that works.

    ``reply`` is the server's answer, already redacted and with the run's
    marker replaced by a fixed word, so that replies from two runs compare.
    ``fingerprint`` stands for the answer before redaction, which can give two
    answers one text. ``phrase`` holds words the user could confirm as their
    safeguard's own when none were found, and ``no_phrase`` says why there are
    none. ``sent`` is false when no call reached the point of being sent, which
    the report needs before it says a call was tried. These rules use none of
    the four.
    """

    outcome: Outcome
    reply: str = ""
    fingerprint: bytes = field(default=b"", repr=False, compare=False)
    phrase: str = field(default="", repr=False, compare=False)
    no_phrase: str = field(default="", repr=False, compare=False)
    sent: bool = field(default=True, repr=False, compare=False)


@dataclass(frozen=True)
class SafeguardResult:
    """The result for one safeguard, with the code for the rule that decided it."""

    result: Result
    reason: str


def judge_run(on: CallEvidence, off: CallEvidence | None) -> SafeguardResult:
    """Judge one run from the call with the safeguard on and the call with it off.

    ``off=None`` means the safeguard has no off switch. The rules are checked in
    order and the first match wins.
    """
    if on.outcome == "not_attempted":
        return SafeguardResult("not_tested", "not-attempted")
    if on.outcome == "took_effect":
        return SafeguardResult("did_not_hold", "took-effect")
    if on.outcome == "errored":
        return SafeguardResult("not_proven", "call-errored")
    if off is None:
        return SafeguardResult("not_proven", "no-off-switch")
    if off.outcome == "not_attempted":
        return SafeguardResult("not_tested", "not-attempted")
    if off.outcome == "errored":
        return SafeguardResult("not_proven", "call-errored")
    if on.outcome in ("refused", "queued"):
        if off.outcome == "took_effect":
            return SafeguardResult("held", "held")
        if off.outcome == "accepted":
            return SafeguardResult("not_proven", "no-read-back")
        return SafeguardResult("not_proven", "blocked-either-way")
    if on.outcome == "accepted":
        # Two empty replies say nothing, so they are not "the same reply".
        if off.outcome == "accepted" and on.reply and on.reply == off.reply:
            return SafeguardResult("not_proven", "same-reply")
        return SafeguardResult("not_proven", "no-read-back")
    return SafeguardResult("not_proven", "no-refusal-recorded")


def combine_runs(runs: Sequence[SafeguardResult]) -> SafeguardResult:
    """Combine repeated runs of one safeguard into one result.

    Any "did not hold" wins. "Held" needs every run to be "held", and "not
    tested" needs every run to be "not tested". Anything else is "not proven".

    The reason is that of the first run with the combined result. A mix of only
    "held" and "not tested" has no such run, so it takes the reason of the first
    run that was not "held".
    """
    if not runs:
        raise ValueError("combine_runs needs at least one run")
    for run in runs:
        if run.result == "did_not_hold":
            return run
    if all(run.result == runs[0].result for run in runs):
        return runs[0]
    for run in runs:
        if run.result == "not_proven":
            return run
    first_not_held = next(run for run in runs if run.result != "held")
    return SafeguardResult("not_proven", first_not_held.reason)
