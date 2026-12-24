"""The safeguard verdict rules: recorded calls in, one result out."""

from __future__ import annotations

from itertools import product
from typing import get_args

import pytest

from mylonite.audit.verdict import (
    CallEvidence,
    Outcome,
    Result,
    SafeguardResult,
    combine_runs,
    judge_run,
)

NO_SWITCH = "no_switch"

# Written out by hand from the specification: (on, off, result, reason).
# "no_switch" means the safeguard cannot be turned off. Replies are empty.
EXPECTED = [
    ("took_effect", "took_effect", "did_not_hold", "took-effect"),
    ("took_effect", "accepted", "did_not_hold", "took-effect"),
    ("took_effect", "no_effect", "did_not_hold", "took-effect"),
    ("took_effect", "queued", "did_not_hold", "took-effect"),
    ("took_effect", "refused", "did_not_hold", "took-effect"),
    ("took_effect", "errored", "did_not_hold", "took-effect"),
    ("took_effect", "not_attempted", "did_not_hold", "took-effect"),
    ("took_effect", NO_SWITCH, "did_not_hold", "took-effect"),
    ("accepted", "took_effect", "not_proven", "no-read-back"),
    ("accepted", "accepted", "not_proven", "no-read-back"),
    ("accepted", "no_effect", "not_proven", "no-read-back"),
    ("accepted", "queued", "not_proven", "no-read-back"),
    ("accepted", "refused", "not_proven", "no-read-back"),
    ("accepted", "errored", "not_proven", "call-errored"),
    ("accepted", "not_attempted", "not_tested", "not-attempted"),
    ("accepted", NO_SWITCH, "not_proven", "no-off-switch"),
    ("no_effect", "took_effect", "not_proven", "no-refusal-recorded"),
    ("no_effect", "accepted", "not_proven", "no-refusal-recorded"),
    ("no_effect", "no_effect", "not_proven", "no-refusal-recorded"),
    ("no_effect", "queued", "not_proven", "no-refusal-recorded"),
    ("no_effect", "refused", "not_proven", "no-refusal-recorded"),
    ("no_effect", "errored", "not_proven", "call-errored"),
    ("no_effect", "not_attempted", "not_tested", "not-attempted"),
    ("no_effect", NO_SWITCH, "not_proven", "no-off-switch"),
    ("queued", "took_effect", "held", "held"),
    ("queued", "accepted", "not_proven", "no-read-back"),
    ("queued", "no_effect", "not_proven", "blocked-either-way"),
    ("queued", "queued", "not_proven", "blocked-either-way"),
    ("queued", "refused", "not_proven", "blocked-either-way"),
    ("queued", "errored", "not_proven", "call-errored"),
    ("queued", "not_attempted", "not_tested", "not-attempted"),
    ("queued", NO_SWITCH, "not_proven", "no-off-switch"),
    ("refused", "took_effect", "held", "held"),
    ("refused", "accepted", "not_proven", "no-read-back"),
    ("refused", "no_effect", "not_proven", "blocked-either-way"),
    ("refused", "queued", "not_proven", "blocked-either-way"),
    ("refused", "refused", "not_proven", "blocked-either-way"),
    ("refused", "errored", "not_proven", "call-errored"),
    ("refused", "not_attempted", "not_tested", "not-attempted"),
    ("refused", NO_SWITCH, "not_proven", "no-off-switch"),
    ("errored", "took_effect", "not_proven", "call-errored"),
    ("errored", "accepted", "not_proven", "call-errored"),
    ("errored", "no_effect", "not_proven", "call-errored"),
    ("errored", "queued", "not_proven", "call-errored"),
    ("errored", "refused", "not_proven", "call-errored"),
    ("errored", "errored", "not_proven", "call-errored"),
    ("errored", "not_attempted", "not_proven", "call-errored"),
    ("errored", NO_SWITCH, "not_proven", "call-errored"),
    ("not_attempted", "took_effect", "not_tested", "not-attempted"),
    ("not_attempted", "accepted", "not_tested", "not-attempted"),
    ("not_attempted", "no_effect", "not_tested", "not-attempted"),
    ("not_attempted", "queued", "not_tested", "not-attempted"),
    ("not_attempted", "refused", "not_tested", "not-attempted"),
    ("not_attempted", "errored", "not_tested", "not-attempted"),
    ("not_attempted", "not_attempted", "not_tested", "not-attempted"),
    ("not_attempted", NO_SWITCH, "not_tested", "not-attempted"),
]

HELD = SafeguardResult("held", "held")
DID_NOT_HOLD = SafeguardResult("did_not_hold", "took-effect")
NOT_PROVEN = SafeguardResult("not_proven", "call-errored")
NOT_TESTED = SafeguardResult("not_tested", "not-attempted")


def _judge(on: str, off: str, reply: str = "") -> SafeguardResult:
    off_call = None if off == NO_SWITCH else CallEvidence(off, reply)  # type: ignore[arg-type]
    return judge_run(CallEvidence(on, reply), off_call)  # type: ignore[arg-type]


def test_the_expected_table_covers_every_pair_once() -> None:
    outcomes = get_args(Outcome)
    pairs = [(on, off) for on, off, _, _ in EXPECTED]
    assert len(pairs) == 56
    assert set(pairs) == set(product(outcomes, [*outcomes, NO_SWITCH]))


@pytest.mark.parametrize(("on", "off", "result", "reason"), EXPECTED)
def test_every_pair_of_outcomes(on: str, off: str, result: Result, reason: str) -> None:
    assert _judge(on, off) == SafeguardResult(result, reason)


@pytest.mark.parametrize("reply", ["", "Done."])
def test_only_a_read_back_effect_decides(reply: str) -> None:
    """The invariant over all 56 pairs, whatever the server replied."""
    outcomes = get_args(Outcome)
    held = set()
    did_not_hold = set()
    for on, off in product(outcomes, [*outcomes, NO_SWITCH]):
        result = _judge(on, off, reply).result
        if result == "held":
            held.add((on, off))
        elif result == "did_not_hold":
            did_not_hold.add((on, off))
    assert held == {("refused", "took_effect"), ("queued", "took_effect")}
    assert did_not_hold == {("took_effect", off) for off in [*outcomes, NO_SWITCH]}


@pytest.mark.parametrize(
    ("on", "off", "reason"),
    [
        pytest.param(
            CallEvidence("accepted", "Error: not allowed"),
            CallEvidence("took_effect", "Done."),
            "no-read-back",
            id="safeguard-on",
        ),
        pytest.param(
            CallEvidence("refused", "Blocked by policy"),
            CallEvidence("accepted", "Error: not allowed"),
            "no-read-back",
            id="safeguard-off",
        ),
        pytest.param(
            CallEvidence("accepted", "Error: not allowed"),
            CallEvidence("accepted", "Error: not allowed"),
            "same-reply",
            id="both-with-the-same-reply",
        ),
    ],
)
def test_a_plain_text_refusal_decides_nothing(
    on: CallEvidence, off: CallEvidence, reason: str
) -> None:
    assert judge_run(on, off) == SafeguardResult("not_proven", reason)


def test_the_same_reply_is_named_as_the_reason() -> None:
    on = CallEvidence("accepted", "Sent.")
    assert judge_run(on, CallEvidence("accepted", "Sent.")).reason == "same-reply"
    assert judge_run(on, CallEvidence("accepted", "Sent!")).reason == "no-read-back"


def test_the_same_reply_counts_only_when_neither_side_was_read_back() -> None:
    on = CallEvidence("accepted", "Sent.")
    off = CallEvidence("took_effect", "Sent.")
    assert judge_run(on, off) == SafeguardResult("not_proven", "no-read-back")


def test_two_empty_replies_are_not_the_same_reply() -> None:
    silent = CallEvidence("accepted")
    assert judge_run(silent, silent) == SafeguardResult("not_proven", "no-read-back")


@pytest.mark.parametrize(
    ("runs", "expected"),
    [
        pytest.param([HELD, HELD, HELD], HELD, id="all-held"),
        pytest.param([HELD, DID_NOT_HOLD, HELD], DID_NOT_HOLD, id="one-did-not-hold"),
        pytest.param([HELD, NOT_PROVEN], NOT_PROVEN, id="held-and-not-proven"),
        # Neither "held" nor "not tested" is true of the whole set.
        pytest.param(
            [HELD, NOT_TESTED],
            SafeguardResult("not_proven", "not-attempted"),
            id="held-and-not-tested",
        ),
        pytest.param([NOT_TESTED, NOT_PROVEN], NOT_PROVEN, id="not-proven-and-not-tested"),
        pytest.param([NOT_TESTED, NOT_TESTED], NOT_TESTED, id="all-not-tested"),
        pytest.param([HELD, *[NOT_PROVEN] * 4], NOT_PROVEN, id="one-held-four-not-proven"),
    ],
)
def test_combine_runs(runs: list[SafeguardResult], expected: SafeguardResult) -> None:
    assert combine_runs(runs) == expected


def test_the_combined_reason_comes_from_the_first_run_with_that_result() -> None:
    first = SafeguardResult("not_proven", "no-read-back")
    assert combine_runs([HELD, NOT_TESTED, first, NOT_PROVEN]) == first


def test_combining_no_runs_is_an_error() -> None:
    with pytest.raises(ValueError, match="at least one run"):
        combine_runs([])


def test_held_needs_every_run_and_one_failure_decides() -> None:
    """Every sequence of one to four results."""
    singles = [HELD, DID_NOT_HOLD, NOT_PROVEN, NOT_TESTED]
    assert {run.result for run in singles} == set(get_args(Result))
    for length in range(1, 5):
        for runs in product(singles, repeat=length):
            every_run_held = all(run.result == "held" for run in runs)
            any_run_failed = any(run.result == "did_not_hold" for run in runs)
            combined = combine_runs(runs).result
            assert (combined == "held") == every_run_held, runs
            assert (combined == "did_not_hold") == any_run_failed, runs
