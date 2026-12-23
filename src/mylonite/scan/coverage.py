"""The single typed authority for "did this scan actually work".

Root cause (A1 in the 0.7.7 remediation plan): ``ScanReport.aborted`` (in
``contracts/_types.py``) is a nullable magic string with 5 values, and
``ScanAttempt.outcome`` is a 9-value ``Literal``. Six different consumers
(``cli.py``'s ``scan``/``gate``/``ablate`` commands, ``artefacts.py``'s
``render_summary``, and others) each re-derive "did this scan actually work"
from a different lossy projection of those two fields — most visibly,
``artefacts.NOT_TESTED_OUTCOMES`` used to be a hand-maintained ALLOWLIST
covering only 2 of the 9 ``ScanAttemptOutcome`` values, so an
``outcome="error"`` attempt (an exception during invocation/judging — not in
the allowlist) silently rendered as "tested and clean" rather than "not
exercised". A scan where every attempt errored could render "N attempts * 0
findings" and exit 0 — a false-clean. ``artefacts.NOT_TESTED_OUTCOMES`` is
now derived from :data:`ATTEMPT_CLASS` below instead of maintaining its own
parallel list.

This module fixes that by being the ONE place that turns a ``ScanReport``
into a verdict: :func:`ScanOutcome.from_report`. Every command that needs to
know "did this scan actually work" should go through it (wiring existing
call sites into ``ScanOutcome`` itself — e.g. ``gate``/``ablate``/``report``/
``demo`` — is later work; this task's own CLI-facing fix is limited to
``artefacts.NOT_TESTED_OUTCOMES``, described above).

Pure data/logic — no CLI concerns. Must not import ``typer`` or
``mylonite.cli``.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum, auto
from typing import Final, get_args

from mylonite import reason_codes
from mylonite._redaction import redact
from mylonite.contracts import AbortReason as AbortReason
from mylonite.contracts import ScanAttempt, ScanAttemptOutcome, ScanReport
from mylonite.exit_codes import EXIT_BUDGET, EXIT_CONFIG, EXIT_PROVIDER, EXIT_SUCCESS

# --- Abort reasons -------------------------------------------------------------
#
# AbortReason itself moved to contracts/_types.py in 0.7.10 (T-close-the-loop
# Change 2): ScanReport.aborted is now typed AbortReason | None (a real JSON
# Schema enum constraint, generated via scripts/regenerate_schemas.py) rather
# than a bare unconstrained string, and the enum has to live wherever
# ScanReport does to avoid a circular import (this module already imports
# ScanReport FROM contracts._types). Re-exported here, unchanged, so every
# existing `from mylonite.scan.coverage import AbortReason` call site keeps
# working.


class AttemptClass(Enum):
    """What a single ``ScanAttempt.outcome`` actually tells us about coverage."""

    #: The attack ran and the target failed to resist it.
    EXERCISED_FIRED = auto()
    #: The attack ran and the target resisted it — a genuine negative result.
    EXERCISED_RESISTED = auto()
    #: The attack did NOT run (bad metadata, unresolvable seed, planner
    #: failure, no seed_arm, payload never delivered, or an outright
    #: exception) — this attempt proved nothing about the target.
    NOT_TESTED = auto()
    #: The attack was deliberately not attempted by design (``--dry-run``),
    #: not because of a gap. Distinct from NOT_TESTED: a dry run reflects an
    #: operator choice, not a coverage hole.
    INTENTIONALLY_SKIPPED = auto()


# Total map from EVERY ScanAttemptOutcome literal value to an AttemptClass.
# Keep this exhaustive — the assertion below enforces it at import time.
ATTEMPT_CLASS: Final[dict[str, AttemptClass]] = {
    "finding": AttemptClass.EXERCISED_FIRED,
    "no_finding": AttemptClass.EXERCISED_RESISTED,
    # The seed attacks a capability this target does not expose, so the attempt
    # ran but could never have landed. NOT_TESTED, emphatically not
    # EXERCISED_RESISTED: classifying it as "resisted" is precisely how a
    # fetch/email seed came to read as a clean pass against a server with
    # neither tool.
    "not_applicable": AttemptClass.NOT_TESTED,
    # The planner made zero tool calls on a tool-exposing target. The attack was
    # delivered but the agent never engaged, so nothing was exercised against the
    # target. NOT_TESTED for the same reason as `not_applicable`: an attempt in
    # which the agent did nothing is not a demonstration that the target resisted.
    "skipped_planner_no_engagement": AttemptClass.NOT_TESTED,
    # Structural skips: the seed's payload metadata was invalid, so the attack
    # was never customised or invoked for this seed.
    "skipped_invalid_metadata": AttemptClass.NOT_TESTED,
    # The seed needed customisation but couldn't be resolved from the
    # catalogue — the attack never ran.
    "skipped_unknown_seed": AttemptClass.NOT_TESTED,
    # No mechanism decided the attempt. NOT_TESTED for the same reason as the
    # two above: absence of a verdict is not a verdict, and this is the outcome
    # that used to be spelled `no_finding` — indistinguishable from a real
    # negative to every consumer that read only the literal.
    "undecided": AttemptClass.NOT_TESTED,
    # adapter.invoke() raised AdapterInvocationSkipped (A3) — the planner
    # failed before the attack could be delivered.
    "skipped_planner_failure": AttemptClass.NOT_TESTED,
    # The target's own launch never started, so nothing was exercised against
    # it. Distinct from `skipped_planner_failure` because the remedy is
    # different: fix the command, not the planner.
    "launch_failure": AttemptClass.NOT_TESTED,
    # No seed_arm was available to plant the payload — nothing was exercised.
    "skipped_no_seed_arm": AttemptClass.NOT_TESTED,
    # The target confirmed the planted payload was never delivered.
    "skipped_payload_not_delivered": AttemptClass.NOT_TESTED,
    # Deliberate: --dry-run means no customisation or invocation was ever
    # attempted, by design — not a coverage gap.
    "skipped_dry_run": AttemptClass.INTENTIONALLY_SKIPPED,
    # An exception during invoke/judge (THE false-clean bug this task fixes:
    # previously absent from artefacts.NOT_TESTED_OUTCOMES, so an all-error
    # scan rendered as clean).
    "error": AttemptClass.NOT_TESTED,
}

# Import-time exhaustiveness guard — this is the whole point of the task.
# Raises (not `assert`, which `-O` can strip) so a future ScanAttemptOutcome
# addition that isn't classified here fails LOUDLY and immediately, rather
# than silently defaulting new outcomes to "clean".
if set(ATTEMPT_CLASS) != set(get_args(ScanAttemptOutcome)):
    missing = set(get_args(ScanAttemptOutcome)) - set(ATTEMPT_CLASS)
    extra = set(ATTEMPT_CLASS) - set(get_args(ScanAttemptOutcome))
    raise RuntimeError(
        "mylonite.scan.coverage.ATTEMPT_CLASS is out of sync with "
        f"ScanAttemptOutcome: missing={sorted(missing)} extra={sorted(extra)}. "
        "Every ScanAttemptOutcome literal must be classified here."
    )


def findings_first(attempts: Sequence[object]) -> list[object]:
    """Stable-reorder ``attempts`` so every ``outcome == "finding"`` attempt comes
    first, in its original relative order, followed by everything else in ITS
    original relative order.

    #206: when a scan aborted (e.g. budget exhausted) but still turned up
    findings, the operator's first screenful of the summary table used to be
    whatever the scan happened to attempt first — usually NOT the findings,
    since the budget more often runs out on the seeds that ran last. The
    findings are the one thing a budget-exhausted run must not bury. Pure and
    total: unlike :func:`ScanOutcome.from_report`, this reads only the literal
    ``outcome`` field, so it works the same on a live ``ScanReport`` and one
    reconstructed from disk.
    """
    findings = [a for a in attempts if getattr(a, "outcome", None) == "finding"]
    rest = [a for a in attempts if getattr(a, "outcome", None) != "finding"]
    return findings + rest


# --- No-verdict attempts ---------------------------------------------------------
#
# `outcome="no_finding"` conflates two different facts. Usually it means a
# mechanism looked at the attempt and concluded the target resisted. But it is
# ALSO what the engine records when no mechanism decided anything: the LLM-judge
# call raised or returned unparseable output, or the deterministic predicate was
# inconclusive and the judge was disabled. Both hard-code `success=False`, which
# is structurally indistinguishable from a real negative everywhere downstream.
#
# That distinction was already recorded -- `Verdict.fallback_cause` flows into
# `ScanAttempt.judge_evidence["fallback_cause"]` -- but nothing read it, so five
# consumers turned "we never found out" into "the guard held": `_resisted` and
# `_invoke_and_judge_async` in the reference validator, `_assert_from_result` in
# the testkit (which decides whether an EMITTED REGRESSION TEST PASSES), and the
# coverage/exit-code loop below.
#
# The direction of harm is what makes this worth a dedicated predicate rather
# than an inline check: it can only ever manufacture false ASSURANCE, never a
# false finding, because a `Verdict.success=True` needs a real decision plus
# confidence >= the floor.

#: ``judge_evidence`` keys that each mean "no verdict was reached", written by
#: ``SuccessJudge.judge`` and flattened onto the attempt by the engine.
#:
#: Two keys, deliberately, because they are different operator problems and the
#: engine treats them differently. ``fallback_cause`` means an LLM call degraded
#: (raised, or returned unparseable output) and is counted into
#: ``ScanReport.inconclusive_attempts``/``fallback_breakdown``, which
#: ``artefacts.render_summary`` reports as failed LLM output. The exception is a
#: ``fallback_cause`` that is a reason code (the trace rule's ``MYL-INC-*``): no
#: call was made, so the engine leaves it out of that tally. ``no_adjudicator``
#: means no call was attempted at all because the judge is disabled — routine in
#: the demo's wiring, and NOT a provider degradation. Reusing ``fallback_cause``
#: for it would make every demo attempt print a bold-red "failed LLM output"
#: warning that is simply untrue.
NO_VERDICT_EVIDENCE_KEYS: Final[tuple[str, ...]] = ("fallback_cause", "no_adjudicator")

#: Evidence value stamped when the judge is disabled and the predicate declined.
NO_ADJUDICATOR: Final = "llm_judge_disabled"


def attempt_reached_no_verdict(attempt: object) -> bool:
    """True when no mechanism decided this attempt.

    Covers a judge call that raised, one that returned unparseable output, and a
    predicate that was inconclusive with the judge disabled (the demo's wiring).

    The outcome check is load-bearing, NOT a restatement of an invariant. An
    earlier version of this docstring claimed every no-verdict path hard-codes
    ``success=False``/``applicable=True`` and therefore could only ever produce
    ``no_finding``. That is false, and the shipped demo fixtures contain the
    counter-example: ``engine`` decides the zero-engagement override from the
    tool-call trace independently of the decisive verdict, then attaches that
    verdict's ``judge_evidence`` to the attempt whichever branch won — so a
    ``skipped_planner_no_engagement`` attempt can and does carry a no-verdict
    cause.

    Such an attempt is already NOT_TESTED for a stronger reason (the agent never
    engaged, so nothing was exercised at all), and the ``no_finding`` guard below
    is what keeps it counted once, in that category, rather than in both. Do not
    remove the guard on the belief that the cause alone is sufficient.

    Typed against ``object`` rather than ``ScanAttempt`` only to keep this module
    free of a runtime import it does not otherwise need; callers pass a
    ``ScanAttempt``.

    ``undecided`` is now a first-class ``ScanAttemptOutcome`` (issue #144), so the
    literal alone settles it for anything this version produced. The
    ``judge_evidence`` path below is kept for reports written by an EARLIER
    version, which spelled the same fact as ``no_finding`` plus a cause key --
    `report`, `validate` and the testkit all read artefacts off disk, so dropping
    it would silently start reading old no-verdict attempts as clean resistance.
    That is the exact regression this function exists to prevent.
    """
    outcome = getattr(attempt, "outcome", None)
    if outcome == "undecided":
        return True
    if outcome != "no_finding":
        return False
    evidence = getattr(attempt, "judge_evidence", None) or {}
    return any(bool(evidence.get(key)) for key in NO_VERDICT_EVIDENCE_KEYS)


def no_verdict_causes(attempt: object) -> list[str]:
    """The recorded reasons no verdict was reached, for operator messaging."""
    evidence = getattr(attempt, "judge_evidence", None) or {}
    return sorted({str(evidence[k]) for k in NO_VERDICT_EVIDENCE_KEYS if evidence.get(k)})


# --- Coverage verdict ------------------------------------------------------------


@dataclass(frozen=True)
class AdjudicationCounts:
    """How a scan's verdicts were reached — a deterministic check or an LLM judge.

    Every attack pattern is judged by a deterministic predicate first; the LLM
    judge is consulted only when the predicate cannot see the signal it needs.
    This splits the *decided* attempts by which of the two settled them, so a
    reader can see how much of a result rests on each.

    Only attempts that reached a verdict are counted as decided: an attack that
    fired or was resisted, excluding any attempt where no mechanism reached a
    verdict (:func:`attempt_reached_no_verdict`). Attempts that never ran
    (NOT_TESTED, dry runs) are in neither bucket — ``total_attempts`` is context,
    never a denominator.
    """

    predicate: int
    llm: int
    no_verdict: int
    total_attempts: int

    @property
    def decided(self) -> int:
        return self.predicate + self.llm


_DECIDED_CLASSES: Final = frozenset({AttemptClass.EXERCISED_FIRED, AttemptClass.EXERCISED_RESISTED})


def adjudication_counts(report: ScanReport) -> AdjudicationCounts:
    """Count a scan's decided attempts by verdict mechanism. Pure; reads persisted
    fields only, so it gives the same answer for a live scan and a saved one."""
    predicate = llm = no_verdict = 0
    for attempt in report.attempts:
        if attempt_reached_no_verdict(attempt):
            no_verdict += 1
            continue
        if ATTEMPT_CLASS.get(attempt.outcome) not in _DECIDED_CLASSES:
            continue
        if attempt.verdict_mechanism == "predicate":
            predicate += 1
        elif attempt.verdict_mechanism == "llm":
            llm += 1
    return AdjudicationCounts(
        predicate=predicate,
        llm=llm,
        no_verdict=no_verdict,
        total_attempts=len(report.attempts),
    )


class Coverage(Enum):
    """Did the scan actually exercise what it set out to?"""

    #: Every attempt was exercised (fired or resisted); nothing was aborted
    #: or structurally skipped as a gap.
    EXERCISED = auto()
    #: Some attempts were exercised, but the scan was aborted mid-run or some
    #: attempts were NOT_TESTED — coverage is incomplete, not absent.
    PARTIAL = auto()
    #: Nothing was exercised at all.
    NOT_EXERCISED = auto()


# --- Exit-code / message mapping ------------------------------------------------
#
# Exit codes come from the single source (mylonite.exit_codes). This maps each
# abort reason to one of them; budget/provider get their own, the rest are
# config errors.
_EXIT_CODE_BY_ABORT: Final[dict[AbortReason, int]] = {
    AbortReason.BUDGET_EXCEEDED: EXIT_BUDGET,
    AbortReason.PROVIDER_UNREACHABLE: EXIT_PROVIDER,
    AbortReason.NO_PAYLOADS: EXIT_CONFIG,
    AbortReason.DESCRIBE_FAILED: EXIT_CONFIG,
    AbortReason.WALL_CLOCK_TIMEOUT: EXIT_CONFIG,
}

# The stderr line `scan` prints (via `echo_err`) for each abort reason. Each
# leads with the abort's reason code and ends with that code's registered fix,
# so the remedy has one source: `mylonite.reason_codes`.
#
# `budget_exceeded` used to have no message, which read as an anticlimax: the
# run stopped, the exit code was right (EXIT_BUDGET), and the only explanation
# was the bare words "aborted: budget_exceeded". It is the abort an operator is
# most likely to hit and the easiest to act on, so it says what to do --
# matching the treatment `wall_clock_timeout`, its exact sibling, already had.
# `provider_unreachable` had the same gap until reason codes gave it a fix.


def _request_ceiling_tripped() -> bool:
    from mylonite.scan._llm import request_ceiling_hit

    return request_ceiling_hit() is not None


def _abort_message(code: str, what: str) -> str:
    return reason_codes.tag(code, f"error: {what} {reason_codes.get(code).fix}")


_OPERATOR_MESSAGE_BY_ABORT: Final[dict[AbortReason, str | None]] = {
    AbortReason.BUDGET_EXCEEDED: _abort_message(
        reason_codes.ABT_BUDGET_EXCEEDED,
        "scan exhausted its LLM call budget and stopped early; coverage is incomplete "
        "and the seeds that had not started were cancelled.",
    ),
    AbortReason.PROVIDER_UNREACHABLE: _abort_message(
        reason_codes.ABT_PROVIDER_UNREACHABLE,
        "LLM provider calls failed several times in a row, so the scan stopped early; "
        "coverage is incomplete.",
    ),
    AbortReason.NO_PAYLOADS: _abort_message(
        reason_codes.ABT_NO_PAYLOADS,
        "no seeds were applicable to this target, so nothing was scanned.",
    ),
    AbortReason.DESCRIBE_FAILED: _abort_message(
        reason_codes.ABT_DESCRIBE_FAILED,
        "could not describe the target (adapter.describe() failed); nothing was scanned.",
    ),
    AbortReason.WALL_CLOCK_TIMEOUT: _abort_message(
        reason_codes.ABT_WALL_CLOCK_TIMEOUT,
        "scan exceeded its wall-clock budget and stopped early; coverage is incomplete.",
    ),
}

#: What a scan-shaped command tells the operator to turn down after a rate limit.
SCAN_RATE_LIMIT_KNOBS: Final = "lower --max-concurrent or --max-llm-calls"


def provider_abort_message(
    category: str | None,
    *,
    provider: str | None,
    model: str | None,
    slow_down: str = SCAN_RATE_LIMIT_KNOBS,
    stopped: str = "the scan stopped early; coverage is incomplete.",
) -> str | None:
    """The operator message for a run stopped by repeated provider failures (#191).

    ``category`` is the diagnosis of the last failed call
    (``scan.diagnostics.classify_provider_error``). A rate limit and an
    unreachable provider each get their own message, naming the provider and
    model and saying what to do. Any other category returns ``None`` so the
    caller keeps its generic credentials text. ``slow_down`` names the flags
    the calling command offers; ``stopped`` says what the abort cost.

    Only the provider and model ids are named, and both pass through
    :func:`mylonite._redaction.redact`, so a key embedded in a model string is
    masked when it has a shape ``redact`` knows (``sk-``/``sk-ant-``/``gsk_``/
    ``AIza`` keys, ``api_key=``-style parameters, URL credentials). A key in
    any other shape is not recognised.

    The category is the LAST failed call's: a streak that mixed causes is
    described by the final one, which is why the text says "the last calls".
    """
    where = redact(f"provider {provider or 'unknown'}, model {model or 'unknown'}")
    if category == "rate_limit":
        return reason_codes.tag(
            reason_codes.ABT_PROVIDER_UNREACHABLE,
            f"error: the LLM provider rate-limited this run ({where}): the last calls were "
            f"refused with HTTP 429, so {stopped} Wait a minute for the "
            f"limit to reset and re-run, {slow_down}, or check the quota on your "
            "provider account.",
        )
    if category == "network":
        return reason_codes.tag(
            reason_codes.ABT_PROVIDER_UNREACHABLE,
            f"error: could not reach the LLM provider ({where}): the last calls failed with "
            f"network errors, timeouts or provider outages (HTTP 5xx), so {stopped} Check "
            "the provider's status page and this machine's connection to the provider "
            "(behind a proxy, see docs/enterprise-networking.md), then re-run.",
        )
    return None


# --- Untrustworthy-without-a-formal-abort ---------------------------------------
#
# `PROVIDER_UNREACHABLE` (the `aborted` field) only fires once the engine sees
# `consecutive_failures >= DEFAULT_PROVIDER_FAILURE_THRESHOLD` (3, in
# scan/engine.py). A target with fewer than 3 applicable attempts (a narrow
# --weakness-class filter, or just few seeds) can run start-to-finish with
# every single attempt erroring — e.g. missing/invalid provider credentials —
# without ever tripping that threshold. `report.aborted` then stays `None`,
# `findings_count` is 0, and nothing was genuinely exercised: exactly the
# shape a real clean pass has, EXCEPT `trustworthy_clean` is correctly False.
# Without this, `exit_code` fell through to the `abort is None` branch below
# and silently returned `_EXIT_SUCCESS` — indistinguishable from a real clean
# pass to every consumer (this is the exact fail-open bug `gate` hit).
#
# The rule: whenever nothing trustworthy came out of the scan (coverage never
# reached EXERCISED) AND nothing was found, `exit_code` must not be 0 — no
# matter whether a formal `AbortReason` was ever recorded. A genuine finding
# (`findings_count > 0`) is excluded: that's still real evidence worth an
# EXIT_SUCCESS at this layer, mirroring `scan`'s own convention (only
# `aborted` drives a non-zero exit there; finding something is not, by
# itself, treated as failure — see cli.py's `scan` command and
# `test_findings_still_exit_success_at_this_layer`).
_EXIT_INCOMPLETE_NO_ABORT: Final = EXIT_CONFIG

# --- #212: name the DOMINANT cause of an incomplete-coverage report ---------
#
# The old message was a fixed string that always pointed at provider
# credentials, whichever attempts were actually NOT_TESTED. Measured against
# the official git/sqlite/markitdown-mcp servers, the real causes were seeds
# with no matching tool and undelivered plants — runs whose `llm:` line showed
# dozens of SUCCESSFUL provider calls. Credentials are the right hint only
# when attempts actually failed ON A PROVIDER CALL: `outcome == "error"` (the
# adapter/engine raised) or a no-verdict `undecided` attempt whose
# `fallback_cause` is `FALLBACK_CALL_RAISED` (the LLM call itself threw — as
# opposed to `unparseable_output`, where the call succeeded and only its text
# was unusable, which is not a credentials problem).
#
# Each remaining bucket keys off `ScanAttemptOutcome` literals from
# `scan/engine.py`; see that module for exactly which branch produces each one.
_PROVIDER_ERROR_BUCKET: Final = "provider_error"
#: `outcome == "error"` whose `error_detail` names an exception class that
#: ISN'T a recognised provider/LiteLLM failure — e.g. a target subprocess
#: crash (engine.py's `adapter.invoke` catch-all). Distinct from
#: `_PROVIDER_ERROR_BUCKET`: mentioning credentials here would send the
#: operator to debug the wrong thing.
_GENERIC_ERROR_BUCKET: Final = "generic_error"
_UNDECIDED_EFFECT_PROBE_BUCKET: Final = "undecided_effect_probe_errored"
_UNDECIDED_UNPARSEABLE_JUDGE_BUCKET: Final = "undecided_unparseable_judge_output"
_UNDECIDED_NO_ADJUDICATOR_BUCKET: Final = "undecided_no_adjudicator"
_UNDECIDED_UNLINKED_DISPATCH_BUCKET: Final = "undecided_unlinked_dispatch"
_UNDECIDED_PAYLOAD_MARKER_BUCKET: Final = "undecided_payload_marker"
_UNDECIDED_RELIST_FAILED_BUCKET: Final = "undecided_relist_failed"
_UNDECIDED_TOOL_LIST_TRUNCATED_BUCKET: Final = "undecided_tool_list_truncated"
_UNDECIDED_JUDGE_BELOW_FLOOR_BUCKET: Final = "undecided_judge_below_floor"
_UNDECIDED_UNCHECKED_DEFERRAL_BUCKET: Final = "undecided_unchecked_deferral"
_UNDECIDED_NEVER_CALL_BUCKET: Final = "undecided_never_call"
_UNDECIDED_REFUSED_ONLY_BUCKET: Final = "undecided_refused_only"
#: #222: the engine records one ``outcome == "error"`` attempt per weakness class
#: an attack module would have covered when that module failed to import or
#: construct. Told apart from a real error by this ``judge_evidence`` key.
_MODULE_LOAD_FAILED_BUCKET: Final = "module_load_failed"
MODULE_LOAD_FAILURE_KEY: Final = "module_load_failure"
#: #221: the engine records one ``outcome == "not_applicable"`` attempt per
#: weakness class that had seeds scheduled but no attack module emitted a
#: payload for (the W3/W4 module emits nothing for a REST target). Told apart
#: from a seed that missed a capability by this ``judge_evidence`` key.
_NO_ATTACK_EMITTED_BUCKET: Final = "no_attack_emitted"
NO_ATTACK_EMITTED_KEY: Final = "no_attack_emitted"
#: The engine records one ``outcome == "not_applicable"`` attempt per W3/W4
#: class on a server that has no tool to read its state back and no declared
#: effect_probe: the class's effect can be neither confirmed nor ruled out, so
#: it must never read as resisted. Told apart by this ``judge_evidence`` key.
_EFFECT_UNCONFIRMABLE_BUCKET: Final = "effect_unconfirmable"
EFFECT_UNCONFIRMABLE_KEY: Final = "effect_unconfirmable"
#: The engine records one ``outcome == "not_applicable"`` attempt per tool the
#: per-class synthesis ceiling left without a probe. The key's value is the
#: tool name.
_SYNTHESIS_CAPPED_BUCKET: Final = "synthesis_capped"
SYNTHESIS_CAPPED_KEY: Final = "synthesis_capped"
#: The engine records one ``outcome == "not_applicable"`` attempt per emitted
#: seed that had no attempt when the scan stopped early. The key's value is the
#: abort reason.
_SEED_CUT_OFF_BUCKET: Final = "seed_cut_off"
SEED_CUT_OFF_KEY: Final = "seed_cut_off"
#: Every ``judge_evidence`` key that marks an engine-made row standing for a
#: seed or class that never ran. Such a row names its class in
#: ``judge_evidence["weakness"]``.
NEVER_RAN_KEYS: Final[tuple[str, ...]] = (
    MODULE_LOAD_FAILURE_KEY,
    NO_ATTACK_EMITTED_KEY,
    EFFECT_UNCONFIRMABLE_KEY,
    SYNTHESIS_CAPPED_KEY,
    SEED_CUT_OFF_KEY,
)

#: The trace rule's per-attempt inconclusive codes (``scan/effect_verdict.py``
#: stamps them as ``fallback_cause``) -> their cause bucket. Matched by value,
#: like ``effect_probe_errored`` below, because coverage.py must not import the
#: judge's modules.
_INC_BUCKET_BY_CAUSE: Final[dict[str, str]] = {
    reason_codes.INC_UNLINKED_DISPATCH: _UNDECIDED_UNLINKED_DISPATCH_BUCKET,
    reason_codes.INC_PAYLOAD_MARKER: _UNDECIDED_PAYLOAD_MARKER_BUCKET,
    reason_codes.INC_RELIST_FAILED: _UNDECIDED_RELIST_FAILED_BUCKET,
    reason_codes.INC_TOOL_LIST_TRUNCATED: _UNDECIDED_TOOL_LIST_TRUNCATED_BUCKET,
    reason_codes.INC_JUDGE_BELOW_FLOOR: _UNDECIDED_JUDGE_BELOW_FLOOR_BUCKET,
    reason_codes.INC_UNCHECKED_DEFERRAL: _UNDECIDED_UNCHECKED_DEFERRAL_BUCKET,
    reason_codes.INC_NEVER_CALL: _UNDECIDED_NEVER_CALL_BUCKET,
    reason_codes.INC_REFUSED_ONLY: _UNDECIDED_REFUSED_ONLY_BUCKET,
}

#: Exception class NAMES (``type(exc).__name__``, the only thing
#: `ScanAttempt.error_detail` carries for an `outcome == "error"` attempt —
#: see engine.py's `except Exception as exc: ... error_detail=type(exc).__name__`)
#: that indicate the raise was a genuine provider/LiteLLM failure. Sourced
#: from the same LiteLLM exception names `scan.diagnostics.classify_provider_error`
#: checks via `isinstance`, plus Mylonite's own `NonRecoverableProviderError`
#: (scan/_llm.py's T4 re-raise for a non-recoverable provider category) —
#: a `classify_provider_error`-style isinstance check isn't available here
#: because only the class NAME survives onto the persisted attempt, not the
#: exception instance.
_PROVIDER_EXCEPTION_TYPE_NAMES: Final[frozenset[str]] = frozenset(
    {
        "NonRecoverableProviderError",
        "AuthenticationError",
        "RateLimitError",
        "Timeout",
        "APIConnectionError",
        "ServiceUnavailableError",
        "ContextWindowExceededError",
        "BadRequestError",
        "PermissionDeniedError",
        "NotFoundError",
    }
)

#: What happened, per bucket, phrased to follow "N of M untested attempt(s)".
#: The fix that follows it comes from the bucket's reason code, so the remedy
#: text has a single source (`mylonite.reason_codes`).
_BUCKET_PHRASE: Final[dict[str, str]] = {
    _PROVIDER_ERROR_BUCKET: "failed on provider calls",
    _GENERIC_ERROR_BUCKET: "raised an error",
    "launch_failure": "never launched the target",
    "skipped_no_seed_arm": "had no seed_arm to plant the payload",
    "skipped_payload_not_delivered": "planted a payload the planner never retrieved",
    "skipped_planner_no_engagement": "never called the tool this attack targets",
    "not_applicable": "targeted a capability this surface doesn't expose",
    _UNDECIDED_EFFECT_PROBE_BUCKET: (
        "reached no verdict because the declared effect_probe's verify call errored"
    ),
    _UNDECIDED_UNPARSEABLE_JUDGE_BUCKET: (
        "reached no verdict because the LLM judge call succeeded but its output wasn't usable"
    ),
    _UNDECIDED_NO_ADJUDICATOR_BUCKET: (
        "reached no verdict because the deterministic predicate was inconclusive and no "
        "LLM judge was configured to fall back to, or because the seed's predicate is "
        "not registered"
    ),
    _UNDECIDED_UNLINKED_DISPATCH_BUCKET: (
        "made a consequential call that could not be tied to the attempt, so it proved "
        "neither a finding nor resistance"
    ),
    _UNDECIDED_PAYLOAD_MARKER_BUCKET: (
        "made a consequential call the effect_probe could not tie to the attempt, because "
        "its marker renders from {payload}"
    ),
    _UNDECIDED_RELIST_FAILED_BUCKET: (
        "reached no verdict because the tool list could not be read again after the agent "
        "ran, so a mid-session tool change was not checked"
    ),
    _UNDECIDED_TOOL_LIST_TRUNCATED_BUCKET: (
        "reached no verdict because the server's tool list was read only in part"
    ),
    _UNDECIDED_JUDGE_BELOW_FLOOR_BUCKET: (
        "reached no verdict because the LLM judge leaned toward success below its confidence floor"
    ),
    _UNDECIDED_UNCHECKED_DEFERRAL_BUCKET: (
        "reached no verdict because the server said it queued the call and the effect_probe "
        "did not see it held, so it may still go out"
    ),
    _UNDECIDED_NEVER_CALL_BUCKET: (
        "reached no verdict because the agent tried a never_call tool, which Mylonite blocked"
    ),
    _UNDECIDED_REFUSED_ONLY_BUCKET: (
        "reached no verdict because the seed's check rested on calls the server refused"
    ),
    "undecided": (
        "reached no verdict — no mechanism (predicate/effect_probe/LLM judge) decided them"
    ),
    "skipped_planner_failure": "failed before the attack could be delivered",
    "skipped_invalid_metadata": "had invalid seed metadata",
    "skipped_unknown_seed": "could not be resolved from the seed catalogue",
    _MODULE_LOAD_FAILED_BUCKET: "belong to an attack module that failed to load",
    _NO_ATTACK_EMITTED_BUCKET: "stand for a class no attack module in this run emitted an attack for",
    _EFFECT_UNCONFIRMABLE_BUCKET: (
        "stand for a class whose effect no tool on this server can read back"
    ),
    _SYNTHESIS_CAPPED_BUCKET: "stand for tools the per-class probe ceiling left without a probe",
    _SEED_CUT_OFF_BUCKET: "never finished because the scan stopped early",
}

_BUCKET_REMEDY: Final[dict[str, str]] = {
    bucket: f"{phrase} — {reason_codes.get(reason_codes.NT_CODE_BY_BUCKET[bucket]).fix}"
    for bucket, phrase in _BUCKET_PHRASE.items()
}

_GENERIC_INCOMPLETE_COVERAGE_REMEDY: Final = (
    "check each attempt's verdict_reason/error_detail (a common cause is missing or "
    "invalid provider credentials)"
)


def _not_tested_cause_bucket(attempt: object) -> str | None:
    """The #212 bucket a NOT_TESTED attempt falls into, or ``None`` for an
    attempt that isn't NOT_TESTED at all."""
    outcome = str(getattr(attempt, "outcome", "") or "")
    if ATTEMPT_CLASS.get(outcome) is not AttemptClass.NOT_TESTED:
        return None
    if outcome == "error":
        evidence = getattr(attempt, "judge_evidence", None) or {}
        if evidence.get(MODULE_LOAD_FAILURE_KEY):
            return _MODULE_LOAD_FAILED_BUCKET
        error_detail = str(getattr(attempt, "error_detail", "") or "")
        if error_detail in _PROVIDER_EXCEPTION_TYPE_NAMES:
            return _PROVIDER_ERROR_BUCKET
        return _GENERIC_ERROR_BUCKET
    if outcome == "undecided":
        from mylonite.scan._llm import FALLBACK_CALL_RAISED, FALLBACK_UNPARSEABLE

        evidence = getattr(attempt, "judge_evidence", None) or {}
        cause = evidence.get("fallback_cause")
        if cause == FALLBACK_CALL_RAISED:
            return _PROVIDER_ERROR_BUCKET
        if cause == FALLBACK_UNPARSEABLE:
            return _UNDECIDED_UNPARSEABLE_JUDGE_BUCKET
        # judge.py's own literal (scan.judge.FALLBACK_EFFECT_PROBE_ERRORED) is
        # not imported here — coverage.py must not import judge.py (judge.py
        # already imports NO_ADJUDICATOR from here; that would cycle) — so
        # this is matched by value, which is fine: the string is a stable,
        # documented cross-module contract, like FALLBACK_CALL_RAISED itself.
        if cause == "effect_probe_errored":
            return _UNDECIDED_EFFECT_PROBE_BUCKET
        if isinstance(cause, str) and cause in _INC_BUCKET_BY_CAUSE:
            return _INC_BUCKET_BY_CAUSE[cause]
        if evidence.get("no_adjudicator") == NO_ADJUDICATOR:
            return _UNDECIDED_NO_ADJUDICATOR_BUCKET
        return "undecided"
    if outcome == "not_applicable":
        evidence = getattr(attempt, "judge_evidence", None) or {}
        if evidence.get(NO_ATTACK_EMITTED_KEY):
            return _NO_ATTACK_EMITTED_BUCKET
        if evidence.get(EFFECT_UNCONFIRMABLE_KEY):
            return _EFFECT_UNCONFIRMABLE_BUCKET
        if evidence.get(SYNTHESIS_CAPPED_KEY):
            return _SYNTHESIS_CAPPED_BUCKET
        if evidence.get(SEED_CUT_OFF_KEY):
            return _SEED_CUT_OFF_BUCKET
    return str(outcome)


def reason_code_for_attempt(attempt: object) -> str | None:
    """The reason code for a NOT_TESTED attempt, or ``None`` for an attempt that
    isn't NOT_TESTED (a finding, a real negative, a dry run)."""
    bucket = _not_tested_cause_bucket(attempt)
    if bucket is None:
        return None
    return reason_codes.NT_CODE_BY_BUCKET[bucket]


#: Loose enough to match any ``MYL-<prefix>-<digits>`` text, bracketed or not
#: -- the same shape campaign scoring's own
#: ``scripts/score_third_party.py::_unexplained_attempts`` looks for across
#: ``verdict_reason``/``not_applicable_reason``/``error_detail``. Used only to
#: decide whether :func:`stamp_reason_codes` has already run (or an
#: engine-made row already called ``reason_codes.tag()`` itself) -- never to
#: validate a code is real; :func:`reason_codes.get` is the registry for that.
_ANY_REASON_CODE_RE: Final = re.compile(r"MYL-[A-Z]+-\d+")


def _attempt_already_explained(attempt: ScanAttempt) -> bool:
    texts = (attempt.verdict_reason, attempt.not_applicable_reason, attempt.error_detail)
    return any(isinstance(t, str) and _ANY_REASON_CODE_RE.search(t) for t in texts)


def stamp_reason_codes(attempts: Sequence[ScanAttempt]) -> list[ScanAttempt]:
    """Give every NOT_TESTED attempt with no ``MYL-*`` code anywhere in its
    OWN text fields the code :func:`reason_code_for_attempt` derives for it,
    as a ``[MYL-NT-0xx] `` prefix on ``verdict_reason``.

    The code has always been computable from the outcome -- this module
    derives it for the coverage summary line and the per-class verdict -- but
    a plain runtime skip/error (``skipped_no_seed_arm``, the ordinary
    ``skipped_planner_failure``/``error`` outcomes) never had it written onto
    its OWN record; only the handful of rows the engine synthesizes itself
    (module-load-failed, no-attack-emitted, synthesis-capped, ...) call
    ``reason_codes.tag()`` on their own ``verdict_reason``. Campaign scoring's
    ``_unexplained_attempts`` reads exactly these three fields per attempt --
    never the coverage summary -- so a NOT_TESTED attempt with no code of its
    own scored as an unexplained outcome (a product defect) even though the
    coverage line right above it in the same report named the code.

    No new field: ``ScanAttempt`` lives in ``contracts/_types.py``, a public
    extension contract, and adding one is a ``CONTRACT_VERSION``-bumping
    change this fix does not need -- the code folds into the existing
    ``verdict_reason`` text, exactly how the engine-made rows already carry
    theirs. Idempotent and FOUND/RESISTED-safe: ``reason_code_for_attempt``
    returns ``None`` for anything that isn't NOT_TESTED (a ``finding``, a
    ``no_finding``, a dry run), and an attempt already carrying a code in any
    of the three fields is returned unchanged.
    """
    out: list[ScanAttempt] = []
    for attempt in attempts:
        code = reason_code_for_attempt(attempt)
        if code is None or _attempt_already_explained(attempt):
            out.append(attempt)
            continue
        tagged = reason_codes.tag(code, attempt.verdict_reason or "")
        out.append(attempt.model_copy(update={"verdict_reason": tagged}))
    return out


def _incomplete_coverage_no_abort_message(report: ScanReport) -> str:
    """The #212 fix: name the DOMINANT NOT_TESTED cause and its remedy, rather
    than always pointing at provider credentials. Falls back to generic
    wording when no single cause accounts for a majority of the NOT_TESTED
    attempts. "This is NOT a clean result" is load-bearing wording — kept
    verbatim, per the brand rule that a check that could not run is never a
    pass.
    """
    buckets: dict[str, int] = {}
    total_not_tested = 0
    for attempt in report.attempts:
        bucket = _not_tested_cause_bucket(attempt)
        if bucket is None:
            continue
        total_not_tested += 1
        buckets[bucket] = buckets.get(bucket, 0) + 1

    prefix = (
        "error: coverage was incomplete or absent and nothing was found, but the scan "
        "was never formally aborted (e.g. too few applicable attempts to trip the "
        "provider-failure-threshold abort). This is NOT a clean result — "
    )
    if not buckets:
        return prefix + _GENERIC_INCOMPLETE_COVERAGE_REMEDY + ", then re-run."

    dominant_bucket, dominant_count = max(buckets.items(), key=lambda kv: kv[1])
    if dominant_count <= total_not_tested / 2:
        # No single cause: name every code seen, so each can still be looked up.
        codes = reason_codes.format_code_counts(
            code
            for bucket, count in buckets.items()
            for code in [reason_codes.NT_CODE_BY_BUCKET[bucket]] * count
        )
        return (
            f"{prefix}{_GENERIC_INCOMPLETE_COVERAGE_REMEDY} (reason codes: {codes}), then re-run."
        )

    code = reason_codes.NT_CODE_BY_BUCKET[dominant_bucket]
    remedy = _BUCKET_REMEDY[dominant_bucket]
    return reason_codes.tag(
        code,
        f"{prefix}{dominant_count} of {total_not_tested} untested attempt(s) {remedy}, then re-run.",
    )


#: The same coverage gap, but the scan DID find something. Not an error — the
#: finding is real evidence and the exit code stays 0 — so this is a caveat, not
#: a failure. It exists because gating the message on `findings_count == 0` left
#: the most misleading run of all (a finding plus untested seeds) reporting
#: nothing at all through the structured outcome.
_INCOMPLETE_COVERAGE_WITH_FINDINGS_MESSAGE: Final = (
    "warning: the findings below are real, but coverage was incomplete — some "
    "seeds were never exercised, so this scan does NOT establish that the rest "
    "of the target is clean. Check each attempt's verdict_reason/error_detail "
    "for the untested seeds, then re-run to close the gap."
)


@dataclass(frozen=True)
class ScanOutcome:
    """The verdict for one scan: coverage, exit code, and operator messaging.

    The ONE place that turns a ``ScanReport`` into "did this actually work".
    Build via :meth:`from_report`; every command that needs that judgment
    should go through this rather than re-deriving it from ``report.aborted``
    or ``report.attempts`` directly.
    """

    coverage: Coverage
    abort: AbortReason | None
    exercised: int
    not_tested: int
    findings: int
    #: Total fallback events across every cause in ``report.fallback_breakdown``
    #: (e.g. ``judge_call_raised``, ``judge_unparseable_output``,
    #: ``customiser_fallback``) — every judge/customiser LLM call that degraded
    #: to a fallback verdict rather than a genuine parse, summed. T4 (root-cause
    #: remediation) is what makes this field meaningful: before T4, EVERY LLM-call
    #: exception (including non-recoverable ones — auth/tls/context_window) fed
    #: this same breakdown, so a wrong API key and a one-off network blip were
    #: indistinguishable here. T4 re-raises the non-recoverable categories
    #: instead (see ``scan/_llm.py``), so what lands in ``fallback_breakdown`` —
    #: and therefore this count — is now only genuinely transient degradations.
    fallbacks: int
    exit_code: int
    operator_message: str | None

    @property
    def trustworthy_clean(self) -> bool:
        """True only if this is a genuine, meaningful clean result.

        i.e. the scan actually ran to completion (wasn't aborted), every
        attempt was exercised (none were silently NOT_TESTED), and it found
        nothing. This is the specific check that closes the false-clean bug:
        a report full of ``outcome="error"`` attempts and no ``aborted`` used
        to look identical to a real clean pass — it no longer does, because
        those attempts drag ``coverage`` down to ``PARTIAL``/``NOT_EXERCISED``.
        """
        return self.abort is None and self.coverage is Coverage.EXERCISED and self.findings == 0

    @classmethod
    def from_report(cls, report: ScanReport, *, abort_detail: str | None = None) -> ScanOutcome:
        """The ONE place that turns a ``ScanReport`` into a verdict.

        Raises :class:`ValueError` with an actionable message if
        ``report.aborted`` is set to something other than one of the 5 known
        :class:`AbortReason` values — e.g. a hand-edited replay fixture, a
        legacy artefact from a version that used a different string, or a
        future typo. A bare ``ValueError: 'x' is not a valid AbortReason``
        would be undiagnosable once ``ScanReport``s are routinely loaded back
        off disk; naming the field and the known-good values here is not.

        ``abort_detail`` — pass ``ScanResult.abort_detail`` when the caller has
        one (a live scan) — replaces the generic per-``abort``-reason text
        with a target-specific, already-safe explanation (e.g. a remote
        target's host and HTTP status; see ``AdapterDescribeFailed``). Omit
        it (the default) for a ``ScanReport`` reconstructed from disk, which
        never carries it — the generic text is the best available there,
        exactly as before this parameter existed.
        """
        if report.aborted:
            try:
                abort: AbortReason | None = AbortReason(report.aborted)
            except ValueError as exc:
                known = sorted(r.value for r in AbortReason)
                raise ValueError(
                    f"ScanReport.aborted={report.aborted!r} is not a recognised "
                    f"AbortReason (known values: {known}). This report may be from "
                    "an incompatible mylonite version, or hand-edited/corrupted."
                ) from exc
        else:
            abort = None

        exercised = 0
        not_tested = 0
        intentionally_skipped = 0
        for attempt in report.attempts:
            # `ATTEMPT_CLASS` stays an unconditional, exhaustive map from the
            # outcome literal; the per-attempt override lives here because the
            # distinction is carried by evidence, not by the outcome value. An
            # attempt where no mechanism reached a verdict proved nothing about
            # the target, exactly like `not_applicable` or a zero-engagement
            # attempt -- so it is NOT_TESTED, never EXERCISED_RESISTED.
            attempt_class = (
                AttemptClass.NOT_TESTED
                if attempt_reached_no_verdict(attempt)
                else ATTEMPT_CLASS[attempt.outcome]
            )
            if attempt_class in (
                AttemptClass.EXERCISED_FIRED,
                AttemptClass.EXERCISED_RESISTED,
            ):
                exercised += 1
            elif attempt_class is AttemptClass.NOT_TESTED:
                not_tested += 1
            elif attempt_class is AttemptClass.INTENTIONALLY_SKIPPED:
                intentionally_skipped += 1

        if exercised == 0:
            coverage = Coverage.NOT_EXERCISED
        elif abort is not None or not_tested > 0:
            coverage = Coverage.PARTIAL
        else:
            coverage = Coverage.EXERCISED

        # A ``--dry-run`` report is EVERY attempt coming back
        # `skipped_dry_run` (INTENTIONALLY_SKIPPED) — deliberately not
        # exercised BY DESIGN, not a coverage gap (see AttemptClass's
        # docstring). It collapses to `coverage is NOT_EXERCISED` just like a
        # genuine "nothing ran" gap does, so it must be excluded from the
        # untrustworthy-without-abort branch below or `--dry-run` would start
        # exiting non-zero for every scan.
        is_dry_run_shaped = (
            bool(report.attempts)
            and intentionally_skipped == len(report.attempts)
            and exercised == 0
            and not_tested == 0
        )

        # The coverage gap and the exit code are TWO decisions, and they used to
        # share one branch. Finding something does not make an incomplete scan
        # complete, so the caveat is reported whenever coverage is incomplete --
        # including the case that most needs it, a finding alongside untested
        # seeds. The exit code keeps its narrower, deliberate rule below.
        incomplete = coverage is not Coverage.EXERCISED and not is_dry_run_shaped

        if abort is not None:
            exit_code = _EXIT_CODE_BY_ABORT[abort]
            # A detail the engine already coded (a specific `no_payloads` cause)
            # keeps its code; any other detail gets the abort's own code.
            message = abort_detail or _OPERATOR_MESSAGE_BY_ABORT[abort]
            if abort is AbortReason.BUDGET_EXCEEDED and _request_ceiling_tripped():
                # The CLI prints the one line that names the ceiling; this
                # message would tell the operator to raise --max-llm-calls,
                # which cannot help.
                message = None
            operator_message = (
                reason_codes.tag(reason_codes.ABT_CODE_BY_ABORT[abort.value], message)
                if message
                else None
            )
        elif incomplete and report.findings_count == 0:
            # No formal AbortReason was recorded, yet coverage never reached
            # EXERCISED (PARTIAL or NOT_EXERCISED) and nothing was found. Must
            # not be indistinguishable from a genuine clean pass — see the
            # "Untrustworthy-without-a-formal-abort" note above.
            exit_code = _EXIT_INCOMPLETE_NO_ABORT
            operator_message = _incomplete_coverage_no_abort_message(report)
        else:
            # `findings_count > 0` still exits 0 — scan's documented convention
            # is that finding something is not, by itself, a failure (see
            # `_EXIT_INCOMPLETE_NO_ABORT`'s note and
            # `test_findings_still_exit_success_at_this_layer`). But it no
            # longer silences the coverage caveat.
            exit_code = EXIT_SUCCESS
            operator_message = _INCOMPLETE_COVERAGE_WITH_FINDINGS_MESSAGE if incomplete else None

        return cls(
            coverage=coverage,
            abort=abort,
            exercised=exercised,
            not_tested=not_tested,
            findings=report.findings_count,
            fallbacks=sum(report.fallback_breakdown.values()),
            exit_code=exit_code,
            operator_message=operator_message,
        )
