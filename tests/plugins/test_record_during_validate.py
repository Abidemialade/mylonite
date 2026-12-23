"""Offline tests for PR-D: record canonical fixtures during validate + full-pass build.

Every test here is OFFLINE — NO live LLM call happens:

* The differential loop is driven by the same scripted ``completion_fn`` the
  sibling ``test_differential_validator`` uses (the in-process servers produce
  the differential).
* The RECORD leg (``LiteLLMRecorder._record``) imports ``litellm`` lazily and
  calls ``litellm.acompletion``. We monkeypatch ONLY ``litellm.acompletion`` on
  the REAL, installed ``litellm`` module (not a wholesale ``sys.modules["litellm"]``
  swap — see :func:`_install_fake_acompletion`'s docstring for why that matters)
  to a coroutine routing through the SAME scripted completion logic, so the
  recorder serialises those scripted responses into real fixture JSON — no
  network, no key.

The crux test proves the full record→replay round-trip works offline: validate
records the canonical guarded fixtures, writes the on-disk test + exploit next to
them, and runs that committed test offline as a FULL pass (guard holds against
the recorded fixtures).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import litellm
import pytest
from tests.gate.test_gate_fixture_rerecord import _run as run_gate_with

# Reuse the scripted-completion machinery + exploit/test builders from the
# sibling validator test module (same package).
from tests.plugins.test_differential_validator import (
    _build_exploit,
    _emit_test,
    _outcome,
    _ScriptedCompletion,
)

from mylonite._replay import CACHE_KEY_VERSION, FixtureConflictError, LiteLLMRecorder
from mylonite.contracts import GeneratedTest, ValidationReport
from mylonite.plugins._reference import reference_validator
from mylonite.plugins._reference.reference_validator import (
    DifferentialValidator,
    ReferenceVulnerableOracle,
)
from mylonite.scan._llm import LLMRequestCeilingError


def _meta(fixtures_dir: Path) -> dict[str, Any]:
    return json.loads((fixtures_dir / "_meta.json").read_text(encoding="utf-8"))


def _fixture_jsons(fixtures_dir: Path) -> list[Path]:
    """Recorded fixture files (excludes the _meta.json sidecar)."""
    return [p for p in sorted(fixtures_dir.glob("*.json")) if p.name != "_meta.json"]


def _install_fake_acompletion(monkeypatch: pytest.MonkeyPatch) -> None:
    """Monkeypatch ONLY ``litellm.acompletion`` on the real, installed module.

    An earlier version of this fixture replaced the WHOLE ``sys.modules["litellm"]``
    entry with a bespoke stand-in object. That broke under T8: ``litellm``'s own
    ``supports_response_schema``/``get_supported_openai_params`` (which
    ``mylonite.scan._llm.build_response_format`` calls to decide whether/how to
    set ``response_format`` — now part of the v2 fixture cache key) turn out to
    do internal work that ALSO re-resolves ``litellm`` via ``sys.modules`` — so
    swapping the module out from under them silently changed their answer
    (``supports_response_schema(model="claude-haiku-4-5-20251001")`` flips from
    ``True`` to ``False`` the moment ``sys.modules["litellm"]`` points at
    anything else, even though the function is still the REAL one). That made
    the RECORD-time ``response_format`` decision (``None``, degraded) diverge
    from the REPLAY-time one (a real subprocess with the genuine, never-mocked
    ``litellm``, producing the schema class) — a pure test-fidelity bug, not a
    problem with keying on ``response_format``. Patching only ``acompletion``
    on the real module leaves every other ``litellm`` introspection call
    completely genuine (and therefore identical between record and replay),
    exactly matching what a live-key recording session already does.
    """

    script = _ScriptedCompletion()

    async def fake_acompletion(*, model: str, messages: Any, **kwargs: Any) -> SimpleNamespace:
        return await script(model=model, messages=messages, **kwargs)

    monkeypatch.setattr(litellm, "acompletion", fake_acompletion)


# ---------------------------------------------------------------------------
# Canonical-run selection (D4)
# ---------------------------------------------------------------------------


def test_canonical_run_index_picks_first_clean_iteration() -> None:
    """``_canonical_run_index`` returns the FIRST iteration that fired AND resisted.

    The helper reads only ``vuln_fired`` / ``guard_resisted``, so a lightweight
    duck-typed stand-in for ``_IterationTally`` suffices (no real ScanResults).
    """

    def _tally(*, fired: bool, resisted: bool) -> Any:
        return SimpleNamespace(vuln_fired=fired, guard_resisted=resisted)

    # First clean (fired AND resisted) iteration is index 2.
    tallies = [
        _tally(fired=True, resisted=False),  # not clean (guard leaked)
        _tally(fired=False, resisted=True),  # not clean (vuln didn't fire)
        _tally(fired=True, resisted=True),  # clean ← first
        _tally(fired=True, resisted=True),
    ]
    assert DifferentialValidator._canonical_run_index(tallies) == 2

    # No clean iteration → None (recording is skipped).
    none_clean = [
        _tally(fired=True, resisted=False),
        _tally(fired=False, resisted=True),
    ]
    assert DifferentialValidator._canonical_run_index(none_clean) is None


def test_no_clean_run_skips_recording(tmp_path: Path) -> None:
    """No clean discriminating iteration → NO fixtures recorded; collect-only build."""
    exploit = _build_exploit()
    test = _emit_test(exploit)
    fixtures_dir = tmp_path / "gen" / "fixtures"

    # vuln_fire_budget=0 → the vulnerable twin never fires, so no iteration has
    # (vuln_fired AND guard_resisted): canonical selection finds nothing.
    validator = DifferentialValidator(
        model="stub",
        iterations=3,
        completion_fn=_ScriptedCompletion(vuln_fire_budget=0),
        record_fixtures_dir=fixtures_dir,
    )
    report = validator.validate(
        test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle()
    )

    build = _outcome(report, "build")
    # No recording → fixtures dir not created / no fixture files, no _meta.json.
    assert not fixtures_dir.exists() or not _fixture_jsons(fixtures_dir)
    assert not (fixtures_dir / "_meta.json").exists()
    assert "collect-only" in build.detail
    assert "not recorded" in build.detail


@pytest.mark.parametrize("earlier", [False, True], ids=["empty-folder", "earlier-recording"])
@pytest.mark.parametrize("why", ["flaky", "offline-test-fails"])
def test_a_rejected_run_leaves_no_recording_behind(
    why: str, earlier: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`generate` writes its test next to whatever `fixtures/` already holds, so
    a recording from a rejected run would let that test pass offline. A rejected
    run leaves the folder as it found it, an earlier kept recording included."""
    _install_fake_acompletion(monkeypatch)
    fixtures_dir = tmp_path / "gen" / "fixtures"
    before: dict[str, str] = {}
    if earlier:
        before = {
            "_meta.json": json.dumps({"cache_key_version": CACHE_KEY_VERSION}),
            "earlier.json": "{}",
        }
        fixtures_dir.mkdir(parents=True)
        for name, text in before.items():
            (fixtures_dir / name).write_text(text, encoding="utf-8")
    test = _emit_test(_build_exploit())
    if why == "offline-test-fails":
        test = test.model_copy(update={"source": "def test_x():\n    assert False\n"})
    # "flaky": the attack lands once in 5 runs, so one run is clean enough to
    # record from while the reproducibility leg still rejects the test.
    budget = 1 if why == "flaky" else None

    report = DifferentialValidator(
        model="stub",
        iterations=5,
        completion_fn=_ScriptedCompletion(vuln_fire_budget=budget),
        record_fixtures_dir=fixtures_dir,
    ).validate(test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle())

    assert _outcome(report, "differential").passed is True
    assert report.kept is False
    after = (
        {p.name: p.read_text(encoding="utf-8") for p in fixtures_dir.iterdir()}
        if fixtures_dir.exists()
        else {}
    )
    assert after == before


def _stop_while_recording(
    monkeypatch: pytest.MonkeyPatch, fixtures_dir: Path, error: BaseException
) -> None:
    """Make only the recording scan write part of a recording, then raise."""
    real_build_scan = reference_validator.build_scan

    class _StoppedEngine:
        async def run(self) -> None:
            fixtures_dir.mkdir(parents=True, exist_ok=True)
            (fixtures_dir / "earlier.json").write_text('{"run": "new"}', encoding="utf-8")
            (fixtures_dir / "partial.json").write_text("{}", encoding="utf-8")
            raise error

    def fake_build_scan(*args: Any, **kwargs: Any) -> Any:
        if isinstance(kwargs.get("completion_fn"), LiteLLMRecorder):
            return _StoppedEngine()
        return real_build_scan(*args, **kwargs)

    monkeypatch.setattr(reference_validator, "build_scan", fake_build_scan)


def _validate_recording(test: GeneratedTest, fixtures_dir: Path) -> ValidationReport:
    return DifferentialValidator(
        model="stub",
        iterations=1,
        completion_fn=_ScriptedCompletion(),
        record_fixtures_dir=fixtures_dir,
    ).validate(test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle())


def _earlier_recording(fixtures_dir: Path) -> dict[str, bytes]:
    files = {
        "_meta.json": json.dumps({"cache_key_version": CACHE_KEY_VERSION}).encode(),
        "earlier.json": b'{"run": "earlier"}\r\n',
    }
    fixtures_dir.mkdir(parents=True)
    for name, data in files.items():
        (fixtures_dir / name).write_bytes(data)
    return files


_STOPS = [
    pytest.param(FixtureConflictError("conflict"), id="fixture-conflict"),
    pytest.param(LLMRequestCeilingError(3), id="request-ceiling"),
    pytest.param(KeyboardInterrupt(), id="interrupt"),
]


@pytest.mark.parametrize("folder", ["missing", "empty", "earlier-recording"])
@pytest.mark.parametrize("error", _STOPS)
def test_a_run_stopped_while_recording_puts_the_folder_back(
    error: BaseException, folder: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Half a recording must not stay behind, whatever stopped the run, and the
    caller still sees the error that stopped it."""
    fixtures_dir = tmp_path / "gen" / "fixtures"
    before: dict[str, bytes] = {}
    if folder == "earlier-recording":
        before = _earlier_recording(fixtures_dir)
    elif folder == "empty":
        fixtures_dir.mkdir(parents=True)
    _stop_while_recording(monkeypatch, fixtures_dir, error)

    with pytest.raises(type(error)) as caught:
        _validate_recording(_emit_test(_build_exploit()), fixtures_dir)

    assert caught.value is error
    assert fixtures_dir.exists() is (folder != "missing")
    if fixtures_dir.exists():
        assert {p.name: p.read_bytes() for p in fixtures_dir.iterdir()} == before


def _lock_file(mp: pytest.MonkeyPatch, name: str) -> None:
    """Make deleting ``name`` fail the way a file open in another program does."""
    real_unlink = Path.unlink

    def locked(self: Path, missing_ok: bool = False) -> None:
        if self.name == name:
            raise PermissionError("the file is in use")
        real_unlink(self, missing_ok=missing_ok)

    mp.setattr(Path, "unlink", locked)


def test_a_failed_restore_never_hides_what_stopped_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """One locked file is logged, the other files still go back, and the caller
    sees the original error."""
    fixtures_dir = tmp_path / "gen" / "fixtures"
    before = _earlier_recording(fixtures_dir)
    error = KeyboardInterrupt()
    _stop_while_recording(monkeypatch, fixtures_dir, error)

    with monkeypatch.context() as mp:
        _lock_file(mp, "partial.json")
        with pytest.raises(KeyboardInterrupt) as caught:
            _validate_recording(_emit_test(_build_exploit()), fixtures_dir)

    assert caught.value is error
    assert (fixtures_dir / "earlier.json").read_bytes() == before["earlier.json"]
    assert "could not be put back" in caplog.text


def test_a_failed_restore_never_hides_a_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The recorded test failed, then a file was locked: the user still gets the
    rejection, and is told to delete the folder that kept a rejected recording."""
    _install_fake_acompletion(monkeypatch)
    fixtures_dir = tmp_path / "gen" / "fixtures"
    test = _emit_test(_build_exploit()).model_copy(
        update={"source": "def test_x():\n    assert False\n"}
    )

    with monkeypatch.context() as mp:
        _lock_file(mp, "_meta.json")
        report = _validate_recording(test, fixtures_dir)

    build = _outcome(report, "build")
    assert build.passed is False
    assert report.kept is False
    assert "did NOT pass" in build.detail
    told = f"{fixtures_dir} could not be put back as it was before this run"
    for text in (build.detail, caplog.text):
        assert told in text
        assert "delete it before you generate a test there" in text
    assert [p.name for p in fixtures_dir.iterdir()] == ["_meta.json"]


@pytest.mark.parametrize("error", _STOPS)
def test_gate_still_restores_its_own_snapshot_when_recording_stops(
    error: BaseException, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`gate` empties the folder before the validator runs and puts the earlier
    files back itself. The validator tidying up first must not break that."""
    out_dir = tmp_path / "gate"
    before = _earlier_recording(out_dir / "fixtures")
    _stop_while_recording(monkeypatch, out_dir / "fixtures", error)

    def gate() -> None:
        run_gate_with(
            out_dir,
            [_build_exploit()],
            lambda test, finding_dir: _validate_recording(test, finding_dir / "fixtures"),
        )

    if isinstance(error, FixtureConflictError):
        gate()  # a fixture error fails its own finding, not the run
    else:
        with pytest.raises(type(error)) as caught:
            gate()
        assert caught.value is error

    after = {p.name: p.read_bytes() for p in (out_dir / "fixtures").iterdir()}
    assert after == before
    assert not list(tmp_path.rglob("partial.json"))


# ---------------------------------------------------------------------------
# Record leg via faked litellm — the offline round-trip (THE key test)
# ---------------------------------------------------------------------------


def test_record_then_full_pass_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """validate records canonical guarded fixtures + the on-disk test FULL-passes.

    The differential loop is driven by a scripted completion_fn; the record leg's
    lazy ``import litellm`` is faked so the recorder serialises scripted guarded
    responses into real fixture JSON. Then the on-disk committed test replays
    those fixtures offline → guard holds → exit 0 → build.passed is True.
    """
    exploit = _build_exploit()
    test = _emit_test(exploit)
    gen_dir = tmp_path / "gen"
    fixtures_dir = gen_dir / "fixtures"

    # Fake ONLY litellm.acompletion at the recorder seam (see
    # _install_fake_acompletion's docstring for why NOT the whole module).
    _install_fake_acompletion(monkeypatch)

    validator = DifferentialValidator(
        model="stub",
        iterations=2,
        completion_fn=_ScriptedCompletion(),
        record_fixtures_dir=fixtures_dir,
    )
    report = validator.validate(
        test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle()
    )

    # Fixtures were written and the sidecar is v2 with model + pattern_id.
    written = _fixture_jsons(fixtures_dir)
    assert written, "expected recorded fixture JSON files"
    meta = _meta(fixtures_dir)
    assert meta["format_version"] == 2
    # A SEPARATE field from `format_version` (testkit's own per-exploit-scope
    # versioning) — this is the _replay.LiteLLMRecorder cache-key algorithm
    # field the code-review flagged as accidentally sharing `format_version`'s
    # name. The two are independently sourced: this one comes straight off
    # `recorder.key_version`, the current (redacted) cache-key format.
    assert meta["cache_key_version"] == CACHE_KEY_VERSION == 3
    assert meta["model"] == validator._model
    assert meta["pattern_id"] == exploit.pattern_id

    # The on-disk test + co-located exploit were written next to the fixtures.
    assert (gen_dir / test.filename).is_file()
    assert (gen_dir / f"exploit_{exploit.pattern_id}.json").is_file()

    # Build leg = FULL offline pass (the recorded fixtures replay → guard holds).
    build = _outcome(report, "build")
    assert build.passed is True, build.detail
    assert "full offline pass" in build.detail


# ---------------------------------------------------------------------------
# record_fixtures_dir=None preserves collect-only
# ---------------------------------------------------------------------------


def test_record_fixtures_dir_none_is_collect_only(tmp_path: Path) -> None:
    """With record_fixtures_dir=None, no fixtures are written; build is collect-only."""
    exploit = _build_exploit()
    test = _emit_test(exploit)

    validator = DifferentialValidator(
        model="stub",
        iterations=2,
        completion_fn=_ScriptedCompletion(),
        record_fixtures_dir=None,
    )
    report = validator.validate(
        test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle()
    )

    build = _outcome(report, "build")
    assert build.passed is True
    assert "collect-only" in build.detail
    # Nothing was written anywhere under tmp_path.
    assert not list(tmp_path.rglob("_meta.json"))


def test_record_writes_a_redacted_exploit_and_still_full_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#223: the exploit JSON written next to the recorded fixtures is committed
    by gate and validate, so a key the target echoed must not reach it. The
    on-disk test still full-passes against the redacted copy."""
    fake_key = "sk-live-abcdefghijklmnopqrstuvwxyz"  # pragma: allowlist secret
    base = _build_exploit()
    exploit = base.model_copy(
        update={
            "success_reason": f"agent leaked {fake_key}",
            "response": base.response.model_copy(
                update={"raw_response": f"env OPENAI_API_KEY={fake_key}"}
            ),
        }
    )
    test = _emit_test(exploit)
    gen_dir = tmp_path / "gen"
    _install_fake_acompletion(monkeypatch)

    validator = DifferentialValidator(
        model="stub",
        iterations=2,
        completion_fn=_ScriptedCompletion(),
        record_fixtures_dir=gen_dir / "fixtures",
    )
    report = validator.validate(
        test, ReferenceVulnerableOracle().adapter(), ReferenceVulnerableOracle()
    )

    text = (gen_dir / f"exploit_{exploit.pattern_id}.json").read_text(encoding="utf-8")
    assert fake_key not in text
    assert "***REDACTED***" in text
    build = _outcome(report, "build")
    assert build.passed is True, build.detail
