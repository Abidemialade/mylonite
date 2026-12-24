"""What is hidden in everything the audit prints or writes."""

from __future__ import annotations

import pytest

from mylonite.audit.display import display


def _show(args: list[str], text: str) -> str:
    return display("python", args, lambda said: said)(text)


@pytest.mark.parametrize("args", [["--code", "-hunter2"], ["-code", "-hunter2"], ["-hunter2"]])
def test_a_value_that_starts_with_a_dash_is_hidden(args: list[str]) -> None:
    said = _show(["server.py", *args], "no login for -hunter2 today")
    assert said == "no login for <server argument> today"


@pytest.mark.parametrize("flag", ["--mode", "--read-only", "-jar", "-OO", "-u"])
def test_a_flag_stays_readable(flag: str) -> None:
    text = f"unknown option {flag} given"
    assert _show([flag, "server.py"], text) == text
