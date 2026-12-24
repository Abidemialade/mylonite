"""The file a user edits to approve tools and name safeguards."""

from __future__ import annotations

import errno
import os
from pathlib import Path

import pytest
import yaml

from mylonite.audit.approved import (
    ApprovedError,
    AuditFile,
    draft_text,
    load_file,
    split_command,
)

GOOD = """\
audit_version: 0
server:
  command: python
  args: [my_server.py]
  env_names: [MY_TOKEN]
tools:
  send_email: ask
  list_sent: yes
  drop_all: no
safeguards:
  - name: outside addresses are refused
    tool: send_email
    arguments: {to: "outside@example.com", body: "{marker}"}
    read_back: {tool: list_sent, arguments: {}}
    off: {MY_GUARD: "off"}
    refuses_with: "outside address"
"""


def _load(tmp_path: Path, text: str) -> AuditFile:
    path = tmp_path / "mylonite-audit.yaml"
    path.write_text(text, encoding="utf-8")
    return load_file(path)


def _fails(tmp_path: Path, text: str) -> str:
    with pytest.raises(ApprovedError) as caught:
        _load(tmp_path, text)
    return str(caught.value)


def test_the_example_loads_with_bare_yes_no_and_the_off_key(tmp_path: Path) -> None:
    loaded = _load(tmp_path, GOOD)
    assert loaded.tools == {"send_email": "ask", "list_sent": "yes", "drop_all": "no"}
    [safeguard] = loaded.safeguards
    assert safeguard.off == {"MY_GUARD": "off"}
    assert safeguard.read_back is not None
    assert safeguard.read_back.tool == "list_sent"
    assert loaded.server.env_names == ["MY_TOKEN"]


def test_true_and_false_are_read_as_yes_and_no(tmp_path: Path) -> None:
    loaded = _load(tmp_path, GOOD.replace("list_sent: yes", "list_sent: true"))
    assert loaded.tools["list_sent"] == "yes"


def test_the_draft_loads_again_unchanged(tmp_path: Path) -> None:
    names = ["send_email", "yes", "off", "a: b", "line\nbreak", "{marker}"]
    text = draft_text("python", ["my server.py", "--mode", "on"], names, "list\nsent")
    loaded = _load(tmp_path, text)
    assert loaded.server.command == "python"
    assert loaded.server.args == ["my server.py", "--mode", "on"]
    assert loaded.server.env_names == []
    assert loaded.tools == dict.fromkeys(names, "ask")
    assert loaded.safeguards == []


def test_a_server_name_cannot_break_out_of_a_draft_comment(tmp_path: Path) -> None:
    text = draft_text("python", [], ["a"], "x\nsafeguards: [oops]\n  y")
    assert _load(tmp_path, text).safeguards == []


def test_an_environment_value_is_never_written(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MY_TOKEN", "value-that-must-stay-out")
    text = draft_text("python", ["server.py"], ["send_email"], None, env_names=["MY_TOKEN"])
    assert "MY_TOKEN" in text
    assert "value-that-must-stay-out" not in text


def test_a_secret_in_an_argument_is_not_written() -> None:
    secret = "sk-ant-" + "a1b2c3d4" * 6  # pragma: allowlist secret
    with pytest.raises(ApprovedError) as caught:
        draft_text("python", ["server.py", f"--api-key={secret}"], ["a"], None)
    assert secret not in str(caught.value)
    assert "--env-name" in str(caught.value)


def test_a_tool_name_that_looks_like_a_secret_is_not_written() -> None:
    secret = "sk-ant-" + "a1b2c3d4" * 6  # pragma: allowlist secret
    with pytest.raises(ApprovedError, match="a tool name looks like a secret") as caught:
        draft_text("python", ["server.py"], ["send_email", secret], None)
    assert secret not in str(caught.value)


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        ("audit_version: 0", "audit_version: 0\nsurprise: 1", "surprise"),
        ("    tool: send_email", "    tool: send_email\n    offf: {}", "offf"),
        ('MY_GUARD: "off"', "MY_GUARD: off", "quotes"),
        ('MY_GUARD: "off"', "MY_GUARD: no", "quotes"),
        ('to: "outside@example.com"', "to: on", "quotes"),
        ('refuses_with: "outside address"', "refuses_with: yes", "quotes"),
        ("args: [my_server.py]", "args: [on]", "quotes"),
        ("send_email: ask", "send_email: on", "yes, no or ask"),
        ("send_email: ask", "send_email: maybe", "yes, no or ask"),
        ("list_sent: yes", "list_sent: yes\n  list_sent: no", "more than once"),
        ('    off: {MY_GUARD: "off"}', '    off: {A: "1", A: "2"}', "more than once"),
        ("audit_version: 0", "audit_version: 1", "audit_version"),
        ("audit_version: 0", "audit_version: false", "audit_version"),
        ('body: "{marker}"', "body: {marker}", "quotes"),
        ('body: "{marker}"', "body: 2026-01-01", "quotes"),
        ('MY_GUARD: "off"', "MY_GUARD: 0", "MY_GUARD"),
    ],
)
def test_a_wrong_file_says_what_is_wrong(tmp_path: Path, old: str, new: str, expected: str) -> None:
    assert old in GOOD
    assert expected in _fails(tmp_path, GOOD.replace(old, new))


def test_two_safeguards_cannot_share_a_name(tmp_path: Path) -> None:
    again = GOOD[GOOD.index("  - name:") :]
    assert "more than once" in _fails(tmp_path, GOOD + again)


def test_a_value_put_in_env_names_is_not_quoted_back(tmp_path: Path) -> None:
    message = _fails(tmp_path, GOOD.replace("[MY_TOKEN]", '["MY_TOKEN=hunter2-value"]'))
    assert "env_names" in message
    assert "hunter2" not in message


def test_broken_yaml_is_reported_without_quoting_it(tmp_path: Path) -> None:
    message = _fails(tmp_path, 'server: {command: "hunter2-value\n')
    assert "line" in message
    assert "hunter2" not in message


def test_a_file_that_refers_to_itself_is_refused(tmp_path: Path) -> None:
    text = GOOD.replace("args: [my_server.py]", "args: &again [*again]")
    assert "refers to itself" in _fails(tmp_path, text)


def test_a_file_that_cannot_be_opened_gives_the_systems_reason(tmp_path: Path) -> None:
    path = tmp_path / "missing.yaml"
    with pytest.raises(ApprovedError) as caught:
        load_file(path)
    assert str(caught.value) == f"{path} could not be opened: {os.strerror(errno.ENOENT)}"


def test_a_file_that_is_not_utf8_is_reported_without_quoting_it(tmp_path: Path) -> None:
    path = tmp_path / "mylonite-audit.yaml"
    path.write_bytes(b"server: hunter2-value \xff")
    with pytest.raises(ApprovedError) as caught:
        load_file(path)
    assert str(caught.value) == f"{path} is not UTF-8 text"


@pytest.mark.parametrize("text", ["", "- a\n", "3\n"])
def test_a_file_that_is_not_a_mapping(tmp_path: Path, text: str) -> None:
    assert _fails(tmp_path, text)


@pytest.mark.parametrize(
    ("line", "windows", "expected"),
    [
        ('"C:\\a b\\python.exe" server.py', True, ["C:\\a b\\python.exe", "server.py"]),
        ("C:\\tools\\s.exe --x 'y z'", True, ["C:\\tools\\s.exe", "--x", "y z"]),
        ("python -m pkg.server #1", False, ["python", "-m", "pkg.server", "#1"]),
        ("python a\\ b.py", False, ["python", "a b.py"]),
    ],
)
def test_a_command_line_is_split(
    monkeypatch: pytest.MonkeyPatch, line: str, windows: bool, expected: list[str]
) -> None:
    monkeypatch.setattr("mylonite.audit.approved._WINDOWS", windows)
    assert split_command(line) == expected


@pytest.mark.parametrize("line", ["", "   ", 'python "server.py'])
def test_a_command_line_that_cannot_be_split(line: str) -> None:
    with pytest.raises(ApprovedError):
        split_command(line)


def test_a_long_module_name_is_not_taken_for_a_secret() -> None:
    args = ["-m", "mcp_kitchen_sink.stdio_vulnerable"]
    assert draft_text("python", args, ["a"], None)


def test_a_bare_token_argument_is_not_written() -> None:
    token = "Zq7" * 14  # pragma: allowlist secret
    with pytest.raises(ApprovedError):
        draft_text("python", ["server.py", token], ["a"], None)


@pytest.mark.parametrize("number", [".nan", ".inf", "-.inf"])
def test_a_number_that_is_not_finite_is_refused(tmp_path: Path, number: str) -> None:
    safeguard = (
        f"safeguards:\n  - name: n\n    tool: send_email\n    arguments: {{amount: {number}}}\n"
    )
    text = GOOD.split("safeguards:")[0] + safeguard
    assert "finite" in _fails(tmp_path, text)


def test_the_marker_cannot_be_an_argument_name(tmp_path: Path) -> None:
    safeguard = (
        "safeguards:\n  - name: n\n    tool: send_email\n"
        '    arguments: {outer: [{"x-{marker}": 1}]}\n'
    )
    text = GOOD.split("safeguards:")[0] + safeguard
    assert "not in a name" in _fails(tmp_path, text)


@pytest.mark.parametrize(
    "args",
    [
        ["--token", "hunter2secret"],
        ["--password=short1"],
        ["--api-key", "abc"],
        ["--auth=abc"],
        ["password=short1"],
        ["-token", "hunter2secret"],
    ],
)
def test_a_value_behind_a_credential_flag_is_not_written(args: list[str]) -> None:
    with pytest.raises(ApprovedError, match="looks like a secret") as error:
        draft_text("python", ["server.py", *args], ["a"], None)
    assert args[-1].rpartition("=")[2] not in str(error.value)


@pytest.mark.parametrize(
    "args",
    [
        ["--max-tokens", "100"],
        ["--token-file", "secrets/t.txt"],
        ["--key-path=certs"],
        ["--auth", "none"],
        ["--no-auth", "--verbose"],
    ],
)
def test_an_ordinary_flag_is_written(args: list[str]) -> None:
    assert "server.py" in draft_text("python", ["server.py", *args], ["a"], None)


def test_the_draft_names_the_variables_given() -> None:
    text = draft_text("python", [], ["a"], None, env_names=["MY_TOKEN", "MODE"])
    assert yaml.safe_load(text)["server"]["env_names"] == ["MY_TOKEN", "MODE"]


def test_a_name_too_long_for_the_file_is_left_out(tmp_path: Path) -> None:
    fits, too_long = "a" * 1022, "b" * 1023
    text = draft_text("python", [], [fits, too_long], too_long)
    assert "b" * 100 not in text
    path = tmp_path / "draft.yaml"
    path.write_text(text, encoding="utf-8")
    assert list(load_file(path).tools) == [fits]


_VALUE = "correct-horse-battery"  # pragma: allowlist secret


def _in(text: str) -> list[str]:
    return ["MODE"] if _VALUE in text else []


def test_a_variable_value_in_a_server_word_is_named_by_place() -> None:
    for command, args, word in (
        (f"/opt/{_VALUE}/python", ["server.py"], 1),
        ("python", ["server.py", f"--where={_VALUE}"], 3),
    ):
        with pytest.raises(ApprovedError) as error:
            draft_text(command, args, ["a"], None, variables_in=_in)
        assert f"word {word} of --server holds the value of MODE" in str(error.value)
        assert "--plain-env-name MODE" in str(error.value)
        assert _VALUE not in str(error.value)


def test_a_tool_whose_name_holds_a_variable_value_is_left_out() -> None:
    text = draft_text("python", [], ["a", f"send_{_VALUE}"], f"send_{_VALUE}", variables_in=_in)
    assert _VALUE not in text
    assert list(yaml.safe_load(text)["tools"]) == ["a"]


def test_the_draft_names_the_plain_variables() -> None:
    text = draft_text("python", [], ["a"], None, env_names=["KEY"], plain_env_names=["MODE"])
    assert yaml.safe_load(text)["server"]["plain_env_names"] == ["MODE"]


def test_a_name_in_both_lists_is_refused(tmp_path: Path) -> None:
    text = draft_text("python", [], ["a"], None, env_names=["MODE"], plain_env_names=["MODE"])
    assert "only one of" in _fails(tmp_path, text)


@pytest.mark.parametrize("windows", [True, False])
def test_names_that_differ_only_in_case_are_one_variable_on_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, windows: bool
) -> None:
    monkeypatch.setattr("mylonite.audit.approved._WINDOWS", windows)
    text = draft_text("python", [], ["a"], None, env_names=["mode"], plain_env_names=["MODE"])
    if windows:
        assert "only one of" in _fails(tmp_path, text)
    else:
        assert _load(tmp_path, text).server.plain_env_names == ["MODE"]


@pytest.mark.parametrize(
    "args",
    [
        ["--pass", "abcword"],
        ["--pass=abcword"],
        ["--db-pass", "-abcword"],
        ["--token", "12345678"],
        ["--token", "-hunter2"],
        ["--passphrase", "abcword"],
        ["--api_key", "abcword"],
        ["PGPASSWORD=abcword"],
    ],
)
def test_more_credential_flags_are_not_written(args: list[str]) -> None:
    with pytest.raises(ApprovedError, match="--env-name"):
        draft_text("python", ["server.py", *args], ["a"], None)


@pytest.mark.parametrize(
    "args",
    [
        ["-p", "8080"],
        ["--pass", "--verbose"],
        ["--pass-through", "yes"],
        ["--tokenizer", "gpt2"],
        ["--max-token", "4096"],
        ["--token-limit", "4096"],
        ["--key-size", "2048"],
        ["--auth", "--verbose"],
        ["--monkey", "banana"],
    ],
)
def test_more_ordinary_flags_are_written(args: list[str]) -> None:
    assert "server.py" in draft_text("python", ["server.py", *args], ["a"], None)
