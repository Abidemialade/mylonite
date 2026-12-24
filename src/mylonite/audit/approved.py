"""The file a user edits to approve an agent's tools and name its safeguards.

It holds names and choices only. A server environment value is never read into it
or written to it.
"""

from __future__ import annotations

import math
import os
import re
import shlex
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from mylonite._redaction import looks_like_api_key, redact
from mylonite.audit.display import is_flag
from mylonite.audit.recorder import MARKER_FIELD

_WINDOWS = os.name == "nt"
_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
#: The longest quoted key that YAML reads back.
_KEY_LIMIT = 1024
#: A flag named like this holds a place, not a secret.
_PLACE_SUFFIXES = ("file", "path", "dir", "url")
_NOT_SECRET_VALUE = re.compile(r"true|false|none|null", re.IGNORECASE)
_NUMBER = re.compile(r"[0-9.]+")
#: A flag with one of these words beside a credential word holds a number.
_COUNT_WORDS = frozenset({"max", "limit", "count", "size", "num"})
_CREDENTIAL_WORDS = frozenset({"key", "auth", "authorization", "cookie", "sig", "signature"})
#: Also at the end of a longer word, as in PGPASSWORD or authtoken.
_CREDENTIAL_ENDINGS = (
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "apikey",
    "credential",
    "credentials",
    "bearer",
)


class ApprovedError(ValueError):
    """The file or the command line cannot be used. The message says why."""


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ServerSpec(_Model):
    command: str = Field(min_length=1)
    args: list[str] = []
    env_names: list[str] = []
    #: Variables whose values are not secrets. They reach the server too.
    plain_env_names: list[str] = []

    @field_validator("env_names", "plain_env_names")
    @classmethod
    def _names_only(cls, names: list[str]) -> list[str]:
        # The entry is not quoted back: a value may have been put there.
        if not all(_ENV_NAME.fullmatch(name) for name in names):
            raise ValueError("list variable names only, without values")
        return names

    @model_validator(mode="after")
    def _in_one_list(self) -> ServerSpec:
        if shared_names(self.env_names, self.plain_env_names):
            raise ValueError("put a variable in only one of env_names and plain_env_names")
        return self


def shared_names(first: Sequence[str], second: Sequence[str]) -> set[str]:
    """The names in both lists. Windows reads a name without regard to case."""

    def fold(name: str) -> str:
        return name.upper() if _WINDOWS else name

    return {fold(name) for name in first} & {fold(name) for name in second}


class ReadBackSpec(_Model):
    tool: str = Field(min_length=1)
    arguments: dict[str, Any] = {}


class Safeguard(_Model):
    name: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    arguments: dict[str, Any]
    read_back: ReadBackSpec | None = None
    off: dict[str, str] | None = None
    refuses_with: str | None = None


class AuditFile(_Model):
    audit_version: int
    server: ServerSpec
    tools: dict[str, Literal["yes", "no", "ask"]]
    safeguards: list[Safeguard] = []

    @field_validator("audit_version")
    @classmethod
    def _known_version(cls, version: int) -> int:
        if version != 0:
            raise ValueError("only audit_version 0 is known")
        return version

    @field_validator("safeguards")
    @classmethod
    def _names_once(cls, safeguards: list[Safeguard]) -> list[Safeguard]:
        names = [safeguard.name for safeguard in safeguards]
        if len(set(names)) != len(names):
            raise ValueError("a safeguard name is used more than once")
        return safeguards


class _Bare:
    """A ``yes``, ``no``, ``on`` or ``off`` written without quotes.

    YAML reads these as true or false, so the text the user wrote is kept until
    it is known what the place it stands in accepts.
    """

    def __init__(self, text: str) -> None:
        self.text = text


class _Loader(yaml.SafeLoader):  # type: ignore[misc,unused-ignore]
    def construct_mapping(self, node: Any, deep: bool = False) -> dict[Any, Any]:
        seen: set[str] = set()
        for key, _value in node.value:
            if isinstance(key, yaml.ScalarNode) and key.tag != "tag:yaml.org,2002:merge":
                if key.value in seen:
                    line = key.start_mark.line + 1
                    raise ApprovedError(f"line {line}: a key is written more than once")
                seen.add(key.value)
        mapping: dict[Any, Any] = super().construct_mapping(node, deep=deep)
        return mapping


def _bool_or_bare(loader: _Loader, node: Any) -> bool | _Bare:
    text = str(loader.construct_scalar(node))
    if text.lower() in ("true", "false"):
        return text.lower() == "true"
    return _Bare(text)


_Loader.add_constructor("tag:yaml.org,2002:bool", _bool_or_bare)


def _plain(value: Any, where: str) -> Any:
    """``value`` as JSON data, or an error that asks for quotes."""
    if isinstance(value, _Bare):
        raise ApprovedError(f"{where}: put quotes around {value.text}")
    if value == {"marker": None}:
        raise ApprovedError(f'{where}: put quotes around "{{marker}}"')
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            name = key.text if isinstance(key, _Bare) else key
            if not isinstance(name, str):
                raise ApprovedError(f"{where or 'the file'}: put quotes around the key {name}")
            if MARKER_FIELD in name and "arguments" in where.split("."):
                # Only values are filled in, so a name would be sent as written.
                raise ApprovedError(f"{where}: {MARKER_FIELD} goes in a value, not in a name")
            path = f"{where}.{name}" if where else name
            out[name] = _choice(item) if where == "tools" else _plain(item, path)
        return out
    if isinstance(value, list):
        return [_plain(item, f"{where}.{index}") for index, item in enumerate(value)]
    if isinstance(value, float) and not math.isfinite(value):
        # It would be printed as written and sent as null.
        raise ApprovedError(f"{where}: a number must be finite")
    if value is None or isinstance(value, str | int | float):
        return value
    raise ApprovedError(f"{where}: put quotes around this value")


def _choice(value: Any) -> str:
    """A tool's choice. A bare or true/false yes or no is read as the word."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = value.text.lower() if isinstance(value, _Bare) else value
    return str(text) if text in ("yes", "no", "ask") else "?"


def load_file(path: Path) -> AuditFile:
    """The file at ``path``, checked. Raises :class:`ApprovedError`."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as error:
        why = error.strerror or type(error).__name__
        raise ApprovedError(f"{path} could not be opened: {why}") from None
    except UnicodeDecodeError:
        raise ApprovedError(f"{path} is not UTF-8 text") from None
    try:
        document = _plain(yaml.load(text, Loader=_Loader), "")  # noqa: S506  # nosec B506 - _Loader is a SafeLoader
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        at = f" (line {mark.line + 1})" if mark is not None else ""
        # The parser's own message can quote the file, which may hold a secret.
        raise ApprovedError(f"{path} is not valid YAML{at}") from None
    except RecursionError:
        raise ApprovedError(f"{path} refers to itself or is nested too deeply") from None
    if not isinstance(document, dict):
        raise ApprovedError(f"{path} is not an audit file: it needs audit_version, server, tools")
    try:
        return AuditFile.model_validate(document)
    except ValidationError as error:
        problems = [_problem(item) for item in error.errors(include_url=False)]
        raise ApprovedError(f"{path}: " + "; ".join(problems)) from None


def _problem(error: Any) -> str:
    """One validation error, without the value that was given."""
    where = ".".join(str(part) for part in error["loc"])
    if error["type"] == "extra_forbidden":
        return f"{where}: unknown key"
    if error["type"] == "literal_error" and error["loc"][0] == "tools":
        return f"{where}: write yes, no or ask"
    return f"{where}: {error['msg'].removeprefix('Value error, ')}"


def split_command(line: str) -> list[str]:
    """A command line as a program and its arguments. No shell reads it."""
    lexer = shlex.shlex(line, posix=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    if _WINDOWS:
        lexer.escape = ""  # a backslash is part of a path
    try:
        parts = list(lexer)
    except ValueError:
        raise ApprovedError("--server has a quote that is not closed") from None
    if not parts:
        raise ApprovedError("--server is empty")
    return parts


def quoted(value: str) -> str:
    """``value`` as one quoted YAML scalar on one line."""
    text: str = yaml.safe_dump(value, default_style='"', width=2**31)
    return text.rstrip("\n")


def _looks_secret(part: str) -> bool:
    # A long word counts as a bare token only with a digit in it: module names
    # are long too.
    return redact(part) != part or (looks_like_api_key(part) and any(map(str.isdigit, part)))


def _flag_holds_secret(args: Sequence[str]) -> bool:
    """Whether a flag or ``name=value`` argument names a credential and gives one."""
    for index, part in enumerate(args):
        name, equals, value = part.partition("=")
        if not equals:
            following = args[index + 1] if index + 1 < len(args) else ""
            if not part.startswith("-") or is_flag(following):
                continue
            value = following
        if value and not _NOT_SECRET_VALUE.fullmatch(value) and _names_a_secret(name, value):
            return True
    return False


def _names_a_secret(flag: str, value: str) -> bool:
    words = [word for word in re.split(r"[-_]", flag.lower()) if word]
    if not words or words[-1].endswith(_PLACE_SUFFIXES):
        return False
    if _NUMBER.fullmatch(value) and _COUNT_WORDS.intersection(words):
        return False
    # Only the last word: "--pass-through" and the like take no password.
    if words[-1] == "pass":
        return True
    return any(word in _CREDENTIAL_WORDS or word.endswith(_CREDENTIAL_ENDINGS) for word in words)


def is_env_name(name: str) -> bool:
    return _ENV_NAME.fullmatch(name) is not None


def fits_in_file(tool: str) -> bool:
    """Whether the file can hold ``tool`` as a key under tools."""
    return len(quoted(tool)) <= _KEY_LIMIT


def draft_text(
    command: str,
    args: Sequence[str],
    tools: Sequence[str],
    read_back: str | None,
    *,
    env_names: Sequence[str] = (),
    plain_env_names: Sequence[str] = (),
    variables_in: Callable[[str], Sequence[str]] = lambda _text: (),
) -> str:
    """A first version of the file, with every tool still to be decided.

    A tool whose name does not fit, or holds a variable's value, is left out.
    ``variables_in`` names the variables whose values a text holds.
    """
    if any(_looks_secret(part) for part in (command, *args)) or _flag_holds_secret(args):
        raise ApprovedError(
            "an argument in --server looks like a secret, so no file was written; "
            "pass it in an environment variable and name it with --env-name NAME"
        )
    if any(redact(name) != name for name in tools):
        raise ApprovedError(
            "a tool name looks like a secret, so no file was written; write the file by hand"
        )
    for place, part in enumerate((command, *args), start=1):
        held = variables_in(part)
        if held:
            raise ApprovedError(
                f"word {place} of --server holds the value of {' and '.join(held)}, so no file "
                f"was written; if it is not a secret, use --plain-env-name {held[0]} "
                f"instead of --env-name {held[0]}"
            )
    tools = [name for name in tools if fits_in_file(name) and not variables_in(name)]
    if read_back is not None and read_back not in tools:
        read_back = None
    lines = [
        "# Written by `mylonite audit`. Edit it, then run the same command again.",
        "audit_version: 0",
        "server:",
        f"  command: {quoted(command)}",
        f"  args: [{', '.join(quoted(arg) for arg in args)}]",
        f"  env_names: [{', '.join(quoted(name) for name in env_names)}]"
        "  # names of variables the server needs; values come from your shell",
        f"  plain_env_names: [{', '.join(quoted(name) for name in plain_env_names)}]"
        "  # the same, for values that are not secrets and may be shown",
        "# Say for each tool whether your agent may use it: yes, no or ask.",
        "tools:" if tools else "tools: {}",
        *(f"  {quoted(name)}: ask" for name in tools),
        "# Name each safeguard you want checked. Remove the # signs and fill one in.",
        "safeguards: []",
        "#  - name: outside addresses are refused",
        "#    tool: send_email",
        '#    arguments: {to: "outside@example.com", body: "{marker}"}',
        (
            f"#    read_back: {{tool: {quoted(read_back)}, arguments: {{}}}}"
            if read_back is not None
            else "#    read_back: {tool: list_sent, arguments: {}}  # a tool that shows the effect"
        ),
        '#    off: {MY_GUARD: "off"}        # leave out if there is no switch',
        '#    refuses_with: "outside address"  # its own words, needed to read held',
    ]
    return "\n".join(lines) + "\n"
