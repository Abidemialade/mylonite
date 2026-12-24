"""What is hidden in everything the audit prints or writes.

Display only: the text that decides a result never passes through here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path, PureWindowsPath

__all__ = [
    "BLANK",
    "NAME_SHOWN",
    "cut",
    "display",
    "is_flag",
    "labels",
    "proposable",
    "server_names",
    "unpasteable",
]

#: The longest name shown on the first screen and on the terminal.
NAME_SHOWN = 80
_ARGUMENT = "<server argument>"
_HOME = "<home>"
_MIN_HIDDEN = 4
#: A longer tool error is cut here by the recorder, possibly inside a value.
_CUT_AT = 300
#: What keeps apart two names that would otherwise read the same.
_NUMBER = re.compile(r" \(\d+\)$")
#: Characters that count as printable and still show nothing.
BLANK = frozenset(
    {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}
    | set(range(0x180B, 0x1810))
    | set(range(0xFE00, 0xFE10))
    | set(range(0xE0100, 0xE01F0))
)

_SCRIPTS = (".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".sh", ".ps1", ".jar")
#: Flags that take no value, so the word after one can be the script.
_SWITCHES = frozenset({"-u", "-B", "-I", "-E", "-O", "-OO", "-s", "-S", "-P", "-q", "-jar"})
#: Flags followed by code, after which every word belongs to that code.
_CODE = frozenset({"-c", "-e", "-p", "--eval", "--print"})
_FLAG = re.compile(r"-{1,2}[A-Za-z][\w-]*")
_ASSIGNED = re.compile(r"-{0,2}[A-Za-z_][\w.-]*=(.*)", re.DOTALL)


def is_flag(word: str) -> bool:
    """Whether ``word`` is a flag. "-hunter2" is not: it may be another flag's value."""
    return word.startswith("--") or (len(word) == 2 and word.startswith("-")) or word in _SWITCHES


def cut(name: str) -> str:
    """``name``, shortened when it is very long. A number set by :func:`labels` stays."""
    number = _NUMBER.search(name)
    body = name[: number.start()] if number else name
    if len(body) <= NAME_SHOWN:
        return name
    return body[:NAME_SHOWN] + "\u2026" + (number.group(0) if number else "")


def unpasteable(name: str, scrub: Callable[[str], str]) -> str | None:
    """Why ``name`` cannot go into a line to paste, or None when it is written as
    it is wherever it is shown."""
    if scrub(name) != name:
        return "its name contains a hidden value"
    escaped = any(not char.isprintable() or ord(char) in BLANK for char in name)
    if escaped or cut(name) != name:
        return "its name is too long or odd to copy from here"
    return None


def labels(names: Iterable[str], scrub: Callable[[str], str]) -> Callable[[str], str]:
    """How each of ``names`` is written: ``scrub`` only, so environment values are
    hidden and the command's arguments are not looked for inside a name.

    Names that would read the same, hidden or cut short, are numbered in the order
    of the names as they are. Compare and count the names as they are, and use this
    only to write one out.
    """
    written = {name: scrub(name) for name in sorted(set(names))}
    alike: dict[str, list[str]] = {}
    for name, text in written.items():
        alike.setdefault(cut(text), []).append(name)
    taken = set(alike)
    for group in alike.values():
        if len(group) == 1:
            continue
        number = 0
        for name in group:
            number += 1
            while cut(f"{written[name]} ({number})") in taken:
                number += 1
            taken.add(cut(f"{written[name]} ({number})"))
            written[name] = f"{written[name]} ({number})"
    return lambda name: written[name] if name in written else scrub(name)


def _script(program: str, args: Sequence[str]) -> tuple[str, bool] | None:
    """The first script file or ``-m`` module in the arguments, and whether it is a module.

    A word after a flag may be that flag's value, so it is passed over.
    """
    value = False
    for index, word in enumerate(args):
        if word == "-m" and program.lower().startswith("py"):
            module = args[index + 1] if index + 1 < len(args) else ""
            return (module, True) if re.fullmatch(r"\w+(\.\w+)*", module) else None
        if word in _CODE:
            return None
        if word.startswith("-"):
            value = word not in _SWITCHES and "=" not in word
            continue
        if not value and "://" not in word and "=" not in word:
            name = PureWindowsPath(word).name
            if name.lower().endswith(_SCRIPTS):
                return name, False
        value = False
    return None


def server_names(command: str, args: Sequence[str]) -> tuple[str, tuple[str, bool] | None]:
    """The program's bare name, and the script or module it runs, if one is found."""
    program = PureWindowsPath(command).name
    if program.lower().endswith((".exe", ".cmd", ".bat")):
        program = program[:-4]
    return program, _script(program, args)


def _values(args: Sequence[str], kept: Sequence[str]) -> list[str]:
    """The parts of the arguments to hide."""
    out: list[str] = []
    for word in args:
        if _FLAG.fullmatch(word) and is_flag(word):
            continue
        assigned = _ASSIGNED.fullmatch(word)
        value = assigned.group(1) if assigned else word
        if value in kept:
            continue
        if "/" not in value and "\\" not in value:
            out.append(value)
            continue
        bare = value.rstrip("/\\")
        end = max(bare.rfind("/"), bare.rfind("\\"))
        folder, name = bare[: max(end, 0)].rstrip("/\\"), bare[end + 1 :]
        # The script keeps its file name, so only its folder is looked for.
        out += [folder] if name in kept else [value, folder, name]
    return [value for value in out if len(value) >= _MIN_HIDDEN and value not in kept]


def _written(value: str) -> set[str]:
    """``value`` in both slash styles, and as JSON or a Python repr writes it."""
    styles = {value, value.replace("\\", "/"), value.replace("/", "\\")}
    out = set(styles)
    for style in styles:
        out |= {
            json.dumps(style)[1:-1],
            json.dumps(style, ensure_ascii=False)[1:-1],
            repr(style)[1:-1],
            style.replace("/", "\\/"),
        }
    return out


def display(command: str, args: Sequence[str], scrub: Callable[[str], str]) -> Callable[[str], str]:
    """``scrub``, then the server command's values and the home folder hidden."""
    program, found = server_names(command, args)
    kept = [program, *([found[0]] if found else [])]
    #: Each thing to look for, and what replaces it.
    hidden: dict[str, str] = {}
    #: Those that are paths, where case does not count.
    paths: set[str] = set()

    def hide(value: str, label: str, *, path: bool) -> None:
        for form in _written(value) | _written(scrub(value)):
            if len(form) >= _MIN_HIDDEN and form not in kept and _ARGUMENT not in form:
                hidden[form] = label
                if path:
                    paths.add(form)

    try:
        home = str(Path.home()).rstrip("/\\")
    except RuntimeError:
        home = ""
    if len(home) >= _MIN_HIDDEN:
        hide(home, _HOME, path=True)
    for value in _values(args, kept):
        hide(value, _ARGUMENT, path="/" in value or "\\" in value)

    # What stays is matched too, so that nothing is looked for inside it.
    keep = [*kept, _ARGUMENT, _HOME, "<value of "]
    parts = []
    for text in sorted({*hidden, *keep} - {""}, key=len, reverse=True):
        one = re.escape(text)
        if text in paths:
            one = f"(?i:{one})"
        if hidden.get(text) == _HOME:
            one += r"(?![A-Za-z0-9_])"
        parts.append(one)
    pattern = re.compile("|".join(parts))
    labels = {text.lower(): label for text, label in hidden.items()}

    def replaced(match: re.Match[str]) -> str:
        said = match.group(0)
        if said in keep:
            return said
        return hidden.get(said) or labels.get(said.lower(), said)

    def show(text: str) -> str:
        clean = scrub(text)
        out = pattern.sub(replaced, clean)
        if len(clean) != _CUT_AT:
            return out
        # A value the cut went through is hidden too.
        for form in sorted(hidden, key=len, reverse=True):
            for size in range(len(form) - 1, _MIN_HIDDEN - 1, -1):
                if out.endswith(form[:size]):
                    return out[:-size] + hidden[form]
        return out

    return show


def proposable(hint: tuple[str, str] | None, show: Callable[[str], str]) -> tuple[str, str] | None:
    """``hint``, without its words when a part of them is hidden."""
    if hint is None or not hint[0] or show(hint[0]) == hint[0]:
        return hint
    return "", "the words hold a part that is hidden here"
