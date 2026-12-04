#!/usr/bin/env python3
"""The hash locks saw is installed from: which lock a requested version uses, and whether a lock
pins every file it lets pip install.

``python3 -m guard.scanner_lock [VERSION]`` prints the lock's path, or prints an error and exits 1.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

from guard.logsafe import logsafe

LOCKS_DIR = Path(__file__).resolve().parents[1] / "locks"
SCANNER = "stayawakebot"
_VERSION = re.compile(r"\d+(?:\.\d+)*")
_LOCK_NAME = re.compile(rf"^{SCANNER}-(\d+(?:\.\d+)*)\.txt$")
_REQUIREMENT = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)=="
    r"(?P<version>\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?(?:\.post\d+)?(?:\.dev\d+)?)"
    r"(?P<hashes>(?:\s+--hash=sha256:[0-9a-f]{64})+)$")
_COMMENT_LINE = re.compile(r"(^|\s+)#")
_COMMENT = re.compile(r"(^|\s+)#.*$")
_ENCODING_DECLARATION = re.compile(rb"coding[:=]")


class LockError(Exception):
    pass


def _key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def is_version(text: str) -> bool:
    return bool(_VERSION.fullmatch(text))


def available(locks_dir: Path = LOCKS_DIR) -> dict[str, Path]:
    """Each version that has a lock, mapped to its file."""
    found = {}
    for path in locks_dir.glob(f"{SCANNER}-*.txt"):
        match = _LOCK_NAME.match(path.name)
        if match:
            found[match.group(1)] = path
    return found


def resolve(requested: str, locks_dir: Path = LOCKS_DIR) -> Path:
    """The lock for `requested`, or for the highest locked version when `requested` is empty."""
    locks = available(locks_dir)
    if not locks:
        raise LockError("this SAW Guard has no saw lock")
    supported = ", ".join(sorted(locks, key=_key))
    requested = requested.strip()
    if not requested:
        return locks[max(locks, key=_key)]
    if not is_version(requested) or requested not in locks:
        raise LockError(f"this SAW Guard cannot install saw {logsafe(requested, 40)}: it installs "
                        f"saw only from a hash lock, and it has locks for {supported}. Set "
                        "'version' to one of them, or leave it empty.")
    return locks[requested]


def requirements(text: str) -> list[str]:
    """The lock's logical lines as pip reads them: continuations joined, except after a comment
    line, then comments and blank lines dropped."""
    logical, pending = [], []
    for line in text.splitlines():
        if line.endswith("\\") and not _COMMENT_LINE.match(line):
            pending.append(line[:-1])
            continue
        logical.append("".join(pending + [line]))
        pending = []
    if pending:
        logical.append("".join(pending))
    lines = []
    for line in logical:
        line = _COMMENT.sub("", line).strip()
        if line:
            lines.append(" ".join(line.split()))
    return lines


def problems(data: bytes, version: str) -> list[str]:
    """What stops this lock, as the bytes pip reads, from pinning every file pip installs; empty
    when nothing does. Only printable ASCII and LF are allowed, so pip and this check split and
    decode the file the same way."""
    stray = sorted({byte for byte in data if not (0x20 <= byte <= 0x7E or byte == 0x0A)})
    if stray:
        return [f"holds bytes other than printable ASCII and LF: {[hex(b) for b in stray][:8]}"]
    if any(_ENCODING_DECLARATION.search(line) for line in data.split(b"\n")[:2]):
        return ["declares an encoding, which pip would decode it with"]
    text = data.decode("ascii")
    found = []
    pinned = {}
    for line in requirements(text):
        match = _REQUIREMENT.match(line)
        if not match:
            found.append(f"not a hashed name==version requirement: {line[:80]}")
            continue
        name = re.sub(r"[-_.]+", "-", match.group("name")).lower()
        if name in pinned:
            found.append(f"{name} is pinned twice")
        pinned[name] = match.group("version")
    if pinned.get(SCANNER) != version:
        found.append(f"{SCANNER} is pinned to {pinned.get(SCANNER)!r}, not {version}")
    return found


def main(argv: list[str]) -> int:
    try:
        print(resolve(argv[1] if len(argv) > 1 else ""))
    except LockError as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
