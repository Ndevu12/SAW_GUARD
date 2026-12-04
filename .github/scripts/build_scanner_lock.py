#!/usr/bin/env python3
"""Write locks/stayawakebot-<VERSION>.txt: stayAwakeBot's requirements.lock at the release tag's
commit, plus each stayawakebot wheel on PyPI that stayAwakeBot's release workflow published.

    python3 .github/scripts/build_scanner_lock.py 0.19.0
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path
from typing import Callable
from urllib.parse import quote

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT))

from guard.scanner_lock import LOCKS_DIR, SCANNER, is_version, problems, requirements  # noqa: E402

SOURCE_REPO = "Ndevu12/stayAwakeBot"
RELEASE_WORKFLOW = "release.yml"

Fetch = Callable[[str], bytes]


class BuildError(Exception):
    pass


def _get(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "saw-guard-lock-builder"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def _json(fetch: Fetch, url: str):
    return json.loads(fetch(url))


def tag_commit(version: str, fetch: Fetch) -> str:
    ref = _json(fetch, f"https://api.github.com/repos/{SOURCE_REPO}/git/ref/tags/v{version}")
    obj = ref["object"]
    while obj["type"] == "tag":
        obj = _json(fetch, obj["url"])["object"]
    if obj["type"] != "commit":
        raise BuildError(f"v{version} does not name a commit")
    return obj["sha"]


def attested_wheels(version: str, fetch: Fetch) -> list[tuple[str, str]]:
    release = _json(fetch, f"https://pypi.org/pypi/{SCANNER}/{version}/json")
    wheels = []
    for file in release["urls"]:
        if file["packagetype"] != "bdist_wheel":
            continue
        name = file["filename"]
        url = (f"https://pypi.org/integrity/{SCANNER}/{quote(version)}/{quote(name)}/provenance")
        try:
            bundles = _json(fetch, url).get("attestation_bundles") or []
        except Exception as error:
            raise BuildError(f"{name} has no publish attestation: {error}") from error
        publishers = [bundle.get("publisher") or {} for bundle in bundles]
        if not publishers or not all(
                p.get("kind") == "GitHub" and p.get("repository") == SOURCE_REPO
                and p.get("workflow") == RELEASE_WORKFLOW for p in publishers):
            raise BuildError(f"{name} was not published by {SOURCE_REPO}'s {RELEASE_WORKFLOW}")
        wheels.append((name, file["digests"]["sha256"]))
    if not wheels:
        raise BuildError(f"{SCANNER} {version} has no wheel on PyPI")
    return sorted(wheels)


def build(version: str, fetch: Fetch = _get) -> str:
    if not is_version(version):
        raise BuildError(f"not a version: {version!r}")
    commit = tag_commit(version, fetch)
    source = fetch(f"https://raw.githubusercontent.com/{SOURCE_REPO}/{commit}/requirements.lock")
    source = source.decode("utf-8")
    if any(line.lower().startswith(f"{SCANNER}==") for line in requirements(source)):
        raise BuildError(f"the source lock already pins {SCANNER}")
    wheels = attested_wheels(version, fetch)
    scanner = f"{SCANNER}=={version}" + "".join(
        f" \\\n    --hash=sha256:{digest}" for _, digest in wheels)
    text = (f"# saw {version}: {SOURCE_REPO} requirements.lock at {commit},\n"
            f"# and the {SCANNER} wheels its {RELEASE_WORKFLOW} published to PyPI.\n"
            f"# Written by .github/scripts/build_scanner_lock.py {version}\n"
            + "".join(f"#   {name}\n" for name, _ in wheels)
            + f"{scanner}\n" + source)
    found = problems(text.encode("utf-8"), version)
    if found:
        raise BuildError("; ".join(found))
    return text


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    version = argv[1]
    try:
        text = build(version)
    except BuildError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    path = LOCKS_DIR / f"{SCANNER}-{version}.txt"
    path.parent.mkdir(exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
