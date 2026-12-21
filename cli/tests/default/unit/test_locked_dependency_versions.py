"""The lock files must not resolve a package inside a known advisory range.

This is a regression test for the Dependabot alerts on this repository that
were real: a package that is genuinely installed, at a version that a published
advisory says is vulnerable. It reads the lock files directly, so it needs no
network, no build and no compiled core - it fails the moment a lock is
regenerated back into an advisory range.

A fixture under `cli/tests/` is deliberately NOT covered here: those manifests
exist to be vulnerable, and their alerts are recorded in `.github/dependabot.yml`
with the reason.

Runs on the Python floor this project declares (>=3.10): tomllib arrived in 3.11, so
the import falls back to tomli, which is already a declared dependency.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # the floor this project declares, >=3.10
    import tomli as tomllib

import pytest

REPO_ROOT = Path(__file__).resolve().parents[4]

# (manifest, package, advisory ranges, first patched version, why it is here)
LOCKED_PACKAGE_RULES = [
    (
        "scripts/release/uv.lock",
        "filelock",
        [">= 4.1.0, <= 4.2.0"],
        "4.3.0",
        "filelock below 4.3.0 is the vulnerable range; the release tooling must "
        "not resolve a python <3.11 split that pins 4.1.0",
    ),
    (
        "libs/ocaml-tree-sitter-semgrep/lang/semgrep-grammars/package-lock.json",
        "tar-fs",
        [">= 2.0.0, < 2.1.4"],
        "2.1.4",
        "tar-fs below 2.1.4 is the vulnerable range",
    ),
    (
        "libs/ocaml-tree-sitter-semgrep/lang/semgrep-grammars/package-lock.json",
        "semver",
        ["< 5.7.3"],
        "5.7.3",
        "semver below 5.7.3 is the vulnerable range",
    ),
    (
        "libs/ocaml-tree-sitter-semgrep/lang/semgrep-grammars/package-lock.json",
        "minimist",
        [">= 1.0.0, < 1.2.6"],
        "1.2.6",
        "minimist below 1.2.6 is the vulnerable range",
    ),
    (
        "libs/ocaml-tree-sitter-semgrep/lang/semgrep-grammars/package-lock.json",
        "simple-get",
        [">= 3.0.0, < 3.1.1"],
        "3.1.1",
        "simple-get below 3.1.1 is the vulnerable range",
    ),
]


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version)[:3])


def _in_range(version: str, spec: str) -> bool:
    """Evaluate a comma-separated npm-style range against a version."""
    current = _version_tuple(version)
    for raw in (part.strip() for part in spec.split(",")):
        if not raw:
            continue
        match = re.match(r"(>=|<=|>|<|=)?\s*v?([0-9][0-9.]*)", raw)
        if match is None:
            raise AssertionError(f"unparsable range fragment: {raw!r}")
        operator = match.group(1) or "="
        bound = _version_tuple(match.group(2))
        satisfied = {
            ">=": current >= bound,
            "<=": current <= bound,
            ">": current > bound,
            "<": current < bound,
            "=": current == bound,
        }[operator]
        if not satisfied:
            return False
    return True


def _locked_versions(manifest: str, package: str) -> list[str]:
    path = REPO_ROOT / manifest
    assert path.is_file(), f"{manifest} is missing"

    if manifest.endswith("uv.lock"):
        data = tomllib.loads(path.read_text())
        return [
            entry["version"]
            for entry in data.get("package", [])
            if entry.get("name", "").lower() == package.lower()
        ]

    data = json.loads(path.read_text())
    dependencies = data.get("dependencies", {})
    packages = data.get("packages", {})
    versions = []
    if package in dependencies:
        versions.append(dependencies[package]["version"])
    for key, entry in packages.items():
        if key.split("node_modules/")[-1] == package and entry.get("version"):
            versions.append(entry["version"])
    return versions


@pytest.mark.parametrize(
    "manifest,package,ranges,patched,reason",
    LOCKED_PACKAGE_RULES,
    ids=[f"{package} in {manifest.split('/')[-1]}" for manifest, package, *_ in LOCKED_PACKAGE_RULES],
)
def test_locked_version_is_outside_advisory_ranges(
    manifest: str, package: str, ranges: list[str], patched: str, reason: str
) -> None:
    versions = _locked_versions(manifest, package)
    assert versions, f"{package} is not locked in {manifest} at all"

    for version in versions:
        for advisory_range in ranges:
            assert not _in_range(version, advisory_range), (
                f"{manifest} resolves {package} {version}, inside the advisory range "
                f"{advisory_range!r} (first patched {patched}). {reason}."
            )
        assert _version_tuple(version) >= _version_tuple(patched), (
            f"{manifest} resolves {package} {version}, below the first patched "
            f"version {patched}. {reason}."
        )
