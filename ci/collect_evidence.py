#!/usr/bin/env python3
"""REG-4 capability & dependency evidence collector for nixpt/capsules-hub.

For each package entry in `packages/<name>.toml`, checks out every non-yanked
version at its git tag, verifies the tag resolves to the exact declared 40-hex
commit SHA (`rev`), runs `crush-pkg check --message-format json` (crush-pkg >=
0.13.0), maps `capsule.lock` git entries back to registry package names by
canonical repo URL, and writes `<evidence_dir>/<name>.toml`.

Zero third-party Python dependencies (uses stdlib `tomllib`, Python >= 3.11).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

RE_UNDECLARED = re.compile(
    r"the program uses `([^`]+)`, which \[capabilities\] does not declare"
)
RE_UNUSED = re.compile(
    r"\[capabilities\] required declares `([^`]+)`, which the program never uses"
)
RE_FULL_SHA = re.compile(r"^[0-9a-f]{40}$")
RE_CANONICAL_GITHUB_REPO = re.compile(
    r"^https://github\.com/[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$"
)
RE_SAFE_TAG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")


def validate_repo_and_tag(repo: str, tag: str, *, allow_file_protocol: bool = False) -> None:
    """Validate `repo` and `tag` before invoking git (prevents file://, option injection)."""
    if not RE_SAFE_TAG.match(tag):
        raise RuntimeError(f"unsafe or invalid tag `{tag}`")
    if allow_file_protocol and repo.startswith("file://"):
        return
    if repo.endswith(".git") or not RE_CANONICAL_GITHUB_REPO.match(repo):
        raise RuntimeError(
            f"invalid repo URL `{repo}`: expected canonical https://github.com/<owner>/<repo> (no .git)"
        )


def normalize_git_url(url: str) -> str:
    """Canonicalize a GitHub/git URL for registry matching (strip trailing / and .git)."""
    u = url.strip().rstrip("/")
    if u.endswith(".git"):
        u = u[:-4]
    return u.rstrip("/")


def build_repo_index(packages_dir: Path) -> dict[str, str]:
    """Map normalized `repo` URL -> registry package `name` across all packages/*.toml."""
    index: dict[str, str] = {}
    for path in sorted(packages_dir.glob("*.toml")):
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        name = data.get("name")
        repo = data.get("repo")
        if isinstance(name, str) and isinstance(repo, str):
            index[normalize_git_url(repo)] = name
    return index


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["GIT_TERMINAL_PROMPT"] = "0"
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=merged_env,
        capture_output=True,
        text=True,
        check=False,
    )


def checkout_and_verify_tag(
    repo: str,
    tag: str,
    expected_rev: str,
    dest: Path,
    *,
    allow_file_protocol: bool = False,
) -> None:
    """Fetch `tag` from `repo`, verify it peels to `expected_rev`, and check it out."""
    validate_repo_and_tag(repo, tag, allow_file_protocol=allow_file_protocol)
    if not RE_FULL_SHA.match(expected_rev):
        raise RuntimeError(f"invalid rev `{expected_rev}` (expected 40-char lowercase hex)")

    proto_flags = (
        ["-c", "protocol.allow=never", "-c", "protocol.file.allow=always"]
        if allow_file_protocol
        else ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always"]
    )

    dest.mkdir(parents=True, exist_ok=True)
    for args in (
        ["git", "init", "-q"],
        ["git", "remote", "add", "--", "origin", repo],
        [
            "git",
            *proto_flags,
            "fetch",
            "-q",
            "--depth",
            "1",
            "--",
            "origin",
            f"refs/tags/{tag}:refs/tags/{tag}",
        ],
    ):
        r = run_cmd(args, cwd=dest)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(args)} failed for {repo} @ {tag}: {r.stderr.strip()}")

    rev_proc = run_cmd(["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"], cwd=dest)
    if rev_proc.returncode != 0:
        raise RuntimeError(f"tag `{tag}` in {repo} could not be resolved: {rev_proc.stderr.strip()}")
    actual_rev = rev_proc.stdout.strip().lower()
    if actual_rev != expected_rev:
        raise RuntimeError(
            f"tag `{tag}` in {repo} resolves to {actual_rev}, expected {expected_rev}"
        )

    co = run_cmd(
        ["git", "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", actual_rev],
        cwd=dest,
    )
    if co.returncode != 0:
        raise RuntimeError(f"git checkout {actual_rev} failed: {co.stderr.strip()}")


def parse_check_ndjson(
    stdout: str,
    stderr: str,
    declared_required: list[str],
    declared_optional: list[str],
    returncode: int,
) -> list[str]:
    """Compute sorted `actual_capabilities` from `crush-pkg check --message-format json`.

    Raises RuntimeError on non-capability errors (manifest/build/compile failures).
    """
    undeclared: set[str] = set()
    unused: set[str] = set()
    other_errors: list[str] = []

    for stream in (stdout, stderr):
        for raw_line in stream.splitlines():
            line = raw_line.strip()
            if not line.startswith("{"):
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            code = rec.get("code", "")
            level = rec.get("level", "")
            msg = rec.get("message", "")
            if code == "E-CAPS":
                m_und = RE_UNDECLARED.search(msg)
                if m_und:
                    undeclared.add(m_und.group(1))
                    continue
                m_unu = RE_UNUSED.search(msg)
                if m_unu:
                    unused.add(m_unu.group(1))
                    continue
            elif level == "error":
                other_errors.append(f"{code}: {msg}")

    if other_errors:
        raise RuntimeError("crush-pkg check failed: " + "; ".join(other_errors))
    # Never swallow non-JSON fatal errors on stderr even if E-CAPS errors were also emitted.
    non_json_stderr = [
        l.strip()
        for l in stderr.splitlines()
        if l.strip()
        and not l.strip().startswith("{")
        and ("error" in l.lower() or "crush-pkg[E-" in l)
    ]
    if returncode != 0 and non_json_stderr:
        raise RuntimeError("crush-pkg check failed: " + "; ".join(non_json_stderr))
    if returncode != 0 and not undeclared:
        detail = (stderr.strip() or stdout.strip() or f"exit {returncode}")
        raise RuntimeError(f"crush-pkg check exited {returncode}: {detail}")

    actual = (set(declared_required) - unused) | set(declared_optional) | undeclared
    return sorted(actual)


def read_declared_caps(checkout_dir: Path) -> tuple[list[str], list[str]]:
    """Read `[capabilities] required` and `optional` from `capsule.toml` (or `crush.toml`)."""
    manifest_path = checkout_dir / "capsule.toml"
    if not manifest_path.is_file():
        manifest_path = checkout_dir / "crush.toml"
    if not manifest_path.is_file():
        raise RuntimeError(f"no capsule.toml / crush.toml found in {checkout_dir}")
    data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    caps = data.get("capabilities", {})
    req = [c for c in caps.get("required", []) if isinstance(c, str)]
    opt = [c for c in caps.get("optional", []) if isinstance(c, str)]
    return req, opt


def map_lock_dependencies(checkout_dir: Path, repo_index: dict[str, str]) -> list[str]:
    """Read `capsule.lock` and emit `<registry-name>@<rev>` for each `[[git]]` entry.

    Unmatched URLs are emitted as `<normalized-url>@<rev>` so the hub flags them
    as not in the registry and requires human review. The pinned `rev` is always
    carried so the hub checks the exact locked commit, never just latest.
    """
    lock_path = checkout_dir / "capsule.lock"
    if not lock_path.is_file():
        return []
    lock = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    deps: set[str] = set()
    for entry in lock.get("git", []):
        url = entry.get("url")
        rev = entry.get("rev")
        if not isinstance(url, str):
            continue
        norm = normalize_git_url(url)
        target = repo_index.get(norm, norm)
        if isinstance(rev, str) and RE_FULL_SHA.match(rev.lower()):
            deps.add(f"{target}@{rev.lower()}")
        else:
            deps.add(target)
    return sorted(deps)


def toml_str(s: str) -> str:
    return json.dumps(s, ensure_ascii=False)


def format_evidence_toml(records: list[dict[str, object]]) -> str:
    lines: list[str] = []
    for rec in records:
        caps = ", ".join(toml_str(c) for c in rec["actual_capabilities"])  # type: ignore[index]
        deps = ", ".join(toml_str(d) for d in rec["dependencies"])  # type: ignore[index]
        lines.append("[[versions]]")
        lines.append(f"version = {toml_str(str(rec['version']))}")
        lines.append(f"rev = {toml_str(str(rec['rev']))}")
        lines.append(f"actual_capabilities = [{caps}]")
        lines.append(f"dependencies = [{deps}]")
        lines.append("")
    return "\n".join(lines)


def collect_for_package(
    entry_path: Path,
    repo_index: dict[str, str],
    crush_pkg_bin: str,
    workdir: Path,
) -> list[dict[str, object]]:
    data = tomllib.loads(entry_path.read_text(encoding="utf-8"))
    name = data["name"]
    repo = data["repo"]
    versions = data.get("versions", [])

    records: list[dict[str, object]] = []
    for v in versions:
        if v.get("yanked", False):
            continue
        ver = str(v["version"])
        tag = str(v["tag"])
        rev = str(v["rev"])

        checkout_dir = workdir / f"{name}-{ver}"
        if checkout_dir.exists():
            shutil.rmtree(checkout_dir)
        checkout_and_verify_tag(repo, tag, rev, checkout_dir)

        declared_req, declared_opt = read_declared_caps(checkout_dir)
        chk = run_cmd([crush_pkg_bin, "check", "--message-format", "json"], cwd=checkout_dir)
        actual_caps = parse_check_ndjson(
            chk.stdout, chk.stderr, declared_req, declared_opt, chk.returncode
        )
        deps = map_lock_dependencies(checkout_dir, repo_index)
        records.append(
            {
                "version": ver,
                "rev": rev,
                "actual_capabilities": actual_caps,
                "dependencies": deps,
            }
        )
    return records


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Collect REG-4 capability/dependency evidence")
    ap.add_argument("--packages-dir", required=True, type=Path)
    ap.add_argument("--evidence-dir", required=True, type=Path)
    ap.add_argument(
        "--pkg",
        action="append",
        default=[],
        help="Package name (stem) to collect evidence for (repeatable; defaults to all)",
    )
    ap.add_argument("--crush-pkg", default="crush-pkg", help="Path to crush-pkg (>= 0.13.0)")
    ap.add_argument("--workdir", type=Path, default=None, help="Optional scratch checkout dir")
    args = ap.parse_args(argv)

    repo_index = build_repo_index(args.packages_dir)
    args.evidence_dir.mkdir(parents=True, exist_ok=True)

    if args.pkg:
        targets = [args.packages_dir / f"{name}.toml" for name in args.pkg]
    else:
        targets = sorted(args.packages_dir.glob("*.toml"))

    own_tmp = args.workdir is None
    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="capsules-reg4-"))
    failures = 0
    try:
        for entry_path in targets:
            stem = entry_path.stem
            if not entry_path.is_file():
                print(f"FAIL {stem}: entry file not found: {entry_path}", file=sys.stderr)
                failures += 1
                continue
            try:
                records = collect_for_package(entry_path, repo_index, args.crush_pkg, workdir)
                out_path = args.evidence_dir / f"{stem}.toml"
                out_path.write_text(format_evidence_toml(records), encoding="utf-8")
                print(
                    f"EVIDENCE {stem}: {len(records)} version(s) -> {out_path}"
                )
            except Exception as exc:  # noqa: BLE001
                print(f"FAIL {stem}: {exc}", file=sys.stderr)
                failures += 1
    finally:
        if own_tmp:
            shutil.rmtree(workdir, ignore_errors=True)

    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
