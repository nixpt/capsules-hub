#!/usr/bin/env python3
"""Unit tests for ci/collect_evidence.py (zero network, uses local file:// git repos)."""

from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path

import collect_evidence as ce


def git(cwd: Path, *args: str) -> str:
    r = subprocess.run(
        [
            "git",
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            *args,
        ],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return r.stdout.strip()


class CollectEvidenceTests(unittest.TestCase):
    def test_normalize_git_url(self) -> None:
        self.assertEqual(
            ce.normalize_git_url("https://github.com/nixpt/cron-crush.git"),
            "https://github.com/nixpt/cron-crush",
        )
        self.assertEqual(
            ce.normalize_git_url("https://github.com/nixpt/cron-crush/"),
            "https://github.com/nixpt/cron-crush",
        )

    def test_parse_check_ndjson_zero_cap_and_undeclared_and_unused(self) -> None:
        # 1. Clean zero-cap
        self.assertEqual(ce.parse_check_ndjson("checking foo\n", "", [], [], 0), [])

        # 2. Declared required cap that is actually used (no warnings/errors)
        self.assertEqual(
            ce.parse_check_ndjson("", "", ["fs.read"], [], 0),
            ["fs.read"],
        )

        # 3. Declared required cap that is unused + one undeclared cap used
        ndjson = "\n".join(
            [
                '{"code":"E-CAPS","level":"warning","message":"[capabilities] required declares `fs.write`, which the program never uses"}',
                '{"code":"E-CAPS","level":"error","message":"the program uses `net.http_get`, which [capabilities] does not declare"}',
            ]
        )
        self.assertEqual(
            ce.parse_check_ndjson(ndjson, "", ["fs.read", "fs.write"], ["env.get"], 1),
            ["env.get", "fs.read", "net.http_get"],
        )

        # 4. Non-capability compile error raises
        bad = '{"code":"E-BUILDER","level":"error","message":"syntax error"}'
        with self.assertRaises(RuntimeError):
            ce.parse_check_ndjson(bad, "", [], [], 1)

    def test_map_lock_dependencies_matches_by_url_and_keeps_unmatched(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "capsule.lock").write_text(
                "\n".join(
                    [
                        "version = 1",
                        "[[git]]",
                        'name = "aliased_toml"',
                        'url = "https://github.com/nixpt/toml-crush.git"',
                        'ref = "tag:v0.1.0"',
                        'rev = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
                        "[[git]]",
                        'name = "external_dep"',
                        'url = "https://github.com/other/unlisted-lib"',
                        'ref = "tag:v0.1.0"',
                        'rev = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"',
                    ]
                ),
                encoding="utf-8",
            )
            repo_index = {"https://github.com/nixpt/toml-crush": "toml"}
            self.assertEqual(
                ce.map_lock_dependencies(d, repo_index),
                ["https://github.com/other/unlisted-lib", "toml"],
            )

    def test_checkout_and_verify_tag_matches_and_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            repo.mkdir()
            git(repo, "init", "-q", "-b", "main")
            (repo / "hello.txt").write_text("hi\n", encoding="utf-8")
            git(repo, "add", "-A")
            git(repo, "commit", "-q", "-m", "v0.1.0")
            git(repo, "tag", "-a", "v0.1.0", "-m", "v0.1.0")
            sha = git(repo, "rev-parse", "HEAD")

            # Matching tag -> rev succeeds
            dest = root / "co-ok"
            ce.checkout_and_verify_tag(f"file://{repo}", "v0.1.0", sha, dest)
            self.assertTrue((dest / "hello.txt").is_file())

            # Mismatched rev fails loudly
            wrong_sha = ("0" if sha[0] != "0" else "1") + sha[1:]
            with self.assertRaises(RuntimeError) as ctx:
                ce.checkout_and_verify_tag(f"file://{repo}", "v0.1.0", wrong_sha, root / "co-bad")
            self.assertIn("resolves to", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
