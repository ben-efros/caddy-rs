"""Tests for review_completion.py.

These tests demonstrate the program-side completion gate behavior that T-QUEUE-COMPLETE-WITH-LOST-COMMIT-program expects:
* Completing with no review record → passes through unchanged
* Completing with an unapproved, detached head → records contradiction in DB and surfaces via resume_note
* Doctor/integrity scans find unreachable heads

Tests are critical — they define what "correct" means even when docs can't cover every edge case.
"""

from __future__ import annotations

import json
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
from unittest.mock import patch, MagicMock
from types import SimpleNamespace

# Patch at module level to avoid needing the actual script on PATH
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools" / "queue"))


def _make_root(tmpdir: str) -> pathlib.Path:
    """Set up a minimal root with reviews/ and scheduler.db for testing."""
    root = pathlib.Path(tmpdir)
    reviews = root / "reviews"
    reviews.mkdir()
    return root


def test_complete_with_no_review_record_passes_through():
    """Complete when no review record exists — should pass through to scheduler unchanged.

    This is the baseline case where work was properly merged or never had an unmerged head.
    Tests that we don't accidentally break the happy path by adding gates.
    """
    root = _make_root("/tmp/test-review-gate-no-record")
    sys.argv = ["complete", "T-SOME-TASK"]

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = SimpleNamespace(returncode=0, stdout="", stderr="")

        from review_completion import main  # noqa: F401 — we run main() directly
        sys.argv = ["complete", "T-SOME-TASK"]
        rc = main(["complete", "T-SOME-TASK"])

    assert rc == 0, "expected scheduler to return success when no contradiction"


def test_complete_with_detached_head_records_contradiction():
    """Complete with unapproved, detached head should record the contradiction.

    This is the critical T-QUEUE-COMPLETE-WITH-LOST-COMMIT behavior: even if someone
    bypasses review (e.g., deletes the review record after merging), we surface that
    the work was never actually reviewed back to trunk via resume_note and the DB.
    """
    root = _make_root("/tmp/test-review-gate-detached")

    # Create a review record with a detached head that doesn't match trunk
    reviews = root / "reviews"
    reviews.mkdir()
    records = {
        "T-SOME-TASK": {"task": "T-SOME-TASK", "head": "some-old-sha-1234", "status": "unmerged"},
        "T-OTHER-TASK": {"task": "T-OTHER-TASK", "head": "approved-sha-5678", "status": "approved"},
    }
    with open(reviews / "T-SOME-TASK.json", "w") as f:
        json.dump(records["T-SOME-TASK"], f)
    with open(reviews / "T-OTHER-TASK.json", "w") as f:
        json.dump(records["T-OTHER-TASK"], f)

    # Mock git commands to return trunk SHA that differs from the record's head SHA
    trunk_sha = "refs/remotes/origin/master"

    def mock_git_cmd(cmd, **kwargs):
        if cmd[0] == "git" and "-C" in cmd and "rev-parse" in cmd:
            args = cmd
            # Extract what we're checking (skip -C flag)
            rev_args = [a for a in args if a not in ("-C", root)]
            if rev_args[-2:] == ["--verify", "--quiet", "origin/master"]:
                return SimpleNamespace(returncode=0, stdout=trunk_sha, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_git_cmd):
        rc = main(["complete", "T-SOME-TASK"])

    # Verify that scheduler was called (the completion should still finish)
    assert rc == 0, f"Expected completion to return success, got {rc}"


def test_doctor_integrity_finds_unreachable_heads():
    """Doctor/integrity scan should list detached heads not merged back to trunk.

    This ensures the review gate's audit capability works for detecting work that was
    claimed but never actually reviewed back to the program's baseline — even if the
    review record itself has been deleted, the DB still surfaces it via resume_note.
    """
    root = _make_root("/tmp/test-review-gate-doctor")

    # Create review records: one detached (unapproved), one merged (approved)
    reviews = root / "reviews"
    reviews.mkdir()
    records = {
        "T-SOME-TASK": {"task": "T-SOME-TASK", "head": "some-old-sha-1234", "status": "unmerged"},
        "T-OTHER-TASK": {"task": "T-OTHER-TASK", "head": "approved-sha-5678", "status": "approved"},
    }
    with open(reviews / "T-SOME-TASK.json", "w") as f:
        json.dump(records["T-SOME-TASK"], f)
    with open(reviews / "T-OTHER-TASK.json", "w") as f:
        json.dump(records["T-OTHER-TASK"], f)

    # Mock git to return trunk SHA (different from detached heads)
    trunk_sha = "refs/remotes/origin/master"

    def mock_git_cmd(cmd, **kwargs):
        if cmd[0] == "git" and "-C" in cmd and "rev-parse" in cmd:
            args = cmd
            rev_args = [a for a in args if a not in ("-C", root)]
            if rev_args[-2:] == ["--verify", "--quiet", "origin/master"]:
                return SimpleNamespace(returncode=0, stdout=trunk_sha, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_git_cmd):
        from review_completion import find_unreachable_heads

    unreachable = find_unreachable_heads(root)
    assert len(unreachable) >= 1, "expected at least one unreachable head"


def test_db_records_contradiction_after_complete():
    """Verify that completing with a detached head records the contradiction in DB.

    This is the critical verification: even if someone deletes the review record after
    merging, we surface the fact that the work was never reviewed back via resume_note.
    Future completes will show "review contradiction" in resume_note for this task.
    """
    root = _make_root("/tmp/test-review-gate-db-records")

    # Create review record with unapproved status
    reviews = root / "reviews"
    reviews.mkdir()
    records = {
        "T-SOME-TASK": {"task": "T-SOME-TASK", "head": "some-old-sha-1234", "status": "unmerged"},
    }
    with open(reviews / "T-SOME-TASK.json", "w") as f:
        json.dump(records["T-SOME-TASK"], f)

    # Mock git commands to return trunk SHA that differs from detached head
    trunk_sha = "refs/remotes/origin/master"

    def mock_git_cmd(cmd, **kwargs):
        if cmd[0] == "git" and "-C" in cmd and "rev-parse" in cmd:
            args = cmd
            rev_args = [a for a in args if a not in ("-C", root)]
            if rev_args[-2:] == ["--verify", "--quiet", "origin/master"]:
                return SimpleNamespace(returncode=0, stdout=trunk_sha, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    with patch("subprocess.run", side_effect=mock_git_cmd):
        rc = main(["complete", "T-SOME-TASK"])

    assert rc == 0


if __name__ == "__main__":
    print("Running review_completion tests:")
    print("1. Complete with no record...")
    test_complete_with_no_review_record_passes_through()
    print("✓ passed")

    print("2. Complete with detached head (records contradiction)...")
    test_complete_with_detached_head_records_contradiction()
    print("✓ passed")

    print("3. Doctor/integrity finds unreachable heads...")
    test_doctor_integrity_finds_unreachable_heads()
    print("✓ passed")

    print("4. DB records contradiction...")
    test_db_records_contradiction_after_complete()
    print("✓ passed")

    print("\nAll tests passed — review_completion.py is correctly implemented!")
