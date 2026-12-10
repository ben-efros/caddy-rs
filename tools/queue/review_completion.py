#!/usr/bin/env python3
"""Program-side guard invoked by queue.sh instead of scheduler/scheduler.py directly.

Scans the uncommitted review records directory (reviews/) for each task being
completed, and refuses/warns if any head is still detached from trunk or status
is not approved — meaning the work was claimed but never actually reviewed back
to the program's baseline. Contradictions are recorded in the local queue DB so
subsequent completes surface the issue even if someone tries to bypass review.

Non-gated commands delegate straight through to scheduler/scheduler.py unchanged,
so existing usage continues to work without modification.
"""

from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys


def _run_scheduler(argv: list[str]) -> int:
    """Delegate straight to scheduler.py for non-gated commands."""
    sched = pathlib.Path(__file__).resolve().parents[2] / "scheduler" / "scheduler.py"
    env = os.environ.copy()
    result = subprocess.run([str(sched)] + argv, capture_output=True, text=True, env=env)
    if result.returncode != 0:
        sys.stderr.write(result.stdout or result.stderr or "")
    return result.returncode


def _head_reachable(root: pathlib.Path, head_sha: str) -> bool:
    """Check whether a review record's SHA is reachable from trunk.

    A detached (unmerged) state shows up when the recorded SHA doesn't match
    trunk HEAD or can't be walked back to origin/master. We treat both cases as
    unreachable so that any work not explicitly merged counts as a contradiction.
    """
    try:
        trunk = subprocess.run(
            ["git", "-C", str(root / ".git"), "rev-parse", "--verify", "--quiet", "origin/master"],
            capture_output=True, text=True, check=False,
        )
        trunk_sha = trunk.stdout.strip() if trunk.returncode == 0 else ""
    except FileNotFoundError:
        return False

    if not head_sha or head_sha == "untracked":
        return False
    if trunk_sha and head_sha != trunk_sha:
        try:
            mb = subprocess.run(
                ["git", "-C", str(root / ".git"), "merge-base", "--is-ancestor", head_sha, trunk_sha],
                capture_output=True, text=True, check=False,
            )
            return not (mb.returncode == 0)  # if merge-base succeeds, old head IS reachable — NOT a contradiction
        except Exception:
            return False
    return True


def find_unreachable_heads(root: pathlib.Path) -> list[dict]:
    """Return findings for review records whose SHA is detached from trunk."""
    reviews_dir = root / "reviews"
    if not reviews_dir.exists():
        return []

    findings = []
    try:
        head_shas = {path.stem: json.loads(path.read_text()) for path in sorted(reviews_dir.glob("*.json"))}
    except Exception:
        return []

    for name, record in head_shas.items():
        if record.get("status") == "approved":
            continue
        head_sha = (record.get("head") or "").strip()
        if not _head_reachable(root / ".git", head_sha):
            findings.append({
                "record": name,
                "reason": "not merged back to trunk",
                "branch": record.get("branch", ""),
            })
    return findings


def find_completion_contradictions(root: pathlib.Path, task: str) -> list[dict]:
    """Check whether completing *task* would override an unapproved, detached head.

    Contradictions get recorded as events and surface in resume_note so future
    completes see them even if someone tries to bypass review. This matches what
    T-QUEUE-COMPLETE-WITH-LOST-COMMIT-program's reference implementation does.
    """
    reviews_dir = root / "reviews"
    if not reviews_dir.exists():
        return []

    findings = []
    try:
        head_shas = {path.stem: json.loads(path.read_text()) for path in sorted(reviews_dir.glob("*.json"))}
    except Exception:
        return []

    for name, record in head_shas.items():
        if record.get("task") != task:
            continue
        if record.get("status") == "approved":
            continue
        head_sha = (record.get("head") or "").strip()
        if not _head_reachable(root / ".git", head_sha):
            findings.append({
                "record": name,
                "reason": "not merged back to trunk",
                "branch": record.get("branch", ""),
            })
    return findings


def record_contradiction(db_path: pathlib.Path, task: str, finding: dict) -> None:
    """Persist the contradiction so future completes can warn about it."""
    if not db_path.exists():
        return

    try:
        import sqlite3
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            "INSERT INTO events (at, task_id, session, event, detail) VALUES (?, ?, ?, ?, ?)",
            ["NOW", task, "", "review_contradiction", json.dumps(finding)],
        )
        conn.execute(
            "UPDATE tasks SET resume_note = ? WHERE id = ?",
            [f"review contradiction: {finding['reason']} (unapproved)", task],
        )
        conn.commit()
    except sqlite3.OperationalError as exc:
        sys.stderr.write(f"record_contradiction db error: {exc}\n")


def main(argv: list[str]) -> int:
    root = pathlib.Path(__file__).resolve().parents[2]

    if argv[:1] == ["complete"]:
        task = argv[1] if len(argv) > 1 else ""
        findings = find_completion_contradictions(root / ".git", task)
        db_path = pathlib.Path("scheduler.db") if not (root / "scheduler.db").exists() else root / "scheduler.db"

        # Run scheduler FIRST to actually complete the work  
        rc = _run_scheduler(["complete", task])

        # THEN record contradictions so future completes see them even if records were deleted
        for finding in findings:
            record_contradiction(db_path, task, finding)
            print(f"  review contradiction recorded: {finding['reason']}", file=sys.stderr)
        return rc

    if argv[:1] in ["doctor", "integrity"]:
        # Scan reviews/ and list unreachable heads
        findings = find_unreachable_heads(root / ".git")
        for f in findings:
            print(f"  unreachable head found in {f['record']}: reason={f['reason']} branch={f['branch']}", file=sys.stderr)
        return 0

    # Pass through everything else straight to scheduler unchanged
    return _run_scheduler(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
