#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""List the distro images published since the last check, as a GitHub Actions matrix.

The distro repositories build and publish their images themselves, so nothing there
starts the VM first-boot test. The scheduled workflow asks this script what is new.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import re
import sys

if __package__ in (None, ""):
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from qa.firstboot.payload import KNOWN_PROFILES, run_cmd


def pick_new(releases: dict[str, list[dict]], since: datetime) -> list[dict]:
    """The newest image of each profile, if it was published after `since`."""
    out = []
    for profile, (repo, prefix) in KNOWN_PROFILES.items():
        tag_re = re.compile(re.escape(prefix) + r"[0-9]+")
        found = [
            (datetime.fromisoformat(r["publishedAt"].replace("Z", "+00:00")), r["tagName"])
            for r in releases.get(repo, [])
            if not r.get("isDraft") and r.get("publishedAt") and tag_re.fullmatch(r["tagName"])
        ]
        if found and max(found)[0] > since:
            out.append({"profile": profile, "repo": repo, "tag": max(found)[1]})
    return out


def last_check(repo: str, workflow: str, now: datetime) -> datetime:
    """Start of the last run whose image list was read, so a failed run leaves no gap. At most three days back."""
    oldest = now - timedelta(days=3)
    runs = gh_json("api", f"repos/{repo}/actions/workflows/{workflow}/runs?event=schedule&status=completed&per_page=20")
    for run in runs["workflow_runs"]:
        jobs = gh_json("api", f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100")["jobs"]
        if any(j["name"] == "find" and j["conclusion"] == "success" for j in jobs):
            return max(oldest, datetime.fromisoformat(run["created_at"].replace("Z", "+00:00")))
    return oldest


def gh_json(*args: str):
    # GitHub answers 502 or 504 now and then.
    for _ in range(4):
        proc = run_cmd(["gh", *args], capture=True, check=False, timeout=120)
        if proc.returncode == 0:
            return json.loads(proc.stdout)
    raise RuntimeError(f"gh {' '.join(args)}: {proc.stderr.strip()[-300:]}")


def releases_of(repo: str) -> list[dict]:
    # Not the REST list: it carries every file of every release and times out on fedora-aurora.
    return gh_json("release", "list", "-R", repo, "--limit", "200", "--json", "tagName,publishedAt,isDraft")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default="aurora-silicon/aurora-platform")
    ap.add_argument("--workflow", default="firstboot-qa-new-images.yml")
    ap.add_argument("--hours", type=float, help="look back this far instead of to the last check")
    args = ap.parse_args()
    now = datetime.now(timezone.utc)
    since = now - timedelta(hours=args.hours) if args.hours else last_check(args.repo, args.workflow, now)
    repos = sorted({repo for repo, _ in KNOWN_PROFILES.values()})
    images = pick_new({r: releases_of(r) for r in repos}, since)
    print(f"{len(images)} new since {since:%Y-%m-%d %H:%M} UTC", file=sys.stderr)
    print(json.dumps(images))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
