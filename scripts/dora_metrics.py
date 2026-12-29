#!/usr/bin/env python3
"""Record Corvus deployments and report the five DORA delivery metrics.

Deployments, failures and recoveries are recorded by hand in an
append-only JSON-lines file outside the repository; change times come
from git. Definitions, commands and limits: docs/dora.md.

Python standard library only. No network access.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from statistics import median
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOG = "~/.config/corvus/deployments.jsonl"


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True
    )
    if done.returncode != 0:
        raise ValueError(f"git {args[0]} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def parse_time(text: str) -> datetime:
    """Parse an ISO 8601 time with a timezone into UTC."""
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError(f"time {text!r} has no timezone (use e.g. a Z suffix)")
    return value.astimezone(UTC)


def read_log(path: Path) -> list[dict[str, Any]]:
    """Fold the event log into one entry per deployment, in order."""
    deploys: list[dict[str, Any]] = []
    if not path.exists():
        return deploys
    lines = path.read_text(encoding="utf-8").splitlines()
    for number, line in enumerate(lines, start=1):
        try:
            event = json.loads(line)
            at = parse_time(event["at"])
            if event["event"] == "deploy":
                if event["id"] != len(deploys) + 1:
                    raise ValueError("deployment ids are not consecutive")
                deploys.append(
                    {
                        "id": event["id"],
                        "sha": event["sha"],
                        "rework": event["rework"],
                        "at": at,
                        "failed": None,
                        "recovered": None,
                    }
                )
            elif event["event"] in ("failed", "recovered"):
                find(deploys, event["id"])[event["event"]] = at
            else:
                raise ValueError(f"unknown event {event['event']!r}")
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{path}:{number}: invalid record: {exc!r}") from exc
    return deploys


def find(deploys: list[dict[str, Any]], deploy_id: int) -> dict[str, Any]:
    if not 1 <= deploy_id <= len(deploys):
        raise ValueError(f"no deployment {deploy_id}")
    return deploys[deploy_id - 1]


def append(path: Path, event: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(event) + "\n")


def record(args: argparse.Namespace, path: Path, now: datetime) -> str:
    """Validate and append one event; return the line to print."""
    top = Path(git(args.repo, "rev-parse", "--show-toplevel")).resolve()
    if path.is_relative_to(top):
        raise ValueError(f"the log must live outside the repository: {path}")
    deploys = read_log(path)
    at = parse_time(args.at) if args.at else now
    if at > now:
        raise ValueError("the time is in the future")

    if args.command == "deploy":
        if deploys and at < deploys[-1]["at"]:
            raise ValueError("the time is before the last recorded deployment")
        sha = git(
            args.repo,
            "rev-parse",
            "--verify",
            "--end-of-options",
            f"{args.ref}^{{commit}}",
        )
        event = {
            "event": "deploy",
            "id": len(deploys) + 1,
            "sha": sha,
            "rework": args.rework,
        }
        message = f"deployment {event['id']}: {sha[:12]} at {at.isoformat()}"
    else:
        deploy = find(deploys, args.id)
        field = "failed" if args.command == "fail" else "recovered"
        if deploy[field] is not None:
            raise ValueError(f"deployment {args.id} is already marked {field}")
        since = deploy["at"] if field == "failed" else deploy["failed"]
        if since is None:
            raise ValueError(f"deployment {args.id} is not marked failed")
        if at < since:
            raise ValueError(f"the time is before {since.isoformat()}")
        event = {"event": field, "id": args.id}
        message = f"deployment {args.id} {field} at {at.isoformat()}"
    append(path, {**event, "at": at.isoformat()})
    return message


def compute(
    deploys: list[dict[str, Any]], repo: Path, now: datetime, days: int
) -> dict[str, Any]:
    """Compute the metrics for deployments in the last ``days`` days.

    A metric without data is None, never zero.
    """
    if days < 1:
        raise ValueError("--days must be at least 1")
    start = now - timedelta(days=days)
    window = [deploy for deploy in deploys if start < deploy["at"] <= now]
    lead: list[float] = []
    for deploy in window:
        # A change counts once, in the first deployment that contains it.
        # The very first deployment is the baseline and has no lead time.
        earlier = [item["sha"] for item in deploys[: deploy["id"] - 1]]
        if not earlier:
            continue
        times = git(
            repo,
            "log",
            "--no-merges",
            "--format=%ct",
            deploy["sha"],
            "--not",
            *earlier,
            "--",
        )
        lead += [(deploy["at"].timestamp() - int(t)) / 3600 for t in times.split()]
    failed = [deploy for deploy in window if deploy["failed"]]
    recovery = [
        (deploy["recovered"] - deploy["failed"]).total_seconds() / 3600
        for deploy in failed
        if deploy["recovered"]
    ]
    total = len(window)
    return {
        "window_days": days,
        "deployments": total,
        "deployments_per_week": total * 7 / days,
        "changes_measured": len(lead),
        "change_lead_time_hours_median": median(lead) if lead else None,
        "failed_deployments": len(failed),
        "failed_deployment_recovery_hours_median": (
            median(recovery) if recovery else None
        ),
        "unrecovered": [d["id"] for d in failed if not d["recovered"]],
        "change_fail_rate": len(failed) / total if total else None,
        "deployment_rework_rate": (
            sum(d["rework"] for d in window) / total if total else None
        ),
    }


def render(result: dict[str, Any]) -> str:
    def show(value: float | None, spec: str, unit: str = "") -> str:
        return "n/a" if value is None else format(value, spec) + unit

    total = result["deployments"]
    lead = show(result["change_lead_time_hours_median"], ".1f", " h")
    recovery = show(result["failed_deployment_recovery_hours_median"], ".1f", " h")
    lines = [
        f"DORA metrics, last {result['window_days']} days ({total} deployments)",
        f"  Change lead time (median):       {lead}"
        f" ({result['changes_measured']} commits)",
        f"  Deployment frequency:            "
        f"{result['deployments_per_week']:.2f} per week",
        f"  Failed deployment recovery time: {recovery} (median)",
        f"  Change fail rate:                {show(result['change_fail_rate'], '.0%')}",
        f"  Deployment rework rate:          "
        f"{show(result['deployment_rework_rate'], '.0%')}",
    ]
    if result["unrecovered"]:
        ids = ", ".join(str(item) for item in result["unrecovered"])
        lines.append(f"  Not recovered yet: deployment {ids}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--log",
        default=os.environ.get("CORVUS_DEPLOY_LOG") or DEFAULT_LOG,
        help=f"deployment log (default: $CORVUS_DEPLOY_LOG or {DEFAULT_LOG})",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    deploy = commands.add_parser("deploy", help="record a production deployment")
    deploy.add_argument("ref", nargs="?", default="HEAD", help="deployed git ref")
    deploy.add_argument(
        "--rework",
        action="store_true",
        help="unplanned deployment caused by a production incident",
    )
    fail = commands.add_parser("fail", help="mark a deployment as failed")
    recover = commands.add_parser("recover", help="mark a failure as recovered")
    for command in (fail, recover):
        command.add_argument("id", type=int, help="deployment id")
    for command in (deploy, fail, recover):
        command.add_argument("--at", help="ISO 8601 time with timezone (default: now)")
    report = commands.add_parser("report", help="print the metrics")
    report.add_argument("--days", type=int, default=30)
    report.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    path = Path(args.log).expanduser().resolve()
    now = datetime.now(UTC)
    try:
        if args.command == "report":
            result = compute(read_log(path), args.repo, now, args.days)
            print(json.dumps(result, indent=2) if args.json else render(result))
        else:
            print(record(args, path, now))
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
