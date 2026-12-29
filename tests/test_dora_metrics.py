"""Offline tests for scripts/dora_metrics.py (temporary git repositories)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

# scripts/ is not a package; load by path so tests stay import-safe.
_spec = importlib.util.spec_from_file_location(
    "dora_metrics", Path("scripts/dora_metrics.py")
)
assert _spec is not None and _spec.loader is not None
dora = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dora)

T0 = datetime(2026, 1, 1, tzinfo=UTC)


def hours(count: float) -> datetime:
    return T0 + timedelta(hours=count)


def git(repo: Path, *args: str, at: datetime = T0) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_DATE": at.isoformat(),
        "GIT_COMMITTER_DATE": at.isoformat(),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.com"]
    done = subprocess.run(
        ["git", "-C", str(repo), *identity, *args],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


def commit(repo: Path, at: datetime) -> str:
    git(repo, "commit", "--allow-empty", "-m", "change", at=at)
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q")
    return path


@pytest.fixture
def log(tmp_path: Path) -> Path:
    return tmp_path / "state" / "deployments.jsonl"


def run(repo: Path, log: Path, *args: str) -> int:
    return int(dora.main(["--repo", str(repo), "--log", str(log), *args]))


def report(repo: Path, log: Path, now: datetime, days: int = 30) -> dict:
    return dora.compute(dora.read_log(log), repo, now, days)


def test_empty_log_reports_unknown_not_zero(repo: Path, log: Path) -> None:
    result = report(repo, log, hours(1))
    assert result["deployments"] == 0
    for name in (
        "change_lead_time_hours_median",
        "failed_deployment_recovery_hours_median",
        "change_fail_rate",
        "deployment_rework_rate",
    ):
        assert result[name] is None


def test_all_five_metrics(repo: Path, log: Path) -> None:
    commit(repo, hours(0))
    assert run(repo, log, "deploy", "--at", hours(1).isoformat()) == 0
    commit(repo, hours(2))
    commit(repo, hours(6))
    assert run(repo, log, "deploy", "--at", hours(10).isoformat()) == 0
    assert run(repo, log, "fail", "2", "--at", hours(11).isoformat()) == 0
    commit(repo, hours(12))
    assert run(repo, log, "deploy", "--rework", "--at", hours(13).isoformat()) == 0
    assert run(repo, log, "recover", "2", "--at", hours(14).isoformat()) == 0

    result = report(repo, log, hours(20), days=10)
    assert result["deployments"] == 3
    assert result["deployments_per_week"] == pytest.approx(2.1)
    # Commit to deploy: 8 h, 4 h and 1 h; the first deploy is the baseline.
    assert result["changes_measured"] == 3
    assert result["change_lead_time_hours_median"] == pytest.approx(4)
    assert result["failed_deployment_recovery_hours_median"] == pytest.approx(3)
    assert result["change_fail_rate"] == pytest.approx(1 / 3)
    assert result["deployment_rework_rate"] == pytest.approx(1 / 3)
    assert result["unrecovered"] == []


def test_rollback_and_redeploy_count_each_change_once(repo: Path, log: Path) -> None:
    first = commit(repo, hours(0))
    run(repo, log, "deploy", "--at", hours(1).isoformat())
    second = commit(repo, hours(2))
    run(repo, log, "deploy", "--at", hours(3).isoformat())
    run(repo, log, "deploy", first, "--rework", "--at", hours(4).isoformat())
    run(repo, log, "deploy", second, "--at", hours(50).isoformat())
    result = report(repo, log, hours(60))
    assert result["changes_measured"] == 1
    assert result["change_lead_time_hours_median"] == pytest.approx(1)


def test_window_excludes_old_deploys_but_keeps_them_as_baseline(
    repo: Path, log: Path
) -> None:
    commit(repo, hours(0))
    run(repo, log, "deploy", "--at", hours(1).isoformat())
    commit(repo, hours(24 * 40))
    run(repo, log, "deploy", "--at", hours(24 * 40 + 5).isoformat())
    result = report(repo, log, hours(24 * 41), days=7)
    assert result["deployments"] == 1
    assert result["change_lead_time_hours_median"] == pytest.approx(5)


def test_open_failure_is_listed_not_averaged(repo: Path, log: Path) -> None:
    commit(repo, hours(0))
    run(repo, log, "deploy", "--at", hours(1).isoformat())
    run(repo, log, "fail", "1", "--at", hours(2).isoformat())
    result = report(repo, log, hours(3))
    assert result["change_fail_rate"] == 1
    assert result["failed_deployment_recovery_hours_median"] is None
    assert result["unrecovered"] == [1]


@pytest.mark.parametrize(
    "args",
    [
        ("deploy", "no-such-ref"),
        ("deploy", "--at", "2026-01-02T00:00:00"),  # no timezone
        ("deploy", "--at", "2999-01-01T00:00:00Z"),  # future
        ("deploy", "--at", "2025-12-31T00:00:00Z"),  # before the last deploy
        ("fail", "9"),
        ("fail", "1", "--at", "2025-12-31T00:00:00Z"),  # before its deploy
        ("recover", "1"),  # never failed
    ],
)
def test_invalid_records_are_refused_and_not_written(
    repo: Path, log: Path, args: tuple[str, ...]
) -> None:
    commit(repo, hours(0))
    run(repo, log, "deploy", "--at", hours(1).isoformat())
    before = log.read_text(encoding="utf-8")
    assert run(repo, log, *args) == 1
    assert log.read_text(encoding="utf-8") == before


def test_a_deploy_fails_and_recovers_only_once(repo: Path, log: Path) -> None:
    commit(repo, hours(0))
    run(repo, log, "deploy", "--at", hours(1).isoformat())
    assert run(repo, log, "fail", "1", "--at", hours(2).isoformat()) == 0
    assert run(repo, log, "fail", "1", "--at", hours(3).isoformat()) == 1
    assert run(repo, log, "recover", "1", "--at", hours(4).isoformat()) == 0
    assert run(repo, log, "recover", "1", "--at", hours(5).isoformat()) == 1


def test_log_inside_the_repository_is_refused(repo: Path) -> None:
    commit(repo, hours(0))
    inside = repo / "deployments.jsonl"
    assert run(repo, inside, "deploy") == 1
    assert not inside.exists()


def test_corrupt_log_fails_loudly(repo: Path, log: Path) -> None:
    log.parent.mkdir()
    log.write_text("{broken\n", encoding="utf-8")
    assert run(repo, log, "report") == 1


def test_report_json_output(
    repo: Path, log: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(repo, log, "report", "--json", "--days", "7") == 0
    assert json.loads(capsys.readouterr().out)["window_days"] == 7
    assert run(repo, log, "report", "--days", "0") == 1
