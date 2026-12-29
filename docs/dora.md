# DORA delivery metrics

`scripts/dora_metrics.py` measures how Corvus itself is delivered, using
the five metrics published by [DORA](https://dora.dev/guides/dora-metrics-four-keys/)
(definitions checked on 2026-12-28). They describe software delivery, not
detection quality; for that, see the evaluation reports in `eval/`.

A **deployment** is a commit installed on the Corvus instance that
monitors a live Wazuh. Pushes, commits on `dev` and development stacks do
not count.

| Metric | How it is computed here |
|---|---|
| Change lead time | Median time from commit (git committer date) to the first deployment that contains it. Merge commits are skipped. |
| Deployment frequency | Deployments in the window, per week. |
| Failed deployment recovery time | Median time from the recorded failure to the recorded recovery. |
| Change fail rate | Deployments marked as failed / all deployments. |
| Deployment rework rate | Deployments recorded with `--rework` / all deployments. |

## Record and report

```bash
uv run python scripts/dora_metrics.py deploy            # HEAD was just deployed
uv run python scripts/dora_metrics.py deploy <ref>      # another tag or commit
uv run python scripts/dora_metrics.py fail 3            # deployment 3 needs intervention
uv run python scripts/dora_metrics.py deploy --rework   # unplanned fix or rollback
uv run python scripts/dora_metrics.py recover 3         # service is healthy again
uv run python scripts/dora_metrics.py report --days 30  # add --json for machine output
```

`deploy` prints the deployment id. `deploy`, `fail` and `recover` accept
`--at` with an ISO 8601 time and timezone to record something late;
deployments must be recorded in order.

The log is `~/.config/corvus/deployments.jsonl` (change it with
`CORVUS_DEPLOY_LOG` or `--log`). It must live outside the repository, and
it should be backed up: git cannot rebuild it.

## Limits

- Events are recorded by hand. A deployment or failure nobody records is
  invisible to the report.
- The first deployment is the baseline: it has no lead time, because it
  contains the whole earlier history.
- Amending or rebasing a commit resets its committer date and shortens
  its lead time.
- A failure counts in the window of its deployment, and an open failure is
  listed but left out of the recovery median.
- A metric without data prints `n/a`, not zero. With few deployments, the
  rates move a lot with each one: read the trend, and do not set targets.
