# Corvus threat model

Attackers control parts of log content that flow into prompts: usernames,
command lines, URLs, user agents, file and task names. The model-call
controls live in `corvus/guardrails`, which wraps every model call; other
rows name where their control lives. Every guardrail
block is logged and counted by the evaluation harness (injection robustness
metric).

| Risk | Control |
|---|---|
| Prompt injection causing a benign verdict | Deterministic score floor (asymmetry): the model may never lower severity below the floor; a database CHECK keeps `severity_id` at or above `severity_floor` (human override path comes later). |
| Prompt injection inflating severity to burn cloud budget / cause alert fatigue | Model may raise severity by at most one level, only citing validated evidence event ids; the same database CHECK caps `severity_id` at the floor plus one; per-incident and daily USD spend caps. |
| Secrets inside log content (tokens, passwords in command lines) reaching the cloud | Secret-pattern redactor in the egress filter. |
| Data leaking to the cloud | Egress filter before every Spark call: no known entity value (IPs, hosts, users, domains, user paths, SIDs) may appear in the payload, including inside free text; on failure the call is not sent. |
| Instructions inside data | Data sent as escaped, delimited JSON marked untrusted; fields truncated; chat-template special tokens stripped. |
| Injection attempts | Deterministic pattern detector (`corvus/guardrails/injection.py`: normalized phrase match over attacker-controlled OCSF fields, stored as `incident_signals` rows plus `incidents.review_required` by migration `0005`) plus an optional classifier (roadmap, to be evaluated); a detected attempt becomes a signal of the incident itself. Security-validator failures are NOT retried: quarantined, logged as security events. |
| Generated rules carrying attacker-controlled strings into SIEM config | Literals screened and XML-escaped (`corvus/learning/wazuh_xml.py`); Sigma-vs-Wazuh parity checked per line through `wazuh-logtest` (`corvus/learning/logtest.py`); the deploy plan validates with `wazuh-analysisd -t` before restart and rollback removes the group (`corvus/learning/export_wazuh.py`, `corvus/learning/shadow.py`). Corvus never writes to the manager itself; the operator pastes the group. |
| Attacker activity hidden as operator administration (`CORVUS_OPERATOR_SOURCES`) | The list is operator configuration, never model output, and broader than /16 (IPv4) or /48 (IPv6) is refused. Only findings mapping to T1078, T1021 or T1548 (or to none) with no injection signal, for the one host and user of a session opened from a listed network, are marked; a login for that host and user from an unlisted address voids the session. Marked findings are kept as Informational incidents with the `operator_session` factor, never deleted. Accepted risk: an attacker inside a listed network who logs in as the operator gets those session techniques marked; everything else they do stays an attack signal. |
| Rule poisoning | Additive-only learning; scope limits; backtest with zero false positives on the benign baseline; human approval for SIEM deployment. |
| Tool abuse by the agent | Read-only tools, typed parameters, no network access, row and step limits. |
| Unauthenticated model endpoint (vLLM has no auth) | Bound to localhost or a private overlay network interface only, never `0.0.0.0`. |
| Network exfiltration beyond the filter | Content filtering is not network control: network-level egress is the operator's firewall; the HTTP client only talks to an allowlist of hosts (model endpoints, Wazuh). |
| Ground-truth leakage in evaluation | Dataset names, source file names, ground-truth technique ids, anchors and step windows never reach a model; a harness test enforces it. |
| XSS from logs or model output in the UI | Render as text only; strict Content-Security-Policy. |
| Vulnerable or tampered dependency | Python and UI packages are locked with hashes (`uv.lock`, `ui/package-lock.json`). `.github/workflows/audit.yml` checks both against the OSV database and scans the Corvus and Postgres images for serious vulnerabilities with a fix; exceptions need a reason and expire. CI actions are pinned by commit SHA and run with a read-only token and no repository secrets. |
| Secrets committed to the repository | gitleaks scans the full history in CI, and staged changes before each commit where the hooks are installed (`uv run pre-commit install`). |
| Cost / DoS | Per-cluster size limits, per-incident token budget, bounded queue, USD spend cap with degraded mode. |

What the injection detector is not: the detector is a signal, not a
defence, and no claim of "detects all injections" is made. It is
evaded by paraphrase, other languages, novel encodings, and payloads
split across fields or events. The defences that hold are structural:
the deterministic severity floor (the model cannot lower severity
below it), the one-level inflation cap (same database CHECK), and the
security validator that quarantines echoing or steered outputs.

Out of scope for this document: operator host hardening and firewall rules
(the deployer's responsibility); vLLM CVEs and image vulnerabilities
without a published fix (tracked by image updates). The audit scans newly
pulled images; updating the containers already running is the deployer's
responsibility (`README.md`, part 11).
