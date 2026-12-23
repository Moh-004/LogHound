# LogHound

[![CI](https://github.com/Moh-004/LogHound/actions/workflows/ci.yml/badge.svg)](https://github.com/Moh-004/LogHound/actions/workflows/ci.yml)

A small log detection engine. You write detection rules in YAML (in the style of
[Sigma](https://github.com/SigmaHQ/sigma)), point LogHound at a log file, and it tells you which rules
fired, mapped to [MITRE ATT&CK](https://attack.mitre.org/).

I built it to understand how a SIEM actually decides something is suspicious. Writing the rule engine
myself — field matching, combining conditions, and the sliding-window counting that catches
brute-force attacks — taught me a lot more than clicking rules together in a tool would have.

## Example

```
$ loghound run --rules rules/ --logs samples/auth.log --format auth

================================================================
  LogHound detection report
================================================================
  2 alert(s) from 5 rule(s) over 15 event(s)
----------------------------------------------------------------
  [HIGH] SSH brute-force login attempts  (ssh-bruteforce)
  ATT&CK T1110 Brute Force
       2026-12-23 11:05:14Z · 5 event(s)
         - Dec 23 11:05:10 web01 sshd[1123]: Failed password for invalid user admin from 203.0.113.45 ...
  [MED ] Successful SSH login as root  (ssh-login-root)
  ATT&CK T1078.003 Valid Accounts: Local Accounts
       2026-12-23 11:06:30Z · 1 event(s)
================================================================
```

## How a rule works

A rule is a YAML file. Named blocks describe what to match; `condition` combines them.

```yaml
id: ssh-bruteforce
title: SSH brute-force login attempts
severity: high
logsource: auth
mitre:
  tactic: Credential Access
  technique: T1110
  technique_name: Brute Force
detection:
  selection:
    event_type: ssh_failed_login
  threshold:                 # fire only when it happens repeatedly
    group_by: src_ip
    count: 5
    window_seconds: 60
  condition: selection
```

- **Field matching** supports `|contains`, `|startswith`, `|endswith` and `|re` (regex), and a list of
  values means "match any of these".
- **`condition`** combines blocks with `and`, `or`, `not`, parentheses and `block*` wildcards. It's
  parsed by a small boolean evaluator, **not** Python's `eval`, so a rule file can never run code.
- **`threshold`** turns a rule into an "N times within a window" detector (brute force, spraying,
  beaconing), counting matches per `group_by` key over a sliding time window.

## Bundled rules

| Rule | Severity | ATT&CK |
| --- | --- | --- |
| SSH brute-force | High | T1110 Brute Force |
| Root SSH login | Medium | T1078.003 Valid Accounts |
| Encoded PowerShell | High | T1059.001 PowerShell |
| New local admin account | Critical | T1098 Account Manipulation |
| Download into /tmp | Medium | T1105 Ingress Tool Transfer |

## Usage

```bash
loghound run --rules rules/ --logs app.log --format jsonl      # structured logs
loghound run --rules rules/ --logs auth.log --format auth      # Linux auth.log
loghound run --rules rules/ --logs app.log --json              # machine-readable output
loghound run --rules rules/ --logs app.log --fail-on-alert     # exit 1 if anything fires (for CI)
loghound list --rules rules/                                   # show loaded rules
```

Supported log formats: `jsonl` (one JSON object per line) and `auth` (Linux `auth.log`). Adding a new
format is one function in `parsers.py`.

## How it's built

```
loghound/
├── model.py     Event, Rule, Alert, Severity
├── parsers.py   raw log lines -> normalised Events (jsonl, auth)
├── rules.py     load + validate YAML rules (safe_load only)
├── matcher.py   field matching + the safe boolean condition evaluator
├── engine.py    run rules over events, including threshold aggregation
├── report.py    text / JSON output
└── cli.py       command line
```

## Install

```bash
git clone https://github.com/Moh-004/LogHound.git
cd LogHound
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Tests

```bash
pytest -v        # 35 tests
ruff check .
bandit -r loghound -c pyproject.toml
```

Tests cover field matching, the condition parser (including that it rejects code injection), both log
parsers, the threshold logic (time windows, per-group counting, firing once), rule validation, and
an end-to-end run against the bundled rules and samples.

## Notes and limits

- The `condition` grammar is a sensible subset of Sigma's, not the whole spec.
- Detections are heuristics. Real deployments need tuning to cut false positives, and this is a
  learning project, not a production SIEM.

## What I learned

<!-- This is a starting draft — read it, run it, and rewrite it in your own words. -->
The thing that clicked was that a detection rule is really two separate problems: matching a single
event against some criteria, and deciding when a *pattern* of events is suspicious. The first is just
careful string comparison; the second (the brute-force threshold) needs a sliding time window and
per-source counting, which was the trickiest part to get right — especially making sure a rule fires
once per attacker rather than spamming an alert for every failed login after the fifth. Writing the
condition parser by hand instead of using `eval` also drove home why you never trust a rule file as
code.

## Ideas for later

- [ ] More log formats (Windows Event Logs, Zeek)
- [ ] Load a folder of logs at once
- [ ] Output alerts in a format a SIEM can ingest
- [ ] A larger rule pack mapped across more ATT&CK techniques

## License

MIT
