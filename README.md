# Mini SOC Detection & Investigation Platform

Analyze synthetic authentication logs, triage suspected brute-force episodes, and trace each finding to the original CSV rows. This is a batch-learning prototype for SOC investigations.

## Run the demo

From the project directory, use Python 3.11 or newer. The CLI uses only the standard library.

```sh
python3 -m mini_soc examples/normal_login.csv
python3 -m mini_soc sample_logs.csv --output examples/sample_report.json
```

The first command reads one successful login and reports no alerts. The second reads 16 events and generates the [sample JSON report](examples/sample_report.json).

| Alert | Priority | Evidence from `sample_logs.csv` | Investigation |
| --- | --- | --- | --- |
| SOC-001 | Medium | The fifth failure for `billing-admin` at `198.51.100.24` occurred at 09:15 UTC, exactly five minutes after the first. The episode recorded six failures on lines 6–11. | Review the account’s recent login history and MFA outcomes. Check whether the device and IP are expected. |
| SOC-002 | High | The same pair had five failures on lines 12–16, followed by a success at 09:32:20 UTC on line 17. | Confirm the successful login with the account owner and review what the session did. |

The rule maps both alerts to suspected brute force. A legitimate user can mistype a password five times and then sign in successfully, creating the same pattern. A success raises the triage priority because there is now a session to investigate. Confirm legitimacy using device, MFA, and session records. [MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/)

## Analyze a different CSV

```sh
python3 -m mini_soc authentication.csv --threshold 5 --window-minutes 5 --output report.json
```

The UTF-8 CSV needs a header with `timestamp`, `source_ip`, `username`, and `outcome`. Put one event on each line. Use an ISO 8601 timestamp with a time of day, an IPv4 or IPv6 source address, a printable username, and `success` or `failure`. Timestamps without an offset are assumed to be UTC. Usernames are case-sensitive.

```csv
timestamp,source_ip,username,outcome
2026-11-27T09:00:00Z,192.0.2.10,alex,success
```

The CLI warns on standard error for each skipped malformed row and continues with the valid rows. A missing required column stops the run. Omit `--output` to print just the investigation summary. JSON reports include the rule settings, row warnings, alert time ranges, an assessment, and evidence with original CSV line numbers.

### How an episode is counted

1. Group valid events by source IP and username. Process each group in timestamp order, using CSV line order for ties.
2. For each failure, discard earlier failures more than one window old. Five failures within five minutes trigger an alert by default, including a failure exactly five minutes after the first. A success before the threshold leaves the pending failure count in place.
3. Keep subsequent failures in the same episode while the gap between failures stays within the configured window. The reported episode total can grow beyond the set of failures that triggered the alert.
4. Close the episode after a gap longer than the configured window, at the end of the file, or at the first same-pair success within one window of the most recent failure. Attach that success as evidence and raise priority from medium to high. The next alert requires a fresh qualifying set of failures.

### Open the dashboard

```sh
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements-dashboard.txt
.venv/bin/python -m streamlit run streamlit_app.py
```

Choose **Normal login** for the zero-alert demo, **Mixed activity** for the two-alert demo, or **Upload CSV** to analyze a different file. The alert queue puts high-priority episodes first. Use the severity filter and select an alert to inspect its evidence. **Download full JSON report** exports the entire run.

### Run on Vercel

Import the repository in Vercel with the repository root as the project directory. The Flask preset loads `app.py`, installs `requirements.txt`, and uses Python 3.13 from `.python-version`. The upload page runs at `/`. Each request analyzes one CSV and returns the evidence and a JSON download. The request limit is 64 KiB including form fields.

To run the same page locally with Python 3.13 and uv:

```sh
uv run --with-requirements requirements.txt -- python -m flask --app app run
```

To exercise Vercel’s own local runner without linking an account, run `npx vercel@latest dev --local`.

## Verification results

```sh
python3 -m unittest discover -s tests -p 'test_analysis.py' -v
.venv/bin/python -m unittest discover -s tests -v
uv run --with-requirements requirements.txt -- python -m unittest discover -s tests -p 'test_vercel_app.py' -v
```

The CLI suite passed all **15 tests**. The full suite passed all **18 tests** on Python 3.11.16 with Streamlit 1.67.0.

With both dashboard dependencies installed, all **21 tests** passed on Python 3.13. Vercel’s local runner served the normal demo and returned a report for the uploaded mixed sample.

| Scenario | Observed result |
| --- | --- |
| Normal login and typo retries | An isolated success and two failures followed by success both produced zero alerts. |
| Threshold boundary | Four failures produced zero alerts. The fifth at exactly five minutes triggered one. |
| Expired window | With the fifth failure one second past the original window, the count stayed below threshold. A later failure qualified using the newer five events. |
| Malformed rows | Seven invalid rows generated seven line-numbered warnings in the parser test. The next valid event was read and normalized to UTC. |
| Repeated episodes | A continued burst produced one alert. A new qualifying burst after an idle gap or a correlated success produced a separate alert. |
| Triage and export | A same-pair success increased priority and appeared in the evidence. The CLI’s JSON export matched the checked-in demo. |
| Dashboard | Counts, severity filters, evidence selection, rule changes, and recovery from a malformed upload passed headless checks. The local server returned HTTP 200 on its health endpoint. |
