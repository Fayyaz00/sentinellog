# SentinelLog

SentinelLog is a local Python security log analysis project.

SentinelLog summarizes severity levels, groups identical error messages, and
shows their original line numbers. It also flags repeated failed-login messages
by service. It uses only Python's standard library and
requires no account.

Run the bundled synthetic sample from this folder in PowerShell.

```powershell
py analyze.py sample.log
```

The default report shows two occurrences of the same database error and five
failed-login messages for `auth-service`.

```text
Lines analyzed: 9
INFO: 1
WARN: 6
ERROR: 2
Unrecognized: 0

Error messages:
  2  Database connection failed (example lines: 3, 6)

Failed-login findings (threshold: 5, window: 60s):
  auth-service: 5 matching lines (example lines: 2, 4, 5, 7, 8)
    2026-01-10 14:35:02 to 2026-01-10 14:35:26 UTC
```

To analyze another log, replace `sample.log` with its path and quote paths with
spaces. The CLI accepts UTF-8 logs with or without a byte-order mark. It escapes
characters that the output encoding cannot represent, for example `\u96ea`.
Use synthetic or sanitized logs when sharing output.

The initial parser expects one event per line in this format:

```text
2026-01-10 14:35:05 ERROR auth-service Database connection failed
```

It recognizes INFO, WARN (or WARNING), and ERROR levels. Timestamps accept a
space or `T` between the date and time, optional fractional seconds, and an
optional `Z` suffix. Timestamps without a suffix are treated as UTC. Lines with
invalid dates or times, unsupported formats, or missing fields are counted as
unrecognized, along with blank lines and continuation lines.
The report shows up to five examples of unrecognized lines and five source line
numbers per error message; the complete lines remain in the original file.
Error messages are grouped by exact message
text across services; no security conclusion is inferred from the severity.
Other log formats may require a different parser.

## Failed-login findings

The rule recognizes `Invalid credentials` and `Authentication failed` as full
messages, ignoring case and allowing an optional `for <account>` suffix with a
single account token. It checks each service separately. By default, it reports
five or more matching events whose first and last timestamps are no more than
60 seconds apart.

The report shows the busiest qualifying window per service, using the earliest
one if counts tie. It includes the observed time range and up to five example
line numbers in timestamp order, even if the file is out of order.

```powershell
py analyze.py sample.log --failed-login-threshold 1
py analyze.py sample.log --failed-login-window-seconds 120
```

Lowering the threshold to 1 includes the single match for `admin-api`.
The rule groups by service and uses known message templates. It can miss
failures logged in other formats or spread across a longer period.

The file is read one line at a time. Memory grows with the number and length of
distinct error messages and with the number of matching login events, which
are kept as timestamps and line numbers for sorting. This version is intended
for local log files.

## Failed-login evaluation

The same five synthetic fixtures in `fixtures/failed_login/` were run against
the whole-file substring rule and the time-windowed rule. The expected triage
outcome is to flag five actual failures for the same service within one minute.

| Synthetic scenario | Expected alert | Whole-file rule | Time-windowed rule |
| --- | --- | --- | --- |
| `burst.txt` with five failures in 31 seconds | Yes | Yes | Yes |
| `routine_retry.txt` with one failure followed by a success | No | No | No |
| `spread_out.txt` with five failures over several days | No | Yes | No |
| `help_text.txt` with five views of an article titled “Invalid credentials” | No | Yes | No |
| `alternate_wording.txt` with five failures logged as “Authentication failed” | Yes | No | Yes |

Replay all five scenarios through the CLI at its default threshold.

```powershell
py -m unittest -v test_failed_login_scenarios
```

On these five fixtures, false alerts fell from two to zero and missed alerts
fell from one to zero. The cases were selected to illustrate specific behaviors,
so the results describe this fixture set only.

Run the tests with:

```powershell
py -m unittest
```
