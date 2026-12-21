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

Failed-login findings (threshold: 5):
  auth-service: 5 matching lines (example lines: 2, 4, 5, 7, 8)
```

To analyze another log, replace `sample.log` with its path and quote paths with
spaces. The CLI accepts UTF-8 logs with or without a byte-order mark. It escapes
characters that the output encoding cannot represent, for example `\u96ea`.
Use synthetic or sanitized logs when sharing output.

The initial parser expects one event per line in this format:

```text
2026-01-10 14:35:05 ERROR auth-service Database connection failed
```

It recognizes INFO, WARN (or WARNING), and ERROR levels. Lines that do not match
the format, including blank lines and continuation lines, are counted separately.
The report shows up to five examples of unrecognized lines and five source line
numbers per error message; the complete lines remain in the original file.
Error messages are grouped by exact message
text across services; no security conclusion is inferred from the severity.
Other log formats may require a different parser.

## Failed-login findings

The rule counts recognized log messages containing `Invalid credentials`,
case-insensitively, separately for each service. It reports a service after five
matching lines across the entire file, with up to five example line numbers.
Lower the threshold to include the single match for `admin-api` in the sample.

```powershell
py analyze.py sample.log --failed-login-threshold 1
```

For example, `2026-01-10 14:35:02 WARN auth-service Invalid credentials for
user_17` counts toward `auth-service`. This phrase-based rule is an investigative
signal, not proof of an attack; it does not correlate accounts or use time windows.

The file is read one line at a time, and repeated events retain only their count
and a few example locations. Memory still grows with the number and length of
distinct error messages and services; this version is intended for local log files, not
unbounded or high-cardinality log streams.

## Failed-login baseline

The synthetic fixtures in `fixtures/failed_login/` give the current rule a
repeatable baseline. The expected triage outcome for these examples is to flag
five actual failures for the same service within one minute.

| Synthetic scenario | Expected alert | Current alert | Baseline result |
| --- | --- | --- | --- |
| `burst.txt` with five failures in 31 seconds | Yes | Yes | Correct alert |
| `routine_retry.txt` with one failure followed by a success | No | No | Correct silence |
| `spread_out.txt` with five failures over several days | No | Yes | False alert |
| `help_text.txt` with five views of an article titled “Invalid credentials” | No | Yes | False alert |
| `alternate_wording.txt` with five failures logged as “Authentication failed” | Yes | No | Missed alert |

Replay all five scenarios through the CLI at its default threshold.

```powershell
py -m unittest -v test_failed_login_baseline
```

The baseline test passes when the CLI matches the current results in the table,
including the known mistakes. The cases were selected to illustrate specific
behaviors, so the results describe this fixture set only.

Run the tests with:

```powershell
py -m unittest
```
