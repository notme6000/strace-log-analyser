# Strace Log Analyser — Execution Plan

## Overview
A CLI tool that reads `strace` logs, parses system calls, detects anomalies, and triggers alerts.

---

## Phase 1 — Project Scaffolding

| Step | Task | Detail |
|------|------|--------|
| 1.1 | Choose implementation language | Python (recommended — rich stdlib, `shlex`, `re`, built-in JSON/CSV output) |
| 1.2 | Initialize project structure | `src/`, `tests/`, `rules/`, `output/`, `config/`, `strace_analyser.py` |
| 1.3 | Set up dependency management | `pipenv` or `poetry`; core deps only if needed |
| 1.4 | Define config format | YAML for rules & alert destinations |

---

## Phase 2 — Strace Log Parser

| Step | Task | Detail |
|------|------|--------|
| 2.1 | Identify strace output variants | `-o` file output, `-f` (fork), `-tt` (microsecond timestamps), `-e trace=...` filtered |
| 2.2 | Tokenise each line | Break into: `[pid] syscall(args...) = retval`, optional leading timestamp |
| 2.3 | Parse system call name | Extract first word before `(` |
| 2.4 | Parse arguments | Match balanced parentheses; split comma-separated args; handle quoted strings, pointers |
| 2.5 | Parse return value | Extract after `=`; detect error returns (negative, `-1`, `ENOENT`, etc.) |
| 2.6 | Parse timestamps | Extract `HH:MM:SS(.mmmmmm)` prefix if present |
| 2.7 | Track multi-line calls | Some strace lines wrap — accumulate until `)` + `=` seen |
| 2.8 | Store structured record | `dict` with keys: `pid`, `timestamp`, `syscall`, `args`, `retval`, `error`, `raw` |

---

## Phase 3 — Anomaly Detection Engine

| Step | Task | Detail |
|------|------|--------|
| 3.1 | Define rule interface | Abstract: `name`, `description`, `severity`, `evaluate(record, context)` → `Alert | None` |
| 3.2 | Rule — Failed syscalls | Flag any `retval < 0` or `retval == -1` with `errno`; group flapping errors |
| 3.3 | Rule — Permission errors | Match `EACCES`, `EPERM`, `EUID` on `open`, `execve`, `connect`, etc. |
| 3.4 | Rule — File access anomalies | Detect reads to `/etc/shadow`, `.ssh/*`, `/proc/*/mem`, unexpected paths |
| 3.5 | Rule — Network anomalies | Flag `connect()` to unusual IPs/ports, unexpected `socket()` families |
| 3.6 | Rule — Slow syscalls | Flag syscalls exceeding configurable threshold (e.g., `> 1s`) |
| 3.7 | Rule — Resource leaks | Track `open()` / `socket()` without matching `close()` for same fd |
| 3.8 | Rule — Unusual syscall sequences | E.g., `ptrace` without `fork`, `execve` from `memfd_create` |
| 3.9 | Rule — Repetitive rapid failures | Same failed syscall N times in a sliding window (DoS / retry storm) |
| 3.10 | Context aggregator | Maintain per-pid state: open fds, connection count, error counters |

---

## Phase 4 — Alerting

| Step | Task | Detail |
|------|------|--------|
| 4.1 | Define alert data model | `id`, `rule_name`, `severity`, `timestamp`, `pid`, `syscall`, `message`, `raw_line` |
| 4.2 | Alert deduplication | Suppress identical alerts within a configurable cooldown window |
| 4.3 | Output — Console printer | Colourised terminal output (`WARN`/`ERROR`/`CRIT`) |
| 4.4 | Output — JSON lines | Append to `alerts.jsonl` for programmatic consumption |
| 4.5 | Output — Email | SMTP alert for `CRIT` severity |
| 4.6 | Output — Webhook | POST JSON payload to configured URL |
| 4.7 | Rate limiting | Max N alerts per second to avoid flooding |

---

## Phase 5 — CLI & UX

| Step | Task | Detail |
|------|------|--------|
| 5.1 | `--input` / `-i` | Path to strace log file (or stdin with `-`) |
| 5.2 | `--config` / `-c` | Path to YAML rules/alerts config |
| 5.3 | `--output` / `-o` | Output format: `console`, `json`, `quiet` |
| 5.4 | `--rules` | Enable/disable specific rules |
| 5.5 | `--threshold` | Slow-call threshold in ms |
| 5.6 | `--watch` | Tail mode — follow file like `tail -f` |
| 5.7 | Exit codes | `0` — no anomalies, `1` — warnings, `2` — errors/critical |

---

## Phase 6 — Testing

| Step | Task | Detail |
|------|------|--------|
| 6.1 | Unit tests — parser | Sample strace lines, multi-line calls, error returns |
| 6.2 | Unit tests — each rule | Synthetic records that should / should not trigger |
| 6.3 | Integration tests | Full strace log → expected alerts |
| 6.4 | Test with real strace | `strace ls`, `strace curl`, `strace -e network` etc. |

---

## Phase 7 — Packaging & Distribution

| Step | Task |
|------|------|
| 7.1 | `setup.py` / `pyproject.toml` |
| 7.2 | Installable via `pip install` |
| 7.3 | Docker image |
| 7.4 | Example config + demo log in `examples/` |

---

## Architecture Diagram (Data Flow)

```
strace log → [Parser] → structured records → [Rule Engine]
                                                   ↓
                                              [Anomaly detected?]
                                              /                \
                                             No                Yes
                                             ↓                  ↓
                                          skip           [Alert Manager]
                                                              ↓
                                              ┌───────────────┬───────────────┐
                                              ↓               ↓               ↓
                                          Console         JSON lines      Webhook/Email
```

## Sample Config (`config/config.yaml`)

```yaml
rules:
  failed_syscalls:
    enabled: true
    severity: warn
  permission_errors:
    enabled: true
    severity: error
  slow_syscalls:
    enabled: true
    threshold_ms: 1000
    severity: warn
  network_anomalies:
    enabled: true
    severity: critical
    blocked_ports: [22, 3389]
  resource_leaks:
    enabled: true
    severity: warn

alerts:
  console: true
  jsonl: true
  webhook:
    url: "http://localhost:9090/webhook"
  email:
    smtp_host: "smtp.example.com"
    to: "admin@example.com"
    min_severity: critical
```

## Example Alert Output

```json
{
  "id": "a-00142",
  "rule": "permission_errors",
  "severity": "error",
  "timestamp": "14:23:01.887654",
  "pid": 31337,
  "syscall": "open",
  "path": "/etc/shadow",
  "error": "EACCES",
  "message": "Process 31337 denied access to /etc/shadow via open()",
  "raw": "31337 open(\"/etc/shadow\", O_RDONLY) = -1 EACCES (Permission denied)"
}
```
