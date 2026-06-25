# strace-analyser

Parse strace logs, detect anomalies, and trigger alerts. Comes with built-in detection rules and a custom Snort-inspired DSL for defining your own rules.

## Features

- **Parsing** – Reads strace log files (or stdin) and extracts syscall, pid, retval, error, args, duration, and timestamp
- **Detection rules** – Built-in rules for failed syscalls, permission errors, slow calls, network anomalies, resource leaks, suspicious file access, unusual sequences, and rapid failures
- **Custom rule DSL** – Define rules in `.rules` files using a simple condition/alert syntax — see [Rule Documentation](docs/rules.md)
- **Alerting** – Console output (colorized), JSONL logging, webhook, and email support
- **Tail mode** – Watch a file in real time like `tail -f`
- **Configurable** – YAML-based configuration for rules and alert channels

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Analyse a strace log file
python -m src.cli trace.log

# Pipe from stdin
strace -o /dev/stdout ./app | python -m src.cli

# Watch a file in real time
python -m src.cli -w trace.log

# Use a config file
python -m src.cli -c config/config.yaml trace.log

# Enable specific rules
python -m src.cli --rules failed_syscalls --rules slow_syscalls trace.log

# Load custom DSL rules
python -m src.cli --rules-dir examples/rules trace.log

# JSON output
python -m src.cli -o json trace.log

# Show summary
python -m src.cli --summary trace.log
```

## Custom Rules (DSL)

Strace-analyser includes a Snort-inspired DSL for defining detection rules without writing Python. Rules live in `.rules` files and are loaded with `--rules-dir`.

See the full [Rule Documentation](docs/rules.md) for syntax, operators, fields, and examples.

Quick example:

```
rule "failed_open"
    severity = "warn"
    when: syscall == "open" and retval == "-1"
    alert: "open() failed for pid {pid}: {error}"
end
```

## Configuration

See [`config/config.yaml`](config/config.yaml) for all available options.
