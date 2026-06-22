# Custom Rule Language

Strace-analyser includes a Snort-inspired DSL for defining detection rules without writing Python. Rules live in `.rules` files and are loaded with `--rules-dir`.

---

## Quick Start

```bash
mkdir -p myrules
cat > myrules/example.rules << 'EOF'
rule "failed_open"
    severity = "warn"
    when: syscall == "open" and retval == "-1"
    alert: "open() failed for pid {pid}: {error}"
end
EOF

python -m src.cli --rules-dir myrules strace.log
```

---

## Rule Syntax

```
rule "rule_name"
    severity = "level"
    when: CONDITION
    alert: "message template"
end
```

| Section    | Description                                       |
|------------|---------------------------------------------------|
| `rule`     | Quoted name, shown in alert output                |
| `severity` | One of: `info`, `warn`, `error`, `critical`      |
| `when`     | Boolean expression over strace record fields      |
| `alert`    | Message template with `{field}` interpolation     |
| `end`      | Closes the rule block                             |

Comments use `//`:

```
// This rule detects shadow file access
rule "shadow_check"
    severity = "error"
    when: args contains "/etc/shadow"
    alert: "Shadow access (pid {pid})"
end
```

---

## Fields (available in expressions and alert templates)

| Field       | Type            | Example value                          |
|-------------|-----------------|----------------------------------------|
| `syscall`   | string          | `"open"`, `"connect"`, `"execve"`      |
| `pid`       | integer or null | `1000`                                 |
| `retval`    | string          | `"0"`, `"-1"`, `"3"`                   |
| `error`     | string or null  | `"EACCES"`, `"ENOENT"`, `null`         |
| `args`      | string          | `'"/etc/shadow", O_RDONLY'`            |
| `duration`  | float or null   | `2500.0` (milliseconds, from `-T` flag)|
| `timestamp` | string or null  | `"14:23:01.123456"`                    |
| `raw`       | string          | full raw strace line                   |

In alert messages, reference fields with braces: `{syscall}`, `{pid}`, `{error}`, etc.

---

## Operators (from highest to lowest precedence)

| Operator     | Description                | Example                                     |
|-------------|----------------------------|---------------------------------------------|
| `()`        | Grouping                   | `(syscall == "open") and (retval == "-1")` |
| `not`       | Boolean NOT                | `not error == "ENOENT"`                    |
| `==` `!=`   | Equality / inequality      | `syscall == "open"`, `retval != "0"`       |
| `<` `>` `<=` `>=` | Numeric comparison  | `duration > 1000`, `pid >= 100`            |
| `in`        | Member of list             | `syscall in ("open", "openat", "creat")`   |
| `contains`  | Substring match            | `args contains "/etc/shadow"`             |
| `and`       | Boolean AND                | `syscall == "open" and error == "EACCES"` |
| `or`        | Boolean OR                 | `error == "EACCES" or error == "EPERM"`   |

String values must be double-quoted: `"open"`. Numbers can be integers (`1000`) or floats (`3.14`).

---

## Examples

### File access monitoring

```
rule "shadow_access"
    severity = "error"
    when: syscall in ("open", "openat", "stat") and args contains "/etc/shadow"
    alert: "Sensitive file /etc/shadow accessed via {syscall} (pid {pid})"
end

rule "ssh_key_access"
    severity = "critical"
    when: syscall in ("open", "openat") and (args contains ".ssh/id_rsa" or args contains ".ssh/authorized_keys")
    alert: "SSH key accessed (pid {pid})"
end

rule "proc_mem_access"
    severity = "critical"
    when: syscall == "open" and args contains "/proc/" and args contains "/mem"
    alert: "Process memory access via {syscall} (pid {pid})"
end
```

### Network monitoring

```
rule "reverse_shell_port"
    severity = "critical"
    when: syscall == "connect" and args contains "htons(4444)"
    alert: "Potential reverse shell on port 4444 (pid {pid})"
end

rule "bind_shell"
    severity = "critical"
    when: syscall == "bind" and args contains "htons(1337)"
    alert: "Bind to port 1337 (pid {pid})"
end

rule "suspicious_outbound"
    severity = "warn"
    when: syscall == "connect" and retval == "-1"
    alert: "Failed outbound connection (pid {pid}): {error}"
end
```

### Execution monitoring

```
rule "fileless_exec"
    severity = "critical"
    when: syscall == "execve" and args contains "memfd:"
    alert: "Fileless execution via memfd (pid {pid})"
end

rule "ptrace_detected"
    severity = "critical"
    when: syscall == "ptrace"
    alert: "ptrace() called by pid {pid}"
end
```

### Performance monitoring

```
rule "slow_open"
    severity = "warn"
    when: syscall == "open" and duration > 500
    alert: "Slow open: {duration}ms (pid {pid})"
end

rule "slow_network"
    severity = "warn"
    when: syscall in ("connect", "sendto", "recvfrom") and duration > 2000
    alert: "Slow network call {syscall}: {duration}ms (pid {pid})"
end
```

### Combining conditions

```
rule "suspicious_etc_write"
    severity = "error"
    when:
        syscall in ("open", "openat")
        and (args contains "/etc/shadow" or args contains "/etc/sudoers")
        and args contains "O_WRONLY"
    alert: "Write to sensitive file via {syscall} (pid {pid})"
end

rule "high_fd_leak"
    severity = "warn"
    when: syscall == "open" and retval > "100"
    alert: "High fd #{retval} opened (pid {pid})"
end
```

### Negation

```
rule "non_std_fd_read"
    severity = "info"
    when: syscall == "read" and not args contains "3"
    alert: "read() on non-std fd (pid {pid}): {args}"
end
```

---

## Loading Rules

```bash
# Load all .rules files from a directory
python -m src.cli --rules-dir examples/rules strace.log

# Combine with built-in rule filtering
python -m src.cli --rules-dir myrules --rules failed_syscalls --rules slow_syscalls strace.log
```

All `.rules` files in the directory are loaded in sorted order. Custom rules run alongside built-in rules.

---

## Error Handling

If a rule has a syntax error, it prints a message to stderr and skips that rule:

```
DSL rule 'bad_rule' eval error: Expected ('RPAREN',), got ...
```

Check rule files with a quick parse test:

```bash
python -c "
from src.ruledsl import parse_rule_file
rules = parse_rule_file(open('myrules/test.rules').read())
print(f'{len(rules)} rules loaded')
"
```
