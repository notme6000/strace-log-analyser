import re
import ipaddress
from abc import ABC, abstractmethod
from typing import Optional

from .parser import StraceRecord


class Alert:
    __slots__ = ("rule_name", "severity", "timestamp", "pid", "syscall", "message", "raw")

    def __init__(
        self,
        rule_name: str,
        severity: str,
        timestamp: Optional[str],
        pid: Optional[int],
        syscall: str,
        message: str,
        raw: Optional[str] = None,
    ):
        self.rule_name = rule_name
        self.severity = severity
        self.timestamp = timestamp
        self.pid = pid
        self.syscall = syscall
        self.message = message
        self.raw = raw

    def to_dict(self) -> dict:
        return {
            "rule_name": self.rule_name,
            "severity": self.severity,
            "timestamp": self.timestamp,
            "pid": self.pid,
            "syscall": self.syscall,
            "message": self.message,
            "raw": self.raw,
        }

    def __repr__(self) -> str:
        return (
            f"Alert(rule={self.rule_name}, severity={self.severity}, "
            f"pid={self.pid}, syscall={self.syscall})"
        )


class BaseRule(ABC):
    def __init__(self, name: str, description: str, severity: str, enabled: bool = True):
        self.name = name
        self.description = description
        self.severity = severity
        self.enabled = enabled

    @abstractmethod
    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        ...


class FailedSyscallsRule(BaseRule):
    def __init__(self, severity: str = "warn", enabled: bool = True):
        super().__init__(
            "failed_syscalls", "Flags any system call that returned an error", severity, enabled
        )

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.error or (record.retval and record.retval.startswith("-")):
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                timestamp=record.timestamp,
                pid=record.pid,
                syscall=record.syscall,
                message=f"Failed syscall {record.syscall}() returned {record.retval}"
                + (f" ({record.error})" if record.error else ""),
                raw=record.raw,
            )
        return None


class PermissionErrorsRule(BaseRule):
    PERM_ERRORS = {"EACCES", "EPERM", "EUID", "EROFS", "EFAULT"}

    def __init__(self, severity: str = "error", enabled: bool = True):
        super().__init__(
            "permission_errors", "Flags permission-denied errors on sensitive operations", severity, enabled
        )

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.error and record.error.upper() in self.PERM_ERRORS:
            return Alert(
                rule_name=self.name,
                severity=self.severity,
                timestamp=record.timestamp,
                pid=record.pid,
                syscall=record.syscall,
                message=f"Permission error {record.error} on {record.syscall}()",
                raw=record.raw,
            )
        return None


class SlowSyscallsRule(BaseRule):
    def __init__(self, threshold_ms: float = 1000.0, severity: str = "warn", enabled: bool = True):
        super().__init__(
            "slow_syscalls", f"Flags syscalls exceeding {threshold_ms}ms threshold", severity, enabled
        )
        self.threshold_ms = threshold_ms

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.elapsed_ms is not None:
            elapsed_sec = record.elapsed_ms
            if elapsed_sec * 1000 > self.threshold_ms:
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    timestamp=record.timestamp,
                    pid=record.pid,
                    syscall=record.syscall,
                    message=f"Slow syscall {record.syscall}() took {elapsed_sec*1000:.0f}ms "
                    f"(threshold: {self.threshold_ms:.0f}ms)",
                    raw=record.raw,
                )
        return None


class NetworkAnomaliesRule(BaseRule):
    SENSITIVE_PORTS = {22, 3389, 4444, 1337, 31337, 6667, 6697}

    def __init__(
        self, suspicious_ports: Optional[set[int]] = None, severity: str = "critical", enabled: bool = True
    ):
        super().__init__(
            "network_anomalies", "Flags suspicious network connections", severity, enabled
        )
        self.suspicious_ports = set(suspicious_ports) if suspicious_ports else self.SENSITIVE_PORTS

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.syscall in ("connect", "bind", "sendto") and record.error is None:
            port_match = re.search(r"htons\((\d+)\)", record.args)
            if port_match:
                port = int(port_match.group(1))
                if port in self.suspicious_ports:
                    return Alert(
                        rule_name=self.name,
                        severity=self.severity,
                        timestamp=record.timestamp,
                        pid=record.pid,
                        syscall=record.syscall,
                        message=f"Suspicious connection on port {port} via {record.syscall}()",
                        raw=record.raw,
                    )

            ip_match = re.search(r"sockaddr_in\{.*?(\d+\.\d+\.\d+\.\d+):\d+\}", record.args)
            if not ip_match:
                ip_match = re.search(r"sa_family=AF_INET.+?sin_port=htons\(\d+\).+?sin_addr=inet_addr\(\"(\d+\.\d+\.\d+\.\d+)\"\)", record.args)
            if ip_match:
                try:
                    ip = ipaddress.ip_address(ip_match.group(1))
                    if ip.is_private or ip.is_loopback:
                        pass
                except ValueError:
                    return Alert(
                        rule_name=self.name,
                        severity=self.severity,
                        timestamp=record.timestamp,
                        pid=record.pid,
                        syscall=record.syscall,
                        message=f"Malformed IP address in {record.syscall}(): {ip_match.group(1)}",
                        raw=record.raw,
                    )
        return None


class ResourceLeaksRule(BaseRule):
    def __init__(self, severity: str = "warn", enabled: bool = True):
        super().__init__(
            "resource_leaks", "Flags file descriptors that are opened but never closed", severity, enabled
        )

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.pid is None:
            return None
        proc_ctx = context.get(record.pid)
        if record.syscall in ("open", "openat", "creat") and record.retval.isdigit():
            fd = int(record.retval)
            proc_ctx.open_fds[fd] = record.syscall
        elif record.syscall in ("socket", "accept", "accept4") and record.retval.isdigit():
            fd = int(record.retval)
            proc_ctx.open_fds[fd] = record.syscall
        elif record.syscall == "close" and record.retval == "0":
            closed_fd = None
            arg_match = re.search(r"(\d+)", record.args)
            if arg_match:
                closed_fd = int(arg_match.group(1))
                proc_ctx.open_fds.pop(closed_fd, None)
        elif record.syscall == "dup2" or record.syscall == "dup3":
            args_match = re.findall(r"\d+", record.args)
            if len(args_match) >= 2:
                old_fd = int(args_match[0])
                new_fd = int(args_match[1])
                if old_fd in proc_ctx.open_fds:
                    proc_ctx.open_fds[new_fd] = proc_ctx.open_fds.pop(old_fd)

        return None


class SuspiciousFileAccessRule(BaseRule):
    SENSITIVE_PATHS = [
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/passwd",
        "/root/",
        ".ssh/",
        ".gnupg/",
        ".aws/",
        "/proc/1/",
        "/proc/",
    ]

    def __init__(self, severity: str = "error", enabled: bool = True):
        super().__init__(
            "suspicious_file_access", "Flags access to sensitive files", severity, enabled
        )

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.syscall in ("open", "openat", "stat", "access", "execve"):
            for path in self.SENSITIVE_PATHS:
                if path in record.args:
                    return Alert(
                        rule_name=self.name,
                        severity=self.severity,
                        timestamp=record.timestamp,
                        pid=record.pid,
                        syscall=record.syscall,
                        message=f"Sensitive file access via {record.syscall}(): {path}",
                        raw=record.raw,
                    )
        return None


class UnusualSequencesRule(BaseRule):
    def __init__(self, severity: str = "critical", enabled: bool = True):
        super().__init__(
            "unusual_sequences",
            "Flags unusual system call sequences (e.g., ptrace without fork)",
            severity,
            enabled,
        )

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.pid is None:
            return None

        proc_ctx = context.get(record.pid)
        if record.syscall == "ptrace":
            proc_ctx.suspicious_flags.add("ptrace_called")
            if "fork_called" not in proc_ctx.suspicious_flags and "clone_called" not in proc_ctx.suspicious_flags:
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    timestamp=record.timestamp,
                    pid=record.pid,
                    syscall=record.syscall,
                    message=f"ptrace() called without prior fork/clone (possible injection)",
                    raw=record.raw,
                )
        elif record.syscall in ("fork", "clone", "clone3"):
            proc_ctx.suspicious_flags.add("fork_called")
        elif record.syscall == "execve":
            if "memfd_create" in str(proc_ctx.suspicious_flags):
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    timestamp=record.timestamp,
                    pid=record.pid,
                    syscall=record.syscall,
                    message=f"execve() from memfd_create() detected (possible fileless execution)",
                    raw=record.raw,
                )
        elif record.syscall == "memfd_create":
            proc_ctx.suspicious_flags.add("memfd_create")

        return None


class RapidFailuresRule(BaseRule):
    def __init__(self, max_fails_per_sec: int = 5, severity: str = "error", enabled: bool = True):
        super().__init__(
            "rapid_failures",
            "Flags rapid repeated failures (DoS / retry storm)",
            severity,
            enabled,
        )
        self.max_fails_per_sec = max_fails_per_sec

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        if record.pid is None:
            return None
        if record.error or (record.retval and record.retval.startswith("-")):
            rate = context.failure_rate(record.pid)
            if rate > self.max_fails_per_sec:
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    timestamp=record.timestamp,
                    pid=record.pid,
                    syscall=record.syscall,
                    message=f"Rapid failure rate: {rate} failures in last window "
                    f"(max: {self.max_fails_per_sec})",
                    raw=record.raw,
                )
        return None


def builtin_rules(config: dict | None = None) -> list[BaseRule]:
    if config is None:
        config = {}
    rules_config = config.get("rules", {})

    rule_classes = [
        ("failed_syscalls", FailedSyscallsRule),
        ("permission_errors", PermissionErrorsRule),
        ("slow_syscalls", SlowSyscallsRule),
        ("network_anomalies", NetworkAnomaliesRule),
        ("resource_leaks", ResourceLeaksRule),
        ("suspicious_file_access", SuspiciousFileAccessRule),
        ("unusual_sequences", UnusualSequencesRule),
        ("rapid_failures", RapidFailuresRule),
    ]

    rules = []
    for name, cls in rule_classes:
        rc = rules_config.get(name, {})
        enabled = rc.get("enabled", True)
        if not enabled:
            continue
        severity = rc.get("severity", "warn")

        kwargs = {"severity": severity, "enabled": enabled}
        if name == "slow_syscalls":
            kwargs["threshold_ms"] = rc.get("threshold_ms", 1000.0)
        elif name == "network_anomalies":
            sp = rc.get("suspicious_ports")
            if sp:
                kwargs["suspicious_ports"] = set(sp)
        elif name == "rapid_failures":
            kwargs["max_fails_per_sec"] = rc.get("max_fails_per_sec", 5)

        rules.append(cls(**kwargs))

    return rules
