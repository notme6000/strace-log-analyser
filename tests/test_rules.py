import pytest
from src.parser import StraceRecord
from src.context import ContextAggregator
from src.rules import (
    FailedSyscallsRule,
    PermissionErrorsRule,
    SlowSyscallsRule,
    NetworkAnomaliesRule,
    SuspiciousFileAccessRule,
    ResourceLeaksRule,
    UnusualSequencesRule,
    RapidFailuresRule,
)


@pytest.fixture
def context():
    return ContextAggregator()


class TestFailedSyscallsRule:
    def test_error_return_triggers(self, context):
        rule = FailedSyscallsRule()
        record = StraceRecord(pid=1, syscall="open", retval="-1", error="EACCES")
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "failed_syscalls"

    def test_success_returns_none(self, context):
        rule = FailedSyscallsRule()
        record = StraceRecord(pid=1, syscall="open", retval="3")
        assert rule.evaluate(record, context) is None


class TestPermissionErrorsRule:
    def test_eacces_triggers(self, context):
        rule = PermissionErrorsRule()
        record = StraceRecord(pid=1, syscall="open", retval="-1", error="EACCES")
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "permission_errors"

    def test_enoent_does_not_trigger(self, context):
        rule = PermissionErrorsRule()
        record = StraceRecord(pid=1, syscall="open", retval="-1", error="ENOENT")
        assert rule.evaluate(record, context) is None


class TestSlowSyscallsRule:
    def test_slow_triggers(self, context):
        rule = SlowSyscallsRule(threshold_ms=100)
        record = StraceRecord(pid=1, syscall="read", retval="0", elapsed_ms=0.5)  # 500ms
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "slow_syscalls"

    def test_fast_does_not_trigger(self, context):
        rule = SlowSyscallsRule(threshold_ms=1000)
        record = StraceRecord(pid=1, syscall="read", retval="0", elapsed_ms=0.05)  # 50ms
        assert rule.evaluate(record, context) is None


class TestSuspiciousFileAccessRule:
    def test_shadow_triggers(self, context):
        rule = SuspiciousFileAccessRule()
        record = StraceRecord(
            pid=1, syscall="open", retval="-1", error="EACCES",
            args='"/etc/shadow", O_RDONLY',
        )
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "suspicious_file_access"

    def test_normal_file_does_not_trigger(self, context):
        rule = SuspiciousFileAccessRule()
        record = StraceRecord(
            pid=1, syscall="open", retval="3",
            args='"/etc/hosts", O_RDONLY',
        )
        assert rule.evaluate(record, context) is None


class TestNetworkAnomaliesRule:
    def test_suspicious_port_triggers(self, context):
        rule = NetworkAnomaliesRule(suspicious_ports={4444})
        record = StraceRecord(
            pid=1, syscall="connect", retval="0",
            args='{sa_family=AF_INET, sin_port=htons(4444), sin_addr=inet_addr("10.0.0.1")}',
        )
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "network_anomalies"

    def test_normal_port_does_not_trigger(self, context):
        rule = NetworkAnomaliesRule(suspicious_ports={4444})
        record = StraceRecord(
            pid=1, syscall="connect", retval="0",
            args='{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.0.1")}',
        )
        assert rule.evaluate(record, context) is None


class TestResourceLeaksRule:
    def test_no_leak_no_alert(self, context):
        rule = ResourceLeaksRule()
        record = StraceRecord(pid=1, syscall="open", retval="3", args='"/tmp/x", O_RDONLY')
        assert rule.evaluate(record, context) is None

    def test_open_then_close_does_not_leak(self, context):
        rule = ResourceLeaksRule()
        r1 = StraceRecord(pid=1, syscall="open", retval="3", args='"/tmp/x", O_RDONLY')
        r2 = StraceRecord(pid=1, syscall="close", retval="0", args="3")
        rule.evaluate(r1, context)
        assert rule.evaluate(r2, context) is None


class TestUnusualSequencesRule:
    def test_ptrace_without_fork_triggers(self, context):
        rule = UnusualSequencesRule()
        record = StraceRecord(pid=1, syscall="ptrace", retval="0", args="PTRACE_TRACEME")
        alert = rule.evaluate(record, context)
        assert alert is not None
        assert alert.rule_name == "unusual_sequences"

    def test_ptrace_after_fork_does_not_trigger(self, context):
        rule = UnusualSequencesRule()
        fork_rec = StraceRecord(pid=1, syscall="fork", retval="42")
        ptrace_rec = StraceRecord(pid=1, syscall="ptrace", retval="0", args="PTRACE_TRACEME")
        rule.evaluate(fork_rec, context)
        alert = rule.evaluate(ptrace_rec, context)
        assert alert is None


class TestRapidFailuresRule:
    def test_rapid_failures_triggers(self, context):
        rule = RapidFailuresRule(max_fails_per_sec=2)
        base = StraceRecord(pid=1, syscall="read", retval="-1", error="EIO")
        for _ in range(5):
            context.record_syscall(1, "read", "-1", "EIO")
        alert = rule.evaluate(base, context)
        assert alert is not None
        assert alert.rule_name == "rapid_failures"
