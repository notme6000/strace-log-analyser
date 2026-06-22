import sys
import time
from typing import Optional

from .parser import StraceLogParser, StraceRecord
from .context import ContextAggregator
from .rules import builtin_rules, BaseRule, Alert
from .ruledsl import load_rule_files, RuleDef, CustomRule
from .alert import AlertManager


class StraceAnalyser:
    def __init__(self, config: Optional[dict] = None, custom_rules_dir: Optional[str] = None):
        self.config = config or {}
        self.parser = StraceLogParser(keep_raw=True)
        self.context = ContextAggregator()
        self.rules: list[BaseRule] = builtin_rules(config)
        # Load custom DSL rules
        if custom_rules_dir:
            for rdef in load_rule_files(custom_rules_dir):
                self.rules.append(CustomRule(rdef))
        self.alerts = AlertManager(config)
        self._stats = {"lines": 0, "records": 0}

    def process_record(self, record: StraceRecord):
        self.context.record_syscall(
            record.pid, record.syscall, record.retval, record.error
        )

        for rule in self.rules:
            if not rule.enabled:
                continue
            try:
                alert = rule.evaluate(record, self.context)
                if alert is not None:
                    self.alerts.emit(alert)
            except Exception as e:
                print(f"Rule '{rule.name}' error: {e}", file=sys.stderr)

    def analyse_file(self, path: str, watch: bool = False):
        if watch:
            self._watch_file(path)
        else:
            for record in self.parser.parse_file(path):
                self._stats["lines"] += 1
                if record:
                    self._stats["records"] += 1
                    self.process_record(record)

    def analyse_lines(self, lines):
        for record in self.parser.parse_lines(lines):
            self._stats["lines"] += 1
            if record:
                self._stats["records"] += 1
                self.process_record(record)

    def _watch_file(self, path: str):
        import os
        if not os.path.exists(path):
            print(f"File not found: {path}", file=sys.stderr)
            sys.exit(1)

        # Read existing content first
        with open(path) as f:
            for record in self.parser.parse_file(path):
                self._stats["lines"] += 1
                if record:
                    self._stats["records"] += 1
                    self.process_record(record)

            # Find current position
            pos = f.tell()

        try:
            while True:
                with open(path) as f:
                    f.seek(pos)
                    for line in f:
                        record = self.parser.parse_line(line)
                        self._stats["lines"] += 1
                        if record:
                            self._stats["records"] += 1
                            self.process_record(record)
                    pos = f.tell()
                time.sleep(0.5)
        except KeyboardInterrupt:
            print("\nStopped.", file=sys.stderr)

    def summary(self) -> str:
        severity_counts = {"info": 0, "warn": 0, "error": 0, "critical": 0}
        for rule in self.rules:
            sev = rule.severity
            if sev in severity_counts:
                severity_counts[sev] += 1
        return (
            f"Lines: {self._stats['lines']}, "
            f"Records: {self._stats['records']}, "
            f"Alerts: {self.alerts.total_alerts}"
        )
