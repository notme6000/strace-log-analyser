import json
import logging
import time
from collections import defaultdict
from typing import Optional

from .rules import Alert

log = logging.getLogger(__name__)

SEVERITY_COLORS = {
    "info": "\033[36m",
    "warn": "\033[33m",
    "error": "\033[31m",
    "critical": "\033[41m\033[97m",
}
RESET = "\033[0m"


class AlertManager:
    def __init__(self, config: Optional[dict] = None):
        self.config = config or {}
        self._alert_count = 0
        self._dedup_cache: dict[str, float] = {}
        self._dedup_window = self.config.get("dedup_window_sec", 2.0)
        self._rate_limit_max = self.config.get("rate_limit_max", 100)
        self._rate_window = self.config.get("rate_window_sec", 1.0)
        self._rate_timestamps: list[float] = []
        self._jsonl_file = None

        alerts_cfg = self.config.get("alerts", {})
        self._console_enabled = alerts_cfg.get("console", {}).get("enabled", True)
        self._console_colored = alerts_cfg.get("console", {}).get("colored", True)
        self._jsonl_enabled = alerts_cfg.get("jsonl", {}).get("enabled", False)
        self._jsonl_path = alerts_cfg.get("jsonl", {}).get("path", "alerts.jsonl")
        self._webhook_enabled = alerts_cfg.get("webhook", {}).get("enabled", False)
        self._webhook_url = alerts_cfg.get("webhook", {}).get("url", "")
        self._email_enabled = alerts_cfg.get("email", {}).get("enabled", False)
        self._email_config = alerts_cfg.get("email", {})

    def _dedup_key(self, alert: Alert) -> str:
        return f"{alert.rule_name}:{alert.pid}:{alert.message}"

    def _is_duplicate(self, alert: Alert) -> bool:
        key = self._dedup_key(alert)
        now = time.time()
        last_seen = self._dedup_cache.get(key)
        if last_seen and (now - last_seen) < self._dedup_window:
            return True
        self._dedup_cache[key] = now
        return False

    def _check_rate_limit(self) -> bool:
        now = time.time()
        self._rate_timestamps = [t for t in self._rate_timestamps if now - t < self._rate_window]
        if len(self._rate_timestamps) >= self._rate_limit_max:
            return False
        self._rate_timestamps.append(now)
        return True

    def emit(self, alert: Alert):
        if self._is_duplicate(alert):
            return
        if not self._check_rate_limit():
            log.warning("Rate limit exceeded, dropping alert")
            return

        self._alert_count += 1
        self._console(alert)
        self._jsonl(alert)
        self._webhook(alert)
        self._email(alert)

    def _colorize(self, severity: str, text: str) -> str:
        color = SEVERITY_COLORS.get(severity, "")
        return f"{color}{text}{RESET}" if color else text

    def _console(self, alert: Alert):
        if not self._console_enabled:
            return
        label = alert.severity.upper().ljust(8)
        msg = (
            f"[{label}] {alert.rule_name} | "
            f"{'pid=' + str(alert.pid) if alert.pid else '':>12} | "
            f"{alert.syscall:<12} | {alert.message}"
        )
        if self._console_colored:
            msg = self._colorize(alert.severity, msg)
        print(msg)

    def _jsonl(self, alert: Alert):
        if not self._jsonl_enabled:
            return
        try:
            with open(self._jsonl_path, "a") as f:
                f.write(json.dumps(alert.to_dict()) + "\n")
        except OSError as e:
            log.error("Failed to write JSONL: %s", e)

    def _webhook(self, alert: Alert):
        if not self._webhook_enabled or not self._webhook_url:
            return
        try:
            import urllib.request
            data = json.dumps(alert.to_dict()).encode()
            req = urllib.request.Request(
                self._webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req, timeout=5)
        except Exception as e:
            log.warning("Webhook POST failed: %s", e)

    def _email(self, alert: Alert):
        if not self._email_enabled or not self._email_config.get("smtp_host"):
            return
        severity_order = {"info": 0, "warn": 1, "error": 2, "critical": 3}
        min_sev = self._email_config.get("min_severity", "critical")
        if severity_order.get(alert.severity, 0) < severity_order.get(min_sev, 3):
            return
        try:
            import smtplib
            from email.message import EmailMessage

            msg = EmailMessage()
            msg.set_content(json.dumps(alert.to_dict(), indent=2))
            msg["Subject"] = f"[strace-analyser] {alert.severity.upper()}: {alert.rule_name}"
            msg["To"] = self._email_config.get("to", "")
            msg["From"] = self._email_config.get("from", "strace-analyser@localhost")

            host = self._email_config["smtp_host"]
            port = self._email_config.get("smtp_port", 25)
            with smtplib.SMTP(host, port, timeout=10) as s:
                s.send_message(msg)
        except Exception as e:
            log.warning("Email alert failed: %s", e)

    @property
    def total_alerts(self) -> int:
        return self._alert_count

    def close(self):
        pass
