import re
from typing import Optional

TIMESTAMP_RE = re.compile(r"\d+:\d+:\d+(?:\.\d+)?")
PID_PREFIX_RE = re.compile(r"\[?pid\s+(\d+)\]?")

LINE_RE = re.compile(
    r"^\s*"
    r"(?:(.*?)\s+)?"  # prefix: pid and/or timestamp
    r"(\w+)"          # syscall name
    r"\((.+?)\)"      # args
    r"\s*=\s*"        # =
    r"(.+)"           # retval
)

# For lines without "=" (unfinished syscalls)
LINE_NO_RET_RE = re.compile(
    r"^\s*"
    r"(?:(.*?)\s+)?"
    r"(\w+)"
    r"\((.+?)\)\s*$"
)

CONTINUATION_RE = re.compile(r"\s*\\(\s*)$")


class StraceRecord:
    __slots__ = ("pid", "timestamp", "syscall", "args", "retval", "error", "raw", "elapsed_ms")

    def __init__(
        self,
        pid: Optional[int] = None,
        timestamp: Optional[str] = None,
        syscall: str = "",
        args: str = "",
        retval: str = "",
        error: Optional[str] = None,
        raw: str = "",
        elapsed_ms: Optional[float] = None,
    ):
        self.pid = pid
        self.timestamp = timestamp
        self.syscall = syscall
        self.args = args
        self.retval = retval
        self.error = error
        self.raw = raw
        self.elapsed_ms = elapsed_ms

    def to_dict(self) -> dict:
        return {
            "pid": self.pid,
            "timestamp": self.timestamp,
            "syscall": self.syscall,
            "args": self.args,
            "retval": self.retval,
            "error": self.error,
            "raw": self.raw,
            "elapsed_ms": self.elapsed_ms,
        }

    def __repr__(self) -> str:
        return (
            f"StraceRecord(pid={self.pid}, syscall={self.syscall}, "
            f"retval={self.retval}, error={self.error})"
        )


def _parse_retval(retval_str: str) -> tuple[str, Optional[str]]:
    retval_str = retval_str.strip()
    error = None
    err_match = re.match(r"(-?\d+)\s+(\w+)\s*\((.+)\)", retval_str)
    if err_match:
        retval = err_match.group(1)
        error = err_match.group(2)
    elif retval_str.startswith("-"):
        parts = retval_str.split(None, 1)
        retval = parts[0]
        if len(parts) > 1:
            error = parts[1].split("(")[0].strip()
    else:
        retval = retval_str.split(None, 1)[0] if retval_str.split() else retval_str
    return retval, error


DURATION_RE = re.compile(r"<(\d+\.\d+)>")


def _parse_duration(raw: str) -> Optional[float]:
    m = DURATION_RE.search(raw)
    if m:
        return float(m.group(1)) * 1000  # convert seconds to ms
    return None


def _extract_prefix(prefix: str) -> tuple[Optional[int], Optional[str]]:
    pid = None
    timestamp = None
    if not prefix:
        return None, None

    pid_m = PID_PREFIX_RE.search(prefix)
    if pid_m:
        pid = int(pid_m.group(1))

    ts_m = TIMESTAMP_RE.search(prefix)
    if ts_m:
        timestamp = ts_m.group(0)

    if pid is None:
        tokens = prefix.split()
        for tok in tokens:
            if TIMESTAMP_RE.fullmatch(tok):
                timestamp = tok
            elif tok.isdigit():
                pid = int(tok)

    return pid, timestamp


class StraceLogParser:
    def __init__(self, keep_raw: bool = True):
        self.keep_raw = keep_raw
        self._buffer: list[str] = []
        self._line_no = 0

    def parse_line(self, line: str) -> Optional[StraceRecord]:
        stripped = line.rstrip("\n")
        if not stripped.strip():
            return None

        self._line_no += 1

        cont_match = CONTINUATION_RE.search(stripped)
        if cont_match:
            before_cont = stripped[: cont_match.start()]
            self._buffer.append(before_cont)
            return None

        if self._buffer:
            self._buffer.append(stripped)
            full_line = " ".join(self._buffer)
            self._buffer = []
        else:
            full_line = stripped

        m = LINE_RE.match(full_line)
        if m:
            prefix = (m.group(1) or "").strip()
            syscall = m.group(2)
            args = m.group(3)
            retval_str = m.group(4)

            pid, timestamp = _extract_prefix(prefix)
            retval, error = _parse_retval(retval_str)
            elapsed_ms = _parse_duration(full_line)

            return StraceRecord(
                pid=pid,
                timestamp=timestamp,
                syscall=syscall,
                args=args,
                retval=retval,
                error=error,
                raw=full_line if self.keep_raw else None,
                elapsed_ms=elapsed_ms,
            )

        m2 = LINE_NO_RET_RE.match(full_line)
        if m2:
            prefix = (m2.group(1) or "").strip()
            syscall = m2.group(2)
            args = m2.group(3)
            pid, timestamp = _extract_prefix(prefix)
            return StraceRecord(
                pid=pid,
                timestamp=timestamp,
                syscall=syscall,
                args=args,
                retval="?",
                raw=full_line if self.keep_raw else None,
            )

        return None

    def parse_file(self, path: str):
        with open(path) as f:
            for line in f:
                record = self.parse_line(line)
                if record:
                    yield record

    def parse_lines(self, lines):
        for line in lines:
            record = self.parse_line(line)
            if record:
                yield record
