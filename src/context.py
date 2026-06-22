import time
from collections import defaultdict, deque


class ProcessContext:
    __slots__ = ("open_fds", "error_count", "failures", "suspicious_flags")

    def __init__(self):
        self.open_fds: dict[int, str] = {}
        self.error_count: int = 0
        self.failures: deque[float] = deque(maxlen=100)
        self.suspicious_flags: set[str] = set()


class ContextAggregator:
    def __init__(self, window_sec: float = 5.0):
        self._processes: dict[int, ProcessContext] = defaultdict(ProcessContext)
        self.window_sec = window_sec

    def get(self, pid: int) -> ProcessContext:
        return self._processes[pid]

    def record_syscall(self, pid: int, syscall: str, retval: str, error: str | None):
        ctx = self.get(pid)

        if syscall in ("open", "openat") and retval.isdigit():
            ctx.open_fds[int(retval)] = syscall

        if error is not None or (retval and retval.startswith("-")):
            ctx.error_count += 1
            ctx.failures.append(time.monotonic())

    def failure_rate(self, pid: int) -> int:
        ctx = self.get(pid)
        cutoff = time.monotonic() - self.window_sec
        return sum(1 for t in ctx.failures if t >= cutoff)

    def reset(self, pid: int):
        self._processes.pop(pid, None)

    def get_all(self) -> dict[int, ProcessContext]:
        return dict(self._processes)
