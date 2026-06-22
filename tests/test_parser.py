import pytest
from src.parser import StraceLogParser, _parse_retval


@pytest.fixture
def parser():
    return StraceLogParser(keep_raw=True)


class TestParseRetval:
    def test_simple_number(self):
        assert _parse_retval("0") == ("0", None)

    def test_negative(self):
        assert _parse_retval("-1") == ("-1", None)

    def test_error_with_errno(self):
        ret, err = _parse_retval('-1 EACCES (Permission denied)')
        assert ret == "-1"
        assert err == "EACCES"

    def test_positive_number(self):
        assert _parse_retval("42") == ("42", None)

    def test_error_no_number(self):
        ret, err = _parse_retval("ENOENT (No such file)")
        assert ret == "ENOENT"


class TestParserSimple:
    def test_basic_line(self, parser):
        line = "open(\"/etc/hosts\", O_RDONLY) = 3\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.syscall == "open"
        assert r.retval == "3"
        assert r.error is None
        assert r.pid is None

    def test_with_pid(self, parser):
        line = "12345 open(\"/etc/hosts\", O_RDONLY) = 3\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.pid == 12345
        assert r.syscall == "open"

    def test_with_pid_bracket(self, parser):
        line = "[pid 12345] open(\"/etc/hosts\", O_RDONLY) = 3\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.pid == 12345

    def test_with_timestamp(self, parser):
        line = "14:23:01.887654 open(\"/etc/hosts\", O_RDONLY) = 3\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.timestamp == "14:23:01.887654"

    def test_with_pid_and_timestamp(self, parser):
        line = "12345 14:23:01 open(\"/etc/hosts\", O_RDONLY) = 3\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.pid == 12345
        assert r.timestamp == "14:23:01"

    def test_error_return(self, parser):
        line = "open(\"/etc/shadow\", O_RDONLY) = -1 EACCES (Permission denied)\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.retval == "-1"
        assert r.error == "EACCES"

    def test_empty_line(self, parser):
        assert parser.parse_line("") is None
        assert parser.parse_line("   ") is None


class TestParserMultiLine:
    def test_continuation(self, parser):
        line1 = "execve(\"/bin/ls\", [\"/bin/ls\", \"-la\"], \\\n"
        line2 = '    [/* 42 vars */]) = 0\n'
        r1 = parser.parse_line(line1)
        assert r1 is None  # buffered
        r2 = parser.parse_line(line2)
        assert r2 is not None
        assert r2.syscall == "execve"
        assert r2.retval == "0"


class TestParserEdgeCases:
    def test_unfinished_syscall(self, parser):
        line = "12345 read(3, \"Hello\", 5) = ?\n"
        r = parser.parse_line(line)
        assert r is not None
        assert r.syscall == "read"
        assert r.retval == "?"

    def test_args_with_quotes_and_commas(self, parser):
        line = 'write(1, "hello, world", 12) = 12\n'
        r = parser.parse_line(line)
        assert r is not None
        assert r.syscall == "write"
        assert r.retval == "12"
