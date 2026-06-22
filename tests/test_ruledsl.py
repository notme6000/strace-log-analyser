import pytest
from src.parser import StraceRecord
from src.ruledsl import (
    tokenize, ParseError, Parser, evaluate, parse_rule_file,
    compile_rule, CustomRule, _truthy,
)


# ── Tokenizer ──────────────────────────────────────────────────────────────

class TestTokenizer:
    def test_string_literal(self):
        t = tokenize('"hello"')
        assert len(t) == 1
        assert t[0].type == "STRING"
        assert t[0].value == "hello"

    def test_number_int(self):
        t = tokenize("42")
        assert t[0].value == 42

    def test_number_float(self):
        t = tokenize("3.14")
        assert t[0].value == 3.14

    def test_ident(self):
        t = tokenize("syscall")
        assert t[0].type == "IDENT"
        assert t[0].value == "syscall"

    def test_operators(self):
        t = tokenize("== != < > <= >=")
        types = [x.type for x in t]
        assert types == ["EQ", "NE", "LT", "GT", "LE", "GE"]

    def test_and_or_not(self):
        t = tokenize("and or not")
        assert [x.value for x in t] == ["and", "or", "not"]

    def test_list(self):
        t = tokenize('("a", "b")')
        assert [x.type for x in t] == ["LPAREN", "STRING", "COMMA", "STRING", "RPAREN"]

    def test_comment_skipped(self):
        t = tokenize('"x" // ignore\n"y"')
        assert [x.value for x in t] == ["x", "y"]

    def test_parentheses(self):
        t = tokenize("(x and y)")
        assert [x.type for x in t] == ["LPAREN", "IDENT", "IDENT", "IDENT", "RPAREN"]


# ── Parser ─────────────────────────────────────────────────────────────────

class TestParser:
    def parse(self, text: str):
        tokens = tokenize(text)
        return Parser(tokens).parse()

    def test_field(self):
        ast = self.parse("syscall")
        assert str(ast) == "Field(syscall)"

    def test_eq_comparison(self):
        ast = self.parse('syscall == "open"')
        assert str(ast) == "BinOp(EQ, Field(syscall), Literal('open'))"

    def test_and(self):
        ast = self.parse('syscall == "open" and error == "EACCES"')
        assert str(ast).startswith("BinOp(and,")

    def test_or(self):
        ast = self.parse('syscall in ("open", "openat") or syscall == "stat"')
        assert str(ast).startswith("BinOp(or,")

    def test_not(self):
        ast = self.parse('not error == "ENOENT"')
        assert "UnaryOp(not," in str(ast)

    def test_contains(self):
        ast = self.parse('args contains "/etc/shadow"')
        assert "contains" in str(ast)

    def test_numeric_gt(self):
        ast = self.parse("duration > 1000")
        assert "GT" in str(ast)

    def test_parentheses_grouping(self):
        ast = self.parse('(syscall == "open") and (error == "EACCES")')
        assert "BinOp(and," in str(ast)

    def test_in_with_list(self):
        ast = self.parse('syscall in ("open", "openat")')
        assert "List" in str(ast)

    def test_invalid_syntax_raises(self):
        with pytest.raises(ParseError):
            self.parse('syscall == "open" junk')


# ── Evaluator ──────────────────────────────────────────────────────────────

def mkrec(**kw):
    defaults = dict(pid=None, syscall="", args="", retval="", error=None, raw="", timestamp=None, elapsed_ms=None)
    defaults.update(kw)
    return StraceRecord(**defaults)


class TestEvaluator:
    def test_field_eq_string(self):
        r = mkrec(syscall="open")
        assert evaluate(Parser(tokenize('syscall == "open"')).parse(), r) is True
        assert evaluate(Parser(tokenize('syscall == "read"')).parse(), r) is False

    def test_field_ne_string(self):
        r = mkrec(syscall="open")
        assert evaluate(Parser(tokenize('syscall != "read"')).parse(), r) is True

    def test_error_field(self):
        r = mkrec(error="EACCES")
        assert evaluate(Parser(tokenize('error == "EACCES"')).parse(), r) is True

    def test_pid_int(self):
        r = mkrec(pid=1000)
        assert evaluate(Parser(tokenize("pid == 1000")).parse(), r) is True
        assert evaluate(Parser(tokenize("pid == 2000")).parse(), r) is False

    def test_numeric_gt(self):
        r = mkrec(elapsed_ms=2500.0)
        assert evaluate(Parser(tokenize("duration > 1000")).parse(), r) is True
        assert evaluate(Parser(tokenize("duration < 1000")).parse(), r) is False

    def test_and(self):
        r = mkrec(syscall="open", error="EACCES")
        expr = Parser(tokenize('syscall == "open" and error == "EACCES"')).parse()
        assert evaluate(expr, r) is True

    def test_or(self):
        r = mkrec(syscall="open")
        expr = Parser(tokenize('syscall == "open" or syscall == "read"')).parse()
        assert evaluate(expr, r) is True

    def test_not(self):
        r = mkrec(error="ENOENT")
        expr = Parser(tokenize('not error == "EACCES"')).parse()
        assert evaluate(expr, r) is True
        expr2 = Parser(tokenize('not error == "ENOENT"')).parse()
        assert evaluate(expr2, r) is False

    def test_contains(self):
        r = mkrec(args='"/etc/shadow", O_RDONLY')
        expr = Parser(tokenize('args contains "/etc/shadow"')).parse()
        assert evaluate(expr, r) is True
        expr2 = Parser(tokenize('args contains "/etc/hosts"')).parse()
        assert evaluate(expr2, r) is False

    def test_in_list(self):
        r = mkrec(syscall="openat")
        expr = Parser(tokenize('syscall in ("open", "openat", "creat")')).parse()
        assert evaluate(expr, r) is True
        expr2 = Parser(tokenize('syscall in ("read", "write")')).parse()
        assert evaluate(expr2, r) is False

    def test_parentheses_grouping(self):
        r = mkrec(syscall="open", retval="-1")
        expr = Parser(tokenize('(syscall == "open") and (retval == "-1")')).parse()
        assert evaluate(expr, r) is True

    def test_compound_expression(self):
        r = mkrec(syscall="connect", error="ETIMEDOUT", pid=6000)
        expr = Parser(tokenize('syscall == "connect" and error == "ETIMEDOUT" and pid == 6000')).parse()
        assert evaluate(expr, r) is True

    def test_retval_number_comparison(self):
        r = mkrec(retval="-1")
        expr = Parser(tokenize("retval == \"-1\"")).parse()
        assert evaluate(expr, r) is True

    def test_duration_none(self):
        r = mkrec(elapsed_ms=None)
        expr = Parser(tokenize("duration > 1000")).parse()
        assert evaluate(expr, r) is False

    def test_truthy_values(self):
        assert _truthy(True) is True
        assert _truthy(False) is False
        assert _truthy(None) is False
        assert _truthy(0) is False
        assert _truthy(1) is True
        assert _truthy("") is False
        assert _truthy("x") is True


# ── Rule file parser ─────────────────────────────────────────────────────────

class TestRuleFileParser:
    def test_single_rule(self):
        text = '''
rule "test_rule"
    severity = "error"
    when: syscall == "open" and error == "EACCES"
    alert: "Blocked: {args}"
end
'''
        rules = parse_rule_file(text)
        assert len(rules) == 1
        assert rules[0].name == "test_rule"
        assert rules[0].severity == "error"
        assert "syscall == \"open\"" in rules[0].expression
        assert rules[0].message == "Blocked: {args}"

    def test_multiple_rules(self):
        text = '''
rule "rule_one"
    severity = "warn"
    when: syscall == "read"
    alert: "read called"
end

rule "rule_two"
    severity = "critical"
    when: syscall == "write"
    alert: "write called"
end
'''
        rules = parse_rule_file(text)
        assert len(rules) == 2
        assert rules[0].name == "rule_one"
        assert rules[1].name == "rule_two"

    def test_rule_with_line_breaks(self):
        text = 'rule "multi"\n severity = "warn"\n when: syscall == "x"\n alert: "hi"\n end\n'
        rules = parse_rule_file(text)
        assert len(rules) == 1

    def test_compile_and_evaluate(self):
        rule = compile_rule("test", "error", 'syscall == "open" and error == "EACCES"', "Blocked {syscall}")
        r = mkrec(syscall="open", error="EACCES")
        alert = rule.evaluate(r, None)
        assert alert is not None
        assert alert.rule_name == "test"
        assert alert.severity == "error"
        assert alert.message == "Blocked open"

    def test_no_match_returns_none(self):
        rule = compile_rule("test", "warn", 'syscall == "open"', "nope")
        r = mkrec(syscall="read")
        assert rule.evaluate(r, None) is None
