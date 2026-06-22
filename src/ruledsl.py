"""
Custom rule DSL for strace-analyser.

Syntax (Snort-inspired):
─────────────────────────────────────────────────
  rule "rule_name"
      severity = "critical"
      when:
          syscall == "open"
          and args contains "/etc/shadow"
          and error == "EACCES"
      alert: "Shadow file blocked for pid {pid}"
  end

  rule "slow_read"
      severity = "warn"
      when: syscall == "read" and duration > 1000
      alert: "Slow read: {duration}ms"
  end
─────────────────────────────────────────────────

Operators:  ==  !=  <  >  <=  >=  in  contains
Booleans:   and  or  not
Fields:     syscall  pid  retval  error  args  duration  timestamp  raw
"""

import re
import os
from typing import Optional

from .parser import StraceRecord
from .rules import BaseRule, Alert


# ── Lexer ──────────────────────────────────────────────────────────────────

TOKEN_SPEC = [
    ("COMMENT",   r"//[^\n]*"),
    ("STRING",    r'"[^"]*"'),
    ("NUMBER",    r"\d+\.\d+|\d+"),
    ("IDENT",     r"[a-zA-Z_][a-zA-Z0-9_]*"),
    ("LPAREN",    r"\("),
    ("RPAREN",    r"\)"),
    ("EQ",        r"=="),
    ("NE",        r"!="),
    ("LE",        r"<="),
    ("GE",        r">="),
    ("LT",        r"<"),
    ("GT",        r">"),
    ("COLON",     r":"),
    ("COMMA",     r","),
    ("SKIP",      r"[ \t\n]+"),
    ("MISMATCH",  r"."),
]
TOKEN_RE = re.compile("|".join(f"(?P<{name}>{pattern})" for name, pattern in TOKEN_SPEC))


class Token:
    __slots__ = ("type", "value", "pos")
    def __init__(self, type: str, value: str, pos: int):
        self.type = type
        self.value = value
        self.pos = pos
    def __repr__(self):
        return f"Token({self.type}, {self.value!r})"


def tokenize(text: str) -> list[Token]:
    tokens = []
    for m in TOKEN_RE.finditer(text):
        kind = m.lastgroup
        val = m.group()
        pos = m.start()
        if kind == "SKIP" or kind == "COMMENT":
            continue
        if kind == "STRING":
            val = val[1:-1]  # strip quotes
        elif kind == "NUMBER":
            val = float(val) if "." in val else int(val)
        tokens.append(Token(kind, val, pos))
    return tokens


# ── AST node types ─────────────────────────────────────────────────────────

class Node:
    pass

class Field(Node):
    __slots__ = ("name",)
    def __init__(self, name: str):
        self.name = name
    def __repr__(self): return f"Field({self.name})"

class Literal(Node):
    __slots__ = ("value",)
    def __init__(self, value):
        self.value = value
    def __repr__(self): return f"Literal({self.value!r})"

class BinOp(Node):
    __slots__ = ("op", "left", "right")
    def __init__(self, op: str, left: Node, right: Node):
        self.op = op
        self.left = left
        self.right = right
    def __repr__(self): return f"BinOp({self.op}, {self.left}, {self.right})"

class UnaryOp(Node):
    __slots__ = ("op", "expr")
    def __init__(self, op: str, expr: Node):
        self.op = op
        self.expr = expr
    def __repr__(self): return f"UnaryOp({self.op}, {self.expr})"

class ListNode(Node):
    __slots__ = ("items",)
    def __init__(self, items: list[Node]):
        self.items = items
    def __repr__(self): return f"List({self.items})"


# ── Recursive-descent parser ───────────────────────────────────────────────

class ParseError(Exception):
    pass


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> Optional[Token]:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, *types: str) -> Token:
        tok = self.peek()
        if tok is None:
            raise ParseError(f"Expected {types}, got end of input")
        if types and tok.type not in types:
            raise ParseError(f"Expected {types}, got {tok.type}({tok.value!r}) at pos {tok.pos}")
        self.pos += 1
        return tok

    def _is_list_literal(self) -> bool:
        """Check if parenthesized tokens form a list literal (after LPAREN consumed)."""
        saved = self.pos
        try:
            tok = self.peek()
            if tok is None:
                return False
            if tok.type == "RPAREN":
                return True  # empty list ()
            if tok.type == "STRING":
                self.pos += 1
                tok2 = self.peek()
                return tok2 is not None and tok2.type in ("COMMA", "RPAREN")
            return False
        finally:
            self.pos = saved

    def parse(self) -> Node:
        node = self._or_expr()
        if self.peek() is not None:
            tok = self.peek()
            raise ParseError(f"Unexpected token {tok.type}({tok.value!r}) after expression at pos {tok.pos}")
        return node

    # lowest precedence first
    def _or_expr(self) -> Node:
        left = self._and_expr()
        while self.peek() and self.peek().type == "IDENT" and self.peek().value.lower() == "or":
            self.consume()
            right = self._and_expr()
            left = BinOp("or", left, right)
        return left

    def _and_expr(self) -> Node:
        left = self._not_expr()
        while self.peek() and self.peek().type == "IDENT" and self.peek().value.lower() == "and":
            self.consume()
            right = self._not_expr()
            left = BinOp("and", left, right)
        return left

    def _not_expr(self) -> Node:
        if self.peek() and self.peek().type == "IDENT" and self.peek().value.lower() == "not":
            self.consume()
            expr = self._not_expr()
            return UnaryOp("not", expr)
        return self._comparison()

    def _comparison(self) -> Node:
        left = self._primary()
        tok = self.peek()
        if tok and tok.type in ("EQ", "NE", "LT", "GT", "LE", "GE"):
            self.consume()
            right = self._primary()
            return BinOp(tok.type, left, right)
        if tok and tok.type == "IDENT" and tok.value.lower() in ("in", "contains"):
            self.consume()
            right = self._primary()
            return BinOp(tok.value.lower(), left, right)
        return left

    def _primary(self) -> Node:
        tok = self.peek()
        if tok is None:
            raise ParseError("Unexpected end of expression")

        if tok.type == "STRING":
            self.consume()
            return Literal(tok.value)

        if tok.type == "NUMBER":
            self.consume()
            return Literal(tok.value)

        if tok.type == "IDENT":
            self.consume()
            v = tok.value.lower()
            if v == "not":
                expr = self._comparison()
                return UnaryOp("not", expr)
            return Field(v)

        if tok.type == "LPAREN":
            self.consume()
            # Disambiguate: list literal (STRING, ...) vs parenthesized expr
            if self._is_list_literal():
                items = []
                if self.peek() and self.peek().type != "RPAREN":
                    items.append(self._primary())
                    while self.peek() and self.peek().type == "COMMA":
                        self.consume()
                        items.append(self._primary())
                self.consume("RPAREN")
                return ListNode(items)
            else:
                expr = self._or_expr()
                self.consume("RPAREN")
                return expr

        raise ParseError(f"Unexpected token {tok.type}({tok.value!r}) at pos {tok.pos}")


# ── Evaluator ──────────────────────────────────────────────────────────────

class EvalError(Exception):
    pass


RECORD_FIELDS = {"syscall", "pid", "retval", "error", "args", "duration", "timestamp", "raw"}


def _get_field(record: StraceRecord, name: str):
    mapping = {
        "syscall": record.syscall,
        "pid": record.pid,
        "retval": record.retval,
        "error": record.error,
        "args": record.args,
        "duration": record.elapsed_ms,
        "timestamp": record.timestamp,
        "raw": record.raw,
    }
    return mapping.get(name)


def _coerce_str(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float):
        if v == int(v):
            return str(int(v))
        return str(v)
    return str(v)


def evaluate(node: Node, record: StraceRecord):
    if isinstance(node, Literal):
        return node.value

    if isinstance(node, Field):
        val = _get_field(record, node.name)
        if node.name == "pid":
            return val  # keep as int or None
        if node.name == "duration":
            return val  # keep as float or None
        return _coerce_str(val)

    if isinstance(node, ListNode):
        return [evaluate(item, record) for item in node.items]

    if isinstance(node, UnaryOp):
        val = evaluate(node.expr, record)
        if node.op == "not":
            return not _truthy(val)
        raise EvalError(f"Unknown unary op: {node.op}")

    if isinstance(node, BinOp):
        left = evaluate(node.left, record)
        right = evaluate(node.right, record)

        if node.op == "and":
            return _truthy(left) and _truthy(right)
        if node.op == "or":
            return _truthy(left) or _truthy(right)

        if node.op == "EQ":
            if isinstance(right, list):
                return _coerce_str(left) in [_coerce_str(x) for x in right] if isinstance(left, (str, int, float)) else left == right
            return left == right
        if node.op == "NE":
            return left != right

        if node.op == "in":
            if not isinstance(right, list):
                raise EvalError("Right operand of 'in' must be a list")
            return _coerce_str(left) in [_coerce_str(x) for x in right]

        if node.op == "contains":
            if not isinstance(left, str):
                left = _coerce_str(left)
            if not isinstance(right, str):
                right = _coerce_str(right)
            return right in left

        # numeric comparisons
        try:
            lnum = float(left) if left is not None else 0
            rnum = float(right) if right is not None else 0
        except (ValueError, TypeError):
            raise EvalError(f"Cannot compare {left!r} ({node.op}) {right!r}")

        if node.op == "LT":   return lnum < rnum
        if node.op == "GT":   return lnum > rnum
        if node.op == "LE":   return lnum <= rnum
        if node.op == "GE":   return lnum >= rnum

        raise EvalError(f"Unknown operator: {node.op}")

    raise EvalError(f"Unknown node type: {type(node).__name__}")


def _truthy(v) -> bool:
    if v is None:
        return False
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    if isinstance(v, str):
        return v.lower() not in ("", "0", "false", "no")
    if isinstance(v, list):
        return len(v) > 0
    return bool(v)


# ── Rule file format ───────────────────────────────────────────────────────

class RuleDef:
    __slots__ = ("name", "severity", "expression", "message")
    def __init__(self, name: str, severity: str, expression: str, message: str):
        self.name = name
        self.severity = severity
        self.expression = expression
        self.message = message


RULE_BLOCK_RE = re.compile(
    r'rule\s+"([^"]*)"\s*'
    r'severity\s*=\s*"([^"]*)"\s*'
    r'when:\s*(.+?)\s*'
    r'alert:\s*"([^"]*)"\s*'
    r"end",
    re.DOTALL,
)


def parse_rule_file(text: str) -> list[RuleDef]:
    rules = []
    for m in RULE_BLOCK_RE.finditer(text):
        rules.append(RuleDef(
            name=m.group(1),
            severity=m.group(2),
            expression=m.group(3).strip(),
            message=m.group(4),
        ))
    return rules


def load_rule_files(dir_path: str) -> list[RuleDef]:
    rules = []
    if not os.path.isdir(dir_path):
        return rules
    for fname in sorted(os.listdir(dir_path)):
        if fname.endswith(".rules"):
            with open(os.path.join(dir_path, fname)) as f:
                rules.extend(parse_rule_file(f.read()))
    return rules


def _format_message(template: str, record: StraceRecord) -> str:
    fields = {
        "syscall": record.syscall or "",
        "pid": str(record.pid) if record.pid is not None else "",
        "retval": record.retval or "",
        "error": record.error or "",
        "args": record.args or "",
        "duration": f"{record.elapsed_ms:.0f}" if record.elapsed_ms is not None else "",
        "timestamp": record.timestamp or "",
        "raw": record.raw or "",
    }
    return template.format(**fields)


class CustomRule(BaseRule):
    def __init__(self, rule_def: RuleDef):
        super().__init__(
            name=rule_def.name,
            description=f"Custom DSL rule: {rule_def.expression}",
            severity=rule_def.severity,
            enabled=True,
        )
        self.rule_def = rule_def
        tokens = tokenize(rule_def.expression)
        self.ast = Parser(tokens).parse()

    def evaluate(self, record: StraceRecord, context) -> Optional[Alert]:
        try:
            result = evaluate(self.ast, record)
            if _truthy(result):
                return Alert(
                    rule_name=self.name,
                    severity=self.severity,
                    timestamp=record.timestamp,
                    pid=record.pid,
                    syscall=record.syscall,
                    message=_format_message(self.rule_def.message, record),
                    raw=record.raw,
                )
        except Exception as e:
            print(f"DSL rule '{self.name}' eval error: {e}", file=__import__("sys").stderr)
        return None


def compile_rule(name: str, severity: str, expression: str, message: str) -> CustomRule:
    return CustomRule(RuleDef(name, severity, expression, message))
