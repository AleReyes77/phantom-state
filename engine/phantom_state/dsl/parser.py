"""Recursive-descent parser for PML.

Grammar (lowest precedence first)::

    expr      := quant | ite | implies
    quant     := ('forall' | 'exists') binding (',' binding)* ':' expr
    binding   := IDENT 'in' IDENT
    ite       := 'if' expr 'then' expr 'else' expr
    implies   := or (('=>' | 'implies') implies)?          # right associative
    or        := and ('or' and)*
    and       := not ('and' not)*
    not       := 'not' not | cmp
    cmp       := sum (('=='|'!='|'<'|'<='|'>'|'>=') sum | 'in' '{' expr (',' expr)* '}')?
    sum       := term (('+'|'-') term)*
    term      := unary ('*' unary)*
    unary     := '-' unary | primary
    primary   := INT | 'true' | 'false' | IDENT ('[' args ']')* | '(' expr ')'
               | 'count' '(' binding ':' expr ')' | quant | ite

    block     := (stmt (NEWLINE | ';')*)*
    stmt      := 'forall' binding (',' binding)* ('{' block '}' | ':' stmt)
               | 'if' expr '{' block '}' ('else' ('{' block '}' | if-stmt))?
               | lvalue ':=' expr

No ``eval`` is ever used: models are data, parsed by this module only.
"""

from __future__ import annotations

from ..errors import ExpressionSyntaxError
from . import ast
from .lexer import Token, tokenize

MAX_DEPTH = 60  # nesting levels; keeps recursion far below Python's limit


class _Parser:
    def __init__(self, source: str, path: str | None, newline_significant: bool) -> None:
        self.tokens = tokenize(source, path=path)
        self.i = 0
        self.path = path
        self.nl = newline_significant
        self.depth = 0

    # ----------------------------------------------------------------- helpers
    def peek(self) -> Token:
        if not self.nl:
            while self.tokens[self.i].kind == "NEWLINE":
                self.i += 1
        return self.tokens[self.i]

    def next(self) -> Token:
        tok = self.peek()
        self.i += 1
        return tok

    def error(self, message: str, tok: Token | None = None) -> ExpressionSyntaxError:
        tok = tok or self.peek()
        return ExpressionSyntaxError(message, path=self.path, line=tok.line, col=tok.col)

    def at(self, kind: str, value: str | None = None) -> bool:
        tok = self.peek()
        return tok.kind == kind and (value is None or tok.value == value)

    def at_op(self, *values: str) -> bool:
        tok = self.peek()
        return tok.kind == "OP" and tok.value in values

    def at_kw(self, *values: str) -> bool:
        tok = self.peek()
        return tok.kind == "KW" and tok.value in values

    def expect_op(self, value: str) -> Token:
        if not self.at_op(value):
            raise self.error(f"expected '{value}' but found {self.describe(self.peek())}")
        return self.next()

    def expect_kw(self, value: str) -> Token:
        if not self.at_kw(value):
            raise self.error(f"expected '{value}' but found {self.describe(self.peek())}")
        return self.next()

    def expect_ident(self, what: str) -> Token:
        tok = self.peek()
        if tok.kind != "IDENT":
            raise self.error(f"expected {what} but found {self.describe(tok)}")
        return self.next()

    @staticmethod
    def describe(tok: Token) -> str:
        if tok.kind == "EOF":
            return "end of input"
        if tok.kind == "NEWLINE":
            return "end of line"
        return f"'{tok.value}'"

    def skip_separators(self) -> None:
        while self.tokens[self.i].kind == "NEWLINE" or (self.tokens[self.i].kind == "OP" and self.tokens[self.i].value == ";"):
            self.i += 1

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.error("expression is nested too deeply")

    def leave(self) -> None:
        self.depth -= 1

    # ----------------------------------------------------------------- expressions
    def expr(self) -> ast.Expr:
        self.enter()
        try:
            if self.at_kw("forall", "exists"):
                return self.quant()
            if self.at_kw("if"):
                return self.ite()
            return self.implies()
        finally:
            self.leave()

    def bindings(self) -> list[tuple[str, str, Token]]:
        result = []
        while True:
            var = self.expect_ident("a variable name")
            self.expect_kw("in")
            dom = self.expect_ident("a domain name")
            result.append((var.value, dom.value, var))
            if not self.at_op(","):
                return result
            self.next()

    def quant(self) -> ast.Expr:
        tok = self.next()
        binds = self.bindings()
        self.expect_op(":")
        body = self.expr()
        for var, dom, vtok in reversed(binds[1:]):
            body = ast.Quant(tok.value, var, dom, body, pos=(vtok.line, vtok.col))
        var, dom, _ = binds[0]
        return ast.Quant(tok.value, var, dom, body, pos=(tok.line, tok.col))

    def ite(self) -> ast.Expr:
        tok = self.expect_kw("if")
        cond = self.expr()
        self.expect_kw("then")
        then = self.expr()
        self.expect_kw("else")
        other = self.expr()
        return ast.Ite(cond, then, other, pos=(tok.line, tok.col))

    def implies(self) -> ast.Expr:
        left = self.or_()
        if self.at_op("=>") or self.at_kw("implies"):
            tok = self.next()
            right = self.implies_rhs()
            return ast.Binary("=>", left, right, pos=(tok.line, tok.col))
        return left

    def implies_rhs(self) -> ast.Expr:
        # The right side of => may itself be a quantifier or conditional.
        if self.at_kw("forall", "exists"):
            return self.quant()
        if self.at_kw("if"):
            return self.ite()
        return self.implies()

    def or_(self) -> ast.Expr:
        left = self.and_()
        while self.at_kw("or"):
            tok = self.next()
            left = ast.Binary("or", left, self.and_(), pos=(tok.line, tok.col))
        return left

    def and_(self) -> ast.Expr:
        left = self.not_()
        while self.at_kw("and"):
            tok = self.next()
            left = ast.Binary("and", left, self.not_(), pos=(tok.line, tok.col))
        return left

    def not_(self) -> ast.Expr:
        if self.at_kw("not"):
            tok = self.next()
            self.enter()
            try:
                return ast.Unary("not", self.not_(), pos=(tok.line, tok.col))
            finally:
                self.leave()
        return self.cmp()

    def cmp(self) -> ast.Expr:
        left = self.sum_()
        if self.at_op("==", "!=", "<", "<=", ">", ">="):
            tok = self.next()
            right = self.sum_()
            if self.at_op("==", "!=", "<", "<=", ">", ">="):
                raise self.error("comparisons cannot be chained; use 'and'")
            return ast.Binary(tok.value, left, right, pos=(tok.line, tok.col))
        if self.at_kw("in"):
            tok = self.next()
            self.expect_op("{")
            saved, self.nl = self.nl, False
            try:
                items = [self.expr()]
                while self.at_op(","):
                    self.next()
                    items.append(self.expr())
                self.expect_op("}")
            finally:
                self.nl = saved
            return ast.SetIn(left, tuple(items), pos=(tok.line, tok.col))
        return left

    def sum_(self) -> ast.Expr:
        left = self.term()
        while self.at_op("+", "-"):
            tok = self.next()
            left = ast.Binary(tok.value, left, self.term(), pos=(tok.line, tok.col))
        return left

    def term(self) -> ast.Expr:
        left = self.unary()
        while self.at_op("*"):
            tok = self.next()
            left = ast.Binary("*", left, self.unary(), pos=(tok.line, tok.col))
        return left

    def unary(self) -> ast.Expr:
        if self.at_op("-"):
            tok = self.next()
            self.enter()
            try:
                return ast.Unary("-", self.unary(), pos=(tok.line, tok.col))
            finally:
                self.leave()
        return self.primary()

    def primary(self) -> ast.Expr:
        tok = self.peek()
        pos = (tok.line, tok.col)
        if tok.kind == "INT":
            self.next()
            return ast.IntLit(int(tok.value), pos=pos)
        if tok.kind == "KW" and tok.value in ("true", "false"):
            self.next()
            return ast.BoolLit(tok.value == "true", pos=pos)
        if tok.kind == "KW" and tok.value in ("forall", "exists"):
            return self.quant()
        if tok.kind == "KW" and tok.value == "if":
            return self.ite()
        if tok.kind == "KW" and tok.value == "count":
            self.next()
            self.expect_op("(")
            var = self.expect_ident("a variable name")
            self.expect_kw("in")
            dom = self.expect_ident("a domain name")
            self.expect_op(":")
            body = self.expr()
            self.expect_op(")")
            return ast.Quant("count", var.value, dom.value, body, pos=pos)
        if tok.kind == "IDENT":
            self.next()
            args: list[ast.Expr] = []
            while self.at_op("["):
                self.next()
                args.append(self.expr())
                while self.at_op(","):
                    self.next()
                    args.append(self.expr())
                self.expect_op("]")
            if args:
                return ast.Index(tok.value, tuple(args), pos=pos)
            return ast.Name(tok.value, pos=pos)
        if tok.kind == "OP" and tok.value == "(":
            self.next()
            saved, self.nl = self.nl, False
            try:
                inner = self.expr()
                self.expect_op(")")
            finally:
                self.nl = saved
            return inner
        raise self.error(f"unexpected {self.describe(tok)}")

    # ----------------------------------------------------------------- statements
    def block(self, terminator: str | None) -> tuple[ast.Stmt, ...]:
        stmts: list[ast.Stmt] = []
        self.skip_separators()
        while True:
            tok = self.tokens[self.i]
            if terminator is None and tok.kind == "EOF":
                break
            if terminator is not None and tok.kind == "OP" and tok.value == terminator:
                break
            if tok.kind == "EOF":
                raise self.error(f"missing '{terminator}'", tok)
            stmts.append(self.stmt())
            nxt = self.tokens[self.i]
            if not (nxt.kind in ("NEWLINE", "EOF") or (nxt.kind == "OP" and nxt.value in (";", "}"))):
                raise self.error(f"expected end of statement but found {self.describe(nxt)}", nxt)
            self.skip_separators()
        return tuple(stmts)

    def stmt(self) -> ast.Stmt:
        self.enter()
        try:
            tok = self.tokens[self.i]
            pos = (tok.line, tok.col)
            if tok.kind == "KW" and tok.value == "forall":
                self.next()
                binds = self.bindings()
                if self.at_op("{"):
                    self.next()
                    body = self.block("}")
                    self.expect_op("}")
                else:
                    self.expect_op(":")
                    body = (self.stmt(),)
                for var, dom, _ in reversed(binds[1:]):
                    body = (ast.ForallStmt(var, dom, body, pos=pos),)
                return ast.ForallStmt(binds[0][0], binds[0][1], body, pos=pos)
            if tok.kind == "KW" and tok.value == "if":
                self.next()
                cond = self.expr()
                self.expect_op("{")
                then = self.block("}")
                self.expect_op("}")
                other: tuple[ast.Stmt, ...] = ()
                if self.at_kw("else"):
                    self.next()
                    if self.at_kw("if"):
                        other = (self.stmt(),)
                    else:
                        self.expect_op("{")
                        other = self.block("}")
                        self.expect_op("}")
                return ast.IfStmt(cond, then, other, pos=pos)
            target = self.primary()
            if not isinstance(target, (ast.Name, ast.Index)):
                raise self.error("the left side of ':=' must be a variable", tok)
            self.expect_op(":=")
            value = self.expr()
            return ast.Assign(target, value, pos=pos)
        finally:
            self.leave()


def parse_expr(source: str, *, path: str | None = None) -> ast.Expr:
    """Parse a guard or invariant expression."""
    if not source.strip():
        raise ExpressionSyntaxError("empty expression", path=path)
    p = _Parser(source, path, newline_significant=False)
    try:
        e = p.expr()
    except RecursionError:  # defence in depth; MAX_DEPTH normally triggers first
        raise ExpressionSyntaxError("expression is nested too deeply", path=path) from None
    if not p.at("EOF"):
        raise p.error(f"unexpected {p.describe(p.peek())} after the end of the expression")
    return e


def parse_statements(source: str, *, path: str | None = None) -> tuple[ast.Stmt, ...]:
    """Parse an action effect: one statement per line (or separated by ';')."""
    p = _Parser(source, path, newline_significant=True)
    try:
        return p.block(None)
    except RecursionError:
        raise ExpressionSyntaxError("statement is nested too deeply", path=path) from None
