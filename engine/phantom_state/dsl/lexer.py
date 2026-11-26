"""Tokenizer for PML expressions and statements."""

from __future__ import annotations

from dataclasses import dataclass

from ..errors import ExpressionSyntaxError

KEYWORDS = {
    "and",
    "or",
    "not",
    "implies",
    "forall",
    "exists",
    "count",
    "in",
    "if",
    "then",
    "else",
    "true",
    "false",
}

# Longest operators first so that "=>" wins over "=" and ":=" over ":".
OPERATORS = [
    ":=",
    "==",
    "!=",
    "<=",
    ">=",
    "=>",
    "<",
    ">",
    "+",
    "-",
    "*",
    "(",
    ")",
    "[",
    "]",
    "{",
    "}",
    ",",
    ":",
    ";",
]


@dataclass(frozen=True)
class Token:
    kind: str  # INT | IDENT | KW | OP | NEWLINE | EOF
    value: str
    line: int
    col: int

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"{self.kind}({self.value!r})@{self.line}:{self.col}"


MAX_SOURCE = 200_000


def tokenize(source: str, *, path: str | None = None) -> list[Token]:
    """Split ``source`` into tokens.

    Newlines are emitted as ``NEWLINE`` tokens, except inside ``()`` and ``[]``
    where they are plain whitespace; statement lists use them as separators.
    """
    if len(source) > MAX_SOURCE:
        raise ExpressionSyntaxError("expression is too long", path=path)
    tokens: list[Token] = []
    i, line, col = 0, 1, 1
    depth = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch == "\n":
            if depth == 0:
                tokens.append(Token("NEWLINE", "\n", line, col))
            i += 1
            line += 1
            col = 1
            continue
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "#":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch.isdigit():
            start = i
            while i < n and source[i].isdigit():
                i += 1
            tokens.append(Token("INT", source[start:i], line, col))
            col += i - start
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            word = source[start:i]
            kind = "KW" if word in KEYWORDS else "IDENT"
            tokens.append(Token(kind, word, line, col))
            col += i - start
            continue
        for op in OPERATORS:
            if source.startswith(op, i):
                if op in "([":
                    depth += 1
                elif op in ")]":
                    depth = max(0, depth - 1)
                tokens.append(Token("OP", op, line, col))
                i += len(op)
                col += len(op)
                break
        else:
            raise ExpressionSyntaxError(f"unexpected character {ch!r}", path=path, line=line, col=col)
    tokens.append(Token("EOF", "", line, col))
    return tokens
