"""Error types raised by PHANTOM STATE."""

from __future__ import annotations


class PhantomError(Exception):
    """Base class for every error raised by the tool."""


class ModelError(PhantomError):
    """The model is malformed: bad YAML, unknown names, type errors, ..."""

    def __init__(
        self,
        message: str,
        *,
        path: str | None = None,
        line: int | None = None,
        col: int | None = None,
        hint: str | None = None,
    ) -> None:
        self.message = message
        self.path = path
        self.line = line
        self.col = col
        self.hint = hint
        super().__init__(self.render())

    def render(self) -> str:
        where = ""
        if self.path:
            where = self.path
        if self.line is not None:
            where += f"{' ' if where else ''}(line {self.line}, col {self.col or 1})"
        text = f"{where}: {self.message}" if where else self.message
        if self.hint:
            text += f" — {self.hint}"
        return text

    def with_path(self, path: str) -> ModelError:
        """Return a copy of this error located under ``path`` (outermost wins)."""
        if self.path:
            return self
        return type(self)(self.message, path=path, line=self.line, col=self.col, hint=self.hint)

    def to_dict(self) -> dict[str, object]:
        return {
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "col": self.col,
            "hint": self.hint,
        }


class ExpressionSyntaxError(ModelError):
    """An expression or statement could not be parsed."""


class LimitExceeded(PhantomError):
    """The model is too large for the configured safety limits."""
