"""Report renderers: terminal text, JSON, SARIF, Markdown, HTML, DOT and Mermaid."""

from __future__ import annotations

import json
from typing import Any

from ..analysis.graph import to_dot, to_mermaid
from .html import render_html
from .markdown import render_markdown
from .sarif import render_sarif
from .text import render_text

FORMATS = ("text", "json", "sarif", "markdown", "html", "dot", "mermaid")


def render(report: dict[str, Any], fmt: str, *, model_path: str | None = None, color: bool = True) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False, default=str) + "\n"
    if fmt == "sarif":
        return json.dumps(render_sarif(report, model_path=model_path), indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "dot":
        return to_dot(report["graph"], report["model"]["name"])
    if fmt == "mermaid":
        return to_mermaid(report["graph"])
    if fmt == "text":
        return render_text(report, color=color)
    raise ValueError(f"unknown format '{fmt}' (choose from {', '.join(FORMATS)})")


__all__ = ["FORMATS", "render"]
