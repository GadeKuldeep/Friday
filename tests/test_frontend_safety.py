"""Static safety checks guaranteeing no innerHTML, no CDN links, and no shell=True."""

from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_frontend_uses_no_unsafe_html_sinks_or_cdns() -> None:
    app_js = (REPO_ROOT / "friday" / "static" / "app.js").read_text(encoding="utf-8")
    code_only = "\n".join(
        line for line in app_js.splitlines() if not line.strip().startswith(("*", "/*", "//"))
    )
    for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert forbidden not in code_only, f"Forbidden sink {forbidden!r} found in app.js"

    index_html = (REPO_ROOT / "friday" / "static" / "index.html").read_text(encoding="utf-8")
    assert "http://" not in index_html
    assert "https://" not in index_html


def test_backend_never_uses_shell_true() -> None:
    import ast

    for path in list((REPO_ROOT / "friday").glob("*.py")) + [REPO_ROOT / "bin" / "friday-fw-helper"]:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                for kw in node.keywords:
                    if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        raise AssertionError(f"shell=True call found in {path}:{node.lineno}")
