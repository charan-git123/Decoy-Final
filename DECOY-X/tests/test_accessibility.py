"""Automated WCAG 2.1 AA accessibility checks for HTML semantics, ARIA, CSS, and contrast."""
from __future__ import annotations

import pathlib
import re
from html.parser import HTMLParser


class _HTMLInspector(HTMLParser):
    """Lightweight HTML structure collector using only the Python standard library."""

    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.tables: list[dict[str, object]] = []
        self._table_stack: list[dict[str, object]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        self.tags.append((tag, attr_map))
        if tag == "table":
            info: dict[str, object] = {"caption": False, "th_scopes": []}
            self.tables.append(info)
            self._table_stack.append(info)
        elif tag == "caption" and self._table_stack:
            self._table_stack[-1]["caption"] = True
        elif tag == "th" and self._table_stack:
            self._table_stack[-1]["th_scopes"].append(attr_map.get("scope"))

    def handle_endtag(self, tag: str) -> None:
        if tag == "table" and self._table_stack:
            self._table_stack.pop()


def _parse(html_text: str) -> _HTMLInspector:
    inspector = _HTMLInspector()
    inspector.feed(html_text)
    return inspector


def _contrast_ratio(hex_a: str, hex_b: str) -> float:
    def luminance(code: str) -> float:
        code = code.lstrip("#")
        channels = [int(code[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
        linear = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in channels]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    l1, l2 = luminance(hex_a), luminance(hex_b)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


def test_login_page_accessibility_and_zero_inline_styles(app):
    html = app.test_client().get("/login").get_data(as_text=True)
    doc = _parse(html)
    tag_names = [t for t, _ in doc.tags]

    assert any(t == "html" and a.get("lang") == "en" for t, a in doc.tags)
    assert "main" in tag_names
    assert "style" not in tag_names
    assert all("style" not in attrs for _, attrs in doc.tags)

    labels = {a.get("for") for t, a in doc.tags if t == "label" and a.get("for")}
    inputs = [a.get("id") for t, a in doc.tags if t == "input"]
    assert inputs and all(inp_id in labels for inp_id in inputs)
    assert any(a.get("role") == "alert" and a.get("aria-live") == "assertive" for _, a in doc.tags)


def test_dashboard_landmarks_skip_link_and_zero_inline_styles(admin):
    html = admin.get("/").get_data(as_text=True)
    doc = _parse(html)
    tag_names = [t for t, _ in doc.tags]

    assert any(t == "html" and a.get("lang") == "en" for t, a in doc.tags)
    assert tag_names.count("main") == 1
    assert any(t == "a" and a.get("href") == "#main-content" for t, a in doc.tags)
    assert any(t == "nav" and a.get("aria-label") for t, a in doc.tags)
    assert "style" not in tag_names
    assert all("style" not in attrs for _, attrs in doc.tags)


def test_dashboard_aria_tabs_pattern(admin):
    html = admin.get("/").get_data(as_text=True)
    doc = _parse(html)

    assert any(a.get("role") == "tablist" for _, a in doc.tags)
    tabs = [a for t, a in doc.tags if t == "button" and a.get("role") == "tab"]
    panels = [a for _, a in doc.tags if a.get("role") == "tabpanel"]
    assert len(tabs) == 4
    assert len(panels) == 4
    panel_ids = {p.get("id") for p in panels}
    tab_ids = {t.get("id") for t in tabs}
    assert all(t.get("aria-controls") in panel_ids for t in tabs)
    assert all(p.get("aria-labelledby") in tab_ids for p in panels)
    assert sum(1 for t in tabs if t.get("aria-selected") == "true") == 1


def test_dashboard_forms_tables_canvases_and_modal(admin):
    html = admin.get("/").get_data(as_text=True)
    doc = _parse(html)

    labels = {a.get("for") for t, a in doc.tags if t == "label" and a.get("for")}
    controls = [a.get("id") for t, a in doc.tags if t in ("input", "select")]
    assert controls and all(ctrl_id in labels for ctrl_id in controls)

    assert len(doc.tables) == 4
    for table in doc.tables:
        assert table["caption"] is True
        scopes = table["th_scopes"]
        assert scopes and all(scope == "col" for scope in scopes)

    canvases = [a for t, a in doc.tags if t == "canvas"]
    assert len(canvases) == 5
    assert all(c.get("role") == "img" and c.get("aria-label") for c in canvases)

    assert any(t == "dialog" and a.get("aria-labelledby") for t, a in doc.tags)
    assert any(a.get("role") == "status" and a.get("aria-live") == "polite" for _, a in doc.tags)


def test_stylesheets_support_reduced_motion_forced_colors_and_wcag_aa_contrast():
    css_dir = pathlib.Path(__file__).resolve().parent.parent / "app" / "static" / "css"
    dashboard_css = (css_dir / "dashboard.css").read_text(encoding="utf-8")
    login_css = (css_dir / "login.css").read_text(encoding="utf-8")

    assert "@media (prefers-reduced-motion: reduce)" in dashboard_css
    assert "@media (forced-colors: active)" in dashboard_css
    assert "@media (forced-colors: active)" in login_css
    assert ":focus-visible" in dashboard_css
    assert ":focus-visible" in login_css

    color_pairs = [
        ("#e6eef7", "#121b29"),
        ("#9db0c5", "#121b29"),
        ("#1a1000", "#ff9f43"),
        ("#14202d", "#ffffff"),
        ("#495c70", "#f6f9fc"),
        ("#b91c3b", "#ffffff"),
        ("#0d6e4e", "#ffffff"),
    ]
    for fg, bg in color_pairs:
        assert _contrast_ratio(fg, bg) >= 4.5, f"Low contrast for {fg} on {bg}"

    js_path = (
        pathlib.Path(__file__).resolve().parent.parent / "app" / "static" / "js" / "dashboard.js"
    )
    dashboard_js = js_path.read_text(encoding="utf-8")
    assert not re.search(r"\b(alert|confirm|prompt)\s*\(", dashboard_js)
