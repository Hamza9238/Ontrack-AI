"""Phase 3 Frontend Engine: static HTML/JSX form & accessibility inspection + Playwright E2E runner."""

from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import re
import time

from ontrack.discovery.scanner import IGNORED_DIRS
from ontrack.testing.models import (
    FrontendAuditSummary,
    FrontendCheckIssue,
    FrontendViewportResult,
)

_FRONTEND_SUFFIXES = (".html", ".htm", ".jsx", ".tsx", ".vue", ".svelte")

_IMG_TAG_RE = re.compile(r"<img\b([^>]*)/?>", re.IGNORECASE | re.DOTALL)
_INPUT_TAG_RE = re.compile(r"<input\b([^>]*)/?>", re.IGNORECASE | re.DOTALL)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_ANCHOR_EMPTY_RE = re.compile(r"""<a\b[^>]*\bhref\s*=\s*["']\s*["'][^>]*>""", re.IGNORECASE)
_ATTR_RE = re.compile(r"""([a-zA-Z0-9_:-]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([^}]*)\}))?""")


def _parse_attrs(attr_blob: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for m in _ATTR_RE.finditer(attr_blob):
        key = m.group(1).lower()
        val = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else "")
        )
        attrs[key] = val.strip()
    return attrs


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


class FrontendTestingEngine:
    """Runs deterministic static UI/accessibility checks and optional Playwright browser E2E checks."""

    def is_playwright_available(self) -> bool:
        return importlib.util.find_spec("playwright") is not None

    def scan_static_frontend(self, project_root: Path) -> tuple[int, list[FrontendCheckIssue]]:
        """Inspect HTML/JSX/TSX/Vue/Svelte templates for form validation, accessibility, and asset issues."""
        root = project_root.resolve()
        issues: list[FrontendCheckIssue] = []
        files_scanned = 0

        for curr_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in IGNORED_DIRS)
            curr = Path(curr_root)
            for fname in sorted(files):
                fpath = curr / fname
                if fpath.suffix.lower() not in _FRONTEND_SUFFIXES:
                    continue
                rel = fpath.relative_to(root).as_posix()
                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                files_scanned += 1
                lower_content = content.lower()

                # 1. HTML document title & lang checks
                if fpath.suffix.lower() in {".html", ".htm"} and "<html" in lower_content:
                    if "<title" not in lower_content:
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-004",
                                severity="medium",
                                category="accessibility",
                                title="HTML document missing <title> element",
                                detail=f"Document '{rel}' defines <html> without a <title> tag for navigation and screen readers.",
                                file_or_url=rel,
                                line=1,
                            )
                        )
                    html_match = re.search(r"<html\b([^>]*)>", content, re.IGNORECASE)
                    if html_match and "lang" not in _parse_attrs(html_match.group(1)):
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-004",
                                severity="low",
                                category="accessibility",
                                title="HTML root element missing `lang` attribute",
                                detail=f"Document '{rel}' omits `lang` on <html> (WCAG 3.1.1).",
                                file_or_url=rel,
                                line=_line_for_offset(content, html_match.start()),
                            )
                        )

                # 2. Form validation check: novalidate forms or email fields using type="text" without validation
                for fm in _FORM_TAG_RE.finditer(content):
                    f_attrs = _parse_attrs(fm.group(1))
                    if "novalidate" in f_attrs:
                        has_error_feedback = any(
                            hint in lower_content
                            for hint in ("role=\"alert\"", "aria-invalid", "error", "invalid", "seterror")
                        )
                        if not has_error_feedback:
                            issues.append(
                                FrontendCheckIssue(
                                    rule_id="FE-001",
                                    severity="high",
                                    category="form_validation",
                                    title="Form disables browser validation (`noValidate`) with no visible error handling",
                                    detail=f"Form in '{rel}' sets `noValidate` without apparent error feedback state.",
                                    file_or_url=rel,
                                    line=_line_for_offset(content, fm.start()),
                                )
                            )

                # 3. Images missing alt or empty src
                for im in _IMG_TAG_RE.finditer(content):
                    attrs = _parse_attrs(im.group(1))
                    lineno = _line_for_offset(content, im.start())
                    if "alt" not in attrs:
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-002",
                                severity="medium",
                                category="accessibility",
                                title="Image element missing `alt` attribute",
                                detail=f"<img> tag at {rel}:{lineno} has no `alt` text (WCAG 1.1.1).",
                                file_or_url=rel,
                                line=lineno,
                            )
                        )
                    if "src" in attrs and attrs["src"] == "":
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-005",
                                severity="medium",
                                category="broken_asset",
                                title="Image element has empty `src` attribute",
                                detail=f"<img> tag at {rel}:{lineno} declares an empty `src=\"\"`.",
                                file_or_url=rel,
                                line=lineno,
                            )
                        )

                # 4. Input fields: email validation & accessible labeling
                label_fors = set(
                    m.group(1).lower()
                    for m in re.finditer(r"""\b(?:for|htmlfor)\s*=\s*["']([^"']+)["']""", content, re.IGNORECASE)
                )
                for inp in _INPUT_TAG_RE.finditer(content):
                    attrs = _parse_attrs(inp.group(1))
                    lineno = _line_for_offset(content, inp.start())
                    input_type = attrs.get("type", "text").lower()
                    if input_type in {"hidden", "submit", "button", "reset"}:
                        continue

                    field_name = (attrs.get("name", "") + " " + attrs.get("id", "")).lower()
                    if "email" in field_name and input_type != "email" and "pattern" not in attrs:
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-001",
                                severity="high",
                                category="form_validation",
                                title="Email input field lacks email type or validation pattern",
                                detail=(
                                    f"Input at {rel}:{lineno} appears to collect an email address "
                                    f"(`{attrs.get('name') or attrs.get('id')}`) but uses `type=\"{input_type}\"` "
                                    "without `type=\"email\"` or a validation pattern."
                                ),
                                file_or_url=rel,
                                line=lineno,
                            )
                        )

                    input_id = attrs.get("id", "").lower()
                    has_a11y_label = (
                        "aria-label" in attrs
                        or "aria-labelledby" in attrs
                        or (input_id and input_id in label_fors)
                    )
                    if not has_a11y_label:
                        issues.append(
                            FrontendCheckIssue(
                                rule_id="FE-003",
                                severity="medium",
                                category="accessibility",
                                title="Form input lacks accessible label (`<label>` or `aria-label`)",
                                detail=f"<input> at {rel}:{lineno} has no associated <label htmlFor/for> or aria-label.",
                                file_or_url=rel,
                                line=lineno,
                            )
                        )

                # 5. Empty links
                for am in _ANCHOR_EMPTY_RE.finditer(content):
                    lineno = _line_for_offset(content, am.start())
                    issues.append(
                        FrontendCheckIssue(
                            rule_id="FE-005",
                            severity="medium",
                            category="routing",
                            title="Anchor tag has empty `href` attribute",
                            detail=f"<a> element at {rel}:{lineno} points to an empty `href=\"\"`.",
                            file_or_url=rel,
                            line=lineno,
                        )
                    )

        return files_scanned, issues

    def run_playwright_e2e(
        self,
        url: str,
        *,
        screenshots_dir: Path | None = None,
        timeout_ms: int = 15_000,
    ) -> tuple[list[FrontendViewportResult], list[FrontendCheckIssue], str | None]:
        """Run multi-viewport headless browser E2E checks using Playwright when installed."""
        if not self.is_playwright_available():
            return (
                [],
                [],
                "Playwright is not installed in this environment (install `playwright` and run `playwright install chromium`).",
            )

        from playwright.sync_api import sync_playwright

        viewport_specs = [
            ("desktop", 1440, 900),
            ("mobile", 390, 844),
        ]
        results: list[FrontendViewportResult] = []
        issues: list[FrontendCheckIssue] = []

        if screenshots_dir is not None:
            screenshots_dir.mkdir(parents=True, exist_ok=True)

        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(headless=True)
                try:
                    for vp_name, width, height in viewport_specs:
                        context = browser.new_context(
                            viewport={"width": width, "height": height}
                        )
                        page = context.new_page()
                        console_errors: list[str] = []
                        page_errors: list[str] = []

                        page.on(
                            "console",
                            lambda msg: console_errors.append(msg.text)
                            if msg.type == "error"
                            else None,
                        )
                        page.on("pageerror", lambda err: page_errors.append(str(err)))

                        t0 = time.monotonic()
                        resp = page.goto(url, wait_until="networkidle", timeout=timeout_ms)
                        load_ms = round((time.monotonic() - t0) * 1000.0, 2)
                        http_status = resp.status if resp is not None else None
                        title = page.title()

                        broken_images = page.evaluate(
                            """() => Array.from(document.images)
                                .filter(img => !img.complete || img.naturalWidth === 0)
                                .map(img => img.src || img.getAttribute('src') || '(empty)')"""
                        )
                        overflow = bool(
                            page.evaluate(
                                "() => document.documentElement.scrollWidth > window.innerWidth + 1"
                            )
                        )

                        shot_path: str | None = None
                        if screenshots_dir is not None:
                            shot_file = screenshots_dir / f"viewport_{vp_name}.png"
                            page.screenshot(path=str(shot_file), full_page=True)
                            shot_path = str(shot_file)

                        results.append(
                            FrontendViewportResult(
                                viewport_name=vp_name,
                                width=width,
                                height=height,
                                url=url,
                                http_status=http_status,
                                load_time_ms=load_ms,
                                title=title,
                                console_errors=console_errors,
                                page_errors=page_errors,
                                broken_images=broken_images,
                                horizontal_overflow=overflow,
                                screenshot_path=shot_path,
                            )
                        )

                        if http_status is not None and http_status >= 400:
                            issues.append(
                                FrontendCheckIssue(
                                    rule_id="FE-E2E-001",
                                    severity="high",
                                    category="routing",
                                    title=f"Frontend returned HTTP {http_status} on {vp_name} viewport",
                                    detail=f"GET {url} returned status {http_status}.",
                                    file_or_url=url,
                                )
                            )
                        for err in console_errors + page_errors:
                            issues.append(
                                FrontendCheckIssue(
                                    rule_id="FE-E2E-002",
                                    severity="high",
                                    category="console_error",
                                    title=f"Browser runtime/console error ({vp_name})",
                                    detail=err[:400],
                                    file_or_url=url,
                                )
                            )
                        if broken_images:
                            issues.append(
                                FrontendCheckIssue(
                                    rule_id="FE-E2E-003",
                                    severity="medium",
                                    category="broken_asset",
                                    title=f"{len(broken_images)} broken image(s) detected ({vp_name})",
                                    detail=", ".join(broken_images[:5]),
                                    file_or_url=url,
                                )
                            )
                        if overflow:
                            issues.append(
                                FrontendCheckIssue(
                                    rule_id="FE-E2E-004",
                                    severity="medium",
                                    category="responsive",
                                    title=f"Horizontal layout overflow on {vp_name} ({width}x{height})",
                                    detail="Document scrollWidth exceeds viewport innerWidth.",
                                    file_or_url=url,
                                )
                            )
                        context.close()
                finally:
                    browser.close()
        except Exception as exc:
            return results, issues, f"Playwright execution failed: {exc}"

        return results, issues, None

    def audit_frontend(
        self,
        project_root: Path,
        *,
        target_url: str | None = None,
        screenshots_dir: Path | None = None,
    ) -> FrontendAuditSummary:
        """Run static frontend analysis and, when target_url & Playwright are available, E2E checks."""
        files_scanned, static_issues = self.scan_static_frontend(project_root)
        pw_avail = self.is_playwright_available()

        if not target_url:
            return FrontendAuditSummary(
                files_scanned=files_scanned,
                runtime_executed=False,
                playwright_available=pw_avail,
                target_url=None,
                skip_reason="No live frontend URL supplied (--frontend-url) for Playwright E2E browser testing.",
                issues=static_issues,
            )

        viewports, e2e_issues, skip_reason = self.run_playwright_e2e(
            target_url, screenshots_dir=screenshots_dir
        )
        return FrontendAuditSummary(
            files_scanned=files_scanned,
            runtime_executed=skip_reason is None and bool(viewports),
            playwright_available=pw_avail,
            target_url=target_url,
            skip_reason=skip_reason,
            viewports=viewports,
            issues=static_issues + e2e_issues,
        )
