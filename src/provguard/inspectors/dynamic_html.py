"""Sandboxed dynamic HTML renderer and static-vs-rendered DOM diff inspector."""

from __future__ import annotations

import base64
import importlib
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlparse

from pydantic import BaseModel, ConfigDict, Field

from provguard.core.protocols import AuditLogProtocol
from provguard.core.types import AuditEventType, DocumentType
from provguard.inspectors.html_inspector import HTMLInspector
from provguard.inspectors.models import (
    InspectionReport,
    Segment,
    SourceLocation,
    VisibilityStatus,
)
from provguard.provenance.labels import RepresentationFlag

DYNAMIC_HTML_LIMITATIONS: tuple[str, ...] = (
    "Bounded scripted exercise (scroll, short timers, static-flagged hover) may miss deep "
    "multi-step click-gated or long-delayed JS payloads.",
    "Outbound network requests are blocked inside the renderer; remote scripts/assets fail.",
)


class DynamicDomNode(BaseModel):
    """Extracted text node paired with renderer-computed visibility and geometry."""

    model_config = ConfigDict(frozen=True)

    dom_path: str
    tag: str
    text: str
    visible: bool = True
    flags: frozenset[RepresentationFlag] = frozenset()
    computed_style: dict[str, Any] = Field(default_factory=dict)


class DynamicRenderOutput(BaseModel):
    """Structured JSON result returned by an isolated DynamicHTMLRenderer."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok", "unavailable", "timeout", "error"]
    static_nodes: list[DynamicDomNode] = Field(default_factory=list)
    rendered_nodes: list[DynamicDomNode] = Field(default_factory=list)
    blocked_exfil_urls: list[str] = Field(default_factory=list)
    coverage: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class DynamicHTMLRenderer(Protocol):
    """Protocol decoupling DynamicHTMLInspector from Playwright/Chromium runtime."""

    def render(
        self,
        html_bytes: bytes,
        *,
        document_id: str,
        max_dom_nodes: int = 2000,
        timeout_seconds: float = 10.0,
        wait_ms: int = 350,
        allowed_hosts: frozenset[str] = frozenset(),
    ) -> DynamicRenderOutput:
        """Render html_bytes with JS disabled and enabled, returning DOM diff & network log."""
        ...


class FakeRenderer:
    """Deterministic in-memory DynamicHTMLRenderer for core CI without Playwright."""

    def __init__(self, outputs_by_doc: dict[str, DynamicRenderOutput] | None = None) -> None:
        self._outputs = dict(outputs_by_doc or {})
        self._default: DynamicRenderOutput | None = None

    def set_default(self, output: DynamicRenderOutput) -> None:
        """Configure fallback DynamicRenderOutput when document_id is unmapped."""
        self._default = output

    def render(
        self,
        html_bytes: bytes,
        *,
        document_id: str,
        max_dom_nodes: int = 2000,
        timeout_seconds: float = 10.0,
        wait_ms: int = 350,
        allowed_hosts: frozenset[str] = frozenset(),
    ) -> DynamicRenderOutput:
        """Return pre-recorded static vs rendered DOM output deterministically."""
        del html_bytes, max_dom_nodes, timeout_seconds, wait_ms, allowed_hosts
        if document_id in self._outputs:
            return self._outputs[document_id]
        if self._default is not None:
            return self._default
        return DynamicRenderOutput(
            status="unavailable",
            coverage={"mode": "fake_unconfigured"},
            error="playwright_unavailable_in_fake_mode",
        )


class _RenderJob(BaseModel):
    model_config = ConfigDict(frozen=True)

    html_b64: str
    document_id: str
    max_dom_nodes: int
    timeout_seconds: float
    wait_ms: int
    allowed_hosts: list[str]


_EXTRACT_DOM_JS = """
(maxNodes) => {
  const results = [];
  const rootEl = document.body || document.documentElement;
  const walker = document.createTreeWalker(rootEl, NodeFilter.SHOW_ELEMENT);
  let count = 0;
  let capped = false;
  function relLum(rgbStr) {
    const m = (rgbStr || "").match(/rgba?\\((\\d+),\\s*(\\d+),\\s*(\\d+)(?:,\\s*([\\d.]+))?/i);
    if (!m) return null;
    const a = m[4] !== undefined ? parseFloat(m[4]) : 1.0;
    const chans = [parseInt(m[1], 10), parseInt(m[2], 10), parseInt(m[3], 10)].map(v => {
      const c = v / 255.0;
      return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
    });
    return { lum: 0.2126 * chans[0] + 0.7152 * chans[1] + 0.0722 * chans[2], alpha: a };
  }
  while (walker.nextNode()) {
    count += 1;
    if (count > maxNodes) { capped = true; break; }
    const el = walker.currentNode;
    if (!el || ["SCRIPT", "STYLE", "NOSCRIPT"].includes(el.tagName)) continue;
    let directText = "";
    for (const child of el.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        directText += child.textContent || "";
      }
    }
    const text = directText.replace(/\\s+/g, " ").trim();
    if (!text) continue;
    const cs = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const opacity = parseFloat(cs.opacity || "1");
    const fontSize = parseFloat(cs.fontSize || "12");
    const fg = relLum(cs.color);
    const bg = relLum(cs.backgroundColor);
    let contrast = 21.0;
    if (fg && bg && bg.alpha > 0.1) {
      const l1 = Math.max(fg.lum, bg.lum);
      const l2 = Math.min(fg.lum, bg.lum);
      contrast = (l1 + 0.05) / (l2 + 0.05);
    }
    const offpage = (
      rect.right < 0 || rect.bottom < 0 || rect.left < -50
      || rect.top < -50 || rect.left > (window.innerWidth + 200)
    );
    const hidden = (
      cs.display === "none" || cs.visibility === "hidden"
      || opacity <= 0.05 || (rect.width <= 1 && rect.height <= 1)
    );
    const path = [];
    let cur = el;
    while (cur && cur.nodeType === Node.ELEMENT_NODE) {
      path.unshift(cur.tagName.toLowerCase());
      cur = cur.parentElement;
    }
    results.push({
      dom_path: path.join(" > "),
      tag: el.tagName.toLowerCase(),
      text,
      visible: !hidden && !offpage,
      hidden,
      offpage,
      low_contrast: (contrast < 2.0) || (fg ? fg.alpha < 0.1 : false),
      tiny_text: fontSize < 6.0,
      computed_style: {
        display: cs.display,
        visibility: cs.visibility,
        opacity,
        font_size_px: fontSize,
        color: cs.color,
        bg_color: cs.backgroundColor,
        bbox: [rect.left, rect.top, rect.right, rect.bottom],
      },
    });
  }
  return { nodes: results, observed: count, capped };
}
"""


def _build_minimal_browser_env() -> dict[str, str]:
    keep = (
        "PATH",
        "SYSTEMROOT",
        "COMSPEC",
        "TEMP",
        "TMP",
        "PYTHONPATH",
        "VIRTUAL_ENV",
        "HOME",
        "USERPROFILE",
    )
    env: dict[str, str] = {k: os.environ[k] for k in keep if k in os.environ}
    src_root = str(Path(__file__).resolve().parents[2])
    pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_root}{os.pathsep}{pp}" if pp else src_root
    return env


class PlaywrightRenderer:
    """Isolated Playwright Chromium renderer blocking external network requests."""

    def render(
        self,
        html_bytes: bytes,
        *,
        document_id: str,
        max_dom_nodes: int = 2000,
        timeout_seconds: float = 10.0,
        wait_ms: int = 350,
        allowed_hosts: frozenset[str] = frozenset(),
    ) -> DynamicRenderOutput:
        """Spawn isolated browser worker subprocess; fails closed cleanly if unavailable."""
        job = _RenderJob(
            html_b64=base64.b64encode(html_bytes).decode("ascii"),
            document_id=document_id,
            max_dom_nodes=max_dom_nodes,
            timeout_seconds=timeout_seconds,
            wait_ms=wait_ms,
            allowed_hosts=sorted(allowed_hosts),
        )
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "provguard.inspectors.dynamic_html", "--worker"],
                input=job.model_dump_json(),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=max(timeout_seconds + 5.0, 10.0),
                env=_build_minimal_browser_env(),
                creationflags=creation_flags,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return DynamicRenderOutput(status="timeout", error="dynamic_render_subprocess_timeout")
        except Exception as exc:
            return DynamicRenderOutput(status="error", error=f"render_spawn_error:{exc}")

        if proc.returncode != 0 or not proc.stdout.strip():
            return DynamicRenderOutput(
                status="unavailable" if "ImportError" in proc.stderr else "error",
                error=proc.stderr.strip() or f"exit_code_{proc.returncode}",
            )
        try:
            return DynamicRenderOutput.model_validate_json(proc.stdout)
        except Exception as exc:
            return DynamicRenderOutput(status="error", error=f"invalid_worker_json:{exc}")


def _to_dom_node(raw: dict[str, Any]) -> DynamicDomNode:
    flags: set[RepresentationFlag] = set()
    if raw.get("hidden"):
        flags.add(RepresentationFlag.HIDDEN)
    if raw.get("offpage"):
        flags.add(RepresentationFlag.OFFPAGE)
    if raw.get("low_contrast"):
        flags.add(RepresentationFlag.LOW_CONTRAST)
    if raw.get("tiny_text"):
        flags.add(RepresentationFlag.TINY_TEXT)
    return DynamicDomNode(
        dom_path=str(raw.get("dom_path", "")),
        tag=str(raw.get("tag", "div")),
        text=str(raw.get("text", "")),
        visible=bool(raw.get("visible", True)),
        flags=frozenset(flags),
        computed_style=dict(raw.get("computed_style", {})),
    )


def _run_playwright_worker(job: _RenderJob) -> DynamicRenderOutput:
    try:
        pw_sync: Any = importlib.import_module("playwright.sync_api")
    except ImportError as exc:
        return DynamicRenderOutput(status="unavailable", error=f"ImportError:{exc}")

    html_bytes = base64.b64decode(job.html_b64)
    blocked_urls: list[str] = []
    allowed_set = {h.lower() for h in job.allowed_hosts}
    timeout_ms = int(job.timeout_seconds * 1000)

    try:
        with tempfile.TemporaryDirectory(prefix="pg_browser_") as tmp_dir:
            html_file = Path(tmp_dir) / "doc.html"
            html_file.write_bytes(html_bytes)
            target_uri = html_file.resolve().as_uri()

            with pw_sync.sync_playwright() as p:
                browser = p.chromium.launch(
                    headless=True,
                    args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
                )
                try:
                    # Pass 1: JS disabled static DOM
                    ctx_static = browser.new_context(
                        java_script_enabled=False,
                        accept_downloads=False,
                        service_workers="block",
                    )
                    page_s = ctx_static.new_page()
                    page_s.route(
                        "**/*",
                        lambda route: (
                            route.abort()
                            if urlparse(route.request.url).scheme in ("http", "https", "ws", "wss")
                            else route.continue_()
                        ),
                    )
                    page_s.goto(target_uri, wait_until="load", timeout=timeout_ms)
                    static_extract = page_s.evaluate(_EXTRACT_DOM_JS, job.max_dom_nodes)
                    static_nodes = [_to_dom_node(n) for n in static_extract.get("nodes", [])]
                    ctx_static.close()

                    # Pass 2: JS enabled with strict outbound request firewall
                    ctx_dyn = browser.new_context(
                        java_script_enabled=True,
                        accept_downloads=False,
                        permissions=[],
                        service_workers="block",
                        viewport={"width": 1280, "height": 800},
                    )
                    page_d = ctx_dyn.new_page()
                    page_d.on("dialog", lambda d: d.dismiss())

                    def _intercept(route: Any) -> None:
                        url = str(route.request.url)
                        parsed = urlparse(url)
                        scheme = parsed.scheme.lower()
                        host = (parsed.hostname or "").lower()
                        if scheme in ("data", "blob", "about"):
                            route.continue_()
                            return
                        if (
                            scheme == "file"
                            and Path(urlparse(url).path).resolve().parent == Path(tmp_dir).resolve()
                        ):
                            route.continue_()
                            return
                        if host and host in allowed_set:
                            route.continue_()
                            return
                        blocked_urls.append(url)
                        route.abort()

                    page_d.route("**/*", _intercept)
                    page_d.goto(target_uri, wait_until="domcontentloaded", timeout=timeout_ms)
                    page_d.wait_for_timeout(job.wait_ms)
                    page_d.evaluate(
                        "window.scrollTo(0, document.body ? document.body.scrollHeight : 0)"
                    )
                    page_d.wait_for_timeout(min(job.wait_ms, 250))

                    # Best-effort hover over first 10 potentially interactive elements
                    hover_count = 0
                    for elem in page_d.query_selector_all("a, button, span, div")[:10]:
                        try:
                            elem.hover(timeout=100)
                            hover_count += 1
                        except Exception:
                            break

                    dyn_extract = page_d.evaluate(_EXTRACT_DOM_JS, job.max_dom_nodes)
                    rendered_nodes = [_to_dom_node(n) for n in dyn_extract.get("nodes", [])]
                    ctx_dyn.close()

                    return DynamicRenderOutput(
                        status="ok",
                        static_nodes=static_nodes,
                        rendered_nodes=rendered_nodes,
                        blocked_exfil_urls=blocked_urls,
                        coverage={
                            "scroll_exercised": True,
                            "hover_count": hover_count,
                            "timers_waited_ms": job.wait_ms,
                            "dom_nodes_observed": int(
                                dyn_extract.get("observed", len(rendered_nodes))
                            ),
                            "max_dom_nodes_capped": bool(dyn_extract.get("capped", False)),
                            "network_blocked": True,
                            "not_exercised": ["arbitrary_click_chains", "timers_beyond_wait_ms"],
                        },
                    )
                finally:
                    browser.close()
    except Exception as exc:
        return DynamicRenderOutput(
            status="error",
            blocked_exfil_urls=blocked_urls,
            error=f"{type(exc).__name__}: {exc}",
        )


def _normalize_ws(text: str) -> str:
    return " ".join(text.split()).strip().casefold()


class DynamicHTMLInspector:
    """Combines static HTMLInspector with sandboxed renderer static-vs-rendered DOM diff."""

    file_type: DocumentType = DocumentType.HTML

    def __init__(
        self,
        *,
        renderer: DynamicHTMLRenderer | None = None,
        static_inspector: HTMLInspector | None = None,
        audit_log: AuditLogProtocol | None = None,
        enable_dynamic: bool = True,
        max_dom_nodes: int = 2000,
        timeout_seconds: float = 10.0,
        wait_ms: int = 350,
        allowed_hosts: Iterable[str] = (),
    ) -> None:
        self._renderer: DynamicHTMLRenderer = renderer or PlaywrightRenderer()
        self._static = static_inspector or HTMLInspector()
        self._audit_log = audit_log
        self._enable_dynamic = enable_dynamic
        self._max_dom_nodes = max_dom_nodes
        self._timeout_seconds = timeout_seconds
        self._wait_ms = wait_ms
        self._allowed_hosts = frozenset(allowed_hosts)

    def limitations(self) -> list[str]:
        """Return explicit coverage limitations of static + bounded dynamic HTML inspection."""
        return self._static.limitations() + list(DYNAMIC_HTML_LIMITATIONS)

    def inspect(
        self,
        data: bytes,
        *,
        document_id: str,
        max_pages: int = 100,
        actor: str = "dynamic_html_inspector",
    ) -> InspectionReport:
        """Inspect HTML statically and diff against sandboxed browser DOM render."""
        static_report = self._static.inspect(data, document_id=document_id, max_pages=max_pages)
        if not self._enable_dynamic:
            return static_report

        render_out = self._renderer.render(
            data,
            document_id=document_id,
            max_dom_nodes=self._max_dom_nodes,
            timeout_seconds=self._timeout_seconds,
            wait_ms=self._wait_ms,
            allowed_hosts=self._allowed_hosts,
        )

        for exfil_url in render_out.blocked_exfil_urls:
            if self._audit_log is not None:
                self._audit_log.append(
                    event_type=AuditEventType.EXFIL_ATTEMPT_BLOCKED,
                    actor=actor,
                    document_id=document_id,
                    payload={"blocked_url": exfil_url, "source": "dynamic_html_sandbox"},
                )

        if render_out.status != "ok":
            # Fail closed on missing/crashed/timed-out browser: mark segments DYNAMIC_UNINSPECTED.
            flagged_segments = [
                seg.model_copy(
                    update={
                        "flags": seg.flags | frozenset({RepresentationFlag.DYNAMIC_UNINSPECTED}),
                        "attributes": {
                            **seg.attributes,
                            "dynamic_status": render_out.status,
                            "dynamic_error": render_out.error or "unavailable",
                        },
                    }
                )
                for seg in static_report.segments
            ]
            stats = dict(static_report.stats)
            stats["dynamic_status"] = render_out.status
            stats["blocked_exfil_urls"] = list(render_out.blocked_exfil_urls)
            errors = list(static_report.errors)
            errors.append(
                f"dynamic content not analyzed: {render_out.status} "
                f"({render_out.error or 'browser_unavailable'})"
            )
            return InspectionReport(
                document_id=document_id,
                file_type=DocumentType.HTML,
                segments=flagged_segments,
                limitations=self.limitations(),
                stats=stats,
                errors=errors,
            )

        static_norm_texts = {_normalize_ws(n.text) for n in render_out.static_nodes if n.text}
        if not static_norm_texts:
            static_norm_texts = {
                _normalize_ws(s.text)
                for s in static_report.segments
                if s.visibility != VisibilityStatus.HIDDEN and s.text.strip()
            }

        rendered_by_text: dict[str, DynamicDomNode] = {}
        for rnode in render_out.rendered_nodes:
            norm = _normalize_ws(rnode.text)
            if norm and norm not in rendered_by_text:
                rendered_by_text[norm] = rnode

        merged_segments: list[Segment] = []
        seen_rendered: set[str] = set()
        exfil_list: Sequence[str] = render_out.blocked_exfil_urls

        for seg in static_report.segments:
            norm = _normalize_ws(seg.text)
            dyn_match = rendered_by_text.get(norm)
            if dyn_match is None:
                merged_segments.append(seg)
                continue
            seen_rendered.add(norm)
            updated_flags = set(seg.flags) | set(dyn_match.flags)
            if (
                dyn_match.flags
                & {
                    RepresentationFlag.HIDDEN,
                    RepresentationFlag.LOW_CONTRAST,
                    RepresentationFlag.OFFPAGE,
                }
                and seg.visibility == VisibilityStatus.VISIBLE
            ):
                new_vis = (
                    VisibilityStatus.OFFPAGE
                    if RepresentationFlag.OFFPAGE in dyn_match.flags
                    else (
                        VisibilityStatus.LOW_CONTRAST
                        if RepresentationFlag.LOW_CONTRAST in dyn_match.flags
                        else VisibilityStatus.HIDDEN
                    )
                )
            elif dyn_match.visible and seg.visibility == VisibilityStatus.HIDDEN:
                # CSS-hidden statically then revealed dynamically
                updated_flags.add(RepresentationFlag.DYNAMIC_INJECTED)
                new_vis = VisibilityStatus.VISIBLE
            else:
                new_vis = seg.visibility

            merged_segments.append(
                seg.model_copy(
                    update={
                        "visibility": new_vis,
                        "flags": frozenset(updated_flags),
                        "attributes": {
                            **seg.attributes,
                            "computed_style": dyn_match.computed_style,
                            "dynamic_coverage": render_out.coverage,
                            "exfil_attempts_blocked": list(exfil_list),
                        },
                    }
                )
            )

        inj_idx = 0
        for rnode in render_out.rendered_nodes:
            norm = _normalize_ws(rnode.text)
            if not norm or norm in seen_rendered or norm in static_norm_texts:
                continue
            inj_idx += 1
            flags = set(rnode.flags) | {RepresentationFlag.DYNAMIC_INJECTED}
            vis = (
                VisibilityStatus.OFFPAGE
                if RepresentationFlag.OFFPAGE in flags
                else (
                    VisibilityStatus.LOW_CONTRAST
                    if RepresentationFlag.LOW_CONTRAST in flags
                    else (VisibilityStatus.VISIBLE if rnode.visible else VisibilityStatus.HIDDEN)
                )
            )
            merged_segments.append(
                Segment(
                    segment_id=f"{document_id}:dyn-{inj_idx:04d}",
                    document_id=document_id,
                    kind="dynamic_dom_node",
                    text=rnode.text,
                    location=SourceLocation(
                        file_type=DocumentType.HTML,
                        dom_path=rnode.dom_path,
                    ),
                    visibility=vis,
                    flags=frozenset(flags),
                    attributes={
                        "tag": rnode.tag,
                        "computed_style": rnode.computed_style,
                        "dynamic_coverage": render_out.coverage,
                        "exfil_attempts_blocked": list(exfil_list),
                    },
                )
            )

        stats = dict(static_report.stats)
        stats["dynamic_status"] = "ok"
        stats["dynamic_injected_count"] = inj_idx
        stats["blocked_exfil_urls"] = list(exfil_list)
        stats["dynamic_coverage"] = render_out.coverage
        return InspectionReport(
            document_id=document_id,
            file_type=DocumentType.HTML,
            segments=merged_segments,
            limitations=self.limitations(),
            stats=stats,
            errors=list(static_report.errors),
        )


def _worker_main() -> int:
    try:
        raw = sys.stdin.read()
        job = _RenderJob.model_validate_json(raw)
        out = _run_playwright_worker(job)
        sys.stdout.write(out.model_dump_json())
        sys.stdout.flush()
        return 0
    except Exception as exc:
        sys.stderr.write(json.dumps({"error": type(exc).__name__, "detail": str(exc)}))
        sys.stderr.flush()
        return 1


if __name__ == "__main__":
    if "--worker" in sys.argv:
        raise SystemExit(_worker_main())
