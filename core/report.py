import json
import logging
import os

from pydantic.dataclasses import dataclass

from core.finding import (
    KIND_BLOCKING,
    KIND_FILL_IN,
    KIND_SCORECARD,
    KIND_USEFULNESS,
    Finding,
)

logger = logging.getLogger("cna-review.report")


# Per-kind rendering labels. Lifted out of _render_markdown so a new kind or
# emoji change is a one-line edit, not a hunt through string literals.
_SEVERITY_LABELS: dict[str, str] = {
    KIND_BLOCKING: "🔴 BLOCKING",
    KIND_SCORECARD: "🟡 INFO-scorecard",
    KIND_USEFULNESS: "🟢 INFO-usefulness",
    KIND_FILL_IN: "⚪ INFO-fill-in",
}


@dataclass
class ReviewReport:
    markdown: str
    findings: list[Finding]
    reviewed_path: str | None
    exit_code: int
    llm_error: str | None
    debug_system_prompt: str | None = None
    debug_user_prompt: str | None = None
    debug_raw_responses: list[str] | None = None

    @property
    def has_blocking(self) -> bool:
        """Return True if any finding in the report is blocking."""
        return any(f.is_blocking for f in self.findings)


def assemble(
    input_path: str,
    findings: list[Finding],
    reviewed_path: str | None,
    llm_error: str | None = None,
    debug_system_prompt: str | None = None,
    debug_user_prompt: str | None = None,
    debug_raw_responses: list[str] | None = None,
) -> ReviewReport:
    """Assemble the final review report from pipeline findings.

    Partitions findings by kind into blocking/scorecard/usefulness/fill_in,
    renders the markdown report, writes the JSON sidecar, and returns a
    ReviewReport with exit_code (1 if blocking, else 0).
    """
    blocking = [f for f in findings if f.kind == KIND_BLOCKING]
    scorecard = [f for f in findings if f.kind == KIND_SCORECARD]
    usefulness = [f for f in findings if f.kind == KIND_USEFULNESS]
    fill_in = [f for f in findings if f.kind == KIND_FILL_IN]

    exit_code = 1 if blocking else 0

    markdown = _render_markdown(
        input_path, blocking, scorecard, usefulness, fill_in, reviewed_path, llm_error
    )

    _write_json_sidecar(
        input_path, blocking, scorecard, usefulness, fill_in, reviewed_path, llm_error
    )

    return ReviewReport(
        markdown=markdown,
        findings=findings,
        reviewed_path=reviewed_path,
        exit_code=exit_code,
        llm_error=llm_error,
        debug_system_prompt=debug_system_prompt,
        debug_user_prompt=debug_user_prompt,
        debug_raw_responses=debug_raw_responses,
    )


def _render_markdown(
    input_path: str,
    blocking: list[Finding],
    scorecard: list[Finding],
    usefulness: list[Finding],
    fill_in: list[Finding],
    reviewed_path: str | None,
    llm_error: str | None,
) -> str:
    """Render the full markdown report by delegating to per-section helpers."""
    lines: list[str] = []
    lines.extend(_render_header(input_path, reviewed_path))
    lines.extend(_render_summary(blocking, scorecard, usefulness, fill_in, llm_error))
    lines.extend(_render_blocking(blocking))
    lines.extend(_render_scorecard(scorecard))
    lines.extend(_render_usefulness(usefulness, fill_in))
    return "\n".join(lines)


def _render_header(input_path: str, reviewed_path: str | None) -> list[str]:
    """Render the report header with input path and reviewed file path."""
    lines = [
        f"# CNA Review Report: {os.path.basename(input_path)}",
        "",
        f"**Input:** `{input_path}`",
        "",
    ]
    base, ext = os.path.splitext(input_path)
    sidecar_path = f"{base}.review{ext or '.json'}"
    lines.append(f"**Review report:** `{sidecar_path}`")
    if reviewed_path:
        lines.append(f"**Reviewed file:** `{reviewed_path}`")
    lines.append("")
    return lines


def _render_summary(
    blocking: list[Finding],
    scorecard: list[Finding],
    usefulness: list[Finding],
    fill_in: list[Finding],
    llm_error: str | None,
) -> list[str]:
    """Render the summary section with severity counts and pass/fail result."""
    lines = [
        "## Summary",
        "",
        "| Severity | Count |",
        "|----------|-------|",
        f"| {_SEVERITY_LABELS[KIND_BLOCKING]} | {len(blocking)} |",
        f"| {_SEVERITY_LABELS[KIND_SCORECARD]} | {len(scorecard)} |",
        f"| {_SEVERITY_LABELS[KIND_USEFULNESS]} | {len(usefulness)} |",
        f"| {_SEVERITY_LABELS[KIND_FILL_IN]} | {len(fill_in)} |",
        "",
    ]
    if blocking:
        lines.append(f"**Result: ❌ FAIL** ({len(blocking)} blocking issue(s))")
    else:
        lines.append("**Result: ✅ PASS** (no blocking issues)")
    lines.append("")
    if llm_error:
        lines.append(f"**LLM note:** {llm_error}")
        lines.append("")
    return lines


def _render_blocking(blocking: list[Finding]) -> list[str]:
    """Render the BLOCKING findings section with per-finding details."""
    if not blocking:
        return []
    lines = [
        f"## {_SEVERITY_LABELS[KIND_BLOCKING]}",
        "",
    ]
    for f in blocking:
        lines.append(f"### [{f.category}] `{f.field}`")
        lines.append(f"{f.message}")
        if f.suggested_fix:
            lines.append("")
            lines.append(f"**Suggested fix:** {f.suggested_fix}")
        lines.append("")
    return lines


def _render_scorecard(scorecard: list[Finding]) -> list[str]:
    """Render the INFO-scorecard findings section (cnascorecard.org impact)."""
    if not scorecard:
        return []
    lines = [
        f"## {_SEVERITY_LABELS[KIND_SCORECARD]} (cnascorecard.org impact)",
        "",
    ]
    for f in scorecard:
        lines.append(f"- **`{f.field}`** ({f.category}): {f.message}")
        if f.suggested_fix:
            lines.append(f"  - *Fix:* {f.suggested_fix}")
    lines.append("")
    return lines


def _render_usefulness(
    usefulness: list[Finding],
    fill_in: list[Finding],
) -> list[str]:
    """Render the INFO-usefulness section with actionable findings and fill-in sub-section."""
    if not usefulness and not fill_in:
        return []
    lines = [
        f"## {_SEVERITY_LABELS[KIND_USEFULNESS]}",
        "",
    ]
    if usefulness:
        for f in usefulness:
            lines.append(f"- **`{f.field}`** ({f.category}): {f.message}")
            if f.suggested_fix:
                lines.append(f"  - *Fix:* {f.suggested_fix}")
        lines.append("")
    if fill_in:
        if usefulness:
            lines.append("---")
            lines.append("")
        lines.append("⚪ *Fields not populated — consider adding if information is available:*")
        lines.append("")
        for f in fill_in:
            lines.append(f"- `{f.field}`")
        lines.append("")
    return lines


def _write_json_sidecar(
    input_path: str,
    blocking: list[Finding],
    scorecard: list[Finding],
    usefulness: list[Finding],
    fill_in: list[Finding],
    reviewed_path: str | None,
    llm_error: str | None,
) -> None:
    """Write the JSON sidecar file (<input>.review.json) with all findings and counts."""
    base, ext = os.path.splitext(input_path)
    out_path = f"{base}.review{ext or '.json'}"

    all_findings = blocking + scorecard + usefulness + fill_in
    data = {
        "input": input_path,
        "blocking_count": len(blocking),
        "info_scorecard_count": len(scorecard),
        "info_usefulness_count": len(usefulness),
        "info_fill_in_count": len(fill_in),
        "findings": [f.to_dict() for f in all_findings],
        "reviewed_written": reviewed_path,
        "llm_error": llm_error,
    }

    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
    except OSError as e:
        logger.warning("Could not write review sidecar to %s: %s", out_path, e)
