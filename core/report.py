import json
import logging
import os
from typing import Optional

from pydantic.dataclasses import dataclass

from core.finding import Finding, SEVERITY_BLOCKING, SEVERITY_INFO_SCORECARD, SEVERITY_INFO_USEFULNESS

logger = logging.getLogger("cna-review.report")


@dataclass
class ReviewReport:
    markdown: str
    findings: list[Finding]
    reviewed_path: Optional[str]
    exit_code: int
    llm_error: Optional[str]
    debug_system_prompt: Optional[str] = None
    debug_user_prompt: Optional[str] = None
    debug_raw_responses: Optional[list[str]] = None

    @property
    def has_blocking(self) -> bool:
        return any(f.is_blocking for f in self.findings)


def assemble(
    input_path: str,
    findings: list[Finding],
    reviewed_path: Optional[str],
    llm_error: Optional[str] = None,
    debug_system_prompt: Optional[str] = None,
    debug_user_prompt: Optional[str] = None,
    debug_raw_responses: Optional[list[str]] = None,
) -> ReviewReport:
    blocking = [f for f in findings if f.severity == SEVERITY_BLOCKING]
    scorecard = [f for f in findings if f.severity == SEVERITY_INFO_SCORECARD]
    usefulness = [f for f in findings if f.severity == SEVERITY_INFO_USEFULNESS]

    exit_code = 1 if blocking else 0

    markdown = _render_markdown(
        input_path, blocking, scorecard, usefulness, reviewed_path, llm_error
    )

    _write_json_sidecar(
        input_path, blocking, scorecard, usefulness, reviewed_path, llm_error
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


_CONSIDER_ADDING_PREFIX = "Consider adding"


def _is_fill_in_if_able(f: Finding) -> bool:
    """Findings that just suggest 'Consider adding X if available' — generic
    advice with no concrete proposal. These go to the bottom of the
    INFO-usefulness section."""
    if f.suggested_fix and f.suggested_fix.startswith(_CONSIDER_ADDING_PREFIX):
        return True
    if "is not populated" in f.message and (
        not f.suggested_fix or f.suggested_fix.startswith(_CONSIDER_ADDING_PREFIX)
    ):
        return True
    return False


def _render_markdown(
    input_path: str,
    blocking: list[Finding],
    scorecard: list[Finding],
    usefulness: list[Finding],
    reviewed_path: Optional[str],
    llm_error: Optional[str],
) -> str:
    lines: list[str] = []
    lines.append(f"# CNA Review Report: {os.path.basename(input_path)}")
    lines.append("")
    lines.append(f"**Input:** `{input_path}`")
    lines.append("")

    base, ext = os.path.splitext(input_path)
    sidecar_path = f"{base}.review{ext or '.json'}"
    lines.append(f"**Review report:** `{sidecar_path}`")
    if reviewed_path:
        lines.append(f"**Reviewed file:** `{reviewed_path}`")
    lines.append("")

    lines.append("## Summary")
    lines.append("")
    lines.append(f"| Severity | Count |")
    lines.append(f"|----------|-------|")
    lines.append(f"| 🔴 BLOCKING | {len(blocking)} |")
    lines.append(f"| 🟡 INFO-scorecard | {len(scorecard)} |")
    lines.append(f"| 🟢 INFO-usefulness | {len(usefulness)} |")
    lines.append("")

    if blocking:
        lines.append(f"**Result: ❌ FAIL** ({len(blocking)} blocking issue(s))")
    else:
        lines.append("**Result: ✅ PASS** (no blocking issues)")
    lines.append("")

    if llm_error:
        lines.append(f"**LLM note:** {llm_error}")
        lines.append("")

    if blocking:
        lines.append("## 🔴 BLOCKING")
        lines.append("")
        for f in blocking:
            lines.append(f"### [{f.category}] `{f.field}`")
            lines.append(f"{f.message}")
            if f.suggested_fix:
                lines.append(f"")
                lines.append(f"**Suggested fix:** {f.suggested_fix}")
            lines.append("")

    if scorecard:
        lines.append("## 🟡 INFO-scorecard (cnascorecard.org impact)")
        lines.append("")
        for f in scorecard:
            lines.append(f"- **`{f.field}`** ({f.category}): {f.message}")
            if f.suggested_fix:
                lines.append(f"  - *Fix:* {f.suggested_fix}")
        lines.append("")

    actionable_usefulness = [f for f in usefulness if not _is_fill_in_if_able(f)]
    fill_in_if_able = [f for f in usefulness if _is_fill_in_if_able(f)]

    if actionable_usefulness or fill_in_if_able:
        lines.append("## 🟢 INFO-usefulness")
        lines.append("")

    if actionable_usefulness:
        for f in actionable_usefulness:
            lines.append(f"- **`{f.field}`** ({f.category}): {f.message}")
            if f.suggested_fix:
                lines.append(f"  - *Fix:* {f.suggested_fix}")
        lines.append("")

    if fill_in_if_able:
        if actionable_usefulness:
            lines.append("---")
            lines.append("")
        lines.append("⚪ *Fields not populated — consider adding if information is available:*")
        lines.append("")
        for f in fill_in_if_able:
            lines.append(f"- `{f.field}`")
        lines.append("")

    return "\n".join(lines)


def _write_json_sidecar(
    input_path: str,
    blocking: list[Finding],
    scorecard: list[Finding],
    usefulness: list[Finding],
    reviewed_path: Optional[str],
    llm_error: Optional[str],
) -> None:
    base, ext = os.path.splitext(input_path)
    out_path = f"{base}.review{ext or '.json'}"

    all_findings = blocking + scorecard + usefulness
    data = {
        "input": input_path,
        "blocking_count": len(blocking),
        "info_scorecard_count": len(scorecard),
        "info_usefulness_count": len(usefulness),
        "findings": [f.to_dict() for f in all_findings],
        "reviewed_written": reviewed_path,
        "llm_error": llm_error,
    }

    try:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
            f.write("\n")
    except OSError as e:
        logger.warning(
            "Could not write review sidecar to %s: %s", out_path, e
        )
