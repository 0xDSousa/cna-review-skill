import logging

from core.catalog_validator import validate as validate_catalog
from core.checks import CHECKS
from core.finding import SEVERITY_BLOCKING, Finding
from core.llm_client import review as llm_review
from core.loader import LoaderError, load
from core.models import LLMReviewResult
from core.privacy import strip as strip_privacy
from core.progress import ProgressTracker
from core.report import ReviewReport
from core.report import assemble as assemble_report
from core.reviewed_writer import write as write_reviewed

logger = logging.getLogger("cna-review")

# LLM-related and post-processing stage names. These stages are always
# entered (so the progress bar count is stable regardless of --no-llm) but
# only do work when use_llm=True. The deterministic check stages live in
# core.checks.CHECKS — the single source of truth for top-level checks.
_LLM_STAGE_NAMES = (
    "Privacy strip",
    "Catalog retrieval",
    "LLM review",
    "Catalog validation",
)
_POST_STAGE_NAMES = ("Write reviewed", "Report assembly")

# Single source of truth for ProgressTracker sizing. Derived from the
# stage structure above — no hardcoded magic number.
TOTAL_STAGES = 1 + len(CHECKS) + len(_LLM_STAGE_NAMES) + len(_POST_STAGE_NAMES)


def run(
    file_path: str,
    use_llm: bool = True,
    tracker: ProgressTracker | None = None,
) -> ReviewReport:
    """Run the full CVE review pipeline on a draft JSON file.

    Loads the record, runs all deterministic checks from the CHECKS registry,
    optionally runs the LLM review (privacy strip, LLM call, catalog validation),
    writes the reviewed file, and assembles the final report.

    Args:
        file_path: Path to the draft CVE JSON file.
        use_llm: If True, run the LLM review stages. If False, skip them.
        tracker: Optional ProgressTracker. If None, a silent one is created.

    Returns:
        ReviewReport with markdown, findings, exit code, and debug info.
    """
    owns_tracker = tracker is None
    if owns_tracker:
        tracker = ProgressTracker(verbose=False, total_stages=TOTAL_STAGES)
        tracker.__enter__()

    try:
        # --- Load ---
        tracker.stage("Load")
        try:
            loaded = load(file_path)
            logger.info("Loaded %s CNA container from %s", loaded.shape, file_path)
        except LoaderError as e:
            logger.error("Loader error: %s", e)
            return assemble_report(
                input_path=file_path,
                findings=[
                    Finding(
                        severity=SEVERITY_BLOCKING,
                        category="loader",
                        field="(root)",
                        message=str(e),
                    )
                ],
                reviewed_path=None,
            )
        tracker.advance()

        findings: list[Finding] = []

        # --- Deterministic checks (data-driven pipeline) ---
        for stage_name, check_fn in CHECKS:
            tracker.stage(stage_name)
            stage_findings = check_fn(loaded.cna_container)
            findings.extend(stage_findings)
            logger.info("%s: %d findings", stage_name, len(stage_findings))
            tracker.advance()

        # --- LLM review stages ---
        # Always entered so the progress bar count is stable; work is
        # conditional on use_llm. This replaces the old else-branch that
        # faked stage advancement with no work.
        llm_error: str | None = None
        proposed_edits: list = []
        debug_system_prompt: str | None = None
        debug_user_prompt: str | None = None
        debug_raw_responses: list[str] | None = None
        llm_result: LLMReviewResult | None = None

        tracker.stage(_LLM_STAGE_NAMES[0])  # Privacy strip
        if use_llm:
            stripped = strip_privacy(loaded.cna_container)
            logger.info("Stripped private fields for LLM input")
        tracker.advance()

        tracker.stage(_LLM_STAGE_NAMES[1])  # Catalog retrieval
        candidate_sets = None
        if use_llm:
            from core.catalog_retrieval import retrieve_candidates

            candidate_sets = retrieve_candidates(stripped)
            logger.info(
                "Catalog retrieval: %d CWE candidates, %d CAPEC candidates",
                len(candidate_sets.cwe),
                len(candidate_sets.capec),
            )
        tracker.advance()

        tracker.stage(_LLM_STAGE_NAMES[2])  # LLM review
        if use_llm:
            llm_result = llm_review(stripped, findings, candidate_sets)
            llm_error = llm_result.error
            debug_system_prompt = llm_result.debug_system_prompt
            debug_user_prompt = llm_result.debug_user_prompt
            debug_raw_responses = llm_result.debug_raw_responses
            if llm_error:
                logger.warning("LLM review error: %s", llm_error)
            else:
                logger.info(
                    "LLM review complete: %d findings, %d proposed edits",
                    len(llm_result.findings),
                    len(llm_result.proposed_edits),
                )
        else:
            llm_error = "LLM review skipped (--no-llm flag)."
            logger.info("LLM review skipped")
        tracker.advance()

        tracker.stage(_LLM_STAGE_NAMES[3])  # Catalog validation
        if use_llm and llm_result is not None:
            llm_result = validate_catalog(llm_result)
            findings.extend(llm_result.findings)
            logger.info(
                "Catalog validation: %d edits validated, %d total findings",
                len(llm_result.proposed_edits),
                len(llm_result.findings),
            )
            proposed_edits = llm_result.proposed_edits
        tracker.advance()

        # --- Post-processing ---
        tracker.stage(_POST_STAGE_NAMES[0])  # Write reviewed
        reviewed_path, dropped_edit_findings = write_reviewed(loaded, proposed_edits)
        findings.extend(dropped_edit_findings)
        if reviewed_path:
            logger.info("Wrote reviewed file: %s", reviewed_path)
        elif dropped_edit_findings:
            logger.info(
                "No reviewed file written (%d edits dropped)",
                len(dropped_edit_findings),
            )
        tracker.advance()

        tracker.stage(_POST_STAGE_NAMES[1])  # Report assembly
        report = assemble_report(
            input_path=file_path,
            findings=findings,
            reviewed_path=reviewed_path,
            llm_error=llm_error,
            debug_system_prompt=debug_system_prompt,
            debug_user_prompt=debug_user_prompt,
            debug_raw_responses=debug_raw_responses,
        )
        logger.info(
            "Report assembled: %d blocking, %d total findings, exit code %d",
            sum(1 for f in findings if f.is_blocking),
            len(findings),
            report.exit_code,
        )
        tracker.advance()

        return report
    finally:
        if owns_tracker:
            tracker.__exit__(None, None, None)
