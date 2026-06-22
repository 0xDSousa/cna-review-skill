import logging

from core.loader import load, LoaderError
from core.schema_validator import validate as validate_schema
from core.deterministic_rules import check as check_rules
from core.cvss_check import check as check_cvss
from core.references_check import check as check_references
from core.cpe_check import check as check_cpe
from core.cwe_check import check as check_cwe
from core.capec_check import check as check_capec
from core.credits_check import check as check_credits
from core.privacy import strip as strip_privacy
from core.llm_client import review as llm_review, LLMReviewResult
from core.catalog_validator import validate as validate_catalog
from core.reviewed_writer import write as write_reviewed
from core.report import assemble as assemble_report, ReviewReport
from core.progress import ProgressTracker
from core.finding import Finding, SEVERITY_BLOCKING

logger = logging.getLogger("cna-review")


def run(file_path: str, use_llm: bool = True, tracker: ProgressTracker = None) -> ReviewReport:
    if tracker is None:
        tracker = ProgressTracker(verbose=False)
        tracker.__enter__()

    try:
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

        findings = []

        tracker.stage("Schema validation")
        schema_findings = validate_schema(loaded.cna_container)
        findings.extend(schema_findings)
        logger.info("Schema validation: %d errors", len(schema_findings))
        tracker.advance()

        tracker.stage("CNA Rules check")
        rules_findings = check_rules(loaded.cna_container)
        findings.extend(rules_findings)
        logger.info("CNA Rules: %d findings", len(rules_findings))
        tracker.advance()

        tracker.stage("CVSS check")
        cvss_findings = check_cvss(loaded.cna_container)
        findings.extend(cvss_findings)
        logger.info("CVSS: %d findings", len(cvss_findings))
        tracker.advance()

        tracker.stage("References check")
        ref_findings = check_references(loaded.cna_container)
        findings.extend(ref_findings)
        logger.info("References: %d findings", len(ref_findings))
        tracker.advance()

        tracker.stage("CPE check")
        cpe_findings = check_cpe(loaded.cna_container)
        findings.extend(cpe_findings)
        logger.info("CPE: %d findings", len(cpe_findings))
        tracker.advance()

        tracker.stage("CWE check")
        cwe_findings = check_cwe(loaded.cna_container)
        findings.extend(cwe_findings)
        logger.info("CWE: %d findings", len(cwe_findings))
        tracker.advance()

        tracker.stage("CAPEC check")
        capec_findings = check_capec(loaded.cna_container)
        findings.extend(capec_findings)
        logger.info("CAPEC: %d findings", len(capec_findings))
        tracker.advance()

        tracker.stage("Credits check")
        credits_findings = check_credits(loaded.cna_container)
        findings.extend(credits_findings)
        logger.info("Credits: %d findings", len(credits_findings))
        tracker.advance()

        llm_error = None
        proposed_edits = []
        debug_system_prompt = None
        debug_user_prompt = None
        debug_raw_responses = None

        if use_llm:
            tracker.stage("Privacy strip")
            stripped = strip_privacy(loaded.cna_container)
            logger.info("Stripped private fields for LLM input")
            tracker.advance()

            tracker.stage("LLM review")
            result = llm_review(stripped, findings)
            llm_error = result.error
            debug_system_prompt = result.debug_system_prompt
            debug_user_prompt = result.debug_user_prompt
            debug_raw_responses = result.debug_raw_responses
            if llm_error:
                logger.warning("LLM review error: %s", llm_error)
            else:
                logger.info(
                    "LLM review complete: %d findings, %d proposed edits",
                    len(result.findings),
                    len(result.proposed_edits),
                )
            tracker.advance()

            tracker.stage("Catalog validation")
            result = validate_catalog(result)
            findings.extend(result.findings)
            logger.info(
                "Catalog validation: %d edits validated, %d total findings",
                len(result.proposed_edits),
                len(result.findings),
            )
            proposed_edits = result.proposed_edits
            tracker.advance()
        else:
            llm_error = "LLM review skipped (--no-llm flag)."
            tracker.stage("Privacy strip")
            tracker.advance()
            tracker.stage("LLM review")
            logger.info("LLM review skipped")
            tracker.advance()
            tracker.stage("Catalog validation")
            tracker.advance()

        tracker.stage("Write reviewed")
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

        tracker.stage("Report assembly")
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
        if tracker is not None:
            tracker.finish()
