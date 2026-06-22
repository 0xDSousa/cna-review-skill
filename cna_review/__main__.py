import argparse
import sys

from core.cve_tool import run


def cli():
    parser = argparse.ArgumentParser(
        prog="cna-review",
        description="Validate a draft CVE JSON record before publication by a CNA.",
    )
    parser.add_argument(
        "file",
        nargs="?",
        help="Path to the draft CVE JSON file to review.",
    )
    parser.add_argument(
        "--sync-schemas",
        action="store_true",
        help="Download the latest CVE schema and tag sub-schemas from the CVEProject GitHub repo.",
    )
    parser.add_argument(
        "--sync-cwe",
        action="store_true",
        help="Download the latest CWE catalog from MITRE.",
    )
    parser.add_argument(
        "--sync-capec",
        action="store_true",
        help="Download the latest CAPEC catalog from MITRE.",
    )
    parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Skip the LLM review (deterministic checks only).",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Show a progress bar with per-stage timing on stderr. "
             "Enables INFO-level logging of each pipeline stage.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Print the LLM system prompt, user prompt, and raw response(s) to stderr.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version="cna-review 0.1.0",
    )

    args = parser.parse_args()

    if args.sync_schemas:
        from scripts.sync_schemas import sync
        sync()
        return

    if args.sync_cwe:
        from scripts.sync_cwe import sync
        sync()
        return

    if args.sync_capec:
        from scripts.sync_capec import sync
        sync()
        return

    if not args.file:
        parser.error("a file path is required unless using --sync-* flags.")

    from core.progress import ProgressTracker

    with ProgressTracker(verbose=args.verbose) as tracker:
        report = run(args.file, use_llm=not args.no_llm, tracker=tracker)

    print(report.markdown)

    if args.debug and report.debug_raw_responses is not None:
        print("\n--- LLM DEBUG: SYSTEM PROMPT ---", file=sys.stderr)
        print(report.debug_system_prompt or "(none)", file=sys.stderr)
        print("\n--- LLM DEBUG: USER PROMPT ---", file=sys.stderr)
        print(report.debug_user_prompt or "(none)", file=sys.stderr)
        for i, raw in enumerate(report.debug_raw_responses):
            label = "RESPONSE" if len(report.debug_raw_responses) == 1 else f"RESPONSE {i+1}"
            print(f"\n--- LLM DEBUG: {label} ---", file=sys.stderr)
            print(raw, file=sys.stderr)
        print("\n--- LLM DEBUG: END ---", file=sys.stderr)

    sys.exit(report.exit_code)


if __name__ == "__main__":
    cli()
