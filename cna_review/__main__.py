import argparse
import sys


def _get_version() -> str:
    """Return the installed package version, falling back to 'unknown'."""
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("cna-review")
        except PackageNotFoundError:
            return "unknown"
    except ImportError:
        return "unknown"


def _build_parser() -> argparse.ArgumentParser:
    """Build the argparse parser with review and sync subcommands."""
    parser = argparse.ArgumentParser(
        prog="cna-review",
        description="Validate a draft CVE JSON record before publication by a CNA.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"cna-review {_get_version()}",
    )

    subparsers = parser.add_subparsers(dest="command")

    # --- review ---
    review_parser = subparsers.add_parser(
        "review",
        help="Review a draft CVE JSON file.",
    )
    review_parser.add_argument(
        "file",
        help="Path to the draft CVE JSON file to review.",
    )
    review_parser.add_argument(
        "--no-llm",
        action="store_true",
        help="Skip the LLM review (deterministic checks only).",
    )
    review_parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="Show a progress bar with per-stage timing on stderr. "
        "Enables INFO-level logging of each pipeline stage.",
    )
    review_parser.add_argument(
        "--debug",
        action="store_true",
        help="Print the LLM system prompt, user prompt, and raw response(s) to stderr.",
    )

    # --- sync-schemas ---
    subparsers.add_parser(
        "sync-schemas",
        help="Download the latest CVE schema and tag sub-schemas from the CVEProject GitHub repo.",
    )

    # --- sync-cwe ---
    subparsers.add_parser(
        "sync-cwe",
        help="Download the latest CWE catalog from MITRE.",
    )

    # --- sync-capec ---
    subparsers.add_parser(
        "sync-capec",
        help="Download the latest CAPEC catalog from MITRE.",
    )

    # --- sort ---
    sort_parser = subparsers.add_parser(
        "sort",
        help="Sort a draft CVE JSON file's keys in place to match the CVE "
        "schema's declared property order.",
    )
    sort_parser.add_argument(
        "file",
        help="Path to the draft CVE JSON file to sort in place.",
    )

    return parser


def cli() -> None:
    """CLI entry point for cna-review.

    Supports two invocation styles:
    1. Subcommand:  cna-review review <file> [--no-llm] [--verbose] [--debug]
                    cna-review sync-schemas | sync-cwe | sync-capec
    2. Legacy:      cna-review <file> [--no-llm] [--verbose] [--debug]
                    (backward compat — file path as first positional arg)
    """
    parser = _build_parser()

    # Backward compatibility: if the first arg is not a known subcommand and
    # not a flag, rewrite sys.argv to use the `review` subcommand.
    _known_commands = {"review", "sync-schemas", "sync-cwe", "sync-capec", "sort"}
    if len(sys.argv) > 1 and sys.argv[1] not in _known_commands and not sys.argv[1].startswith("-"):
        sys.argv.insert(1, "review")

    args = parser.parse_args()

    # Handle sync subcommands
    if args.command == "sync-schemas":
        from scripts.sync_schemas import sync

        sync()
        return

    if args.command == "sync-cwe":
        from scripts.sync_cwe import sync

        sync()
        return

    if args.command == "sync-capec":
        from scripts.sync_capec import sync

        sync()
        return

    if args.command == "review":
        _run_review(args.file, not args.no_llm, args.verbose, args.debug)
        return

    if args.command == "sort":
        _run_sort(args.file)
        return

    parser.error("a subcommand (review, sync-schemas, sync-cwe, sync-capec, sort) is required.")


def _run_review(file_path: str, use_llm: bool, verbose: bool, debug: bool) -> None:
    """Execute the review pipeline and print the report.

    Runs the cve_tool pipeline with a ProgressTracker, prints the markdown
    report to stdout, optionally prints LLM debug info to stderr, and exits
    with the report's exit code (1 if blocking, else 0).
    """
    from core.cve_tool import TOTAL_STAGES, run
    from core.progress import ProgressTracker

    with ProgressTracker(verbose=verbose, total_stages=TOTAL_STAGES) as tracker:
        report = run(file_path, use_llm=use_llm, tracker=tracker)

    print(report.markdown)

    if debug and report.debug_raw_responses is not None:
        print("\n--- LLM DEBUG: SYSTEM PROMPT ---", file=sys.stderr)
        print(report.debug_system_prompt or "(none)", file=sys.stderr)
        print("\n--- LLM DEBUG: USER PROMPT ---", file=sys.stderr)
        print(report.debug_user_prompt or "(none)", file=sys.stderr)
        for i, raw in enumerate(report.debug_raw_responses):
            label = "RESPONSE" if len(report.debug_raw_responses) == 1 else f"RESPONSE {i + 1}"
            print(f"\n--- LLM DEBUG: {label} ---", file=sys.stderr)
            print(raw, file=sys.stderr)
        print("\n--- LLM DEBUG: END ---", file=sys.stderr)

    sys.exit(report.exit_code)


def _run_sort(file_path: str) -> None:
    """Sort a draft CVE JSON file's keys in place and report the result.

    Delegates to ``scripts.cve_record_sorter.sort``, prints a one-line
    summary, and exits 0 on success (sorted or already canonical) or 1 on a
    malformed-record error.
    """
    from scripts.cve_record_sorter import SorterError, sort

    try:
        result = sort(file_path)
    except SorterError as exc:
        print(f"{file_path}: error — {exc}", file=sys.stderr)
        sys.exit(1)

    if result.was_written:
        print(f"{result.path}: sorted ({result.moved_count} keys moved)")
    else:
        print(f"{result.path}: already in schema order")
    sys.exit(0)


if __name__ == "__main__":
    cli()
