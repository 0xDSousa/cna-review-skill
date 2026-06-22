#!/usr/bin/env bash
# Run cna-review on every CVE-*.json draft in a folder.
# For each draft:
#   - captures the Markdown report to <CVE-ID>.md
#   - keeps the tool-produced <draft>.review.json sidecar
# Usage: ./scripts/review-all.sh <folder> [--no-llm]
set -euo pipefail
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

CNA_REVIEW="${CNA_REVIEW:-cna-review}"
command -v "$CNA_REVIEW" >/dev/null 2>&1 || die "cna-review not found on PATH (set CNA_REVIEW to its path)."

[ $# -ge 1 ] || die "usage: $0 <folder> [cna-review args...]"
FOLDER="$1"; shift
[ -d "$FOLDER" ] || die "not a directory: $FOLDER"

shopt -s nullglob
FILES=( "$FOLDER"/CVE-*.json )
[ "${#FILES[@]}" -gt 0 ] || die "no CVE-*.json files found in $FOLDER"

PASS=0; FAIL=0; ERR=0
ERR_DIR="$(mktemp -d /tmp/cna-review-errs.XXXXXX)"
trap 'rm -rf "$ERR_DIR"' EXIT
for draft in "${FILES[@]}"; do
  base="$(basename "$draft" .json)"        # e.g. CVE-2025-12345
  md="$FOLDER/${base}.md"
  # tool writes <draft>.review.json next to the draft
  tool_review_json="${draft}.review.json"
  review_json="$FOLDER/${base}.json.review"
  err_file="$ERR_DIR/${base}.err"

  printf '\n=== Reviewing %s ===\n' "$draft"
  if "$CNA_REVIEW" "$@" "$draft" > "$md" 2>"$err_file"; then
    rc=0; PASS=$((PASS+1))
  else
    rc=$?
    if [ "$rc" -eq 1 ]; then FAIL=$((FAIL+1)); else ERR=$((ERR+1)); fi
  fi

  # Emit stderr tail on non-zero exit for visibility
  if [ "$rc" -ne 0 ]; then
    printf 'exit=%d; stderr:\n' "$rc"
    sed -n '1,40p' "$err_file" >&2
  fi

  # Rename the tool's sidecar to <CVE-ID>.json.review
  if [ -f "$tool_review_json" ]; then
    mv -f "$tool_review_json" "$review_json"
  fi
  printf '  markdown    -> %s\n' "$md"
  printf '  review.json -> %s (exit=%d)\n' "$review_json" "$rc"
done

printf '\nSummary: %d passed, %d blocking, %d errored (%d total)\n' \
        "$PASS" "$FAIL" "$ERR" "${#FILES[@]}"
[ "$FAIL" -eq 0 ] && [ "$ERR" -eq 0 ]
