# Security Policy

## Supported Versions

Security fixes are applied to the latest release and the `main` branch.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using [GitHub Private Vulnerability Reporting](https://github.com/0xDSousa/cna-review-skill/security/advisories/new) on this repository's **Security** tab.

Please include:
- A brief description of the issue and its concrete security impact
- Clear steps to reproduce (or a minimal PoC)
- The affected commit SHA, tag, or environment details

Please avoid automated scanner dumps or unverified AI-generated reports without a working reproduction.

## Scope

- **In scope:** Privacy-stripper bypasses (leaking `providerMetadata`, `dateAssigned`, `datePublic`, `source`, or `x_*` fields to the LLM endpoint), unsafe XML/JSON/schema parsing, path traversal or unintended file writes (`cve-record-sorter` / `.reviewed.json`), and untrusted input handling.
- **Out of scope:** Content quality, missed findings, or hallucinations produced by a local LLM model (these are handled as regular bugs/improvements via GitHub Issues).

## Response & Disclosure

This is a personal open-source project maintained on a best-effort basis:
- I aim to acknowledge actionable reports within **14 business days**.
- Valid issues will be fixed under coordinated disclosure, with credit given to the reporter unless you prefer to remain anonymous.
- Good-faith security research is welcome; please avoid testing against third-party services you do not own.
