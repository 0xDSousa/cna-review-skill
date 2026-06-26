# CNA Rules Excerpt (for LLM grounding)

This is a condensed reference of the MITRE CVE Program CNA Rules relevant to
reviewing a draft CVE record before publication. Ground all findings and
suggestions in these rules. Do not invent rule numbers.

## 1. CNA-Rules Required Content (§5.1)

A published CVE Record MUST contain the following in the CNA container:

- **providerMetadata** — identifies the CNA (orgId required).
- **descriptions** — at least one description, and at least one MUST be in
  English (lang starts with "en"). Each description has `lang` and `value`.
  Maximum 4096 characters per `value`.
- **affected** — at least one affected product entry with vendor/product (or
  collectionURL/packageName) and versions or defaultStatus.
- **problemTypes** — at least one problem type. CWE identifiers are strongly
  recommended.
- **references** — at least one reference URL. Tags should use the official
  reference-tags enum (e.g. `patch`, `vendor-advisory`, `third-party-advisory`,
  `issue-tracking`, `exploit`, `technical-description`, `mitigation`).

## 2. Description Prose Template (§5.2)

The English description SHOULD follow this structure:

    [PROBLEMTYPE] in [COMPONENT] in [VENDOR] [PRODUCT] [VERSION] on [PLATFORMS]
    allows [ATTACKER] to [IMPACT] via [VECTOR].

Alternative form:

    [COMPONENT] in [VENDOR] [PRODUCT] [VERSION] [ROOT CAUSE], which allows
    [ATTACKER] to [IMPACT] via [VECTOR].

- PROBLEMTYPE: the weakness type (e.g. "A buffer overflow", "An SQL injection").
- COMPONENT: the affected module, function, or feature.
- VENDOR: the vendor name.
- PRODUCT: the product name.
- VERSION: the affected version(s) or range.
- PLATFORMS: the platforms affected (optional; omit if not relevant).
- ATTACKER: who can exploit this (e.g. "a remote attacker", "a local
  authenticated user").
- IMPACT: the consequence (e.g. "execute arbitrary code", "escalate privileges",
  "cause a denial of service").
- VECTOR: the attack vector (e.g. "by sending a crafted HTTP request",
  "via a maliciously crafted file").

A description passes this check as long as each element above is present
in some reasonable form — exact word order, capitalization, or stylistic
phrasing do NOT matter. Only flag the description when one of these
elements is materially missing or contradicts `affected[]`/`metrics[]`.
Do NOT propose a rewrite that merely paraphrases or reorders the current
description; doing so re-triggers the same finding on the next scan. If
all elements above are already present, emit no description finding.

## 3. CWE (Common Weakness Enumeration) Guidance (§5.1.4)

- The CNA SHOULD include the most specific CWE that accurately describes the
  root cause of the vulnerability.
- The user prompt supplies a shortlist of CWE candidates retrieved from the
  MITRE catalog by BM25 against the vulnerability title + description. When a
  CWE is already assigned, the shortlist lists its specializations (direct
  children) so you can suggest a more specific alternative; otherwise it
  lists whole-catalog description matches. Choose the candidate whose
  description most accurately and specifically matches the root cause.
- Use the `cweId` field (format `CWE-NNNN`) within
  `problemTypes[].descriptions[]`.
- Avoid overly generic CWEs and **Category** entries (e.g. CWE-19 "Data
  Processing Errors") when a more specific assignable Weakness applies.
- Prefer candidates from the shortlist; if you propose a CWE not listed,
  justify in the finding why it fits better than every candidate.
- Multiple CWEs are acceptable when the vulnerability spans multiple weakness
  types.

## 4. CAPEC (Common Attack Pattern Enumeration and Classification)

- CAPEC IDs MUST be placed under `impacts[]`, **not** `taxonomyMappings[]`.
  The `taxonomyMappings[]` block is reserved for taxonomies such as
  ATT&CK, D3FEND, CWE, and CVSS.
- Each `impacts[]` entry has a `capecId` (format `CAPEC-NNN`) and a
  `descriptions[]` array. At a minimum, the description value MUST contain
  the canonical CAPEC name (as listed in the MITRE CAPEC catalog) and a
  summary of the CAPEC's description.
- Include CAPEC wherever it meaningfully describes the attack pattern that
  leads to the impact.
- The user prompt supplies a shortlist of CAPEC candidates retrieved by BM25
  against the vulnerability title + description. Ground your choice in the
  candidate's actual catalog description rather than guessing from the ID.
  Prefer candidates from the shortlist; if you propose one not listed,
  justify why it fits better.
- Do NOT invent CAPEC descriptions: ground the prose in the catalog entry
  for the chosen `capecId`. A `capecId` paired with a description that does
  not match the catalog will be flagged and the edit dropped.

## 5. CVSS (Common Vulnerability Scoring System) (§5.1.5)

- The CNA SHOULD include at least one CVSS vector (v3.0, v3.1, or v4.0).
- CVSS data lives in `metrics[]` with keys `cvssV3_0`, `cvssV3_1`, or
  `cvssV4_0`. Each contains a `vectorString` field.
- The CVSS vector should be consistent with the description (e.g. if the
  description says "remote attacker" the Attack Vector should be Network).

## 6. Credits (§5.3)

- `credits[]` entries SHOULD acknowledge individuals or organizations who
  contributed to the vulnerability identification or remediation.
- The `type` field uses these values: `finder`, `reporter`, `analyst`,
  `coordinator`, `remediation developer`, `remediation reviewer`,
  `remediation verifier`, `tool`, `sponsor`, `other`.
- At minimum, credit the finder and the remediation developer when known.

## 7. Solutions and Workarounds (§5.4)

- `solutions[]` — prose describing how to remediate (e.g. "Upgrade to version
  X.Y or later"). Should reference the fixed version from `affected[]`.
- `workarounds[]` — temporary mitigations when no patch is available yet.

## 8. Additional Completeness Fields

These fields improve record usefulness for downstream consumers:

- **title** — brief headline (max 256 chars).
- **datePublic** — when the vulnerability was publicly disclosed.
- **impacts[]** — CAPEC attack-pattern entries (capecId + descriptions)
  describing the impact beyond the CVSS number.
- **configurations[]** — preconditions for the vulnerability to apply.
- **exploits[]** — known weaponization/exploitation status.
- **timeline[]** — key dates in the disclosure coordination process.
- **tags[]** — CNA tags (e.g. `exclusively-hosted-service`,
  `unsupported-when-assigned`, `disputed`).
- **affected.platforms** — OS/architecture scope.
- **affected.repo** — source code repository URL.
- **affected.programFiles** — affected source files.
- **affected.programRoutines** — affected functions/methods.
- **affected.defaultStatus** — default status for unlisted versions.
- Multi-language descriptions — translations for non-English-speaking
  defenders.

## 9. Anti-patterns to flag

The following are quality issues that reduce record usefulness. Flag them
in your findings if you encounter them:

- **Redundant supportingMedia**: If a `descriptions[].supportingMedia[]`
  entry (especially `text/html`) has content identical to the plain-text
  `value` field, it is useless duplication. The `supportingMedia` block
  should only be used to provide genuinely different or richer content
  (e.g. formatted markdown, diagrams, additional context). Flag this as a
  duplication issue and suggest removing the redundant entry or replacing
  it with meaningful content.

- **Placeholder "UNKNOWN" in source**: If the `source` field is populated
  with the value "UNKNOWN", it provides no information. If the source is
  genuinely unknown, the field should be omitted entirely rather than
  containing a placeholder. Flag this and suggest either removing the
  field or replacing "UNKNOWN" with actual source information.
