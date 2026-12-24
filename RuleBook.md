# Rulebook v1: Who Guards the Guards?
## An Empirical Study of CI/CD Security Practices in Open-Source Security Tools

**Protocol version:** 1.0  
**Lock date:** December 24, 2026  
**Primary snapshot:** December 15, 2026  
**Target sample:** 30 matched pairs (60 repositories)  
**Minimum acceptable sample:** 20 matched pairs (40 repositories)

**Protocol lock requirement:** Before collecting any non-pilot workflow data, commit this rulebook, scripts, matching criteria, and random seed to Git. Create an annotated Git tag named `rulebook-v1`. Any changes after locking must be documented in Section 12.

---

## 1. Research Questions and Hypotheses

### Primary research question

Do open-source security tools secure their own GitHub Actions CI/CD pipelines better than comparable non-security projects?

### Primary hypothesis (H1)

At the December 15, 2026 snapshot, open-source security tools have a higher third-party action SHA-pinning rate than matched non-security projects.

- Independent variable: Repository category (security tool vs. non-security control).
- Dependent variable: Third-party action SHA-pinning rate (M1a).
- Direction: Security tools are expected to have a higher rate.
- Statistical test: Paired Wilcoxon signed-rank test.

The null result is valid and will be reported without changing the hypothesis.

### Secondary research questions (exploratory)

1. Do security projects differ from controls in declared permissions, write privileges, risky triggers, and injection findings?
2. Did third-party action SHA-pinning rates change between September 19, 2025, March 18, 2026, and December 15, 2026?
3. Did security projects improve more than matched controls between March 18 and December 15, 2026?

Only H1 is confirmatory. All secondary analyses are exploratory.

No causal relationship between the Trivy incidents and observed changes will be claimed.

---

## 2. Unit of Analysis and Snapshot Selection

### Unit of analysis

The repository is the primary unit of analysis.

Each repository contributes one observation per snapshot. Individual workflow files are measurement inputs, not independent statistical observations.

### Three snapshots

| Date | Purpose |
|---|---|
| September 19, 2025 | Historical baseline |
| March 18, 2026 | Pre-incident comparison |
| December 15, 2026 | Primary cross-sectional comparison |

The December 15 snapshot is used for H1.

The September and March snapshots support exploratory historical analysis.

### Snapshot definition

A snapshot is the latest commit on the repository's default branch at or before 23:59:59 UTC on the specified date.

For every repository and snapshot, record:

- Repository owner and name.
- Default branch.
- Selected commit SHA.
- Commit timestamp.
- Snapshot date.
- Workflow files collected.
- Extraction status.
- Any missing or inaccessible data.

The same snapshot selection procedure must be applied to both groups.

---

## 3. Security Tool Classification

A repository qualifies as a security tool only if it meets all the following conditions:

1. It is a public software repository.
2. Its primary purpose is to find, prevent, or detect vulnerabilities, secrets, misconfigurations, malware, or policy violations.
3. It is intended to be used as software by other developers or organizations.
4. It is not primarily a tutorial, educational exercise, list, collection of resources, or training repository.

Examples of eligible categories include:

- SAST and DAST tools.
- Vulnerability scanners.
- Secret detection tools.
- Security linters.
- SBOM and vulnerability management tools.
- Malware detection engines.
- Security policy enforcement tools.

### Classification procedure

Classification must occur before examining workflow files or security measurements.

Use only the first paragraph of the repository README or, if unavailable, the repository description.

Record:

- Repository name.
- README first-paragraph quote.
- Classification decision.
- Reason for inclusion or exclusion.

Borderline cases are excluded rather than classified based on assumptions.

---

## 4. Repository Eligibility Criteria

Both security repositories and non-security controls must satisfy all criteria.

1. Public repository.
2. Not a fork, archived repository, or mirror.
3. At least **500 GitHub stars** at the selection date.
4. At least one GitHub Actions workflow at both March 18 and December 15, 2026.
5. At least one default-branch commit within the six months preceding the selection date.
6. Primary language must be one of:
   - Python
   - Go
   - JavaScript or TypeScript
   - Rust
   - Java
7. Repository must have sufficient historical data to retrieve the required snapshots.

### Pilot exclusions

The following repositories are permanently excluded from the main sample because they were used to develop and validate the analysis pipeline:

- PyCQA/bandit
- Yelp/detect-secrets
- gitleaks/gitleaks
- psf/black
- pre-commit/pre-commit

These repositories constitute the development and validation set. Their findings may be reported separately but will not enter the primary statistical analysis.

---

## 5. Candidate Sourcing and Selection

### Security candidate sources

Security candidates will be identified using:

- GitHub topic searches, including `security`, `sast`, `secret-scanning`, and `vulnerability-scanner`.
- OWASP project listings.
- OpenSSF project listings.

These sources identify candidates but do not automatically establish eligibility.

### Non-security candidate sources

Controls will be identified through GitHub searches for established open-source software projects in the eligible programming languages.

They must satisfy the non-security definition in Section 3.

### Blind selection requirement

Repository selection must use metadata only.

During candidate selection, do not inspect:

- Workflow YAML files.
- SHA-pinning rates.
- Zizmor findings.
- Permissions.
- Security-related workflow configurations.

Record all search queries, sources, and collection dates.

Save the complete candidate lists before performing matching.

---

## 6. Matching Procedure

Target: 30 security-control pairs.

Minimum acceptable: 20 pairs.

Each security repository is matched to one non-security control.

### Matching priority

Apply the following criteria in order:

1. Exact primary programming language.
2. Exact owner type (organization or individual).
3. Stars: nearest match on a logarithmic scale, within a factor of three.
4. Repository age: within three years.
5. Activity: same tercile of default-branch commits during the preceding 12 months.

A control can be used in only one pair.

### Matching implementation

- Pairing is performed using a script.
- The random seed is fixed and recorded before matching.
- The matching script and ordered candidate lists are committed to Git.
- Matching decisions must not use workflow security results.

### Replacement rule

If either member of a pair fails a data check, drop the entire pair.

Use the next eligible pair from the pre-ordered candidate list.

Never replace a repository because its security results are unfavorable, unusual, or inconvenient.

If fewer than 20 valid pairs remain, report the limitation rather than relaxing eligibility or matching requirements after inspecting results.

---

## 7. Metrics and Operational Definitions

### Action reference definitions

A third-party action is a step-level `uses:` reference whose owner is neither `actions` nor `github`.

First-party references (`actions/*` and `github/*`) are measured separately.

A full 40-character hexadecimal commit SHA counts as SHA-pinned.

The following count as mutable:

- Version tags.
- Branch references.
- Short SHAs.
- Other references that are not full 40-character commit SHAs.

Count every step-level action reference across all workflows. Repeated references in different workflows count separately.

Local actions are excluded from external action pinning denominators.

Reusable workflows are measured separately and are not included in M1a or M1b.

### M1: Action pinning

**M1a. Third-party action pinning rate (PRIMARY OUTCOME)**

Number of full-SHA-pinned third-party action references divided by all third-party action references.

Formula:

`SHA-pinned third-party references / (SHA-pinned + mutable third-party references)`

If the denominator is zero, the metric is undefined (N/A), not zero.

Report the number of repositories with undefined rates.

**M1b. Fully pinned third-party actions (binary)**

- 1: Every third-party action reference uses a full 40-character SHA.
- 0: At least one third-party action reference is mutable.
- Undefined: No third-party action references exist.

**M1c. First-party action pinning rate**

Apply the M1a formula separately to `actions/*` and `github/*` references.

**M1d. Reusable workflow references**

Count reusable workflow references separately:

- Full-SHA-pinned references.
- Mutable references.
- Reusable workflow pinning rate.

Do not include reusable workflow references in M1a.

### M2: Permissions

**M2a. Explicit permissions declared**

Share of workflows that declare explicit permissions at either the workflow level or at every job level.

A workflow-level declaration or complete job-level declarations count as explicit.

Missing or incomplete declarations are reported as undeclared. Do not automatically classify them as write access because effective default permissions depend on repository and organization settings.

**M2b. Explicit write privilege (binary)**

1 if any workflow or job explicitly grants `write-all` or at least one write permission scope.

0 if no explicit write permission is found.

This measures declared write privilege, not whether the permission is excessive.

**M2c. Excessive permissions findings**

Count of zizmor `excessive-permissions` findings per repository.

Report affected workflows separately.

### M3: Risky triggers

**M3a. `pull_request_target` present**

Binary repository-level indicator:

- 1: At least one workflow uses `pull_request_target`.
- 0: No workflow uses it.

**M3b. Risky trigger combined with untrusted code**

Identify `pull_request_target` or `workflow_run` triggers combined with checkout or execution of untrusted pull-request code.

Use zizmor `dangerous-triggers` findings and manual review.

Record:

- Affected workflows.
- Trigger type.
- Whether untrusted code is checked out or executed.
- Manual review outcome.

A trigger alone is not automatically classified as vulnerable.

### M4: Injection findings

Count of zizmor `template-injection` findings per repository.

Also report:

- Number of affected workflows.
- Total workflows scanned.
- Custom analyzer injection detections.

The custom regex-based detector is secondary. Report agreement and disagreement between it and zizmor.

Regex detections are indicators, not confirmed vulnerabilities.

### General measurement rules

- No workflows: missing observation, not zero.
- No third-party action references: M1a and M1b are undefined.
- No reusable workflows: reusable workflow pinning is N/A.
- Missing permission declarations are not automatically write permissions.
- Findings are indicators of potential weaknesses, not confirmed vulnerabilities.
- Report denominators alongside rates.

---

## 8. Analysis Plan

### Primary analysis: H1

Compare security projects and matched controls at December 15, 2026.

Use a paired Wilcoxon signed-rank test on M1a.

Include only pairs where both repositories have defined M1a values.

Report:

- Number of valid pairs.
- Median pinning rate for each group.
- Median paired difference.
- Effect size.
- Bootstrap 95% confidence interval using a fixed random seed.
- Two-sided p-value.

The statistical unit is the matched pair, not the workflow or action reference.

### Binary outcomes

For M1b and M3a, use McNemar's test on discordant matched pairs.

Report the full paired outcome counts.

### Historical exploratory analysis

For each repository, calculate the change in M1a:

- September 19, 2025 to March 18, 2026.
- March 18, 2026 to December 15, 2026.
- September 19, 2025 to December 15, 2026.

Compare security and control group changes.

Report difference-in-differences descriptively and, where appropriate, with uncertainty intervals.

Do not claim that the Trivy incidents caused any observed change.

### Sensitivity analyses

Perform the following:

1. Exclude Trivy, KICS, and Checkmarx-related repositories if present.
2. Exclude repositories with fewer than five third-party action references.
3. Leave-one-pair-out analysis: repeat the primary estimate after removing each matched pair in turn.
4. Report the number of pairs remaining in each sensitivity analysis.

### Multiplicity

Only H1 is confirmatory.

All other comparisons are exploratory.

Report every metric defined in Section 7, including null and unfavorable results.

Do not change hypotheses, metrics, or exclusions based on observed results.

---

## 9. Validation and Manual Review

Manually review 30 zizmor findings.

Stratify the sample across:

- Different audit rules.
- Security and non-security repositories.
- Different severity levels where available.

For each finding, record:

- Repository.
- Workflow.
- Audit rule.
- Severity.
- True positive, false positive, or unclear.
- Reviewer notes.

Report per-rule precision:

`True positives / (True positives + False positives)`

Unclear findings must be reported separately and must not silently be treated as true positives.

Reviewer: To be recorded before validation.

If feasible, a second reviewer independently checks 10 findings.

### Reproducibility check

Before writing the poster:

1. Rerun the complete pipeline from a clean environment.
2. Confirm that the results reproduce.
3. Verify snapshot commit SHAs.
4. Verify repository counts and matching.
5. Verify all metric denominators.
6. Confirm that the final output matches the committed scripts and configuration.

---

## 10. Tools and Analysis Pipeline

### Primary security auditing tool

Zizmor.

Record:

- Exact version.
- Audit identifiers.
- Configuration.
- Execution command.
- Raw JSON outputs.
- Extraction script.

Verify all audit identifiers against the installed version before the main analysis.

Only actual GitHub Actions workflow files under `.github/workflows/` may be scanned.

Do not scan arbitrary YAML files elsewhere in the repository.

### Custom analyzer

The custom Python analyzer is used for:

- Historical workflow extraction.
- SHA-pinning classification.
- First-party and third-party action classification.
- Reusable workflow reference classification.
- Permissions declarations.
- Trigger detection.
- Secondary injection detection.

It is not a complete vulnerability scanner.

### Cross-check

OpenSSF Scorecard is used as a supplementary comparison where historical data is available.

Current Scorecard results must not be substituted for historical snapshots.

### Tool versions

Freeze and record:

- Python.
- PyYAML.
- Zizmor.
- Operating system and relevant environment information.
- Analyzer version and Git commit.

---

## 11. Ethics and Disclosure

Potentially exploitable findings must be reported privately to maintainers through their security policy or advisory channel before publication.

Maintain a disclosure log containing:

- Repository.
- Date reported.
- Reporting channel.
- Maintainer response.
- Whether the issue was fixed.

The poster will present aggregate findings only.

Do not publish unfixed, exploitable technical details or sensitive workflow configurations.

Findings must be described as potential security weaknesses or audit indicators unless independently confirmed.

---

## 12. Reproducibility and Deviation Log

### Required artifacts

Commit the following:

- Rulebook v1.
- Candidate repository lists and ordering.
- Search queries and sourcing dates.
- Matching script and fixed random seed.
- Matched pair list.
- Snapshot commit SHAs.
- Workflow extraction scripts.
- Custom analyzer.
- Zizmor execution and extraction scripts.
- Tool version records.
- Raw audit outputs.
- Processed CSV files.
- Statistical analysis scripts.
- Validation records.
- Final result tables.

Create a final annotated Git tag identifying the exact version used to produce the poster's results.

### Deviation log

Any change after the protocol lock must be documented here.

| Date | Change | Reason | Affects results? |
|---|---|---|---|
| | | | |

A change to the primary hypothesis, primary outcome, eligibility criteria, matching rules, or analysis method must be clearly identified as a protocol deviation.

---

## Final study commitment

The primary objective is to determine whether open-source security tools demonstrate stronger third-party GitHub Actions SHA-pinning practices than comparable non-security projects.

The study will prioritize reproducibility, defensible comparisons, transparent limitations, and honest reporting.

A null result is a valid research result. The objective is not to prove that security tools are better, but to measure whether they actually are.