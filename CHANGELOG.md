# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.1.0] - 2027-01-02

### Added
- **Required status checks auditing & pinning (#21, #23):**
  - Parse `required_status_checks` inside `check_default_branch_ruleset()` (zero
    extra API calls) to report `has_required_status_checks`,
    `strict_required_status_checks_policy`, `required_status_checks` (contexts
    and `integration_id`), and `unpinned_status_checks`.
  - Added `GITHUB_ACTIONS_INTEGRATION_ID = 15368`, optional
    `required_status_check_integration_id` parameter, and CLI flag
    `--required-status-check-integration-id ID` when creating rulesets.
  - Surfaced status-check audit fields and summary counts in console output
    (`-r` and full scan), JSON manifests, and CSV manifests.
- **CI workflow parity auditing (#22, #24):**
  - Added `check_ci_status_check_parity()` (dependency-free via GitHub Contents
    and Check Runs APIs) to compare observed default-branch check runs against
    ruleset `required_status_checks` when `.github/workflows/` contains YAML
    workflow files.
  - Reports `has_workflows`, `unrequired_ci_jobs`, `missing_ci_contexts`, and
    `mismatched_integration_ids` in console output, JSON manifests, and CSV
    manifests.

## [2.0.0] - 2027-01-01

### Breaking Changes
- Raised minimum supported Python version from `>=3.8` to `>=3.10` to match
  the CI matrix (`3.10`, `3.11`, `3.12`) and drop vulnerable EOL dependency
  forks from `uv.lock` (#20).

### Added
- **Ruleset validation & options:**
  - Verify `enforcement == "active"` and required rules (`deletion`,
    `non_fast_forward`, `pull_request`) in `check_default_branch_ruleset()`.
  - Detect legacy branch protection and org-level inherited rulesets
    (`includes_parents=true`).
  - Configurable `--bypass-mode` (`always` or `pull_request`).
  - Opt-in ruleset flags: `--require-signatures`, `--require-linear-history`,
    `--required-status-check` (repeatable), `--no-strict-status-checks`,
    `--require-last-push-approval`, and `--require-thread-resolution` (#14).
  - Tag protection rulesets via `--protect-tags` and `--tag-pattern`
    (default `v*`) (#14).
- **Branch lifecycle hygiene:**
  - Audit `delete_branch_on_merge` and opt-in `--enable-delete-branch-on-merge`
    (honors `--dry-run`) (#13).
  - Report-only stale branch detection with `--stale-branch-days` (default `90`)
    and repeatable `--ignore-branch` glob exclusions (#13).
- **`CODEOWNERS` & repository security audits:**
  - Detect and validate `CODEOWNERS` files, interactive `--setup-codeowners`,
    and `--require-codeowners` ruleset integration (#2).
  - Audit `SECURITY.md`, secret scanning, secret scanning push protection,
    Dependabot alerts, Dependabot security updates, and GitHub Actions default
    workflow permissions; recorded in JSON and CSV manifests (#14).
- **CI, testing, and governance:**
  - GitHub Actions CI workflow across Python `3.10`, `3.11`, and `3.12` with a
    **90%** coverage gate (`fail_under = 90` in `pyproject.toml`) (#9, #13).
  - Weekly Dependabot config for `uv` and `github-actions` assigned to
    `@psenger` (#10).
  - Updated `README.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`,
    and added banner/social preview assets (PNG + editable SVG) (#18).

### Security
- Resolved all 12 open Dependabot alerts in `uv.lock`:
  - `urllib3` → `2.8.1`
  - `requests` → `2.34.2`
  - `pytest` → `9.2.0` (#20).
- Mocked authentication tests so the full test suite runs offline without
  requiring a real `GITHUB_TOKEN` (#13).

## [1.0.0] - 2025-12-17

### Added
- Initial release
- Audit repositories for existing branch protection rulesets
- Support for personal repos (`-u/--username`) and organization repos (`-o/--org`)
- Visibility filtering: `--visibility public|private|all`
- CSV manifest generation for review before applying changes
- Apply rulesets from CSV with `--from-csv`
- Dry-run mode (`--dry-run`) to preview changes
- Single repo testing (`-r/--repo`)
- Default ruleset configuration:
  - Blocks force pushes
  - Blocks branch deletion
  - Requires 1 PR approval
  - Owner bypasses all rules
- Skip archived and forked repositories automatically
- `--version` flag for version checking

### Security
- Read-only audit by default (no changes without explicit `--apply` or `--from-csv`)
- Token never stored to disk
- No external network calls except GitHub API

---

## Version History

| Version | Date       | Highlights |
|---------|------------|------------|
| 2.1.0   | 2027-01-02 | `required_status_checks` auditing, `integration_id` pinning, and CI workflow parity checks |
| 2.0.0   | 2027-01-01 | Python 3.10+, security & branch hygiene audits, tag protection, 90% CI coverage gate, 0 Dependabot alerts |
| 1.0.0   | 2025-12-17 | Initial release |

[Unreleased]: https://github.com/psenger/github-ruleset-auditor/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/psenger/github-ruleset-auditor/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/psenger/github-ruleset-auditor/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/psenger/github-ruleset-auditor/releases/tag/v1.0.0
