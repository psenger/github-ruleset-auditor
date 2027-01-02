<div align="center">

<img src="./docs/images/banner.png" alt="github-ruleset-auditor banner" width="100%" />

# github-ruleset-auditor

**Audit and enforce GitHub branch/tag rulesets, CODEOWNERS, branch hygiene, and repo security settings in bulk.**

[![CI](https://github.com/psenger/github-ruleset-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/psenger/github-ruleset-auditor/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Coverage gate 90%](https://img.shields.io/badge/coverage%20gate-90%25+-brightgreen.svg)](./pyproject.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

[Features](#features) • [Quick start](#quick-start) • [Command reference](#command-reference) • [Contributing](./CONTRIBUTING.md)

</div>

---

`github-ruleset-auditor` is a single-module Python CLI for maintainers and
security-minded teams managing multiple GitHub repositories. It audits your
repos in read-only mode, writes a reviewable JSON and CSV manifest, and lets
you apply modern GitHub Rulesets (plus optional tag protection and
`delete_branch_on_merge`) only to the repositories you choose.

## Features

- **Interactive HTML audit report:** Generates a standalone, zero-dependency
  HTML dashboard (`--html-report` or offline `--report-from-json`) with summary
  cards, search, sorting, filter pills, a collapsible **Tag & Remediation
  Guide**, and click-to-open remediation drawers with copyable, repo-specific
  commands.
- **Ruleset & branch protection auditing:** Checks default-branch rulesets
  (including org-level inherited rulesets via `includes_parents=true`), verifies
  `enforcement == "active"` and required rule completeness (`deletion`,
  `non_fast_forward`, `pull_request`), audits `required_status_checks`
  (presence, `strict_required_status_checks_policy`, contexts, and unpinned
  `integration_id` entries), checks CI parity against observed default-branch
  check runs (unrequired jobs, missing contexts, and `integration_id`
  mismatches), detects legacy branch protection, and checks tag protection
  rulesets.
- **Branch lifecycle hygiene:** Reports `delete_branch_on_merge` status (with
  opt-in `--enable-delete-branch-on-merge`) and flags stale non-default branches
  older than `--stale-branch-days` (report-only; never auto-deletes).
- **`CODEOWNERS` & repo security checks:** Validates `.github/CODEOWNERS`,
  `CODEOWNERS`, and `docs/CODEOWNERS` (with interactive setup), checks
  `SECURITY.md`, secret scanning, push protection, Dependabot alerts and
  security updates, and GitHub Actions default workflow permissions.
- **Safe bulk enforcement:** Read-only by default, skips archived and forked
  repos, supports `--dry-run`, single-repo testing (`-r/--repo`), and
  CSV-driven bulk applies (`--from-csv`).

## Quick start

### Prerequisites

- Python 3.10+ with `pip` (CI tests 3.10, 3.11, and 3.12)
- A GitHub token with `public_repo` (public repos) or `repo` (private/all) scope

### Install

```bash
git clone https://github.com/psenger/github-ruleset-auditor.git
cd github-ruleset-auditor
pip install .
```

### Run an audit (read-only)

```bash
export GITHUB_TOKEN=$(gh auth token)
github-ruleset-auditor -u YOUR_USERNAME
```

This scans your public repositories and writes timestamped
`ruleset_manifest_*.json` and `ruleset_manifest_*.csv` files in the current
directory (or `--output-dir`).

### Interactive HTML report

Add `--html-report` to also write a standalone, searchable, filterable HTML
report (`ruleset_report_*.html`) alongside the JSON and CSV manifests, or
rebuild one offline from any existing manifest (no `GITHUB_TOKEN` required).
Every issue pill is clickable and opens a **Remediation Drawer** with what it
means, its impact, and copy-ready single-repo commands; the collapsible **Tag &
Remediation Guide** lists every check in one reference table.

```bash
# Audit and generate JSON, CSV, and HTML
github-ruleset-auditor -u YOUR_USERNAME --html-report

# Rebuild an HTML report from an existing manifest (offline)
github-ruleset-auditor --report-from-json ruleset_manifest_*.json
```

<img src="./docs/images/html-report.png" alt="Interactive HTML audit report with Remediation Drawer open" width="100%" />

<img src="./docs/images/html-report-guide.png" alt="Expanded Tag and Remediation Guide inside the HTML report" width="100%" />

### Review and apply

1. Open the generated CSV and set `apply_protection` to `YES` or `NO` per repo.
2. Preview changes without writing to GitHub:

```bash
github-ruleset-auditor --from-csv ruleset_manifest_*.csv --dry-run
```

3. Apply rulesets to approved repositories:

```bash
github-ruleset-auditor --from-csv ruleset_manifest_*.csv
```

## What gets applied

| Rule | Owner / bypass actor | Everyone else |
|---|---|---|
| Push directly to default branch | Allowed (unless `--bypass-mode pull_request`) | Blocked |
| Merge PRs without approval | Allowed | Blocked (1 approval required) |
| Force push | Allowed | Blocked |
| Delete default branch | Allowed | Blocked |

Optional flags add signed commits (`--require-signatures`), linear history
(`--require-linear-history`), required CI checks (`--required-status-check`),
last-push approval (`--require-last-push-approval`), review thread resolution
(`--require-thread-resolution`), code owner review (`--require-codeowners`), and
release tag protection (`--protect-tags`).

## Command reference

```text
github-ruleset-auditor [OPTIONS]

Required (pick one):
  -u, --username USER               GitHub username (personal repos)
  -o, --org ORG                     GitHub organization
  -f, --from-csv FILE               Apply rulesets from a CSV manifest
  --report-from-json FILE           Generate an HTML report from a manifest JSON (offline)

Audit & filtering:
  -v, --visibility TYPE             public (default), private, or all
  -r, --repo NAME                   Process a single repository only
  --output-dir DIR                  Directory for JSON/CSV/HTML outputs (default: .)
  --html-report                     Also write a standalone HTML report alongside JSON/CSV
  --stale-branch-days N             Flag non-default branches older than N days (default: 90)
  --ignore-branch PATTERN           Branch name/glob to skip in stale checks (repeatable)

Enforcement & remediation:
  -a, --apply                       Create rulesets for unprotected repos
  -d, --dry-run                     Preview changes without modifying GitHub
  --bypass-mode MODE                always (default) or pull_request
  --setup-codeowners                Interactively create/update CODEOWNERS
  --require-codeowners              Enable require_code_owner_review if CODEOWNERS is valid
  --enable-delete-branch-on-merge   Enable auto-delete of head branches on PR merge
  --require-signatures              Require signed commits in created rulesets
  --require-linear-history          Require linear commit history in created rulesets
  --required-status-check CONTEXT   Required CI check context (repeatable)
  --required-status-check-integration-id ID
                                    Pin required checks to an integration ID (e.g., 15368 for github-actions)
  --no-strict-status-checks         Disable strict status check policy
  --require-last-push-approval      Require approval of the most recent push
  --require-thread-resolution       Require review thread resolution before merge
  --protect-tags                    Create a release tag protection ruleset if missing
  --tag-pattern PATTERN             Tag glob pattern for --protect-tags (default: v*)

General:
  -t, --token TOKEN                 GitHub token (or set GITHUB_TOKEN env var)
  --version                         Show version and exit
```

### Common recipes

```bash
# Audit all personal repos (public + private) and save manifests to ./reports
github-ruleset-auditor -u octocat --visibility all --output-dir ./reports

# Audit all repositories in a GitHub organization
github-ruleset-auditor -o my-org --visibility all

# Dry-run on a single repo with tag protection and branch auto-delete
github-ruleset-auditor -u octocat -r my-repo --apply --protect-tags --enable-delete-branch-on-merge --dry-run

# Enforce stricter branch ruleset (signed commits, linear history, CI checks, thread resolution)
github-ruleset-auditor -u octocat -r my-repo --apply \
  --bypass-mode pull_request \
  --require-signatures \
  --require-linear-history \
  --required-status-check "test (3.12)" \
  --required-status-check-integration-id 15368 \
  --require-last-push-approval \
  --require-thread-resolution

# Require CODEOWNERS review (only enabled when a valid CODEOWNERS file exists)
github-ruleset-auditor -u octocat -r my-repo --setup-codeowners --require-codeowners --apply

# Protect custom release tags (e.g., release-* instead of default v*)
github-ruleset-auditor -u octocat -r my-repo --protect-tags --tag-pattern "release-*" --apply

# Flag stale branches older than 30 days, ignoring develop and release/*
github-ruleset-auditor -u octocat --stale-branch-days 30 --ignore-branch develop --ignore-branch "release/*"

# Enable automatic deletion of merged PR branches across all repos (preview first)
github-ruleset-auditor -u octocat --visibility all --enable-delete-branch-on-merge --dry-run

# Review CSV manifest, then apply only rows marked YES
github-ruleset-auditor --from-csv ruleset_manifest_20270101_120000.csv --dry-run
github-ruleset-auditor --from-csv ruleset_manifest_20270101_120000.csv
```

## Limitations

- Skips archived and forked repositories automatically.
- Does not overwrite existing rulesets or auto-delete stale branches.
- Creating rulesets or changing repo settings requires admin permissions.
- Personal repositories use `RepositoryRole` `5` (Maintain) as the default
  bypass actor; see [Issue #16](https://github.com/psenger/github-ruleset-auditor/issues/16).
- CI parity compares ruleset `required_status_checks` against check runs
  observed on the repository's default branch (when `.github/workflows/`
  contains YAML workflow files).
- Plan-dependent `copilot_code_review` and `code_scanning` rules are not
  implemented; see [Issue #15](https://github.com/psenger/github-ruleset-auditor/issues/15).

## Documentation

- [docs/AUDIT_TAGS.md](./docs/AUDIT_TAGS.md) — reference for every HTML report tag, impact, and remediation command
- [docs/CUSTOMIZATION.md](./docs/CUSTOMIZATION.md) — customizing ruleset payloads
- [CONTRIBUTING.md](./CONTRIBUTING.md) — workflow, branching, tests, and 90% coverage gate
- [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md) — community participation standards
- [SECURITY.md](./SECURITY.md) — private vulnerability reporting and token practices
- [RELEASING.md](./RELEASING.md) — versioning, tagging, and GitHub Releases
- [CHANGELOG.md](./CHANGELOG.md) — release history

## Development

```bash
pip install -e ".[dev]"
pytest tests/ -v --cov=github_ruleset_auditor --cov-report=term-missing
```

All tests run offline using mocks and must meet the **90%** coverage gate
configured in [pyproject.toml](./pyproject.toml).

## License

MIT — see [LICENSE](./LICENSE).

---

<div align="center">

**Keep your GitHub repositories protected, tidy, and auditable.**

[Report Bug](https://github.com/psenger/github-ruleset-auditor/issues/new?template=bug_report.md) • [Request Feature](https://github.com/psenger/github-ruleset-auditor/issues/new?template=feature_request.md) • [Contributing](./CONTRIBUTING.md)

</div>
