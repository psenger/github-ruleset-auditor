# Audit Tags & Remediation Guide

Reference for every issue tag shown in the interactive HTML report generated
by `github-ruleset-auditor` (`--html-report` or `--report-from-json`).

`ISSUE_TAG_DOCS` in [`github_ruleset_auditor.py`](../github_ruleset_auditor.py)
is the single source of truth for the HTML guide, hover tooltips, and
remediation drawer commands. Unit tests fail if a new emitted tag is missing
from `ISSUE_TAG_DOCS` or if a key in `ISSUE_TAG_DOCS` is missing from this
document.

## Known CLI remediation gaps

- `--protect-tags` / `--tag-pattern` are currently wired into full-scan mode
  (`process_repos()`), not single-repo mode (`-r/--repo`). Use the `gh api`
  command below for a single repository.
- `secret_scanning`, `secret_scanning_push_protection`, `dependabot_alerts`,
  `dependabot_security_updates`, and `SECURITY.md` are report-only in the CLI
  and are remediated via `gh api` or GitHub Settings.

## Summary table

| Tag key | Label | Severity | What it means |
|---|---|---|---|
| `no-ruleset` | No ruleset | `bad` | No GitHub Ruleset targets this repository's default branch. |
| `inactive-ruleset` | Inactive ruleset | `bad` | A default-branch ruleset exists, but its enforcement is set to disabled or evaluate instead of active. |
| `missing-rules` | Missing rules | `bad` | The active ruleset is missing one or more core rules (deletion, non_fast_forward, or pull_request). |
| `no-secret-scanning` | Secret scanning off | `bad` | GitHub secret scanning is disabled for this repository. |
| `no-push-protection` | Push protection off | `bad` | Secret scanning push protection is disabled. |
| `no-dependabot-alerts` | Dependabot alerts off | `bad` | GitHub Dependabot vulnerability alerts are disabled. |
| `no-dependabot-updates` | Dependabot updates off | `warn` | Dependabot automated security update PRs are disabled. |
| `no-codeowners` | Missing CODEOWNERS | `warn` | No CODEOWNERS file was found at .github/CODEOWNERS, CODEOWNERS, or docs/CODEOWNERS. |
| `codeowners-error` | CODEOWNERS error | `bad` | GitHub reported syntax or ownership validation errors in the CODEOWNERS file. |
| `no-security-md` | Missing SECURITY.md | `warn` | No SECURITY.md policy was found in the repository root, .github/, or docs/. |
| `no-tag-ruleset` | No tag ruleset | `muted` | No active tag protection ruleset covers release tags (such as refs/tags/v*). |
| `ci-gaps` | CI check gap | `warn` | Observed CI workflow check runs are not required by the ruleset, or required checks were not observed. |
| `no-delete-on-merge` | Auto-delete branch off | `muted` | delete_branch_on_merge is disabled on the repository. |
| `stale-branches` | Stale branches | `warn` | One or more non-default branches have had no commits past the stale-branch threshold (default 90 days). |
| `error` | Audit error | `bad` | An API request failed while checking this repository. |

## Details and remediation

### `no-ruleset` - No ruleset

- **Severity:** `bad`
- **What it means:** No GitHub Ruleset targets this repository's default branch.
- **Impact:** Anyone with write access can force-push, delete the default branch, or bypass pull request reviews.
- **How to remediate:** Preview with --dry-run, then run with --apply. Optional flags: --require-codeowners, --require-signatures, --require-linear-history, --required-status-check CONTEXT, --required-status-check-integration-id 15368, --require-last-push-approval, --require-thread-resolution, --bypass-mode pull_request.

```bash
export GITHUB_TOKEN=$(gh auth token)
# Preview
github-ruleset-auditor {target_flag} {owner} -r {repo} --apply --require-codeowners --enable-delete-branch-on-merge --dry-run
# Apply
github-ruleset-auditor {target_flag} {owner} -r {repo} --apply --require-codeowners --enable-delete-branch-on-merge
```

### `inactive-ruleset` - Inactive ruleset

- **Severity:** `bad`
- **What it means:** A default-branch ruleset exists, but its enforcement is set to disabled or evaluate instead of active.
- **Impact:** Rules are not enforced on pushes or merges, giving a false sense of protection.
- **How to remediate:** Set the ruleset enforcement to active in Settings > Rules > Rulesets or via the GitHub API.

```bash
gh api repos/{full_name}/rulesets
```

### `missing-rules` - Missing rules

- **Severity:** `bad`
- **What it means:** The active ruleset is missing one or more core rules (deletion, non_fast_forward, or pull_request).
- **Impact:** Specific protections such as blocking force-pushes or requiring PR approvals are unenforced.
- **How to remediate:** Edit the ruleset in Settings > Rules > Rulesets to enable the missing rule types.

```bash
gh api repos/{full_name}/rulesets
```

### `no-secret-scanning` - Secret scanning off

- **Severity:** `bad`
- **What it means:** GitHub secret scanning is disabled for this repository.
- **Impact:** Leaked API keys, tokens, or credentials committed to git history will not trigger alerts.
- **How to remediate:** Enable secret scanning under Settings > Code security (report-only in the CLI).

```bash
gh api -X PATCH repos/{full_name} -f security_and_analysis[secret_scanning][status]=enabled
```

### `no-push-protection` - Push protection off

- **Severity:** `bad`
- **What it means:** Secret scanning push protection is disabled.
- **Impact:** Known secret formats are allowed to enter git history instead of being blocked on push.
- **How to remediate:** Enable push protection under Settings > Code security (requires secret scanning enabled; report-only in the CLI).

```bash
gh api -X PATCH repos/{full_name} -f security_and_analysis[secret_scanning_push_protection][status]=enabled
```

### `no-dependabot-alerts` - Dependabot alerts off

- **Severity:** `bad`
- **What it means:** GitHub Dependabot vulnerability alerts are disabled.
- **Impact:** Known CVEs in dependencies will not be reported.
- **How to remediate:** Enable Dependabot alerts under Settings > Code security (report-only in the CLI).

```bash
gh api -X PUT repos/{full_name}/vulnerability-alerts
```

### `no-dependabot-updates` - Dependabot updates off

- **Severity:** `warn`
- **What it means:** Dependabot automated security update PRs are disabled.
- **Impact:** Vulnerable dependencies require manual version bumps and PRs.
- **How to remediate:** Enable Dependabot security updates under Settings > Code security (report-only in the CLI).

```bash
gh api -X PATCH repos/{full_name} -f security_and_analysis[dependabot_security_updates][status]=enabled
```

### `no-codeowners` - Missing CODEOWNERS

- **Severity:** `warn`
- **What it means:** No CODEOWNERS file was found at .github/CODEOWNERS, CODEOWNERS, or docs/CODEOWNERS.
- **Impact:** GitHub cannot auto-request owner reviews or enforce require_code_owner_review.
- **How to remediate:** Run with --setup-codeowners to interactively create .github/CODEOWNERS (or add --require-codeowners --apply if also creating a ruleset).

```bash
export GITHUB_TOKEN=$(gh auth token)
github-ruleset-auditor {target_flag} {owner} -r {repo} --setup-codeowners
```

### `codeowners-error` - CODEOWNERS error

- **Severity:** `bad`
- **What it means:** GitHub reported syntax or ownership validation errors in the CODEOWNERS file.
- **Impact:** Affected rules may be ignored during review assignment and branch protection checks.
- **How to remediate:** Fix the reported lines in CODEOWNERS and re-run the audit to confirm zero errors.

```bash
gh api repos/{full_name}/codeowners/errors
```

### `no-security-md` - Missing SECURITY.md

- **Severity:** `warn`
- **What it means:** No SECURITY.md policy was found in the repository root, .github/, or docs/.
- **Impact:** External reporters lack clear instructions for privately disclosing vulnerabilities.
- **How to remediate:** Add SECURITY.md documenting supported versions and how to report vulnerabilities privately (report-only in the CLI).

```bash
# Open the repo in your browser, then go to Security > Security policy > Start setup
gh repo view {full_name} --web
# Direct URL: {html_url}/security/policy
```

### `no-tag-ruleset` - No tag ruleset

- **Severity:** `muted`
- **What it means:** No active tag protection ruleset covers release tags (such as refs/tags/v*).
- **Impact:** Release tags can be moved or deleted, risking tampered or broken releases.
- **How to remediate:** Create an active tag ruleset targeting refs/tags/v* (customize with --tag-pattern). Note: --protect-tags runs in full-scan mode today; for a single repo use the API command below.

```bash
export GITHUB_TOKEN=$(gh auth token)
# Full scan (dry-run)
github-ruleset-auditor {target_flag} {owner} --protect-tags --tag-pattern "{tag_pattern}" --dry-run
# Single repo via API
gh api -X POST repos/{full_name}/rulesets --input - <<< '{"name":"release-tag-protection","target":"tag","enforcement":"active","conditions":{"ref_name":{"include":["refs/tags/{tag_pattern}"],"exclude":[]}},"rules":[{"type":"deletion"},{"type":"non_fast_forward"}]}'
```

### `ci-gaps` - CI check gap

- **Severity:** `warn`
- **What it means:** Observed CI workflow check runs are not required by the ruleset, or required checks were not observed.
- **Impact:** Pull requests may merge even if failing or skipped CI jobs are not enforced.
- **How to remediate:** Inspect check-run names on the default branch, then require them with --required-status-check CONTEXT and --required-status-check-integration-id 15368 (for new rulesets) or edit the existing ruleset.

```bash
gh api repos/{full_name}/commits/{default_branch}/check-runs --jq '.check_runs[].name'
# When creating a new ruleset:
github-ruleset-auditor {target_flag} {owner} -r {repo} --apply --required-status-check "{check_name}" --required-status-check-integration-id 15368 --dry-run
```

### `no-delete-on-merge` - Auto-delete branch off

- **Severity:** `muted`
- **What it means:** delete_branch_on_merge is disabled on the repository.
- **Impact:** Merged PR branches accumulate over time, adding clutter and stale-branch noise.
- **How to remediate:** Preview and enable delete_branch_on_merge with --enable-delete-branch-on-merge (or gh repo edit). Caution: GitHub deletes any merged PR head branch unless it is the default branch or protected from deletion. If you use promotion branches (for example, development -> stage -> main), protect those branches with a deletion ruleset first or leave this disabled.

```bash
export GITHUB_TOKEN=$(gh auth token)
# Preview
github-ruleset-auditor {target_flag} {owner} -r {repo} --enable-delete-branch-on-merge --dry-run
# Apply
github-ruleset-auditor {target_flag} {owner} -r {repo} --enable-delete-branch-on-merge
```

### `stale-branches` - Stale branches

- **Severity:** `warn`
- **What it means:** One or more non-default branches have had no commits past the stale-branch threshold (default 90 days).
- **Impact:** Old branches drift from the default branch and obscure active work.
- **How to remediate:** Review and manually delete obsolete branches (the auditor never deletes branches automatically).

```bash
gh api repos/{full_name}/branches --jq '.[].name'
```

### `error` - Audit error

- **Severity:** `bad`
- **What it means:** An API request failed while checking this repository.
- **Impact:** One or more status checks could not be verified and may be incomplete.
- **How to remediate:** Confirm token scopes and repository access, then re-audit the single repository.

```bash
github-ruleset-auditor {target_flag} {owner} -r {repo}
```
