# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `1.x` (latest release / `main`) | Yes |
| `< 1.0` | No |

## Reporting a vulnerability

**Do not open a public GitHub issue for security vulnerabilities or leaked
tokens.**

1. Use GitHub's private vulnerability reporting on this repository
   ([Security → Advisories](https://github.com/psenger/github-ruleset-auditor/security/advisories/new))
   if enabled, or contact the repository owner (`@psenger`) privately.
2. Include a clear description, reproduction steps, affected version/commit,
   and potential impact.
3. Redact all personal access tokens, secrets, and private repository names.

You can expect an initial acknowledgment within 5 business days and updates as
a fix is evaluated and released.

## Security practices for users

- **Read-only by default:** Auditing never modifies repositories unless you
  explicitly pass `--apply`, `--from-csv`, `--setup-codeowners`, or
  `--enable-delete-branch-on-merge`.
- **Use least-privilege tokens:** Use `public_repo` for public-only audits; use
  `repo` only when auditing private repositories.
- **Keep tokens out of git:** Pass `GITHUB_TOKEN` via environment variable or
  `gh auth token` — never commit `.env` files or paste tokens into commands
  stored in logs.
- **Generated manifests:** `ruleset_manifest_*.json` and `ruleset_manifest_*.csv`
  are gitignored because they may contain repository names and URLs.
- **Preview changes first:** Always run with `--dry-run` before bulk updates.
