# Contributing to GitHub Ruleset Auditor

This guide is the operational contract for both **human developers** and
**AI coding agents** working in `github-ruleset-auditor`.

## Before you start

- Project overview and CLI usage: [README.md](./README.md)
- Ruleset customization guide: [docs/CUSTOMIZATION.md](./docs/CUSTOMIZATION.md)
- Code of conduct: [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)
- Security policy: [SECURITY.md](./SECURITY.md)
- Release procedure: [RELEASING.md](./RELEASING.md)
- Version history: [CHANGELOG.md](./CHANGELOG.md)
- Default reviewers: [.github/CODEOWNERS](./.github/CODEOWNERS) (`* @psenger`)

> Note: This repository does not currently have an `AGENTS.md` or `CLAUDE.md`.
> AI coding agents should follow this `CONTRIBUTING.md`.

## Raising issues and logging bugs

Use the templates in `.github/ISSUE_TEMPLATE/`:

- **Bug report:** [.github/ISSUE_TEMPLATE/bug_report.md](./.github/ISSUE_TEMPLATE/bug_report.md)
  — include reproduction steps, expected vs actual behavior, Python version,
  `github-ruleset-auditor --version`, and redacted output (never include tokens).
- **Feature request:** [.github/ISSUE_TEMPLATE/feature_request.md](./.github/ISSUE_TEMPLATE/feature_request.md)
  — include the problem statement, proposed CLI/API behavior, and acceptance
  criteria.
- **Security issues:** Do not open a public issue. Follow
  [SECURITY.md](./SECURITY.md).

## Feature and bug workflow

```mermaid
flowchart LR
  A["Issue / Bug Report"] --> B["Triage & @psenger feedback"]
  B --> C["Cut branch from main"]
  C --> D["Implement + mocked unit tests"]
  D --> E["Local pytest + 90% coverage gate"]
  E --> F["Open PR (Closes #N)"]
  F --> G["CI checks (Python 3.10–3.12) + Review"]
  G --> H["Merge to main"]
  H --> I["Delete branch & pull main"]
```

- **New feature:** Open an issue → confirm scope with `CODEOWNERS` (`@psenger`)
  → cut a `feature/<topic>` branch from `main` → implement with unit tests →
  open a PR referencing `Closes #<n>` → pass CI and review → merge.
- **Bug fix:** Log the bug → write a failing unit test that reproduces it →
  cut a `fix/<topic>` branch from `main` → fix and verify → open a PR
  referencing `Fixes #<n>` → pass CI and review → merge.

## Branching strategy, cutting branches, and commit conventions

- **Branching model:** **GitHub Flow** with a single long-lived branch: `main`.
- **Active GitHub protection:** Ruleset `default-branch-protection` (ID
  `11190063`, enforcement `active`) targets `~DEFAULT_BRANCH` and enforces
  `deletion`, `non_fast_forward`, and `pull_request` (1 approving review,
  dismiss stale reviews on push). `bypass_actors` currently grants `always`
  bypass to `RepositoryRole` `5` (Maintain).
- **Merge strategy (live GitHub settings):** Merge commit, squash merge, and
  rebase merge are all enabled on this repository.
- **Delete on merge (live GitHub setting):** Currently **`false`** on this
  repository — delete merged feature branches manually after merging (or enable
  `delete_branch_on_merge` in Settings).

### How to cut a branch

```bash
git checkout main
git fetch --prune
git pull --ff-only
git checkout -b feature/short-description
```

Branch prefixes used in this repository:

- `feature/<topic>` — new features or enhancements
- `fix/<topic>` — bug fixes
- `chore/<topic>` — maintenance, docs, CI, or dependency updates
- `hotfix/<version>` — urgent fixes branched from a release tag (see
  [RELEASING.md](./RELEASING.md))

### Commit message conventions

- Use present tense, imperative mood (e.g., `Add stale branch check`).
- Keep the first line under 72 characters.
- Reference issues when applicable (e.g., `Closes #5` or `Fix #12`).

## Getting started with development

### Prerequisites

- **Python:** `>=3.10` per [pyproject.toml](./pyproject.toml) (CI tests
  **3.10**, **3.11**, and **3.12**).
- **pip** (or `uv`) and **git**.
- Optional: GitHub CLI (`gh`) for read-only inspection and PR creation.

### Setup and local verification

```bash
git clone https://github.com/psenger/github-ruleset-auditor.git
cd github-ruleset-auditor

python -m pip install --upgrade pip
pip install -e ".[dev]"

pytest tests/ -v --cov=github_ruleset_auditor --cov-report=term-missing
```

### Opening a pull request

There is no `.github/PULL_REQUEST_TEMPLATE.md` yet. Include in your PR body:

- Issue link (`Closes #<n>` or `Fixes #<n>`)
- Concise summary of changes
- Test and coverage output from the command above
- Any behavioral notes, risks, or follow-ups

## Agentic SDLC

This repository does not currently contain an `AGENTS.md`, `CLAUDE.md`, or
`.agent-os/` directory. AI coding agents contributing here must follow this
`CONTRIBUTING.md`:

- **Autonomous actions (safe without extra approval):**
  - Read repository files, inspect git history, and run offline unit tests.
  - Edit code, tests, and docs strictly within the scope of the assigned issue
    on a feature branch.
- **Human / CODEOWNERS-gated actions (ask first):**
  - Creating/mutating GitHub issues, PRs, releases, tags, or repository settings.
  - Running `github-ruleset-auditor --apply` or `--enable-delete-branch-on-merge`
    against real repositories.
  - Weakening CI gates, removing bypass actors, or changing `CODEOWNERS`.
- **Lifecycle:** Inspect repo & issue → branch from `main` → implement →
  verify with offline `pytest --cov` → present summary → open PR after user
  confirmation.

## Specs and artifacts

- **No separate `specs/`, `rfcs/`, or `adr/` directory exists yet.** Requirements
  and design discussion live in GitHub issues (e.g., `#1`, `#5`, `#15`, `#16`).
- **Lifecycle:** Issue (`open` → triaged) → PR (draft / review) → merged to
  `main` → issue closed.
- **Committed vs gitignored** (see [.gitignore](./.gitignore)):
  - *Committed:* source code, tests, docs, `.github/` config, `uv.lock`, and
    images under `docs/images/`.
  - *Gitignored (never commit):* `.env*`, `ruleset_manifest_*.json`,
    `ruleset_manifest_*.csv`, `.coverage`, `.pytest_cache/`, `build/`, `dist/`,
    `*.egg-info/`, `.venv/`.

## Documentation layout and naming conventions

```text
.
├── README.md                  # Landing page, install, quick start, CLI reference
├── CONTRIBUTING.md            # Human + AI contributor contract (this file)
├── CODE_OF_CONDUCT.md         # Community participation standards
├── SECURITY.md                # Vulnerability reporting and security practices
├── CHANGELOG.md               # Keep a Changelog version history
├── RELEASING.md               # Release, tagging, PyPI, and rollback runbook
├── LICENSE                    # MIT license
├── .github/
│   ├── CODEOWNERS             # Default PR owner (@psenger)
│   ├── dependabot.yml         # Weekly uv + github-actions updates
│   ├── ISSUE_TEMPLATE/        # Bug report and feature request templates
│   └── workflows/ci.yml       # CI matrix (Python 3.10–3.12) + coverage gate
└── docs/
    ├── CUSTOMIZATION.md       # Deep ruleset customization guide
    └── images/                # README banner and social preview assets
```

- Root governance docs use `UPPERCASE.md`; topic guides under `docs/` use
  `UPPERCASE.md` or `kebab-case.md`.
- Keep each doc as a single source of truth — link out instead of duplicating
  [README.md](./README.md), [CHANGELOG.md](./CHANGELOG.md), or
  [RELEASING.md](./RELEASING.md).

## Testing, quality gates, and Definition of Done (DoD)

- **Testing style:** Offline **unit tests** using `pytest` and
  `unittest.mock.patch` (plus `tmp_path` for file I/O). Automated tests must
  never require a real `GITHUB_TOKEN` or make live network requests.
- **Local & CI command:**

```bash
pytest tests/ -v --cov=github_ruleset_auditor --cov-report=term-missing
```

- **Quality gates:**
  - CI runs on every push to `main` and every pull request via
    [.github/workflows/ci.yml](./.github/workflows/ci.yml) on Python `3.10`,
    `3.11`, and `3.12`.
  - **Coverage gate:** `fail_under = 90` in [pyproject.toml](./pyproject.toml)
    is enforced automatically by `pytest-cov` in CI.
  - No separate linter, formatter, or typechecker is configured in CI yet.

### Definition of Done (DoD)

- [ ] All tests pass offline via
      `pytest tests/ -v --cov=github_ruleset_auditor --cov-report=term-missing`.
- [ ] Total coverage meets or exceeds the **90%** gate (`fail_under = 90`).
- [ ] Documentation (`README.md`, `CONTRIBUTING.md`, or `docs/`) is updated for
      any new flags, behavior, or outputs.
- [ ] Changes are surgical and scoped strictly to the linked issue (one feature
      or fix per PR).
- [ ] No secrets, tokens, or generated `ruleset_manifest_*` files are staged.
- [ ] CI passes on all matrix versions before merge.

## Deployment, artifact storage, and distribution

- **Versioning:** Semantic Versioning (`MAJOR.MINOR.PATCH`), read from
  [pyproject.toml](./pyproject.toml) as the single source of truth.
- **Release process:** Manual release workflow documented in
  [RELEASING.md](./RELEASING.md) — update version & `CHANGELOG.md`, commit,
  create annotated git tag `vX.Y.Z`, push tags, and publish a GitHub Release.
- **Artifact storage & consumption:**
  - Source and tagged releases are hosted on **GitHub Releases** and installed
    via `pip install git+https://github.com/psenger/github-ruleset-auditor.git@vX.Y.Z`
    or a local clone.
  - There is no automated PyPI publish workflow in `.github/workflows/`; PyPI
    uploads are optional and manual (see [RELEASING.md](./RELEASING.md)).
- **Dependency updates:** Automated weekly via
  [.github/dependabot.yml](./.github/dependabot.yml) for `uv` and
  `github-actions`, assigned to `@psenger`.
