#!/usr/bin/env python3
"""
GitHub Ruleset Auditor

Audit and enforce branch protection rules across all your GitHub repositories
using the modern Rulesets API (not legacy branch protection).

Features:
1. Fetch repositories for a GitHub user/org (public, private, or all)
2. Check if a default branch ruleset exists
3. Create a manifest of all repos and their ruleset status
4. Optionally apply rulesets to repos that don't have them

The ruleset:
- Adds YOU as a bypass actor (full freedom for you)
- Blocks force pushes and branch deletion
- Requires PRs from other contributors (with your approval)
- Protects against leaked CI tokens

Requirements:
    pip install requests

Usage:
    export GITHUB_TOKEN="your_personal_access_token"

    # Audit public repos only (default)
    github-ruleset-auditor -u YOUR_USERNAME

    # Audit private repos only
    github-ruleset-auditor -u YOUR_USERNAME --visibility private

    # Audit all repos (public + private)
    github-ruleset-auditor -u YOUR_USERNAME --visibility all

    # Apply rulesets (with dry-run)
    github-ruleset-auditor -u YOUR_USERNAME --apply --dry-run
"""

import os
import sys
import json
import csv
import base64
import fnmatch
import argparse
from datetime import datetime, timezone
from typing import Optional
from importlib.metadata import version, PackageNotFoundError

import requests

# Version is read from pyproject.toml (single source of truth)
try:
    __version__ = version("github-ruleset-auditor")
except PackageNotFoundError:
    # Package not installed (running directly from source)
    __version__ = "dev"


class GitHubRulesetAuditor:
    REQUIRED_RULE_TYPES = ("deletion", "non_fast_forward", "pull_request")
    GITHUB_ACTIONS_INTEGRATION_ID = 15368
    CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")
    SECURITY_MD_PATHS = (".github/SECURITY.md", "SECURITY.md", "docs/SECURITY.md")

    def __init__(self, token: str):
        self.token = token
        self.base_url = "https://api.github.com"
        self.headers = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github.v3+json",
        }
        self.manifest = []
        self.authenticated_user = None
        self.authenticated_user_id = None

    def get_authenticated_user(self) -> dict:
        """Get the authenticated user's info (for bypass actor)."""
        if self.authenticated_user:
            return self.authenticated_user

        url = f"{self.base_url}/user"
        response = requests.get(url, headers=self.headers)

        if response.status_code != 200:
            print(f"Error getting authenticated user: {response.status_code} - {response.text}")
            sys.exit(1)

        self.authenticated_user = response.json()
        self.authenticated_user_id = self.authenticated_user["id"]
        print(f"Authenticated as: {self.authenticated_user['login']} (ID: {self.authenticated_user_id})")
        return self.authenticated_user

    def get_repos(self, username: Optional[str] = None, org: Optional[str] = None,
                  visibility: str = "public") -> list:
        """Fetch repositories for a user or organization.

        Args:
            username: GitHub username (for personal repos)
            org: GitHub organization name
            visibility: Filter by visibility - 'public', 'private', or 'all'
        """
        repos = []
        page = 1
        per_page = 100

        # Map visibility to API type parameter
        # For orgs: public, private, all
        # For users: public, private, all (but API uses 'owner' for authenticated user's repos)
        if org:
            url = f"{self.base_url}/orgs/{org}/repos"
            api_type = visibility if visibility != "all" else "all"
        else:
            url = f"{self.base_url}/users/{username}/repos"
            api_type = visibility if visibility != "all" else "all"

        params = {"type": api_type, "per_page": per_page}

        visibility_label = visibility if visibility != "all" else "all (public + private)"
        print(f"\nFetching {visibility_label} repositories for {'org: ' + org if org else 'user: ' + username}...")

        while True:
            params["page"] = page
            response = requests.get(url, headers=self.headers, params=params)

            if response.status_code != 200:
                print(f"Error fetching repos: {response.status_code} - {response.text}")
                sys.exit(1)

            page_repos = response.json()
            if not page_repos:
                break

            # Filter based on visibility and exclude archived/forked repos
            filtered_repos = []
            for r in page_repos:
                is_private = r.get("private", False)
                is_archived = r.get("archived", False)
                is_fork = r.get("fork", False)

                # Skip archived and forked repos always
                if is_archived or is_fork:
                    continue

                # Apply visibility filter
                if visibility == "public" and is_private:
                    continue
                if visibility == "private" and not is_private:
                    continue
                # visibility == "all" includes both

                filtered_repos.append(r)

            repos.extend(filtered_repos)

            skipped = len(page_repos) - len(filtered_repos)
            forked = sum(1 for r in page_repos if r.get("fork", False))
            archived = sum(1 for r in page_repos if r.get("archived", False))
            print(f"  Page {page}: {len(filtered_repos)} repos (skipped {archived} archived, {forked} forked)")
            page += 1

        print(f"Total eligible repositories: {len(repos)}")
        return repos

    def get_repo_rulesets(self, owner: str, repo: str, includes_parents: bool = True) -> list:
        """Get all rulesets for a repository.

        Args:
            owner: Repository owner (user or org)
            repo: Repository name
            includes_parents: Include organization-level inherited rulesets
        """
        url = f"{self.base_url}/repos/{owner}/{repo}/rulesets"
        params = {"includes_parents": "true"} if includes_parents else {}
        response = requests.get(url, headers=self.headers, params=params)

        if response.status_code == 200:
            return response.json()
        elif response.status_code == 404:
            return []
        else:
            return {"error": f"{response.status_code}: {response.text}"}

    def get_legacy_branch_protection(self, owner: str, repo: str, branch: str) -> dict:
        """Check whether classic (legacy) branch protection is configured."""
        url = f"{self.base_url}/repos/{owner}/{repo}/branches/{branch}/protection"
        response = requests.get(url, headers=self.headers)

        if response.status_code == 200:
            return {"has_legacy_protection": True, "details": response.json()}
        elif response.status_code == 404:
            return {"has_legacy_protection": False}
        else:
            return {"has_legacy_protection": None, "error": f"{response.status_code}: {response.text}"}

    def check_security_and_analysis(self, owner: str, repo: str, repo_data: Optional[dict] = None) -> dict:
        """Read secret scanning, push protection, and Dependabot security updates status."""
        sa = repo_data.get("security_and_analysis") if repo_data is not None and "security_and_analysis" in repo_data else None
        if repo_data is None or "security_and_analysis" not in repo_data:
            url = f"{self.base_url}/repos/{owner}/{repo}"
            response = requests.get(url, headers=self.headers)
            if response.status_code != 200:
                return {
                    "secret_scanning": None,
                    "secret_scanning_push_protection": None,
                    "dependabot_security_updates": None,
                    "error": f"{response.status_code}: {response.text}",
                }
            sa = response.json().get("security_and_analysis")

        if not isinstance(sa, dict):
            return {
                "secret_scanning": None,
                "secret_scanning_push_protection": None,
                "dependabot_security_updates": None,
                "error": None,
            }

        def _status(key: str) -> Optional[bool]:
            entry = sa.get(key)
            if isinstance(entry, dict) and "status" in entry:
                return entry["status"] == "enabled"
            return None

        return {
            "secret_scanning": _status("secret_scanning"),
            "secret_scanning_push_protection": _status("secret_scanning_push_protection"),
            "dependabot_security_updates": _status("dependabot_security_updates"),
            "error": None,
        }

    def check_dependabot_alerts(self, owner: str, repo: str) -> dict:
        """Check whether Dependabot vulnerability alerts are enabled."""
        url = f"{self.base_url}/repos/{owner}/{repo}/vulnerability-alerts"
        response = requests.get(url, headers=self.headers)
        if response.status_code == 204:
            return {"dependabot_alerts": True, "error": None}
        elif response.status_code == 404:
            return {"dependabot_alerts": False, "error": None}
        return {"dependabot_alerts": None, "error": f"{response.status_code}: {response.text}"}

    def check_actions_workflow_permissions(self, owner: str, repo: str) -> dict:
        """Check default GitHub Actions workflow permissions for a repository."""
        url = f"{self.base_url}/repos/{owner}/{repo}/actions/permissions/workflow"
        response = requests.get(url, headers=self.headers)
        if response.status_code == 200:
            data = response.json()
            return {
                "default_workflow_permissions": data.get("default_workflow_permissions"),
                "can_approve_pull_request_reviews": data.get("can_approve_pull_request_reviews"),
                "error": None,
            }
        return {
            "default_workflow_permissions": None,
            "can_approve_pull_request_reviews": None,
            "error": f"{response.status_code}: {response.text}",
        }

    def check_security_md(self, owner: str, repo: str) -> dict:
        """Check whether a SECURITY.md file exists in standard locations."""
        for path in self.SECURITY_MD_PATHS:
            url = f"{self.base_url}/repos/{owner}/{repo}/contents/{path}"
            response = requests.get(url, headers=self.headers)
            if response.status_code == 200:
                return {"has_security_md": True, "security_md_path": path, "error": None}
            elif response.status_code == 404:
                continue
            else:
                return {
                    "has_security_md": None,
                    "security_md_path": None,
                    "error": f"{response.status_code}: {response.text}",
                }
        return {"has_security_md": False, "security_md_path": None, "error": None}

    def check_delete_branch_on_merge(self, owner: str, repo: str, repo_data: Optional[dict] = None) -> dict:
        """Check whether delete_branch_on_merge is enabled on a repository.

        Uses repo_data when the field is already present; otherwise fetches
        GET /repos/{owner}/{repo}.
        """
        if repo_data is not None and "delete_branch_on_merge" in repo_data:
            return {"delete_branch_on_merge": bool(repo_data["delete_branch_on_merge"]), "error": None}

        url = f"{self.base_url}/repos/{owner}/{repo}"
        response = requests.get(url, headers=self.headers)
        if response.status_code == 200:
            data = response.json()
            value = data.get("delete_branch_on_merge")
            return {"delete_branch_on_merge": bool(value) if value is not None else None, "error": None}
        return {"delete_branch_on_merge": None, "error": f"{response.status_code}: {response.text}"}

    def enable_delete_branch_on_merge(self, owner: str, repo: str) -> dict:
        """Enable automatic deletion of head branches on PR merge."""
        url = f"{self.base_url}/repos/{owner}/{repo}"
        response = requests.patch(
            url,
            headers=self.headers,
            json={"delete_branch_on_merge": True},
        )
        if response.status_code == 200:
            return {"success": True, "delete_branch_on_merge": bool(response.json().get("delete_branch_on_merge", True))}
        return {"success": False, "error": f"{response.status_code}: {response.text}"}

    def get_repo_branches(self, owner: str, repo: str):
        """Fetch all branches for a repository (paginated)."""
        branches = []
        page = 1
        url = f"{self.base_url}/repos/{owner}/{repo}/branches"

        while True:
            response = requests.get(url, headers=self.headers, params={"per_page": 100, "page": page})
            if response.status_code != 200:
                return {"error": f"{response.status_code}: {response.text}"}

            page_branches = response.json()
            if not page_branches:
                break

            branches.extend(page_branches)
            if len(page_branches) < 100:
                break
            page += 1

        return branches

    def get_commit_date(self, owner: str, repo: str, sha: str) -> Optional[str]:
        """Fetch the ISO-8601 committer (or author) date for a commit SHA."""
        url = f"{self.base_url}/repos/{owner}/{repo}/commits/{sha}"
        response = requests.get(url, headers=self.headers)
        if response.status_code != 200:
            return None

        commit_info = response.json().get("commit", {})
        return (
            commit_info.get("committer", {}).get("date")
            or commit_info.get("author", {}).get("date")
        )

    def check_stale_branches(
        self,
        owner: str,
        repo: str,
        default_branch: str,
        stale_days: int = 90,
        ignore_patterns: Optional[list] = None,
        now: Optional[datetime] = None,
    ) -> dict:
        """Detect non-default branches whose latest commit is older than stale_days.

        Report-only: never deletes branches.
        """
        branches = self.get_repo_branches(owner, repo)
        if isinstance(branches, dict) and "error" in branches:
            return {"stale_branches": [], "stale_branch_count": None, "error": branches["error"]}

        patterns = ignore_patterns or []
        reference_time = now or datetime.now(timezone.utc)
        stale_branches = []

        for branch in branches:
            branch_name = branch.get("name", "")
            if not branch_name or branch_name == default_branch:
                continue
            if any(fnmatch.fnmatch(branch_name, pat) for pat in patterns):
                continue

            sha = branch.get("commit", {}).get("sha")
            if not sha:
                continue

            commit_date_str = self.get_commit_date(owner, repo, sha)
            if not commit_date_str:
                continue

            commit_dt = datetime.fromisoformat(commit_date_str.replace("Z", "+00:00"))
            age_days = (reference_time - commit_dt).days
            if age_days >= stale_days:
                stale_branches.append({
                    "name": branch_name,
                    "sha": sha,
                    "last_commit_date": commit_date_str,
                    "days_since_last_commit": age_days,
                    "protected": bool(branch.get("protected", False)),
                })

        stale_branches.sort(key=lambda b: b["days_since_last_commit"], reverse=True)
        return {
            "stale_branches": stale_branches,
            "stale_branch_count": len(stale_branches),
            "error": None,
        }

    def check_codeowners(self, owner: str, repo: str) -> dict:
        """Detect and validate a repository's CODEOWNERS file."""
        found_path = None
        found_sha = None

        for path in self.CODEOWNERS_PATHS:
            url = f"{self.base_url}/repos/{owner}/{repo}/contents/{path}"
            response = requests.get(url, headers=self.headers)
            if response.status_code == 200:
                found_path = path
                found_sha = response.json().get("sha")
                break
            elif response.status_code == 404:
                continue
            else:
                return {
                    "has_codeowners": None,
                    "codeowners_path": None,
                    "codeowners_errors": [],
                    "sha": None,
                    "error": f"{response.status_code}: {response.text}",
                }

        if not found_path:
            return {
                "has_codeowners": False,
                "codeowners_path": None,
                "codeowners_errors": [],
                "sha": None,
                "error": None,
            }

        errors_url = f"{self.base_url}/repos/{owner}/{repo}/codeowners/errors"
        errors_resp = requests.get(errors_url, headers=self.headers)
        codeowners_errors = []
        if errors_resp.status_code == 200:
            codeowners_errors = errors_resp.json().get("errors", [])

        return {
            "has_codeowners": True,
            "codeowners_path": found_path,
            "codeowners_errors": codeowners_errors,
            "sha": found_sha,
            "error": None,
        }

    @staticmethod
    def build_codeowners_content(default_owners: str, path_rules: Optional[list] = None) -> str:
        """Build a formatted CODEOWNERS file string.

        Args:
            default_owners: Space-separated GitHub handles (e.g. '@octocat' or '@org/team')
            path_rules: Optional list of (pattern, owners) tuples
        """
        owners = default_owners.strip()
        if not owners:
            raise ValueError("At least one default owner is required")

        lines = [
            "# Generated by github-ruleset-auditor",
            f"* {owners}",
        ]
        for pattern, rule_owners in (path_rules or []):
            pattern = pattern.strip()
            rule_owners = rule_owners.strip()
            if pattern and rule_owners:
                lines.append(f"{pattern} {rule_owners}")
        return "\n".join(lines) + "\n"

    def create_or_update_codeowners(
        self,
        owner: str,
        repo: str,
        content: str,
        default_branch: str = "main",
        target_path: str = ".github/CODEOWNERS",
        existing_sha: Optional[str] = None,
        create_pr: bool = False,
        branch_name: str = "chore/add-codeowners",
    ) -> dict:
        """Create or update CODEOWNERS via the GitHub Contents API (directly or via PR)."""
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        commit_message = "chore: update CODEOWNERS" if existing_sha else "chore: add CODEOWNERS"

        commit_branch = default_branch
        if create_pr:
            ref_url = f"{self.base_url}/repos/{owner}/{repo}/git/ref/heads/{default_branch}"
            ref_resp = requests.get(ref_url, headers=self.headers)
            if ref_resp.status_code != 200:
                return {"success": False, "error": f"Failed to read base branch ref: {ref_resp.status_code}: {ref_resp.text}"}
            base_sha = ref_resp.json()["object"]["sha"]

            create_ref_url = f"{self.base_url}/repos/{owner}/{repo}/git/refs"
            create_ref_resp = requests.post(
                create_ref_url,
                headers=self.headers,
                json={"ref": f"refs/heads/{branch_name}", "sha": base_sha},
            )
            if create_ref_resp.status_code not in (200, 201):
                return {"success": False, "error": f"Failed to create branch: {create_ref_resp.status_code}: {create_ref_resp.text}"}
            commit_branch = branch_name

        contents_url = f"{self.base_url}/repos/{owner}/{repo}/contents/{target_path}"
        payload = {
            "message": commit_message,
            "content": encoded,
            "branch": commit_branch,
        }
        if existing_sha:
            payload["sha"] = existing_sha

        put_resp = requests.put(contents_url, headers=self.headers, json=payload)
        if put_resp.status_code not in (200, 201):
            return {"success": False, "error": f"{put_resp.status_code}: {put_resp.text}"}

        if not create_pr:
            return {"success": True, "mode": "direct", "path": target_path, "response": put_resp.json()}

        pr_url = f"{self.base_url}/repos/{owner}/{repo}/pulls"
        pr_resp = requests.post(
            pr_url,
            headers=self.headers,
            json={
                "title": "Add CODEOWNERS",
                "head": branch_name,
                "base": default_branch,
                "body": "Adds/updates CODEOWNERS via `github-ruleset-auditor`.",
            },
        )
        if pr_resp.status_code not in (200, 201):
            return {"success": False, "error": f"File committed to {branch_name}, but PR creation failed: {pr_resp.status_code}: {pr_resp.text}"}

        return {"success": True, "mode": "pr", "path": target_path, "pr_url": pr_resp.json().get("html_url")}

    def prompt_setup_codeowners(
        self,
        owner: str,
        repo: str,
        default_branch: str,
        codeowners_status: Optional[dict] = None,
        dry_run: bool = False,
    ) -> dict:
        """Interactively prompt the user to create or update CODEOWNERS."""
        print(f"\nInteractive CODEOWNERS setup for {owner}/{repo}")
        print("-" * 70)
        default_suggestion = f"@{owner}"
        owners_input = input(f"Default owner(s) [{default_suggestion}]: ").strip()
        default_owners = owners_input or default_suggestion

        path_rules = []
        print("Add optional path rules (leave path blank to finish):")
        while True:
            pattern = input("  Path pattern (e.g. /src/): ").strip()
            if not pattern:
                break
            rule_owners = input(f"  Owners for {pattern} [{default_owners}]: ").strip() or default_owners
            path_rules.append((pattern, rule_owners))

        content = self.build_codeowners_content(default_owners, path_rules)
        target_path = (codeowners_status or {}).get("codeowners_path") or ".github/CODEOWNERS"
        existing_sha = (codeowners_status or {}).get("sha")

        print(f"\nPreview of {target_path}:")
        print("-" * 40)
        print(content.rstrip())
        print("-" * 40)

        confirm = input("Write this CODEOWNERS file? [y/N]: ").strip().lower()
        if confirm not in ("y", "yes"):
            print("Skipped CODEOWNERS update.")
            return {"success": False, "skipped": True}

        mode = input("Delivery mode - [d]irect commit or [p]ull request? [d/p]: ").strip().lower()
        create_pr = mode in ("p", "pr", "pull", "pull request")

        if dry_run:
            action = "open a PR" if create_pr else f"commit directly to {default_branch}"
            print(f"[DRY RUN] Would {action} for {target_path}")
            return {"success": True, "dry_run": True, "mode": "pr" if create_pr else "direct", "path": target_path}

        return self.create_or_update_codeowners(
            owner=owner,
            repo=repo,
            content=content,
            default_branch=default_branch,
            target_path=target_path,
            existing_sha=existing_sha,
            create_pr=create_pr,
        )

    def get_ruleset_details(self, owner: str, repo: str, ruleset_id: int) -> dict:
        """Get full details of a specific ruleset (including conditions)."""
        url = f"{self.base_url}/repos/{owner}/{repo}/rulesets/{ruleset_id}"
        response = requests.get(url, headers=self.headers)

        if response.status_code == 200:
            return response.json()
        else:
            return {"error": f"{response.status_code}: {response.text}"}

    @staticmethod
    def _parse_required_status_checks(rules: list) -> dict:
        """Extract required_status_checks audit details from a ruleset's rules list."""
        for rule in rules:
            if isinstance(rule, dict) and rule.get("type") == "required_status_checks":
                params = rule.get("parameters") or {}
                raw_checks = params.get("required_status_checks") or []
                checks = []
                unpinned = []
                for entry in raw_checks:
                    if not isinstance(entry, dict):
                        continue
                    context = entry.get("context")
                    if not context:
                        continue
                    integration_id = entry.get("integration_id")
                    checks.append({
                        "context": context,
                        "integration_id": integration_id,
                    })
                    if integration_id is None:
                        unpinned.append(context)
                strict = params.get("strict_required_status_checks_policy")
                return {
                    "has_required_status_checks": bool(checks),
                    "strict_required_status_checks_policy": strict if isinstance(strict, bool) else None,
                    "required_status_checks": checks,
                    "unpinned_status_checks": unpinned,
                }
        return {
            "has_required_status_checks": False,
            "strict_required_status_checks_policy": None,
            "required_status_checks": [],
            "unpinned_status_checks": [],
        }

    def check_ci_status_check_parity(
        self,
        owner: str,
        repo: str,
        default_branch: str,
        required_status_checks: Optional[list] = None,
    ) -> dict:
        """Compare observed CI check runs against ruleset required_status_checks."""
        workflows_url = f"{self.base_url}/repos/{owner}/{repo}/contents/.github/workflows"
        wf_resp = requests.get(workflows_url, headers=self.headers)
        if wf_resp.status_code == 404:
            return {
                "has_workflows": False,
                "observed_check_runs": [],
                "unrequired_ci_jobs": [],
                "missing_ci_contexts": [],
                "mismatched_integration_ids": [],
                "error": None,
            }
        if wf_resp.status_code != 200:
            return {
                "has_workflows": None,
                "observed_check_runs": [],
                "unrequired_ci_jobs": [],
                "missing_ci_contexts": [],
                "mismatched_integration_ids": [],
                "error": f"{wf_resp.status_code}: {wf_resp.text}",
            }

        wf_entries = wf_resp.json()
        has_yaml = isinstance(wf_entries, list) and any(
            isinstance(e, dict) and str(e.get("name", "")).endswith((".yml", ".yaml"))
            for e in wf_entries
        )
        if not has_yaml:
            return {
                "has_workflows": False,
                "observed_check_runs": [],
                "unrequired_ci_jobs": [],
                "missing_ci_contexts": [],
                "mismatched_integration_ids": [],
                "error": None,
            }

        checks_url = f"{self.base_url}/repos/{owner}/{repo}/commits/{default_branch}/check-runs"
        checks_resp = requests.get(checks_url, headers=self.headers, params={"per_page": 100})
        if checks_resp.status_code != 200:
            return {
                "has_workflows": True,
                "observed_check_runs": [],
                "unrequired_ci_jobs": [],
                "missing_ci_contexts": [],
                "mismatched_integration_ids": [],
                "error": f"{checks_resp.status_code}: {checks_resp.text}",
            }

        observed_map = {}
        for cr in checks_resp.json().get("check_runs", []):
            if not isinstance(cr, dict):
                continue
            name = cr.get("name")
            if not name:
                continue
            app_id = (cr.get("app") or {}).get("id")
            if name not in observed_map:
                observed_map[name] = app_id

        required_by_context = {
            c["context"]: c.get("integration_id")
            for c in (required_status_checks or [])
            if isinstance(c, dict) and c.get("context")
        }

        unrequired = sorted(name for name in observed_map if name not in required_by_context)
        missing = sorted(ctx for ctx in required_by_context if ctx not in observed_map)
        mismatched = []
        for ctx in sorted(required_by_context):
            if ctx not in observed_map:
                continue
            expected_id = observed_map[ctx]
            actual_id = required_by_context[ctx]
            if expected_id is not None and actual_id != expected_id:
                mismatched.append({
                    "context": ctx,
                    "expected_integration_id": expected_id,
                    "actual_integration_id": actual_id,
                })

        return {
            "has_workflows": True,
            "observed_check_runs": [
                {"context": name, "integration_id": observed_map[name]}
                for name in sorted(observed_map)
            ],
            "unrequired_ci_jobs": unrequired,
            "missing_ci_contexts": missing,
            "mismatched_integration_ids": mismatched,
            "error": None,
        }

    def check_default_branch_ruleset(self, owner: str, repo: str, default_branch: str) -> dict:
        """Check if a ruleset protecting the default branch exists."""
        rulesets = self.get_repo_rulesets(owner, repo)

        if isinstance(rulesets, dict) and "error" in rulesets:
            return {"has_ruleset": None, "error": rulesets["error"]}

        # Look for a ruleset targeting the default branch
        # Note: The list endpoint doesn't include conditions, so we need to fetch details
        for ruleset in rulesets:
            ruleset_id = ruleset.get("id")
            if not ruleset_id:
                continue

            # Fetch full details to get conditions
            details = self.get_ruleset_details(owner, repo, ruleset_id)
            if isinstance(details, dict) and "error" in details:
                continue

            conditions = details.get("conditions", {})
            ref_name = conditions.get("ref_name", {})
            includes = ref_name.get("include", [])

            # Check if it targets default branch or the specific branch name
            if "~DEFAULT_BRANCH" in includes or f"refs/heads/{default_branch}" in includes or default_branch in includes:
                enforcement = details.get("enforcement")
                rules = details.get("rules", [])
                rule_types = {r.get("type") for r in rules if isinstance(r, dict)}
                missing_rules = sorted(r for r in self.REQUIRED_RULE_TYPES if r not in rule_types)
                is_active = enforcement == "active"
                status_checks = self._parse_required_status_checks(rules)
                return {
                    "has_ruleset": True,
                    "ruleset_id": details.get("id"),
                    "ruleset_name": details.get("name"),
                    "enforcement": enforcement,
                    "is_active": is_active,
                    "missing_rules": missing_rules,
                    "is_fully_protected": is_active and not missing_rules,
                    "rules": rules,
                    "bypass_actors": details.get("bypass_actors", []),
                    **status_checks,
                }

        return {"has_ruleset": False}

    def _build_bypass_actors(self, is_org: bool = False, bypass_mode: str = "always") -> list:
        """Build bypass_actors list for org vs personal repositories."""
        if is_org:
            return [
                {
                    "actor_id": self.authenticated_user_id,
                    "actor_type": "User",
                    "bypass_mode": bypass_mode,
                }
            ]
        # RepositoryRole IDs: 1=Read, 2=Triage, 4=Write, 5=Maintain
        return [
            {
                "actor_id": 5,
                "actor_type": "RepositoryRole",
                "bypass_mode": bypass_mode,
            }
        ]

    def check_tag_protection_ruleset(self, owner: str, repo: str) -> dict:
        """Check if an active tag protection ruleset exists."""
        rulesets = self.get_repo_rulesets(owner, repo)
        if isinstance(rulesets, dict) and "error" in rulesets:
            return {"has_tag_ruleset": None, "error": rulesets["error"]}

        for ruleset in rulesets:
            if ruleset.get("target") != "tag":
                continue
            ruleset_id = ruleset.get("id")
            if not ruleset_id:
                continue
            details = self.get_ruleset_details(owner, repo, ruleset_id)
            if isinstance(details, dict) and "error" in details:
                continue
            return {
                "has_tag_ruleset": True,
                "tag_ruleset_name": details.get("name"),
                "tag_ruleset_active": details.get("enforcement") == "active",
            }
        return {"has_tag_ruleset": False}

    def create_tag_ruleset(
        self,
        owner: str,
        repo: str,
        is_org: bool = False,
        bypass_mode: str = "always",
        tag_pattern: str = "v*",
    ) -> dict:
        """Create a tag protection ruleset to block rewriting or deleting release tags."""
        url = f"{self.base_url}/repos/{owner}/{repo}/rulesets"
        ref_pattern = tag_pattern if tag_pattern.startswith("refs/tags/") else f"refs/tags/{tag_pattern}"
        ruleset_config = {
            "name": "release-tag-protection",
            "target": "tag",
            "enforcement": "active",
            "conditions": {
                "ref_name": {
                    "exclude": [],
                    "include": [ref_pattern],
                }
            },
            "rules": [
                {"type": "deletion"},
                {"type": "non_fast_forward"},
            ],
            "bypass_actors": self._build_bypass_actors(is_org=is_org, bypass_mode=bypass_mode),
        }
        response = requests.post(url, headers=self.headers, json=ruleset_config)
        if response.status_code in [200, 201]:
            return {"success": True, "ruleset": response.json()}
        return {"success": False, "error": f"{response.status_code}: {response.text}"}

    def create_default_ruleset(
        self,
        owner: str,
        repo: str,
        is_org: bool = False,
        require_code_owner_review: bool = False,
        bypass_mode: str = "always",
        require_signatures: bool = False,
        require_linear_history: bool = False,
        required_status_checks: Optional[list] = None,
        strict_status_checks: bool = True,
        required_status_check_integration_id: Optional[int] = None,
        require_last_push_approval: bool = False,
        required_review_thread_resolution: bool = False,
    ) -> dict:
        """Create a ruleset for the default branch.

        For org repos, adds the authenticated user as a bypass actor.
        For personal repos, uses Maintain role as bypass actor.
        """
        url = f"{self.base_url}/repos/{owner}/{repo}/rulesets"

        rules = [
            {"type": "deletion"},
            {"type": "non_fast_forward"},
            {
                "type": "pull_request",
                "parameters": {
                    "required_approving_review_count": 1,
                    "dismiss_stale_reviews_on_push": True,
                    "require_code_owner_review": require_code_owner_review,
                    "require_last_push_approval": require_last_push_approval,
                    "required_review_thread_resolution": required_review_thread_resolution,
                },
            },
        ]
        if require_signatures:
            rules.append({"type": "required_signatures"})
        if require_linear_history:
            rules.append({"type": "required_linear_history"})
        if required_status_checks:
            check_entries = []
            for ctx in required_status_checks:
                entry = {"context": ctx}
                if required_status_check_integration_id is not None:
                    entry["integration_id"] = required_status_check_integration_id
                check_entries.append(entry)
            rules.append({
                "type": "required_status_checks",
                "parameters": {
                    "strict_required_status_checks_policy": strict_status_checks,
                    "required_status_checks": check_entries,
                },
            })

        ruleset_config = {
            "name": "default-branch-protection",
            "target": "branch",
            "enforcement": "active",
            "conditions": {
                "ref_name": {
                    "exclude": [],
                    "include": ["~DEFAULT_BRANCH"],
                }
            },
            "rules": rules,
            "bypass_actors": self._build_bypass_actors(is_org=is_org, bypass_mode=bypass_mode),
        }

        response = requests.post(url, headers=self.headers, json=ruleset_config)

        if response.status_code in [200, 201]:
            return {"success": True, "ruleset": response.json()}
        else:
            return {"success": False, "error": f"{response.status_code}: {response.text}"}

    def process_repos(self, username: Optional[str] = None, org: Optional[str] = None,
                      apply_ruleset: bool = False, dry_run: bool = False,
                      visibility: str = "public", setup_codeowners: bool = False,
                      require_codeowners: bool = False, bypass_mode: str = "always",
                      enable_delete_branch_on_merge: bool = False,
                      stale_branch_days: int = 90,
                      ignore_branches: Optional[list] = None,
                      require_signatures: bool = False,
                      require_linear_history: bool = False,
                      required_status_checks: Optional[list] = None,
                      strict_status_checks: bool = True,
                      required_status_check_integration_id: Optional[int] = None,
                      require_last_push_approval: bool = False,
                      required_review_thread_resolution: bool = False,
                      protect_tags: bool = False,
                      tag_pattern: str = "v*") -> list:
        """Process all repos, check ruleset status, and optionally apply rulesets."""
        # Get authenticated user first (needed for bypass actor)
        self.get_authenticated_user()

        owner = org if org else username
        repos = self.get_repos(username=username, org=org, visibility=visibility)

        print(f"\nChecking ruleset status for {len(repos)} repositories...")
        print("-" * 70)

        for i, repo in enumerate(repos, 1):
            repo_name = repo["name"]
            default_branch = repo.get("default_branch", "main")
            full_name = repo["full_name"]

            print(f"[{i}/{len(repos)}] {full_name} (branch: {default_branch})")

            ruleset_status = self.check_default_branch_ruleset(owner, repo_name, default_branch)
            ci_parity_status = self.check_ci_status_check_parity(
                owner,
                repo_name,
                default_branch,
                required_status_checks=ruleset_status.get("required_status_checks"),
            )
            tag_ruleset_status = self.check_tag_protection_ruleset(owner, repo_name)
            legacy_status = self.get_legacy_branch_protection(owner, repo_name, default_branch)
            codeowners_status = self.check_codeowners(owner, repo_name)
            security_md_status = self.check_security_md(owner, repo_name)
            security_analysis_status = self.check_security_and_analysis(owner, repo_name, repo_data=repo)
            dependabot_alerts_status = self.check_dependabot_alerts(owner, repo_name)
            actions_perms_status = self.check_actions_workflow_permissions(owner, repo_name)
            delete_on_merge_status = self.check_delete_branch_on_merge(owner, repo_name, repo_data=repo)
            stale_status = self.check_stale_branches(
                owner,
                repo_name,
                default_branch,
                stale_days=stale_branch_days,
                ignore_patterns=ignore_branches,
            )

            codeowners_valid = (
                codeowners_status.get("has_codeowners") is True
                and not codeowners_status.get("codeowners_errors")
            )

            if setup_codeowners and not codeowners_valid:
                co_result = self.prompt_setup_codeowners(
                    owner, repo_name, default_branch, codeowners_status, dry_run=dry_run
                )
                if co_result.get("success") and not co_result.get("dry_run"):
                    codeowners_status = self.check_codeowners(owner, repo_name)
                    codeowners_valid = (
                        codeowners_status.get("has_codeowners") is True
                        and not codeowners_status.get("codeowners_errors")
                    )

            use_codeowner_review = False
            if require_codeowners:
                if codeowners_valid:
                    use_codeowner_review = True
                else:
                    print(f"    ⚠ Skipping require_code_owner_review (CODEOWNERS missing or has errors)")

            delete_on_merge_val = delete_on_merge_status.get("delete_branch_on_merge")
            if enable_delete_branch_on_merge and delete_on_merge_val is False:
                if dry_run:
                    print("    [DRY RUN] Would enable delete_branch_on_merge")
                else:
                    patch_result = self.enable_delete_branch_on_merge(owner, repo_name)
                    if patch_result.get("success"):
                        delete_on_merge_val = True
                        print("    ✓ Enabled delete_branch_on_merge")
                    else:
                        print(f"    ✗ Failed to enable delete_branch_on_merge: {patch_result.get('error')}")

            manifest_entry = {
                "repo_name": repo_name,
                "full_name": full_name,
                "default_branch": default_branch,
                "html_url": repo["html_url"],
                "has_ruleset": ruleset_status.get("has_ruleset"),
                "ruleset_name": ruleset_status.get("ruleset_name"),
                "ruleset_id": ruleset_status.get("ruleset_id"),
                "enforcement": ruleset_status.get("enforcement"),
                "is_active": ruleset_status.get("is_active"),
                "missing_rules": ruleset_status.get("missing_rules", []),
                "is_fully_protected": ruleset_status.get("is_fully_protected", False),
                "has_required_status_checks": ruleset_status.get("has_required_status_checks"),
                "strict_required_status_checks_policy": ruleset_status.get("strict_required_status_checks_policy"),
                "required_status_checks": ruleset_status.get("required_status_checks", []),
                "unpinned_status_checks": ruleset_status.get("unpinned_status_checks", []),
                "has_workflows": ci_parity_status.get("has_workflows"),
                "unrequired_ci_jobs": ci_parity_status.get("unrequired_ci_jobs", []),
                "missing_ci_contexts": ci_parity_status.get("missing_ci_contexts", []),
                "mismatched_integration_ids": ci_parity_status.get("mismatched_integration_ids", []),
                "has_legacy_protection": legacy_status.get("has_legacy_protection"),
                "has_codeowners": codeowners_status.get("has_codeowners"),
                "codeowners_path": codeowners_status.get("codeowners_path"),
                "codeowners_errors": codeowners_status.get("codeowners_errors", []),
                "has_security_md": security_md_status.get("has_security_md"),
                "security_md_path": security_md_status.get("security_md_path"),
                "has_tag_ruleset": tag_ruleset_status.get("has_tag_ruleset"),
                "tag_ruleset_name": tag_ruleset_status.get("tag_ruleset_name"),
                "secret_scanning": security_analysis_status.get("secret_scanning"),
                "secret_scanning_push_protection": security_analysis_status.get("secret_scanning_push_protection"),
                "dependabot_security_updates": security_analysis_status.get("dependabot_security_updates"),
                "dependabot_alerts": dependabot_alerts_status.get("dependabot_alerts"),
                "default_workflow_permissions": actions_perms_status.get("default_workflow_permissions"),
                "can_approve_pull_request_reviews": actions_perms_status.get("can_approve_pull_request_reviews"),
                "delete_branch_on_merge": delete_on_merge_val,
                "stale_branch_days": stale_branch_days,
                "stale_branch_count": stale_status.get("stale_branch_count"),
                "stale_branches": stale_status.get("stale_branches", []),
                "bypass_actors_count": len(ruleset_status.get("bypass_actors", [])),
                "error": ruleset_status.get("error"),
                "action_taken": None,
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }

            # Apply ruleset if requested and none exists
            if apply_ruleset and ruleset_status.get("has_ruleset") is False:
                if dry_run:
                    print(f"    [DRY RUN] Would create ruleset for {full_name}")
                    manifest_entry["action_taken"] = "dry_run_would_create"
                else:
                    print(f"    Creating ruleset...")
                    result = self.create_default_ruleset(
                        owner,
                        repo_name,
                        is_org=bool(org),
                        require_code_owner_review=use_codeowner_review,
                        bypass_mode=bypass_mode,
                        require_signatures=require_signatures,
                        require_linear_history=require_linear_history,
                        required_status_checks=required_status_checks,
                        strict_status_checks=strict_status_checks,
                        required_status_check_integration_id=required_status_check_integration_id,
                        require_last_push_approval=require_last_push_approval,
                        required_review_thread_resolution=required_review_thread_resolution,
                    )
                    if result.get("success"):
                        print(f"    ✓ Ruleset created successfully")
                        manifest_entry["action_taken"] = "ruleset_created"
                        manifest_entry["has_ruleset"] = True
                        manifest_entry["ruleset_name"] = "default-branch-protection"
                        manifest_entry["is_active"] = True
                        manifest_entry["missing_rules"] = []
                        manifest_entry["is_fully_protected"] = True
                        if required_status_checks:
                            manifest_entry["has_required_status_checks"] = True
                            manifest_entry["strict_required_status_checks_policy"] = strict_status_checks
                            manifest_entry["required_status_checks"] = [
                                {
                                    "context": ctx,
                                    "integration_id": required_status_check_integration_id,
                                }
                                for ctx in required_status_checks
                            ]
                            manifest_entry["unpinned_status_checks"] = (
                                [] if required_status_check_integration_id is not None else list(required_status_checks)
                            )
                    else:
                        print(f"    ✗ Failed: {result.get('error')}")
                        manifest_entry["action_taken"] = "creation_failed"
                        manifest_entry["error"] = result.get("error")
            elif ruleset_status.get("has_ruleset"):
                enforcement = ruleset_status.get("enforcement")
                missing = ruleset_status.get("missing_rules", [])
                if ruleset_status.get("is_fully_protected"):
                    print(f"    ✓ Has ruleset: {ruleset_status.get('ruleset_name')} ({enforcement})")
                else:
                    details = []
                    if not ruleset_status.get("is_active"):
                        details.append(f"enforcement={enforcement}")
                    if missing:
                        details.append(f"missing={', '.join(missing)}")
                    print(f"    ⚠ Incomplete ruleset: {ruleset_status.get('ruleset_name')} ({'; '.join(details)})")

                if not ruleset_status.get("has_required_status_checks"):
                    print("    ⚠ required_status_checks: missing or empty")
                else:
                    checks = ruleset_status.get("required_status_checks", [])
                    contexts = ", ".join(c["context"] for c in checks)
                    print(f"    ✓ required_status_checks: {contexts}")
                    if ruleset_status.get("strict_required_status_checks_policy") is False:
                        print("    ⚠ strict_required_status_checks_policy: disabled")
                    unpinned = ruleset_status.get("unpinned_status_checks", [])
                    if unpinned:
                        print(f"    ⚠ Unpinned status checks (no integration_id): {', '.join(unpinned)}")

            if ci_parity_status.get("error"):
                print(f"    ⚠ CI parity: error ({ci_parity_status.get('error')})")
            elif ci_parity_status.get("has_workflows"):
                unreq = ci_parity_status.get("unrequired_ci_jobs", [])
                miss = ci_parity_status.get("missing_ci_contexts", [])
                mism = ci_parity_status.get("mismatched_integration_ids", [])
                if unreq:
                    print(f"    ⚠ CI jobs not required in ruleset: {', '.join(unreq)}")
                if miss:
                    print(f"    ⚠ Required checks not observed on {default_branch}: {', '.join(miss)}")
                if mism:
                    details = ", ".join(
                        f"{m['context']} (expected {m['expected_integration_id']}, got {m['actual_integration_id']})"
                        for m in mism
                    )
                    print(f"    ⚠ Integration ID mismatch: {details}")
                if not unreq and not miss and not mism and ci_parity_status.get("observed_check_runs"):
                    print("    ✓ CI parity: all observed checks required and matched")
            elif ruleset_status.get("error"):
                print(f"    ⚠ Error: {ruleset_status.get('error')}")
            elif legacy_status.get("has_legacy_protection"):
                print(f"    ⚠ No ruleset (has legacy branch protection)")
            else:
                print(f"    ✗ No ruleset")

            if codeowners_status.get("has_codeowners") is True:
                err_count = len(codeowners_status.get("codeowners_errors", []))
                if err_count:
                    print(f"    ⚠ CODEOWNERS: {codeowners_status.get('codeowners_path')} ({err_count} error(s))")
                else:
                    print(f"    ✓ CODEOWNERS: {codeowners_status.get('codeowners_path')}")
            elif codeowners_status.get("has_codeowners") is False:
                print(f"    ✗ CODEOWNERS: missing")

            if delete_on_merge_val is True:
                print("    ✓ delete_branch_on_merge: enabled")
            elif delete_on_merge_val is False:
                print("    ✗ delete_branch_on_merge: disabled")
            elif delete_on_merge_status.get("error"):
                print(f"    ⚠ delete_branch_on_merge: error ({delete_on_merge_status.get('error')})")

            if protect_tags and tag_ruleset_status.get("has_tag_ruleset") is False:
                if dry_run:
                    print(f"    [DRY RUN] Would create tag ruleset ({tag_pattern}) for {full_name}")
                else:
                    tag_result = self.create_tag_ruleset(
                        owner,
                        repo_name,
                        is_org=bool(org),
                        bypass_mode=bypass_mode,
                        tag_pattern=tag_pattern,
                    )
                    if tag_result.get("success"):
                        manifest_entry["has_tag_ruleset"] = True
                        manifest_entry["tag_ruleset_name"] = "release-tag-protection"
                        print(f"    ✓ Tag ruleset created ({tag_pattern})")
                    else:
                        print(f"    ✗ Tag ruleset failed: {tag_result.get('error')}")

            stale_count = stale_status.get("stale_branch_count")
            stale_branches = stale_status.get("stale_branches", [])
            if stale_status.get("error"):
                print(f"    ⚠ Stale branches: error ({stale_status.get('error')})")
            elif stale_count:
                preview = ", ".join(f"{b['name']} ({b['days_since_last_commit']}d)" for b in stale_branches[:5])
                suffix = ", ..." if stale_count > 5 else ""
                print(f"    ⚠ Stale branches (>{stale_branch_days}d): {stale_count} ({preview}{suffix})")
            else:
                print(f"    ✓ Stale branches (>{stale_branch_days}d): 0")

            self.manifest.append(manifest_entry)

        return self.manifest

    def save_manifest(self, output_dir: str = ".") -> tuple:
        """Save the manifest to JSON and CSV files."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        json_path = os.path.join(output_dir, f"ruleset_manifest_{timestamp}.json")
        csv_path = os.path.join(output_dir, f"ruleset_manifest_{timestamp}.csv")

        # Summary stats
        has_ruleset = sum(1 for r in self.manifest if r["has_ruleset"])
        no_ruleset = sum(1 for r in self.manifest if r["has_ruleset"] is False)
        errors = sum(1 for r in self.manifest if r["has_ruleset"] is None)
        with_status_checks = sum(1 for r in self.manifest if r.get("has_required_status_checks") is True)
        without_status_checks = sum(1 for r in self.manifest if r.get("has_required_status_checks") is False)
        delete_on_merge_enabled = sum(1 for r in self.manifest if r.get("delete_branch_on_merge") is True)
        delete_on_merge_disabled = sum(1 for r in self.manifest if r.get("delete_branch_on_merge") is False)
        total_stale_branches = sum(r.get("stale_branch_count") or 0 for r in self.manifest)

        # Save JSON
        with open(json_path, "w") as f:
            json.dump({
                "generated_at": datetime.now(timezone.utc).isoformat(),
                "authenticated_user": self.authenticated_user["login"],
                "authenticated_user_id": self.authenticated_user_id,
                "total_repos": len(self.manifest),
                "with_ruleset": has_ruleset,
                "without_ruleset": no_ruleset,
                "with_required_status_checks": with_status_checks,
                "without_required_status_checks": without_status_checks,
                "delete_branch_on_merge_enabled": delete_on_merge_enabled,
                "delete_branch_on_merge_disabled": delete_on_merge_disabled,
                "total_stale_branches": total_stale_branches,
                "errors": errors,
                "repositories": self.manifest,
            }, f, indent=2)

        # Save CSV with apply_protection column for user to edit
        with open(csv_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow([
                "repo_name", "full_name", "default_branch", "html_url",
                "has_ruleset", "ruleset_name", "enforcement", "is_active",
                "missing_rules", "has_required_status_checks", "strict_status_checks",
                "required_status_check_contexts", "unpinned_status_checks",
                "has_workflows", "unrequired_ci_jobs",
                "missing_ci_contexts", "mismatched_integration_ids",
                "has_legacy_protection", "has_codeowners",
                "codeowners_path", "codeowners_errors_count",
                "has_security_md", "security_md_path", "has_tag_ruleset",
                "secret_scanning", "secret_scanning_push_protection",
                "dependabot_security_updates", "dependabot_alerts",
                "default_workflow_permissions", "can_approve_pull_request_reviews",
                "delete_branch_on_merge", "stale_branch_count", "stale_branches",
                "action_taken", "error", "apply_protection"
            ])
            for entry in self.manifest:
                # Default to YES if no ruleset, NO if already has one
                apply_default = "NO" if entry["has_ruleset"] else "YES"
                writer.writerow([
                    entry["repo_name"],
                    entry["full_name"],
                    entry["default_branch"],
                    entry["html_url"],
                    entry["has_ruleset"],
                    entry["ruleset_name"],
                    entry["enforcement"],
                    entry.get("is_active"),
                    ";".join(entry.get("missing_rules", [])),
                    entry.get("has_required_status_checks"),
                    entry.get("strict_required_status_checks_policy"),
                    ";".join(c["context"] for c in entry.get("required_status_checks", [])),
                    ";".join(entry.get("unpinned_status_checks", [])),
                    entry.get("has_workflows"),
                    ";".join(entry.get("unrequired_ci_jobs", [])),
                    ";".join(entry.get("missing_ci_contexts", [])),
                    ";".join(m["context"] for m in entry.get("mismatched_integration_ids", [])),
                    entry.get("has_legacy_protection"),
                    entry.get("has_codeowners"),
                    entry.get("codeowners_path"),
                    len(entry.get("codeowners_errors", [])),
                    entry.get("has_security_md"),
                    entry.get("security_md_path"),
                    entry.get("has_tag_ruleset"),
                    entry.get("secret_scanning"),
                    entry.get("secret_scanning_push_protection"),
                    entry.get("dependabot_security_updates"),
                    entry.get("dependabot_alerts"),
                    entry.get("default_workflow_permissions"),
                    entry.get("can_approve_pull_request_reviews"),
                    entry.get("delete_branch_on_merge"),
                    entry.get("stale_branch_count"),
                    ";".join(b["name"] for b in entry.get("stale_branches", [])),
                    entry["action_taken"],
                    entry["error"],
                    apply_default,
                ])

        return json_path, csv_path

    def apply_from_csv(self, csv_path: str, dry_run: bool = False) -> dict:
        """Apply rulesets based on a user-edited CSV file."""
        self.get_authenticated_user()

        results = {"applied": 0, "skipped": 0, "failed": 0, "already_protected": 0}

        print(f"\nReading decisions from: {csv_path}")
        print("-" * 70)

        with open(csv_path, "r") as f:
            reader = csv.DictReader(f)
            rows = list(reader)

        total = len(rows)
        to_apply = [r for r in rows if r.get("apply_protection", "").upper() == "YES"]
        print(f"Total repos in CSV: {total}")
        print(f"Marked for protection: {len(to_apply)}")
        print("-" * 70)

        for i, row in enumerate(rows, 1):
            repo_name = row["repo_name"]
            full_name = row["full_name"]
            apply_protection = row.get("apply_protection", "").strip().upper()

            print(f"[{i}/{total}] {full_name}", end=" ")

            if apply_protection != "YES":
                print("- SKIP (not marked YES)")
                results["skipped"] += 1
                continue

            if row.get("has_ruleset") == "True":
                print("- SKIP (already protected)")
                results["already_protected"] += 1
                continue

            if dry_run:
                print("- [DRY RUN] Would apply ruleset")
                results["applied"] += 1
                continue

            # Extract owner from full_name (e.g., "psenger/repo" -> "psenger")
            owner = full_name.split("/")[0]
            # Detect if this is an org repo (owner != authenticated user)
            is_org = owner != self.authenticated_user["login"]
            result = self.create_default_ruleset(owner, repo_name, is_org=is_org)

            if result.get("success"):
                print("- SUCCESS")
                results["applied"] += 1
            else:
                print(f"- FAILED: {result.get('error', 'Unknown error')[:50]}")
                results["failed"] += 1

        print("\n" + "=" * 70)
        print("APPLY FROM CSV SUMMARY")
        print("=" * 70)
        print(f"Applied:           {results['applied']}")
        print(f"Skipped (NO):      {results['skipped']}")
        print(f"Already protected: {results['already_protected']}")
        print(f"Failed:            {results['failed']}")

        return results

    def print_summary(self):
        """Print a summary of the results."""
        has_ruleset = sum(1 for r in self.manifest if r["has_ruleset"])
        no_ruleset = sum(1 for r in self.manifest if r["has_ruleset"] is False)
        errors = sum(1 for r in self.manifest if r["has_ruleset"] is None)
        created = sum(1 for r in self.manifest if r["action_taken"] == "ruleset_created")
        dom_enabled = sum(1 for r in self.manifest if r.get("delete_branch_on_merge") is True)
        dom_disabled = sum(1 for r in self.manifest if r.get("delete_branch_on_merge") is False)
        total_stale = sum(r.get("stale_branch_count") or 0 for r in self.manifest)

        print("\n" + "=" * 70)
        print("SUMMARY")
        print("=" * 70)
        print(f"Authenticated as: {self.authenticated_user['login']} (ID: {self.authenticated_user_id})")
        print(f"\nTotal repositories scanned: {len(self.manifest)}")
        print(f"  ✓ With ruleset:                  {has_ruleset}")
        print(f"  ✗ Without ruleset:               {no_ruleset}")
        print(f"  ✓ delete_branch_on_merge on:     {dom_enabled}")
        print(f"  ✗ delete_branch_on_merge off:    {dom_disabled}")
        print(f"  ⚠ Total stale branches found:    {total_stale}")
        print(f"  ⚠ Errors:                        {errors}")

        if created > 0:
            print(f"\n  Rulesets created this run: {created}")

        if no_ruleset > 0:
            unprotected = [e for e in self.manifest if e["has_ruleset"] is False and e["action_taken"] != "ruleset_created"]
            if unprotected:
                print("\nRepositories without rulesets:")
                for entry in unprotected:
                    print(f"  - {entry['full_name']}")

        print("\n" + "=" * 70)
        print("RULESET CONFIGURATION")
        print("=" * 70)
        print(f"Bypass actor: {self.authenticated_user['login']} (you can push/merge freely)")
        print("Rules applied to others:")
        print("  • Cannot delete default branch")
        print("  • Cannot force push")
        print("  • Must open PR with 1 approval")


def main():
    parser = argparse.ArgumentParser(
        description="Audit and enforce branch protection rulesets"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--username", "-u", help="GitHub username")
    group.add_argument("--org", "-o", help="GitHub organization name")
    group.add_argument("--from-csv", "-f", metavar="CSV_FILE",
                        help="Apply rulesets from a user-edited CSV file")

    parser.add_argument("--apply", "-a", action="store_true",
                        help="Create rulesets for repos that don't have them")
    parser.add_argument("--dry-run", "-d", action="store_true",
                        help="Show what would be done without making changes")
    parser.add_argument("--output-dir", default=".",
                        help="Directory to save manifest files (default: current directory)")
    parser.add_argument("--token", "-t",
                        help="GitHub token (or set GITHUB_TOKEN env var)")
    parser.add_argument("--repo", "-r", metavar="REPO_NAME",
                        help="Process only a single repo (for testing)")
    parser.add_argument("--visibility", "-v", choices=["public", "private", "all"],
                        default="public",
                        help="Repository visibility filter (default: public)")
    parser.add_argument("--setup-codeowners", action="store_true",
                        help="Interactively create/update CODEOWNERS when missing or invalid")
    parser.add_argument("--require-codeowners", action="store_true",
                        help="Enable require_code_owner_review when a valid CODEOWNERS file exists")
    parser.add_argument("--bypass-mode", choices=["always", "pull_request"],
                        default="always",
                        help="Bypass mode for ruleset bypass actor (default: always)")
    parser.add_argument("--enable-delete-branch-on-merge", action="store_true",
                        help="Enable delete_branch_on_merge on repos where it is disabled")
    parser.add_argument("--stale-branch-days", type=int, default=90,
                        help="Flag non-default branches with no commits in N days (default: 90)")
    parser.add_argument("--ignore-branch", action="append", default=[], metavar="PATTERN",
                        help="Branch name or glob pattern to exclude from stale-branch checks (repeatable)")
    parser.add_argument("--require-signatures", action="store_true",
                        help="Require signed commits in created rulesets")
    parser.add_argument("--require-linear-history", action="store_true",
                        help="Require linear commit history (no merge commits) in created rulesets")
    parser.add_argument("--required-status-check", action="append", default=[], metavar="CONTEXT",
                        help="Required status check context name for created rulesets (repeatable)")
    parser.add_argument("--no-strict-status-checks", action="store_true",
                        help="Disable strict_required_status_checks_policy when status checks are required")
    parser.add_argument("--required-status-check-integration-id", type=int, default=None, metavar="ID",
                        help="Pin required status checks to a GitHub App integration ID (e.g., 15368 for github-actions)")
    parser.add_argument("--require-last-push-approval", action="store_true",
                        help="Require approval of the most recent push in created rulesets")
    parser.add_argument("--require-thread-resolution", action="store_true",
                        help="Require conversation thread resolution before merging in created rulesets")
    parser.add_argument("--protect-tags", action="store_true",
                        help="Create a release tag protection ruleset when none exists")
    parser.add_argument("--tag-pattern", default="v*",
                        help="Tag glob pattern for --protect-tags (default: v*)")

    args = parser.parse_args()

    if args.stale_branch_days < 0:
        print("Error: --stale-branch-days must be a non-negative integer.")
        sys.exit(1)

    # Get token
    token = args.token or os.environ.get("GITHUB_TOKEN")
    if not token:
        print("Error: GitHub token required.")
        print("\nSet GITHUB_TOKEN environment variable or use --token")
        print("\nToken needs these scopes:")
        print("  • repo (for private repos)")
        print("  • public_repo (for public repos only)")
        print("\nCreate token at: https://github.com/settings/tokens")
        sys.exit(1)

    # Create output directory if needed
    os.makedirs(args.output_dir, exist_ok=True)

    # Run the auditor
    auditor = GitHubRulesetAuditor(token)

    # Mode 1: Apply from user-edited CSV file
    if args.from_csv:
        if not os.path.exists(args.from_csv):
            print(f"Error: CSV file not found: {args.from_csv}")
            sys.exit(1)
        auditor.apply_from_csv(args.from_csv, dry_run=args.dry_run)
        return

    # Mode 2: Process single repo (for testing)
    if args.repo:
        owner = args.username or args.org
        auditor.get_authenticated_user()
        print(f"\nProcessing single repo: {owner}/{args.repo}")
        print("-" * 70)

        # Get repo info
        url = f"{auditor.base_url}/repos/{owner}/{args.repo}"
        response = requests.get(url, headers=auditor.headers)
        if response.status_code != 200:
            print(f"Error: Could not find repo {owner}/{args.repo}")
            sys.exit(1)

        repo = response.json()
        default_branch = repo.get("default_branch", "main")
        print(f"Default branch: {default_branch}")

        # Check current status
        status = auditor.check_default_branch_ruleset(owner, args.repo, default_branch)
        ci_parity = auditor.check_ci_status_check_parity(
            owner,
            args.repo,
            default_branch,
            required_status_checks=status.get("required_status_checks"),
        )
        legacy = auditor.get_legacy_branch_protection(owner, args.repo, default_branch)
        codeowners = auditor.check_codeowners(owner, args.repo)
        dom_status = auditor.check_delete_branch_on_merge(owner, args.repo, repo_data=repo)
        stale_status = auditor.check_stale_branches(
            owner,
            args.repo,
            default_branch,
            stale_days=args.stale_branch_days,
            ignore_patterns=args.ignore_branch,
        )

        if status.get("has_ruleset"):
            enforcement = status.get("enforcement")
            missing = status.get("missing_rules", [])
            if status.get("is_fully_protected"):
                print(f"Status: Protected by ruleset '{status.get('ruleset_name')}' ({enforcement})")
            else:
                details = []
                if not status.get("is_active"):
                    details.append(f"enforcement={enforcement}")
                if missing:
                    details.append(f"missing={', '.join(missing)}")
                print(f"Status: Incomplete ruleset '{status.get('ruleset_name')}' ({'; '.join(details)})")

            if not status.get("has_required_status_checks"):
                print("required_status_checks: missing or empty")
            else:
                checks = status.get("required_status_checks", [])
                print(f"required_status_checks: {', '.join(c['context'] for c in checks)}")
                if status.get("strict_required_status_checks_policy") is False:
                    print("strict_required_status_checks_policy: disabled")
                unpinned = status.get("unpinned_status_checks", [])
                if unpinned:
                    print(f"Unpinned status checks (no integration_id): {', '.join(unpinned)}")

        if ci_parity.get("error"):
            print(f"CI parity: error ({ci_parity.get('error')})")
        elif ci_parity.get("has_workflows"):
            unreq = ci_parity.get("unrequired_ci_jobs", [])
            miss = ci_parity.get("missing_ci_contexts", [])
            mism = ci_parity.get("mismatched_integration_ids", [])
            if unreq:
                print(f"CI jobs not required in ruleset: {', '.join(unreq)}")
            if miss:
                print(f"Required checks not observed on {default_branch}: {', '.join(miss)}")
            if mism:
                details = ", ".join(
                    f"{m['context']} (expected {m['expected_integration_id']}, got {m['actual_integration_id']})"
                    for m in mism
                )
                print(f"Integration ID mismatch: {details}")
            if not unreq and not miss and not mism and ci_parity.get("observed_check_runs"):
                print("CI parity: all observed checks required and matched")
        elif legacy.get("has_legacy_protection"):
            print("Status: No ruleset (has legacy branch protection)")
        else:
            print("Status: No ruleset")

        if codeowners.get("has_codeowners") is True:
            err_count = len(codeowners.get("codeowners_errors", []))
            if err_count:
                print(f"CODEOWNERS: {codeowners.get('codeowners_path')} ({err_count} error(s))")
            else:
                print(f"CODEOWNERS: {codeowners.get('codeowners_path')} (valid)")
        elif codeowners.get("has_codeowners") is False:
            print("CODEOWNERS: missing")
        elif codeowners.get("error"):
            print(f"CODEOWNERS: error ({codeowners.get('error')})")

        dom_val = dom_status.get("delete_branch_on_merge")
        if dom_val is True:
            print("delete_branch_on_merge: enabled")
        elif dom_val is False:
            print("delete_branch_on_merge: disabled")
        elif dom_status.get("error"):
            print(f"delete_branch_on_merge: error ({dom_status.get('error')})")

        stale_count = stale_status.get("stale_branch_count")
        stale_branches = stale_status.get("stale_branches", [])
        if stale_status.get("error"):
            print(f"Stale branches: error ({stale_status.get('error')})")
        elif stale_count:
            print(f"Stale branches (>{args.stale_branch_days}d): {stale_count}")
            for b in stale_branches:
                print(f"  - {b['name']} ({b['days_since_last_commit']} days old, last commit {b['last_commit_date']})")
        else:
            print(f"Stale branches (>{args.stale_branch_days}d): 0")

        if args.enable_delete_branch_on_merge and dom_val is False:
            if args.dry_run:
                print("[DRY RUN] Would enable delete_branch_on_merge")
            else:
                patch_result = auditor.enable_delete_branch_on_merge(owner, args.repo)
                if patch_result.get("success"):
                    print("SUCCESS: Enabled delete_branch_on_merge")
                else:
                    print(f"FAILED delete_branch_on_merge: {patch_result.get('error')}")

        codeowners_valid = (
            codeowners.get("has_codeowners") is True
            and not codeowners.get("codeowners_errors")
        )
        if args.setup_codeowners and not codeowners_valid:
            co_result = auditor.prompt_setup_codeowners(
                owner, args.repo, default_branch, codeowners, dry_run=args.dry_run
            )
            if co_result.get("success") and not co_result.get("dry_run"):
                if co_result.get("mode") == "pr":
                    print(f"SUCCESS: Opened PR {co_result.get('pr_url')}")
                else:
                    print(f"SUCCESS: Committed {co_result.get('path')}")
                codeowners = auditor.check_codeowners(owner, args.repo)
                codeowners_valid = (
                    codeowners.get("has_codeowners") is True
                    and not codeowners.get("codeowners_errors")
                )
            elif not co_result.get("skipped") and not co_result.get("dry_run"):
                print(f"FAILED CODEOWNERS: {co_result.get('error')}")

        use_codeowner_review = False
        if args.require_codeowners:
            if codeowners_valid:
                use_codeowner_review = True
            else:
                print("Warning: Skipping require_code_owner_review (CODEOWNERS missing or has errors)")

        if args.apply:
            if status.get("has_ruleset"):
                print("\nSkipping - ruleset already exists")
            elif args.dry_run:
                print("\n[DRY RUN] Would create ruleset")
            else:
                print("\nCreating ruleset...")
                result = auditor.create_default_ruleset(
                    owner,
                    args.repo,
                    is_org=bool(args.org),
                    require_code_owner_review=use_codeowner_review,
                    bypass_mode=args.bypass_mode,
                    require_signatures=args.require_signatures,
                    require_linear_history=args.require_linear_history,
                    required_status_checks=args.required_status_check or None,
                    strict_status_checks=not args.no_strict_status_checks,
                    required_status_check_integration_id=args.required_status_check_integration_id,
                    require_last_push_approval=args.require_last_push_approval,
                    required_review_thread_resolution=args.require_thread_resolution,
                )
                if result.get("success"):
                    print("SUCCESS: Ruleset created")
                else:
                    print(f"FAILED: {result.get('error')}")
        return

    # Mode 3: Full scan of all repos
    auditor.process_repos(
        username=args.username,
        org=args.org,
        apply_ruleset=args.apply,
        dry_run=args.dry_run,
        visibility=args.visibility,
        setup_codeowners=args.setup_codeowners,
        require_codeowners=args.require_codeowners,
        bypass_mode=args.bypass_mode,
        enable_delete_branch_on_merge=args.enable_delete_branch_on_merge,
        stale_branch_days=args.stale_branch_days,
        ignore_branches=args.ignore_branch,
        require_signatures=args.require_signatures,
        require_linear_history=args.require_linear_history,
        required_status_checks=args.required_status_check or None,
        strict_status_checks=not args.no_strict_status_checks,
        required_status_check_integration_id=args.required_status_check_integration_id,
        require_last_push_approval=args.require_last_push_approval,
        required_review_thread_resolution=args.require_thread_resolution,
        protect_tags=args.protect_tags,
        tag_pattern=args.tag_pattern,
    )

    # Save manifest
    json_path, csv_path = auditor.save_manifest(args.output_dir)
    print(f"\nManifest saved:")
    print(f"  JSON: {json_path}")
    print(f"  CSV:  {csv_path}")

    # Print summary
    auditor.print_summary()


if __name__ == "__main__":
    main()
